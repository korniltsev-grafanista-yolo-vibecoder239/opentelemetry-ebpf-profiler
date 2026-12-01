// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package uprobe implements a per-process probe that attaches a PID-filtered uprobe
// to every process that maps a given target executable or shared library.
//
// An OTel config using this approach could look like this:
//
//	receivers:
//	  ebpf_profiler:
//	    probes:
//	      - uprobe/malloc
//
//	extensions:
//	  uprobe/malloc:
//	    target: /usr/lib/x86_64-linux-gnu/libc.so.6
//	    symbol: malloc
package uprobe // import "go.opentelemetry.io/ebpf-profiler/probes/uprobe"

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
	"go.opentelemetry.io/ebpf-profiler/util"
)

const progName = "kprobe__generic"

type Config struct {
	Target string `mapstructure:"target"`
	Symbol string `mapstructure:"symbol"`
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.Target == "" {
		return fmt.Errorf("uprobe: missing target")
	}
	if c.Symbol == "" {
		return fmt.Errorf("uprobe: missing symbol")
	}
	return nil
}

// numClosers is the number of goroutines that close uprobe links. Closing a
// PID-filtered perf uprobe link waits for several RCU and SRCU grace periods in
// the kernel (about 50 to 100 ms per link on recent kernels), and part of that is
// serialised on the kernel's global event_mutex, so a few closers are enough.
const numClosers = 8

type probe struct {
	target string
	symbol string

	// prog is the shared eBPF program loaded once in Load, reused across Attach calls.
	prog *cebpf.Program

	mu       sync.Mutex
	unloaded bool
	// links holds one uprobe link per PID and target file. A perf event opened for
	// a PID survives execve, and its uprobe keeps firing for the new image if it
	// maps the same file, so a second link for the same file would count every
	// event twice.
	links map[libpf.PID]map[util.OnDiskFileIdentifier]link.Link

	// Links are closed by background workers so that Detach, which runs with the
	// ProcessManager lock held, does not block on the kernel.
	closeQueue chan link.Link
	closers    sync.WaitGroup
	// senders counts Detach calls that are about to queue links; Unload waits for
	// them before closing closeQueue.
	senders sync.WaitGroup

	errMu     sync.Mutex
	closeErrs error
}

func (p *probe) String() string {
	return "uprobe " + p.target + ":" + p.symbol
}

func New(cfg Config) (tracer.Probe, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &probe{
		target: cfg.Target,
		symbol: cfg.Symbol,
		links:  make(map[libpf.PID]map[util.OnDiskFileIdentifier]link.Link),
	}, nil
}

// Load implements tracer.Probe. It loads the shared eBPF program once and registers
// the probe as a per-process attacher so that SynchronizeProcess drives per-PID
// attachment rather than a single system-wide link.
func (p *probe) Load(_ context.Context, reg tracer.ProbeRegistrar, probeCtx *tracer.ProbeContext) error {
	originID, err := reg.Register(&tracer.OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "events", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	if err != nil {
		return fmt.Errorf("registering probe origin: %w", err)
	}

	coll, err := probeCtx.CollectionSpecWith(
		nil,
		[]string{progName},
		[]string{"origin_id_probe"},
	)
	if err != nil {
		return err
	}

	v, ok := coll.Variables["origin_id_probe"]
	if !ok {
		return fmt.Errorf("origin_id_probe variable not found in collection spec")
	}
	if err := v.Set(originID); err != nil {
		return err
	}

	if err := probeCtx.RewriteMaps(coll, nil); err != nil {
		return err
	}

	ebpfProgs := make(map[string]*cebpf.Program)
	if err := probeCtx.LoadProbeUnwinders(coll, ebpfProgs, []tracer.ProgLoaderHelper{
		{
			Name:             progName,
			NoTailCallTarget: true,
			Enable:           true,
		},
	}, 0); err != nil {
		return err
	}

	prog, ok := ebpfProgs[progName]
	if !ok {
		return fmt.Errorf("program %q not found after loading", progName)
	}
	p.prog = prog

	p.closeQueue = make(chan link.Link, 1024)
	for range numClosers {
		p.closers.Go(func() {
			for lnk := range p.closeQueue {
				if err := lnk.Close(); err != nil {
					p.errMu.Lock()
					p.closeErrs = errors.Join(p.closeErrs, err)
					p.errMu.Unlock()
				}
			}
		})
	}

	// Register for per-process callbacks instead of a global link.
	if err := probeCtx.AddAttacher(p); err != nil {
		_ = p.prog.Close()
		p.prog = nil
		return fmt.Errorf("registering process attacher: %w", err)
	}
	return nil
}

// Match implements processmanager.ProbeAttacher.
func (p *probe) Match(_ process.Process, mapping *process.RawMapping) bool {
	return mapping.Path == p.target ||
		filepath.Base(mapping.Path) == filepath.Base(p.target)
}

// Attach implements processmanager.ProbeAttacher. Opens a PID-restricted uprobe
// for the given process and file, unless one is already open, and stores the link
// for later cleanup.
func (p *probe) Attach(pr process.Process, mapping *process.RawMapping,
	_ libpf.FileID, _ *pfelf.Reference,
) error {
	pid := pr.PID()
	fileID := mapping.GetOnDiskFileIdentifier()
	p.mu.Lock()
	_, attached := p.links[pid][fileID]
	unloaded := p.unloaded
	p.mu.Unlock()
	if attached || unloaded {
		// Already attached to this file for this PID, typically after a fork+exec:
		// the link opened for the pre-exec image still fires for the new one.
		return nil
	}

	mappingFile, err := pr.OpenMappingFile(mapping)
	if err != nil {
		return fmt.Errorf("%s: open mapping %s: %w", p, mapping.Path, err)
	}
	defer mappingFile.Close()

	fdFile, ok := mappingFile.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("%s: mapping %s has no file descriptor", p, mapping.Path)
	}
	mappingPath := fmt.Sprintf("/proc/self/fd/%d", fdFile.Fd())

	ex, err := link.OpenExecutable(mappingPath)
	if err != nil {
		return fmt.Errorf("%s: open mapping %s: %w", p, mapping.Path, err)
	}

	lnk, err := ex.Uprobe(p.symbol, p.prog, &link.UprobeOptions{PID: int(pid)})
	if err != nil {
		return fmt.Errorf("%s: attach to PID %d: %w", p, pid, err)
	}

	p.mu.Lock()
	if _, attached := p.links[pid][fileID]; p.unloaded || attached {
		p.mu.Unlock()
		return lnk.Close()
	}
	if p.links[pid] == nil {
		p.links[pid] = make(map[util.OnDiskFileIdentifier]link.Link, 1)
	}
	p.links[pid][fileID] = lnk
	p.mu.Unlock()
	return nil
}

// Detach implements processmanager.ProbeAttacher. Hands all uprobe links of the
// exiting process to the background closers.
func (p *probe) Detach(pid libpf.PID) {
	p.mu.Lock()
	links := p.links[pid]
	delete(p.links, pid)
	if len(links) == 0 || p.unloaded {
		p.mu.Unlock()
		for _, lnk := range links {
			_ = lnk.Close()
		}
		return
	}
	p.senders.Add(1)
	p.mu.Unlock()
	defer p.senders.Done()

	for _, lnk := range links {
		p.closeQueue <- lnk
	}
}

// Unload implements tracer.Probe. It takes all links out under the lock and
// closes them in parallel outside of it, so that Attach and Detach calls that
// race with Unload do not wait for the kernel.
func (p *probe) Unload() error {
	p.mu.Lock()
	if p.unloaded {
		p.mu.Unlock()
		return nil
	}
	p.unloaded = true
	links := p.links
	p.links = make(map[libpf.PID]map[util.OnDiskFileIdentifier]link.Link)
	p.mu.Unlock()

	if p.closeQueue == nil {
		// Load did not get far enough to start the closers.
		var errs error
		for _, pidLinks := range links {
			for _, lnk := range pidLinks {
				errs = errors.Join(errs, lnk.Close())
			}
		}
		return errs
	}

	// No new senders can start once unloaded is set.
	p.senders.Wait()
	for _, pidLinks := range links {
		for _, lnk := range pidLinks {
			p.closeQueue <- lnk
		}
	}
	close(p.closeQueue)
	p.closers.Wait()

	p.errMu.Lock()
	errs := p.closeErrs
	p.errMu.Unlock()
	if p.prog != nil {
		errs = errors.Join(errs, p.prog.Close())
	}
	return errs
}
