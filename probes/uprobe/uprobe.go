// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package uprobe implements a probe that attaches a uprobe to every process that
// maps a given target executable or shared library. The process manager reports
// each matching mapping; the probe opens one system-wide uprobe per distinct file
// and keeps it while at least one known process maps that file.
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

type fileLink struct {
	lnk  link.Link
	pids libpf.Set[libpf.PID]
}

type probe struct {
	target string
	symbol string

	// prog is the shared eBPF program loaded once in Load, reused across Attach calls.
	prog *cebpf.Program

	mu       sync.Mutex
	unloaded bool
	// files holds one system-wide uprobe link per target file, shared by all PIDs
	// that map the file. Uprobes are keyed by inode, so the key is the on-disk
	// identity (device and inode) of the mapping, not its content hash: identical
	// copies of a library in different container layers need separate links.
	//
	// A link per PID would have to be closed for every exiting process, and on
	// current kernels each close of a PID-filtered perf uprobe waits for several
	// RCU and SRCU grace periods (50 to 100 ms), partly under the global
	// event_mutex. With thousands of processes that stalls Detach, which runs
	// under the ProcessManager lock, and makes Unload take minutes.
	files map[util.OnDiskFileIdentifier]*fileLink
	// pidFiles records the files each PID was attached to, for Detach.
	pidFiles map[libpf.PID][]util.OnDiskFileIdentifier
	// closing tracks links whose last PID went away and that are being closed in
	// the background.
	closing sync.WaitGroup
}

func (p *probe) String() string {
	return "uprobe " + p.target + ":" + p.symbol
}

func New(cfg Config) (tracer.Probe, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &probe{
		target:   cfg.Target,
		symbol:   cfg.Symbol,
		files:    make(map[util.OnDiskFileIdentifier]*fileLink),
		pidFiles: make(map[libpf.PID][]util.OnDiskFileIdentifier),
	}, nil
}

// Load implements tracer.Probe. It loads the shared eBPF program once and registers
// the probe as a per-process attacher so that SynchronizeProcess drives attachment.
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

// Attach implements processmanager.ProbeAttacher. Records the PID as a user of
// the mapped file and opens a system-wide uprobe for the file if there is none yet.
func (p *probe) Attach(pr process.Process, mapping *process.RawMapping,
	_ libpf.FileID, _ *pfelf.Reference,
) error {
	pid := pr.PID()
	fileID := mapping.GetOnDiskFileIdentifier()
	if p.addPID(pid, fileID, nil) {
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

	lnk, err := ex.Uprobe(p.symbol, p.prog, nil)
	if err != nil {
		return fmt.Errorf("%s: attach to %s (PID %d): %w", p, mapping.Path, pid, err)
	}
	if !p.addPID(pid, fileID, lnk) {
		// Unloaded in the meantime.
		return lnk.Close()
	}
	return nil
}

// addPID records pid as a user of fileID. If no link exists for the file yet,
// lnk (if not nil) becomes the file's link. It reports whether the PID is now
// covered by a link; a lnk that was not stored must be closed by the caller,
// which addPID does itself when another link won the race.
func (p *probe) addPID(pid libpf.PID, fileID util.OnDiskFileIdentifier, lnk link.Link) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unloaded {
		return false
	}
	fl := p.files[fileID]
	if fl == nil {
		if lnk == nil {
			return false
		}
		fl = &fileLink{lnk: lnk, pids: make(libpf.Set[libpf.PID])}
		p.files[fileID] = fl
	} else if lnk != nil {
		p.closeInBackground(lnk)
	}
	if _, ok := fl.pids[pid]; !ok {
		fl.pids[pid] = libpf.Void{}
		p.pidFiles[pid] = append(p.pidFiles[pid], fileID)
	}
	return true
}

// closeInBackground closes lnk without blocking the caller. The caller must hold p.mu.
func (p *probe) closeInBackground(lnk link.Link) {
	p.closing.Go(func() { _ = lnk.Close() })
}

// Detach implements processmanager.ProbeAttacher. Drops the PID from the files
// it mapped and closes the links of files no known process maps any more.
func (p *probe) Detach(pid libpf.PID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, fileID := range p.pidFiles[pid] {
		fl := p.files[fileID]
		if fl == nil {
			continue
		}
		delete(fl.pids, pid)
		if len(fl.pids) == 0 {
			delete(p.files, fileID)
			p.closeInBackground(fl.lnk)
		}
	}
	delete(p.pidFiles, pid)
}

// Unload implements tracer.Probe.
func (p *probe) Unload() error {
	p.mu.Lock()
	if p.unloaded {
		p.mu.Unlock()
		return nil
	}
	p.unloaded = true
	files := p.files
	p.files = make(map[util.OnDiskFileIdentifier]*fileLink)
	p.pidFiles = make(map[libpf.PID][]util.OnDiskFileIdentifier)
	p.mu.Unlock()

	var errs error
	for _, fl := range files {
		errs = errors.Join(errs, fl.lnk.Close())
	}
	p.closing.Wait()
	if p.prog != nil {
		errs = errors.Join(errs, p.prog.Close())
	}
	return errs
}
