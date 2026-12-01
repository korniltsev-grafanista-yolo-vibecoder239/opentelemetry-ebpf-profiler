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

type probe struct {
	target string
	symbol string

	// prog is the shared eBPF program loaded once in Load, reused across Attach calls.
	prog *cebpf.Program

	mu       sync.Mutex
	unloaded bool
	// links holds at most one link per PID and target file (device and inode).
	// A PID-filtered uprobe is registered on the file and filtered by PID, so it
	// survives execve and keeps firing for the new image if that image maps the
	// same file again. A second link for the same file would report every event
	// twice. A link for a file the new image no longer maps stops firing and is
	// closed with the others in Detach.
	links map[libpf.PID]map[util.OnDiskFileIdentifier]link.Link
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
// for the given process and file, unless the PID already has one for that file
// (typically after a fork+exec), and stores the link for later cleanup.
func (p *probe) Attach(pr process.Process, mapping *process.RawMapping,
	_ libpf.FileID, _ *pfelf.Reference,
) error {
	pid := pr.PID()
	file := mapping.GetOnDiskFileIdentifier()
	if p.hasLink(pid, file) {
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

	if !p.addLink(pid, file, lnk) {
		// Unloaded, or another Attach for the same PID and file won the race.
		return lnk.Close()
	}
	return nil
}

// hasLink reports whether pid already has a link for file.
func (p *probe) hasLink(pid libpf.PID, file util.OnDiskFileIdentifier) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.links[pid][file]
	return ok
}

// addLink stores lnk as the link of pid for file. It returns false, and stores
// nothing, if the probe is unloaded or pid already has a link for file.
func (p *probe) addLink(pid libpf.PID, file util.OnDiskFileIdentifier, lnk link.Link) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unloaded {
		return false
	}
	if _, ok := p.links[pid][file]; ok {
		return false
	}
	if p.links[pid] == nil {
		p.links[pid] = make(map[util.OnDiskFileIdentifier]link.Link, 1)
	}
	p.links[pid][file] = lnk
	return true
}

// Detach implements processmanager.ProbeAttacher. Closes all uprobe links
// for the exiting process.
func (p *probe) Detach(pid libpf.PID) {
	p.mu.Lock()
	links := p.links[pid]
	delete(p.links, pid)
	p.mu.Unlock()

	for _, lnk := range links {
		lnk.Close()
	}
}

func (p *probe) Unload() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unloaded = true
	var unloadErrs error
	for pid, pidLinks := range p.links {
		for _, lnk := range pidLinks {
			unloadErrs = errors.Join(unloadErrs, lnk.Close())
		}
		delete(p.links, pid)
	}

	return unloadErrs
}
