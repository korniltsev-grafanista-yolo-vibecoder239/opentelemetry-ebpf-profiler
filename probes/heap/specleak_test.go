// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Reproducer for grafana/opentelemetry-ebpf-profiler#119: the heap probe adds a
// usdt_specs entry for every runtime address at which a USDT site is mapped, and
// only removes it when the process exits. A process that unmaps a USDT library
// and maps it again at another address keeps adding entries until the shared map
// is full, after which no process on the host can register heap probes.
//
// The tests drive the real ProcessManager, the real heap probe Attach/Detach code,
// a real usdt_specs BPF hash map and real PID-scoped uprobe links on live helper
// processes. Only the uprobe program is replaced by one that counts hits, and the
// process manager's own eBPF maps are stubbed. The tests need root (BPF, uprobes
// and /proc/PID/map_files) and a C compiler; see repro/issue-119/README.md.

package heap

import (
	"bufio"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/processmanager"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/usdt"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// issue119Ebpf stubs the process manager's own eBPF maps. Methods that the
// synchronization path does not use are left to the nil embedded interface.
type issue119Ebpf struct {
	pmebpf.EbpfHandler
}

func (issue119Ebpf) UpdateInterpreterOffsets(uint16, host.FileID, []util.Range) error {
	return nil
}
func (issue119Ebpf) UpdateProcData(libpf.InterpreterType, libpf.PID, unsafe.Pointer) error {
	return nil
}
func (issue119Ebpf) DeleteProcData(libpf.InterpreterType, libpf.PID) error { return nil }
func (issue119Ebpf) UpdatePidInterpreterMapping(libpf.PID, lpm.Prefix, uint8, host.FileID,
	uint64) error {
	return nil
}
func (issue119Ebpf) DeletePidInterpreterMapping(libpf.PID, lpm.Prefix) error { return nil }
func (issue119Ebpf) RemoveReportedPID(libpf.PID)                             {}
func (issue119Ebpf) UpdateUnwindInfo(uint16, sdtypes.UnwindInfo) error       { return nil }
func (issue119Ebpf) UpdateExeIDToStackDeltas(host.FileID, []pmebpf.StackDelta,
	[]pmebpf.StackDeltaPageDesc, uint64) (uint16, error) {
	return 0, nil
}
func (issue119Ebpf) DeleteExeIDToStackDeltas(host.FileID, uint16) error { return nil }
func (issue119Ebpf) UpdatePidPageMappingInfo(libpf.PID, lpm.Prefix, uint64, uint64) error {
	return nil
}
func (issue119Ebpf) DeletePidPageMappingInfo(_ libpf.PID, prefixes []lpm.Prefix) (uint64, error) {
	return uint64(len(prefixes)), nil
}
func (issue119Ebpf) CollectMetrics() []metrics.Metric     { return nil }
func (issue119Ebpf) SupportsLPMTrieBatchOperations() bool { return false }

type issue119ExeReporter struct{}

func (issue119ExeReporter) ReportExecutable(*reporter.ExecutableMetadata) {}

// issue119Files are the compiled workload files shared by all subtests.
type issue119Files struct {
	lib, libCopy, helper string
	// sites are the file offsets of the otel_memory:alloc sites in lib.
	sites []uint64
	// textOff and textLen are the page-aligned file range of the text segment.
	textOff, textLen uint64
}

func requireIssue119Root(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF maps, uprobes and /proc/PID/map_files " +
			"(see repro/issue-119/README.md)")
	}
}

func buildIssue119Files(t *testing.T) *issue119Files {
	t.Helper()
	var cc string
	for _, name := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(name); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no C compiler found")
	}
	src, err := filepath.Abs("testdata/issue119")
	require.NoError(t, err)
	dir := t.TempDir()
	f := &issue119Files{
		lib:     filepath.Join(dir, "libu119.so"),
		libCopy: filepath.Join(dir, "libu119-copy.so"),
		helper:  filepath.Join(dir, "u119helper"),
	}
	for _, args := range [][]string{
		{"-O1", "-shared", "-fPIC", "-o", f.lib, filepath.Join(src, "usdtlib.c")},
		{"-O1", "-o", f.helper, filepath.Join(src, "helper.c")},
	} {
		out, err := exec.Command(cc, args...).CombinedOutput()
		require.NoError(t, err, "%s %v: %s", cc, args, out)
	}
	data, err := os.ReadFile(f.lib)
	require.NoError(t, err)
	// Same contents (and FileID), different inode.
	require.NoError(t, os.WriteFile(f.libCopy, data, 0o755))

	ef, err := elf.Open(f.lib)
	require.NoError(t, err)
	defer ef.Close()
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			f.textOff = p.Off &^ 0xfff
			f.textLen = (p.Off + p.Filesz + 0xfff) &^ 0xfff
			f.textLen -= f.textOff
		}
	}
	require.NotZero(t, f.textLen)

	discoverer, err := usdt.NewDiscoverer()
	require.NoError(t, err)
	ref := pfelf.NewReference(f.lib, os.DirFS("/"))
	defer ref.Close()
	points, err := discoverer.Discover(ref, libpf.NewFileID(119, 119))
	require.NoError(t, err)
	for _, p := range points {
		if p.Provider == heapProbeProvider && p.Name == "alloc" {
			f.sites = append(f.sites, p.Location)
		}
	}
	require.Len(t, f.sites, 16)
	return f
}

// issue119Env is one heap probe with its own usdt_specs map and process manager.
type issue119Env struct {
	t     *testing.T
	files *issue119Files
	probe *Probe
	pm    *processmanager.ProcessManager
	hits  *cebpf.Map
}

func newIssue119Env(t *testing.T, files *issue119Files, maxEntries uint32) *issue119Env {
	t.Helper()
	restore, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	t.Cleanup(restore)

	specs, err := cebpf.NewMap(&cebpf.MapSpec{
		Name:       "usdt_specs",
		Type:       cebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(support.USDTSpecKey{})),
		ValueSize:  uint32(unsafe.Sizeof(support.USDTSpec{})),
		MaxEntries: maxEntries,
	})
	require.NoError(t, err)
	hits, err := cebpf.NewMap(&cebpf.MapSpec{
		Type: cebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = hits.Close() })
	// Counts uprobe hits instead of reading the USDT arguments.
	prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Type:    cebpf.Kprobe,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, hits.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "out"),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
			asm.Return(),
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = prog.Close() })

	discoverer, err := usdt.NewDiscoverer()
	require.NoError(t, err)
	probe, err := New(Config{})
	require.NoError(t, err)
	probe.discoverer = discoverer
	probe.programs = map[string]*cebpf.Program{"alloc": prog}
	probe.usdtSpecs = specs
	t.Cleanup(func() { require.NoError(t, probe.Unload()) })

	pm, err := processmanager.New(t.Context(), processmanager.Config{
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           issue119Ebpf{},
		ExecutableReporter:    issue119ExeReporter{},
		StackDeltaProvider:    elfunwindinfo.NewStackDeltaProvider(),
		FrameCacheSize:        1024,
		IncludeEnvVars:        libpf.Set[string]{},
	})
	require.NoError(t, err)
	pm.RegisterProbeAttacher(probe)
	return &issue119Env{t: t, files: files, probe: probe, pm: pm, hits: hits}
}

func (e *issue119Env) sync(h *issue119Helper) {
	e.pm.SynchronizeProcess(process.New(h.pid, h.pid))
}

// specAddrs returns the addresses registered in usdt_specs for pid.
func (e *issue119Env) specAddrs(pid libpf.PID) []uint64 {
	var key support.USDTSpecKey
	var val support.USDTSpec
	var addrs []uint64
	it := e.probe.usdtSpecs.Iterate()
	for it.Next(&key, &val) {
		if key.Pid == uint32(pid) {
			addrs = append(addrs, key.Address)
		}
	}
	require.NoError(e.t, it.Err())
	slices.Sort(addrs)
	return addrs
}

func (e *issue119Env) numSpecs() int {
	var key support.USDTSpecKey
	var val support.USDTSpec
	n := 0
	it := e.probe.usdtSpecs.Iterate()
	for it.Next(&key, &val) {
		n++
	}
	require.NoError(e.t, it.Err())
	return n
}

// numLinks returns the number of uprobe links the probe holds for pid.
func (e *issue119Env) numLinks(pid libpf.PID) int {
	e.probe.mu.Lock()
	defer e.probe.mu.Unlock()
	n := 0
	for _, a := range e.probe.attachments[pid] {
		if a.lnk != nil {
			n++
		}
	}
	return n
}

func (e *issue119Env) numHits() uint64 {
	var v uint64
	require.NoError(e.t, e.hits.Lookup(uint32(0), &v))
	return v
}

// mappedSites returns the runtime addresses of the USDT sites in the current
// executable mappings of lib and libCopy, read from /proc/PID/maps.
func (e *issue119Env) mappedSites(pid libpf.PID) []uint64 {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	require.NoError(e.t, err)
	var addrs []uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[1][2] != 'x' ||
			(fields[5] != e.files.lib && fields[5] != e.files.libCopy) {
			continue
		}
		var start, end, off uint64
		_, err := fmt.Sscanf(fields[0]+" "+fields[2], "%x-%x %x", &start, &end, &off)
		require.NoError(e.t, err)
		for _, site := range e.files.sites {
			if site >= off && site < off+end-start {
				addrs = append(addrs, start+site-off)
			}
		}
	}
	slices.Sort(addrs)
	return addrs
}

// requireSpecsMatchMappings checks that usdt_specs holds exactly one entry per
// USDT site that is currently mapped in the helper.
func (e *issue119Env) requireSpecsMatchMappings(h *issue119Helper, step string) {
	e.t.Helper()
	want := e.mappedSites(h.pid)
	got := e.specAddrs(h.pid)
	stale, missing := 0, 0
	for _, a := range got {
		if _, found := slices.BinarySearch(want, a); !found {
			stale++
		}
	}
	for _, a := range want {
		if _, found := slices.BinarySearch(got, a); !found {
			missing++
		}
	}
	e.t.Logf("%s: PID %d has %d mapped USDT sites, %d usdt_specs entries "+
		"(%d stale, %d missing); map holds %d entries",
		step, h.pid, len(want), len(got), stale, missing, e.numSpecs())
	require.Zero(e.t, stale+missing,
		"%s: usdt_specs entries for PID %d do not match its mappings", step, h.pid)
}

type issue119Helper struct {
	t     *testing.T
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
	pid   libpf.PID
}

func startIssue119Helper(t *testing.T, files *issue119Files) *issue119Helper {
	t.Helper()
	cmd := exec.Command(files.helper)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	h := &issue119Helper{t: t, cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout),
		pid: libpf.PID(cmd.Process.Pid)}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := h.out.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "ready", strings.TrimSpace(line))
	return h
}

// do sends one command and returns the value of the "ok" reply.
func (h *issue119Helper) do(format string, args ...any) string {
	h.t.Helper()
	line := fmt.Sprintf(format, args...)
	_, err := io.WriteString(h.stdin, line+"\n")
	require.NoError(h.t, err)
	reply, err := h.out.ReadString('\n')
	require.NoError(h.t, err)
	reply = strings.TrimSpace(reply)
	require.True(h.t, reply == "ok" || strings.HasPrefix(reply, "ok "),
		"%q: %s", line, reply)
	return strings.TrimSpace(strings.TrimPrefix(reply, "ok"))
}

func (h *issue119Helper) addr(format string, args ...any) uint64 {
	h.t.Helper()
	v, err := strconv.ParseUint(strings.TrimPrefix(h.do(format, args...), "0x"), 16, 64)
	require.NoError(h.t, err)
	return v
}

// mapText maps the text segment of path, at addr if it is not zero.
func (h *issue119Helper) mapText(f *issue119Files, path string, addr uint64) uint64 {
	h.t.Helper()
	if addr != 0 {
		return h.addr("map %s %#x %#x %#x", path, f.textOff, f.textLen, addr)
	}
	return h.addr("map %s %#x %#x", path, f.textOff, f.textLen)
}

func TestIssue119USDTSpecs(t *testing.T) {
	requireIssue119Root(t)
	files := buildIssue119Files(t)

	// dlopen and dlclose the same library at a new address each time, with a
	// synchronization after each dlopen as the profiler does on mmap events.
	t.Run("dlclose", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		bases := map[uint64]libpf.Void{}
		for i := range 8 {
			h.do("filler 1")
			idx := h.do("dlopen %s", files.lib)
			env.sync(h)
			sites := env.mappedSites(h.pid)
			require.Len(t, sites, len(files.sites))
			bases[sites[0]] = libpf.Void{}
			env.requireSpecsMatchMappings(h, fmt.Sprintf("cycle %d after dlopen", i))
			h.do("dlclose %s", idx)
		}
		require.Greater(t, len(bases), 1, "the library never moved")
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after the last dlclose")
	})

	// The leak from one process fills the shared map and another process can no
	// longer register its sites.
	t.Run("map-full", func(t *testing.T) {
		env := newIssue119Env(t, files, 4*uint32(len(files.sites)))
		leaker := startIssue119Helper(t, files)
		for range 6 {
			leaker.do("filler 1")
			idx := leaker.do("dlopen %s", files.lib)
			env.sync(leaker)
			leaker.do("dlclose %s", idx)
		}
		env.sync(leaker)
		t.Logf("leaker PID %d: %d usdt_specs entries, %d sites mapped; map holds %d of %d",
			leaker.pid, len(env.specAddrs(leaker.pid)), len(env.mappedSites(leaker.pid)),
			env.numSpecs(), 4*len(files.sites))

		canary := startIssue119Helper(t, files)
		idx := canary.do("dlopen %s", files.lib)
		env.sync(canary)
		env.requireSpecsMatchMappings(canary, "canary after dlopen")
		before := env.numHits()
		canary.do("fire %s 1", idx)
		t.Logf("canary uprobe hits: %d", env.numHits()-before)
	})

	// munmap of part of a mapping removes the sites in that part only.
	t.Run("partial-munmap", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		base := h.mapText(files, files.lib, 0)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after map")
		h.do("unmap %#x %#x", base, 0x3000)
		env.sync(h)
		require.Less(t, len(env.mappedSites(h.pid)), len(files.sites))
		env.requireSpecsMatchMappings(h, "after munmap of the first three pages")
		h.do("unmap %#x %#x", base+files.textLen-0x1000, 0x1000)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after munmap of the last page")
	})

	// The same file mapped again at the same address: the entries must stay
	// (or come back) because they are still valid.
	t.Run("remap-same-address", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		base := h.mapText(files, files.lib, 0)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after map")
		h.do("unmap %#x %#x", base, files.textLen)
		h.mapText(files, files.lib, base)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after unmap and remap between two syncs")
		h.do("unmap %#x %#x", base, files.textLen)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after unmap")
		h.mapText(files, files.lib, base)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after remap at the same address")
		require.Equal(t, len(files.sites), env.numLinks(h.pid))
	})

	// Two mappings of one file share the PID-scoped links but each has its own
	// entries. Unmapping one must keep the other's entries.
	t.Run("two-mappings", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		first := h.mapText(files, files.lib, 0)
		h.mapText(files, files.lib, 0)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after two maps")
		require.Equal(t, len(files.sites), env.numLinks(h.pid))
		h.do("unmap %#x %#x", first, files.textLen)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after unmapping the first")
	})

	// dlmopen loads a second copy of the library in a new namespace.
	t.Run("dlmopen", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		h.do("dlopen %s", files.lib)
		second := h.do("dlmopen %s", files.lib)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after dlopen and dlmopen")
		h.do("dlclose %s", second)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after dlclose of the dlmopen copy")
	})

	// A different inode with the same contents mapped where the first file was:
	// both files have a site at the same runtime address.
	t.Run("copy-same-address", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		base := h.mapText(files, files.lib, 0)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after map")
		h.do("unmap %#x %#x", base, files.textLen)
		h.mapText(files, files.libCopy, base)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after replacing the file at the same address")
		h.do("unmap %#x %#x", base, files.textLen)
		env.sync(h)
		env.requireSpecsMatchMappings(h, "after unmap")
	})

	// A full map is reported as full rather than as "key too big for map".
	t.Run("full-map-error", func(t *testing.T) {
		env := newIssue119Env(t, files, 1)
		env.probe.mu.Lock()
		defer env.probe.mu.Unlock()
		require.NoError(t, env.probe.putSpec(support.USDTSpecKey{Pid: 1, Address: 1},
			support.USDTSpec{}))
		err := env.probe.putSpec(support.USDTSpecKey{Pid: 1, Address: 2}, support.USDTSpec{})
		t.Logf("Put into a full map: %v", err)
		require.ErrorContains(t, err, "usdt_specs map is full (1 entries)")
	})

	// A PID-scoped uprobe link is registered by inode and file offset, so it
	// outlives the mapping it was created for and is armed in any later mapping
	// of the same file in that process, before the profiler has seen it.
	t.Run("link-outlives-mapping", func(t *testing.T) {
		env := newIssue119Env(t, files, 4096)
		h := startIssue119Helper(t, files)
		idx := h.do("dlopen %s", files.lib)
		env.sync(h)
		require.Equal(t, len(files.sites), env.numLinks(h.pid))
		h.do("dlclose %s", idx)
		env.sync(h)
		t.Logf("after dlclose and sync: %d links, %d usdt_specs entries",
			env.numLinks(h.pid), len(env.specAddrs(h.pid)))

		h.do("filler 1")
		idx = h.do("dlopen %s", files.lib)
		sites := env.mappedSites(h.pid)
		require.Len(t, sites, len(files.sites))
		armed := 0
		for _, a := range sites {
			if h.do("peek %#x", a) == "cc" {
				armed++
			}
		}
		before := env.numHits()
		h.do("fire %s 1", idx)
		hits := env.numHits() - before
		_, registered := slices.BinarySearch(env.specAddrs(h.pid), sites[0])
		t.Logf("new unsynced mapping: %d of %d sites hold int3, %d uprobe hits, "+
			"first site registered in usdt_specs: %v", armed, len(sites), hits, registered)
		require.Equal(t, len(sites), armed)
		require.Equal(t, uint64(len(sites)), hits)
	})
}
