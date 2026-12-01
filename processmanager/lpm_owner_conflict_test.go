// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

// Reproducer for the native/interpreter ownership conflict on
// pid_page_to_mapping_info LPM keys (race hunt r07, "batch delete: key does
// not exist" only in V8 processes).
//
// The test drives the real SynchronizeProcess / processPIDExit code with the
// real V8 loader (it needs the system libnode.so, as shipped with Debian and
// Ubuntu node packages) against lpmModel, a fake eBPF handler that models the
// kernel LPM trie semantics the real handler relies on: UpdateAny for native
// keys, UpdateNoExist for interpreter keys, ENOENT on deleting a missing key.
// Every insert and delete is recorded together with the owner that issued it.

import (
	"debug/elf"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/support"
)

type lpmKey struct {
	pid    libpf.PID
	prefix lpm.Prefix
}

type lpmValue struct {
	owner  string // "native" or "interp"
	prog   uint8
	fileID uint64
	bias   uint64
}

type lpmOp struct {
	op     string // insert/overwrite/insert-fail/delete/delete-missing
	owner  string
	prefix lpm.Prefix
}

func (o lpmOp) String() string {
	return fmt.Sprintf("%-6s %-14s %#x/%d", o.owner, o.op, o.prefix.Key, o.prefix.Length)
}

// lpmModel models pid_page_to_mapping_info. It embeds testEbpfHandler for the
// methods that are irrelevant here.
type lpmModel struct {
	testEbpfHandler
	mu   sync.Mutex
	m    map[lpmKey]lpmValue
	ops  []lpmOp
	errs []error // errors returned from native deletes
}

func newLPMModel() *lpmModel {
	return &lpmModel{m: make(map[lpmKey]lpmValue)}
}

func (h *lpmModel) log(op, owner string, p lpm.Prefix) {
	if p == dummyPrefix {
		return
	}
	h.ops = append(h.ops, lpmOp{op: op, owner: owner, prefix: p})
}

func (h *lpmModel) UpdatePidPageMappingInfo(pid libpf.PID, prefix lpm.Prefix,
	fileID, bias uint64,
) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := lpmKey{pid, prefix}
	op := "insert"
	if _, ok := h.m[k]; ok {
		op = "overwrite"
	}
	// UpdateAny, as in processmanager/ebpf.UpdatePidPageMappingInfo.
	h.m[k] = lpmValue{owner: "native", prog: support.ProgUnwindNative, fileID: fileID, bias: bias}
	h.log(op, "native", prefix)
	return nil
}

func (h *lpmModel) DeletePidPageMappingInfo(pid libpf.PID, prefixes []lpm.Prefix) (uint64,
	error,
) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var deleted uint64
	var errs error
	for _, p := range prefixes {
		k := lpmKey{pid, p}
		if _, ok := h.m[k]; !ok {
			h.log("delete-missing", "native", p)
			errs = errors.Join(errs, fmt.Errorf("batch delete: %w", cebpf.ErrKeyNotExist))
			continue
		}
		delete(h.m, k)
		h.log("delete", "native", p)
		deleted++
	}
	if errs != nil {
		h.errs = append(h.errs, errs)
	}
	return deleted, errs
}

func (h *lpmModel) UpdatePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix,
	prog uint8, fileID host.FileID, bias uint64,
) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := lpmKey{pid, prefix}
	// UpdateNoExist, as in processmanager/ebpf.UpdatePidInterpreterMapping.
	if _, ok := h.m[k]; ok {
		h.log("insert-fail", "interp", prefix)
		return fmt.Errorf("update: %w", cebpf.ErrKeyExist)
	}
	h.m[k] = lpmValue{owner: "interp", prog: prog, fileID: uint64(fileID), bias: bias}
	h.log("insert", "interp", prefix)
	return nil
}

func (h *lpmModel) DeletePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := lpmKey{pid, prefix}
	v, ok := h.m[k]
	if !ok {
		h.log("delete-missing", "interp", prefix)
		return fmt.Errorf("delete: %w", cebpf.ErrKeyNotExist)
	}
	delete(h.m, k)
	h.log("delete(owner="+v.owner+")", "interp", prefix)
	return nil
}

// lookup returns the longest-prefix match for addr, like the eBPF LPM lookup.
func (h *lpmModel) lookup(pid libpf.PID, addr uint64) (lpmValue, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var best lpmValue
	bestLen := uint32(0)
	found := false
	for k, v := range h.m {
		if k.pid != pid || k.prefix == dummyPrefix {
			continue
		}
		mask := ^uint64(0) << (64 - k.prefix.Length)
		if addr&mask == k.prefix.Key && k.prefix.Length > bestLen {
			best, bestLen, found = v, k.prefix.Length, true
		}
	}
	return best, found
}

func (h *lpmModel) keysFor(pid libpf.PID) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for k := range h.m {
		if k.pid == pid {
			n++
		}
	}
	return n
}

func (h *lpmModel) takeOps() []lpmOp {
	h.mu.Lock()
	defer h.mu.Unlock()
	ops := h.ops
	h.ops = nil
	return ops
}

// fileProcess is a fake process whose file-backed mappings are real files on disk.
type fileProcess struct {
	testProcess
}

func (fp *fileProcess) OpenMappingFile(m *process.RawMapping) (fs.File, error) {
	return os.Open(m.Path)
}

func (fp *fileProcess) CalculateMappingFileID(m *process.RawMapping) (libpf.FileID, error) {
	return libpf.FileIDFromExecutableFile(m.Path)
}

func (fp *fileProcess) GetMappingFileLastModified(m *process.RawMapping) int64 {
	st, err := os.Stat(m.Path)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

// execMapping returns a RawMapping for the first executable PT_LOAD of path at vaddr.
func execMapping(t *testing.T, path string, vaddr uint64) process.RawMapping {
	t.Helper()
	ef, err := elf.Open(path)
	require.NoError(t, err)
	defer ef.Close()
	var st syscall.Stat_t
	require.NoError(t, syscall.Stat(path, &st))
	for _, p := range ef.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		off := p.Off &^ 0xfff
		length := (p.Off + p.Filesz - off + 0xfff) &^ 0xfff
		return process.RawMapping{
			Vaddr:      vaddr,
			Length:     length,
			Flags:      elf.PF_R | elf.PF_X,
			FileOffset: off,
			Device:     st.Dev,
			Inode:      st.Ino,
			Path:       path,
		}
	}
	t.Fatalf("no executable PT_LOAD in %s", path)
	return process.RawMapping{}
}

func anonExec(vaddr, length uint64) process.RawMapping {
	return process.RawMapping{Vaddr: vaddr, Length: length, Flags: elf.PF_R | elf.PF_X}
}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

type conflictFixture struct {
	pm    *ProcessManager
	model *lpmModel
	pr    *fileProcess
	node  process.RawMapping
	lib   string
}

func newConflictFixture(t *testing.T) *conflictFixture {
	t.Helper()
	libnode := firstExisting(
		"/usr/lib/x86_64-linux-gnu/libnode.so.127",
		"/usr/lib/x86_64-linux-gnu/libnode.so",
		"/usr/lib/aarch64-linux-gnu/libnode.so")
	if libnode == "" {
		t.Skip("system libnode.so not found; needed for the real V8 loader")
	}
	lib := firstExisting(
		"/usr/lib/x86_64-linux-gnu/libz.so.1",
		"/usr/lib/aarch64-linux-gnu/libz.so.1",
		"/lib/x86_64-linux-gnu/libz.so.1")
	if lib == "" {
		t.Skip("libz.so.1 not found")
	}

	cfg := interpreterconfig.NoInterpreters()
	cfg.V8 = interpreterconfig.AllInterpreters().V8
	model := newLPMModel()
	pm, err := New(t.Context(), Config{
		InterpretersConfig:    cfg,
		MonitorInterval:       time.Hour,
		ExecutableUnloadDelay: time.Hour,
		EbpfHandler:           model,
		StackDeltaProvider:    elfunwindinfo.NewStackDeltaProvider(),
		IncludeEnvVars:        libpf.Set[string]{},
	})
	require.NoError(t, err)

	return &conflictFixture{
		pm:    pm,
		model: model,
		pr: &fileProcess{testProcess{
			pid: 4242,
			exe: libpf.Intern("/usr/bin/node"),
		}},
		node: execMapping(t, libnode, 0x7f1000000000),
		lib:  lib,
	}
}

func (f *conflictFixture) sync(t *testing.T, name string, mappings ...process.RawMapping) []lpmOp {
	t.Helper()
	f.pr.mappings = mappings
	f.pm.SynchronizeProcess(f.pr)
	ops := f.model.takeOps()
	t.Logf("%s:", name)
	for _, o := range ops {
		if f.inRegion(o.prefix) {
			t.Logf("  %v", o)
		}
	}
	return ops
}

var regionStart, regionEnd uint64

func (f *conflictFixture) inRegion(p lpm.Prefix) bool {
	return p.Key >= regionStart && p.Key < regionEnd
}

func (f *conflictFixture) v8Attached() bool {
	for _, inst := range f.pm.interpreters[f.pr.pid] {
		if strings.Contains(fmt.Sprintf("%T", inst), "v8") {
			return true
		}
	}
	return false
}

// TestLPMOwnerConflictAnonToFile: an address range that V8 claimed as
// anonymous r-x is reused for a file-backed r-x mapping of the same size.
func TestLPMOwnerConflictAnonToFile(t *testing.T) {
	f := newConflictFixture(t)
	pid := f.pr.pid

	libMap := execMapping(t, f.lib, 0x7f2000000000)
	regionStart, regionEnd = libMap.Vaddr, libMap.Vaddr+libMap.Length
	anon := anonExec(libMap.Vaddr, libMap.Length)
	pc := libMap.Vaddr + 0x123 // a PC inside the flipped range

	// Phase A: libnode plus an anonymous r-x region (JIT code).
	f.sync(t, "sync 1 (anon r-x)", f.node, anon)
	require.True(t, f.v8Attached(), "V8 did not attach to %s", f.node.Path)
	v, ok := f.model.lookup(pid, pc)
	require.True(t, ok)
	require.Equal(t, uint8(support.ProgUnwindV8), v.prog, "V8 owns the anon region")

	// Phase B: the same range is now a file-backed r-x mapping of libz.
	f.sync(t, "sync 2 (same range now file r-x)", f.node, libMap)
	v, ok = f.model.lookup(pid, pc)
	t.Logf("after sync 2: lookup(%#x) = %+v found=%v", pc, v, ok)
	require.True(t, ok, "native LPM entry for the file mapping was deleted by V8")
	require.Equal(t, uint8(support.ProgUnwindNative), v.prog)

	// Phase C: a resync with unchanged maps (e.g. after an unknown-PC report)
	// must still find the native entry.
	f.sync(t, "sync 3 (unchanged)", f.node, libMap)
	_, ok = f.model.lookup(pid, pc)
	require.True(t, ok, "native LPM entry not restored by a resync")

	// Exit: all keys deleted without errors.
	f.pm.processPIDExit(pid)
	ops := f.model.takeOps()
	for _, o := range ops {
		if f.inRegion(o.prefix) {
			t.Logf("  exit: %v", o)
		}
	}
	for _, err := range f.model.errs {
		t.Logf("native delete error: %v", err)
	}
	require.Empty(t, f.model.errs, "Failed to delete mappings: key does not exist")
	require.Zero(t, f.model.keysFor(pid), "leaked LPM keys after exit")
}

// TestLPMOwnerConflictFileToAnon: the reverse direction. Native removals run
// before the interpreters' SynchronizeMappings, so this is expected to work.
func TestLPMOwnerConflictFileToAnon(t *testing.T) {
	f := newConflictFixture(t)
	pid := f.pr.pid

	libMap := execMapping(t, f.lib, 0x7f2000000000)
	regionStart, regionEnd = libMap.Vaddr, libMap.Vaddr+libMap.Length
	anon := anonExec(libMap.Vaddr, libMap.Length)
	pc := libMap.Vaddr + 0x123

	f.sync(t, "sync 1 (file r-x)", f.node, libMap)
	require.True(t, f.v8Attached())
	v, ok := f.model.lookup(pid, pc)
	require.True(t, ok)
	require.Equal(t, uint8(support.ProgUnwindNative), v.prog)

	f.sync(t, "sync 2 (same range now anon r-x)", f.node, anon)
	v, ok = f.model.lookup(pid, pc)
	require.True(t, ok)
	require.Equal(t, uint8(support.ProgUnwindV8), v.prog)

	f.pm.processPIDExit(pid)
	f.model.takeOps()
	require.Empty(t, f.model.errs)
	require.Zero(t, f.model.keysFor(pid))
}

// TestLPMOwnerConflictAnonFileAnon: anon -> file -> anon, the pattern the
// r07 hugemaps churn produced over and over. Each flip back to anon makes the
// native removal hit a key that V8 already deleted.
func TestLPMOwnerConflictAnonFileAnon(t *testing.T) {
	f := newConflictFixture(t)
	pid := f.pr.pid

	libMap := execMapping(t, f.lib, 0x7f2000000000)
	regionStart, regionEnd = libMap.Vaddr, libMap.Vaddr+libMap.Length
	anon := anonExec(libMap.Vaddr, libMap.Length)

	for i := range 3 {
		f.sync(t, fmt.Sprintf("cycle %d anon", i), f.node, anon)
		f.sync(t, fmt.Sprintf("cycle %d file", i), f.node, libMap)
	}
	f.sync(t, "final anon", f.node, anon)
	f.pm.processPIDExit(pid)
	f.model.takeOps()
	for _, err := range f.model.errs {
		t.Logf("native delete error: %v", err)
	}
	require.Empty(t, f.model.errs, "Failed to delete mappings: key does not exist")
	require.Zero(t, f.model.keysFor(pid), "leaked LPM keys after exit")
}

var _ interpreter.EbpfHandler = (*lpmModel)(nil)
