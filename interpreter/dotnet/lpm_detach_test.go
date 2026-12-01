// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

// Reproducer: the .NET instance inserts pid_page_to_mapping_info prefixes for
// every JIT/stub range it finds, but Detach (called from processPIDExit via
// processRemovedInterpreters when the process exits) never deletes them.
// processPIDExit itself only deletes the native mappings' prefixes and the
// dummy prefix, so the .NET prefixes outlive the process.

import (
	"bytes"
	"fmt"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

type lpmKey struct {
	pid    libpf.PID
	prefix lpm.Prefix
}

// lpmRecorder models the interpreter side of pid_page_to_mapping_info with the
// semantics of the real handler: UpdateNoExist on insert, ENOENT on deleting a
// missing key.
type lpmRecorder struct {
	interpreter.EbpfHandler
	m map[lpmKey]uint8
}

func newLPMRecorder() *lpmRecorder {
	return &lpmRecorder{m: make(map[lpmKey]uint8)}
}

func (r *lpmRecorder) UpdatePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix,
	prog uint8, _ host.FileID, _ uint64,
) error {
	k := lpmKey{pid, prefix}
	if _, ok := r.m[k]; ok {
		return fmt.Errorf("update: %w", cebpf.ErrKeyExist)
	}
	r.m[k] = prog
	return nil
}

func (r *lpmRecorder) DeletePidInterpreterMapping(pid libpf.PID, prefix lpm.Prefix) error {
	k := lpmKey{pid, prefix}
	if _, ok := r.m[k]; !ok {
		return fmt.Errorf("delete: %w", cebpf.ErrKeyNotExist)
	}
	delete(r.m, k)
	return nil
}

// DeleteProcData is what pyroscope_alloy's dotnet Detach calls.
func (r *lpmRecorder) DeleteProcData(libpf.InterpreterType, libpf.PID) error {
	return nil
}

func (r *lpmRecorder) keys(pid libpf.PID) int {
	n := 0
	for k := range r.m {
		if k.pid == pid {
			n++
		}
	}
	return n
}

// lookup returns the unwinder program of the longest prefix matching addr.
func (r *lpmRecorder) lookup(pid libpf.PID, addr uint64) (uint8, bool) {
	best, bestLen, found := uint8(0), uint32(0), false
	for k, prog := range r.m {
		if k.pid != pid {
			continue
		}
		mask := ^uint64(0) << (64 - k.prefix.Length)
		if addr&mask == k.prefix.Key && k.prefix.Length >= bestLen {
			best, bestLen, found = prog, k.prefix.Length, true
		}
	}
	return best, found
}

// fillStubRangeList builds one RangeListBlock (10 ranges) at base in buf.
func fillStubRangeList(buf []byte, base libpf.Address, valueStart uint64) {
	for index := range 10 {
		start := valueStart + uint64(index*0x1000)
		putUint64(buf, int(base)+index*24, start)
		putUint64(buf, int(base)+index*24+8, start+0x800)
		putUint64(buf, int(base)+index*24+16, uint64(index+1))
	}
	putUint64(buf, int(base)+240, 0)
}

func TestDotnetDetachRemovesLPMPrefixes(t *testing.T) {
	const (
		pid            = libpf.PID(4242)
		block          = libpf.Address(0x1000)
		head           = block - 8
		jitBase uint64 = 0x7f1234560000
	)
	buf := make([]byte, 0x2000)
	fillStubRangeList(buf, block, jitBase)
	rm := remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}

	ebpf := newLPMRecorder()
	inst := newTestDotnetInstance(rm)
	// Same call SynchronizeMappings makes for a stub range list.
	inst.walkRangeList(ebpf, pid, head, codeStubPrecode)
	require.Len(t, inst.ranges, 10)
	inserted := ebpf.keys(pid)
	require.Positive(t, inserted)
	t.Logf("live process: %d pid_page_to_mapping_info prefixes for PID %d", inserted, pid)

	// Process exit: processPIDExit -> processRemovedInterpreters -> Detach.
	var instance interpreter.Instance = inst
	require.NoError(t, instance.Detach(ebpf, pid))

	left := ebpf.keys(pid)
	prog, routed := ebpf.lookup(pid, jitBase+0x10)
	t.Logf("after Detach: %d prefixes left for PID %d; lookup(%#x) routed=%v prog=%d",
		left, pid, jitBase+0x10, routed, prog)

	// A new process that reuses the PID inherits the .NET routing: with no
	// native mapping at that address its PCs go to the .NET unwinder.
	require.Zero(t, left, "dotnet prefixes survive Detach (leak on process exit)")
	require.False(t, routed)

	// A second instance for the reused PID must be able to insert the same
	// prefixes again (UpdateNoExist fails on a leftover key).
	inst2 := newTestDotnetInstance(rm)
	inst2.walkRangeList(ebpf, pid, head, codeStubPrecode)
	require.Equal(t, inserted, ebpf.keys(pid))
	require.NoError(t, inst2.Detach(ebpf, pid))
	require.Zero(t, ebpf.keys(pid))
}

// addRangeSection calls addRange twice for the same low address when a range
// section has both a stub RangeList and a code heap (or R2R module). The second
// call's inserts fail (the keys exist), and Detach must still remove the keys
// of the first call.
func TestDotnetDetachAfterDoubleAddRange(t *testing.T) {
	const pid = libpf.PID(4343)
	const lo, hi = libpf.Address(0x7f2000010000), libpf.Address(0x7f2000030000)
	ebpf := newLPMRecorder()
	inst := newTestDotnetInstance(remotememory.RemoteMemory{})
	inst.addRange(ebpf, pid, lo, hi, lo, codeStubPrecode)
	inserted := ebpf.keys(pid)
	require.Positive(t, inserted)
	inst.addRange(ebpf, pid, lo, hi, lo, 0x7f2000000000) // code heap header map
	require.Equal(t, inserted, ebpf.keys(pid))

	var instance interpreter.Instance = inst
	require.NoError(t, instance.Detach(ebpf, pid))
	require.Zero(t, ebpf.keys(pid), "prefixes of the first addRange survive Detach")
}
