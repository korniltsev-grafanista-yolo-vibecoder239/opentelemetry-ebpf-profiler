// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package execinfomanager // import "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// interpreterOffsetsCapacity mirrors max_entries of the interpreter_offsets
// map in support/ebpf/native_stack_trace.ebpf.c.
const interpreterOffsetsCapacity = 32

// cappedEbpfHandler emulates the interpreter_offsets BPF hash map: inserting a
// new key into a full map fails like the kernel does (E2BIG). Methods that
// these tests do not expect to be called are left to the nil embedded
// interface and panic.
type cappedEbpfHandler struct {
	pmebpf.EbpfHandler

	capacity int
	offsets  map[host.FileID]uint16
	// peak is the highest number of entries the map ever held.
	peak int
}

func newCappedEbpfHandler(capacity int) *cappedEbpfHandler {
	return &cappedEbpfHandler{capacity: capacity, offsets: map[host.FileID]uint16{}}
}

func (h *cappedEbpfHandler) UpdateInterpreterOffsets(progIndex uint16, fileID host.FileID,
	_ []util.Range,
) error {
	if _, ok := h.offsets[fileID]; !ok && len(h.offsets) >= h.capacity {
		// Same text as ebpfMapsImpl.UpdateInterpreterOffsets on E2BIG.
		return fmt.Errorf("failed to place interpreter range in map: " +
			"update: key too big for map: argument list too long")
	}
	h.offsets[fileID] = progIndex
	h.peak = max(h.peak, len(h.offsets))
	return nil
}

func (h *cappedEbpfHandler) DeleteInterpreterOffsets(fileID host.FileID) error {
	delete(h.offsets, fileID)
	return nil
}

func (h *cappedEbpfHandler) UpdateUnwindInfo(uint16, sdtypes.UnwindInfo) error { return nil }

// fakeInterpData is the per-file data returned by fakeInterpLoader.
type fakeInterpData struct{}

func (fakeInterpData) Attach(interpreter.EbpfHandler, libpf.PID, libpf.Address,
	remotememory.RemoteMemory,
) (interpreter.Instance, error) {
	return nil, nil
}

func (fakeInterpData) Unload(interpreter.EbpfHandler) {}

// fakeInterpLoader behaves like the Python, Perl, PHP, Ruby and V8 loaders:
// it recognizes every file and, as its last step, registers the interpreter
// loop range of the file in interpreter_offsets. Loading fails if that fails.
var fakeInterpLoader = interpreter.NewLoader(
	func(ebpf interpreter.EbpfHandler, info *interpreter.LoaderInfo) (interpreter.Data, error) {
		if err := ebpf.UpdateInterpreterOffsets(support.ProgUnwindPython, info.FileID(),
			[]util.Range{{Start: 0x1000, End: 0x2000}}); err != nil {
			return nil, err
		}
		return fakeInterpData{}, nil
	}, nil)

// oneBlockSDP returns interval data without deltas, so that loadDeltas does
// not touch the stack delta maps and the test needs no ELF files.
type oneBlockSDP struct{}

func (oneBlockSDP) GetIntervalDataForFile(*pfelf.Reference) (*sdtypes.IntervalData, error) {
	return &sdtypes.IntervalData{Blocks: []*sdtypes.BasicBlock{{Start: 0, End: 0x1000}}}, nil
}

func (oneBlockSDP) GetAndResetStatistics() nativeunwind.Statistics {
	return nativeunwind.Statistics{}
}

func newTestManager(t *testing.T, ebpf pmebpf.EbpfHandler) *ExecutableInfoManager {
	t.Helper()
	mgr, err := NewExecutableInfoManager(oneBlockSDP{}, ebpf, interpreterconfig.NoInterpreters())
	require.NoError(t, err)
	state := mgr.state.WLock()
	state.interpreterLoaders = []interpreter.Loader{fakeInterpLoader}
	mgr.state.WUnlock(&state)
	return mgr
}

// TestInterpreterOffsetsReleasedOnUnload models a long-running host that runs
// many interpreter binaries one after another (for example container images
// that are started, run for a while and are removed). At no point are more
// than one of them in use, so the interpreter_offsets map should never need
// more than one entry. Each executable is unloaded by CleanupUnused once its
// reference count dropped to zero, like processmanager does after
// ExecutableUnloadDelay.
//
// Issue grafana/opentelemetry-ebpf-profiler#117: interpreter_offsets entries
// were never deleted, so the 33rd interpreter file failed to load.
func TestInterpreterOffsetsReleasedOnUnload(t *testing.T) {
	ebpf := newCappedEbpfHandler(interpreterOffsetsCapacity)
	mgr := newTestManager(t, ebpf)

	const numFiles = 3 * interpreterOffsetsCapacity
	for i := range numFiles {
		fileID := host.FileID(0x1000 + i)
		ref := pfelf.NewReference(fmt.Sprintf("/image%d/usr/lib/libpython3.12.so.1.0", i), nil)

		info, err := mgr.AddOrIncRef(fileID, ref)
		require.NoError(t, err)
		require.NotNilf(t, info.Data,
			"interpreter file #%d (%d still in interpreter_offsets) failed to load",
			i+1, len(ebpf.offsets))

		// The process using the interpreter exits.
		require.NoError(t, mgr.DecRef(fileID))
		// processmanager's periodic CleanupUnused(ExecutableUnloadDelay) runs.
		require.NoError(t, mgr.CleanupUnused(0))
	}

	require.Empty(t, ebpf.offsets, "interpreter_offsets entries left after unload")
	require.Equal(t, 1, ebpf.peak)
}

// TestInterpreterOffsetsKeptWhileInUse checks that the entry of an executable
// stays in place while it is referenced, and until the unload delay passed.
func TestInterpreterOffsetsKeptWhileInUse(t *testing.T) {
	ebpf := newCappedEbpfHandler(interpreterOffsetsCapacity)
	mgr := newTestManager(t, ebpf)

	fileID := host.FileID(0x42)
	ref := pfelf.NewReference("/usr/bin/python3.12", nil)

	_, err := mgr.AddOrIncRef(fileID, ref)
	require.NoError(t, err)
	_, err = mgr.AddOrIncRef(fileID, ref)
	require.NoError(t, err)

	require.NoError(t, mgr.DecRef(fileID))
	require.NoError(t, mgr.CleanupUnused(0))
	require.Contains(t, ebpf.offsets, fileID, "removed while still referenced")

	require.NoError(t, mgr.DecRef(fileID))
	require.NoError(t, mgr.CleanupUnused(time.Hour))
	require.Contains(t, ebpf.offsets, fileID, "removed before the unload delay passed")

	require.NoError(t, mgr.CleanupUnused(0))
	require.NotContains(t, ebpf.offsets, fileID)

	// The executable is seen again: it must be loaded and registered again.
	info, err := mgr.AddOrIncRef(fileID, ref)
	require.NoError(t, err)
	require.NotNil(t, info.Data)
	require.Contains(t, ebpf.offsets, fileID)
}

// TestInterpreterOffsetsConcurrentLimit documents the remaining limit after
// entries are released: the map must still hold every interpreter file that is
// in use (or unused for less than ExecutableUnloadDelay) at the same time.
func TestInterpreterOffsetsConcurrentLimit(t *testing.T) {
	ebpf := newCappedEbpfHandler(interpreterOffsetsCapacity)
	mgr := newTestManager(t, ebpf)

	for i := range interpreterOffsetsCapacity + 1 {
		fileID := host.FileID(0x1000 + i)
		ref := pfelf.NewReference(fmt.Sprintf("/image%d/usr/bin/python3", i), nil)
		info, err := mgr.AddOrIncRef(fileID, ref)
		require.NoError(t, err)
		if i < interpreterOffsetsCapacity {
			require.NotNil(t, info.Data)
		} else {
			require.Nil(t, info.Data, "33rd concurrently used interpreter file loaded")
		}
	}
}
