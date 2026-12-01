//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/interpreter/python"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	"go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// newInterpreterOffsetsMap creates the interpreter_offsets map exactly as
// declared in the eBPF blob (support/ebpf/tracer.ebpf.*), with maxEntries
// overriding max_entries if non-zero.
func newInterpreterOffsetsMap(t *testing.T, maxEntries uint32) *cebpf.Map {
	t.Helper()
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)
	spec := coll.Maps["interpreter_offsets"].Copy()
	t.Logf("interpreter_offsets in the eBPF blob: type %v, max_entries %d",
		spec.Type, spec.MaxEntries)
	if maxEntries != 0 {
		spec.MaxEntries = maxEntries
	}

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	m, err := cebpf.NewMap(spec)
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func countEntries(t *testing.T, m *cebpf.Map) int {
	t.Helper()
	var key uint64
	var value support.OffsetRange
	n := 0
	it := m.Iterate()
	for it.Next(unsafe.Pointer(&key), unsafe.Pointer(&value)) {
		n++
	}
	require.NoError(t, it.Err())
	return n
}

// TestInterpreterOffsetsMapCapacity shows that the interpreter_offsets map
// from the eBPF blob rejects the 33rd distinct interpreter FileID.
func TestInterpreterOffsetsMapCapacity(t *testing.T) {
	m := newInterpreterOffsetsMap(t, 0)
	impl := &ebpfMapsImpl{InterpreterOffsets: m, errCounter: map[metrics.MetricID]int64{}}
	capacity := int(m.MaxEntries())

	ranges := []util.Range{{Start: 0x1000, End: 0x2000}}
	for i := range capacity {
		require.NoError(t, impl.UpdateInterpreterOffsets(support.ProgUnwindPython,
			host.FileID(0x1000+i), ranges))
	}
	require.Equal(t, capacity, countEntries(t, m))

	// Updating an existing key still works...
	require.NoError(t, impl.UpdateInterpreterOffsets(support.ProgUnwindPython,
		host.FileID(0x1000), ranges))
	// ...but a new interpreter file does not fit.
	err := impl.UpdateInterpreterOffsets(support.ProgUnwindPython,
		host.FileID(0x1000+capacity), ranges)
	t.Logf("interpreter file #%d: %v", capacity+1, err)
	require.ErrorContains(t, err, "key too big for map")

	// Once an entry is deleted, the new file fits.
	require.NoError(t, impl.DeleteInterpreterOffsets(host.FileID(0x1000)))
	require.NoError(t, impl.UpdateInterpreterOffsets(support.ProgUnwindPython,
		host.FileID(0x1000+capacity), ranges))
	require.Equal(t, capacity, countEntries(t, m))
	// Deleting a key that is not in the map is not an error.
	require.NoError(t, impl.DeleteInterpreterOffsets(host.FileID(0x1000)))
}

// stackDeltaStubs keeps the real interpreter_offsets handling of ebpfMapsImpl
// and stubs out the stack delta maps, which this test does not create.
type stackDeltaStubs struct {
	*ebpfMapsImpl
}

func (stackDeltaStubs) UpdateUnwindInfo(uint16, sdtypes.UnwindInfo) error { return nil }

func (stackDeltaStubs) UpdateExeIDToStackDeltas(host.FileID, []ebpfapi.StackDelta,
	[]ebpfapi.StackDeltaPageDesc, uint64,
) (uint16, error) {
	return 0, nil
}

func (stackDeltaStubs) DeleteExeIDToStackDeltas(host.FileID, uint16) error { return nil }

// findLibpython returns a libpython shared library of the host, or skips.
func findLibpython(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("ISSUE117_LIBPYTHON"); p != "" {
		return p
	}
	for _, pattern := range []string{
		"/usr/lib/x86_64-linux-gnu/libpython3.*.so.1.0",
		"/usr/lib/aarch64-linux-gnu/libpython3.*.so.1.0",
		"/usr/lib64/libpython3.*.so.1.0",
		"/usr/lib/libpython3.*.so.1.0",
	} {
		if matches, _ := filepath.Glob(pattern); len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	t.Skip("no libpython3.*.so.1.0 found, set ISSUE117_LIBPYTHON")
	return ""
}

// makeVariants writes n copies of src under dir, each with one extra trailing
// byte. The trailer changes the FileID (it hashes the first and last 4 KiB
// and the length) but leaves the ELF contents intact, like rebuilds of the
// same interpreter version in different container images.
func makeVariants(t *testing.T, src, dir string, n int) []string {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	paths := make([]string, n)
	for i := range n {
		sub := filepath.Join(dir, fmt.Sprintf("image%02d", i))
		require.NoError(t, os.MkdirAll(sub, 0o755))
		paths[i] = filepath.Join(sub, filepath.Base(src))
		f, err := os.Create(paths[i])
		require.NoError(t, err)
		_, err = f.Write(data)
		require.NoError(t, err)
		_, err = io.WriteString(f, fmt.Sprintf("%c", byte(i)))
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	return paths
}

// TestInterpreterOffsetsRealPython runs the real Python loader through the
// ExecutableInfoManager against a real interpreter_offsets map. Python files
// are loaded and unloaded one after another, so at most one is in use at any
// time. Issue grafana/opentelemetry-ebpf-profiler#117: the entries of unloaded
// files were never deleted, so the 33rd file failed to load.
func TestInterpreterOffsetsRealPython(t *testing.T) {
	libpython := findLibpython(t)
	m := newInterpreterOffsetsMap(t, 0)
	capacity := int(m.MaxEntries())
	impl := &ebpfMapsImpl{InterpreterOffsets: m, errCounter: map[metrics.MetricID]int64{}}

	cfg := interpreterconfig.NoInterpreters()
	cfg.Python = python.Config{}
	eim, err := execinfomanager.NewExecutableInfoManager(
		elfunwindinfo.NewStackDeltaProvider(), stackDeltaStubs{impl}, cfg)
	require.NoError(t, err)

	files := makeVariants(t, libpython, t.TempDir(), capacity+8)
	seen := map[host.FileID]bool{}
	for i, path := range files {
		id, err := libpf.FileIDFromExecutableFile(path)
		require.NoError(t, err)
		fileID := host.FileIDFromLibpf(id)
		require.False(t, seen[fileID], "FileID collision")
		seen[fileID] = true

		ref := pfelf.NewReference(path, os.DirFS("/"))
		info, err := eim.AddOrIncRef(fileID, ref)
		ref.Close()
		require.NoError(t, err)
		require.NotNilf(t, info.Data,
			"python file #%d (%s, FileID %s) got no interpreter data; "+
				"interpreter_offsets holds %d of %d entries",
			i+1, path, fileID.StringNoQuotes(), countEntries(t, m), capacity)

		// The process exits and the executable is unloaded.
		require.NoError(t, eim.DecRef(fileID))
		require.NoError(t, eim.CleanupUnused(0))
		t.Logf("python file #%d loaded, interpreter_offsets entries after unload: %d",
			i+1, countEntries(t, m))
	}
	require.Equal(t, 0, countEntries(t, m))
}
