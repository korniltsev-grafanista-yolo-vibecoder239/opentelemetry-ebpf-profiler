// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package threadgroup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// fakeProc creates <root>/<pid>/task/<tid>/stat for each thread with the given state.
func fakeProc(t *testing.T, pid libpf.PID, threads map[libpf.PID]byte) {
	t.Helper()
	root := t.TempDir()
	for tid, state := range threads {
		dir := filepath.Join(root, fmt.Sprint(pid), "task", fmt.Sprint(tid))
		require.NoError(t, os.MkdirAll(dir, 0o755))
		stat := fmt.Sprintf("%d (we (ird) name) %c 1 2 3\n", tid, state)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644))
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

func TestLiveThreads(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'S', 90: 'R', 105: 'S', 103: 'Z', 120: 'D'})
	tids, err := LiveThreads(100)
	require.NoError(t, err)
	assert.Equal(t, []libpf.PID{100, 90, 105, 120}, tids)

	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z', 105: 'S', 101: 'R'})
	tids, err = LiveThreads(100)
	require.NoError(t, err)
	assert.Equal(t, []libpf.PID{101, 105}, tids)
	assert.False(t, Alive(100, 100))
	assert.True(t, Alive(100, 105))
	assert.False(t, Alive(100, 104))

	_, err = LiveThreads(200)
	assert.Error(t, err)
}

// opener simulates perf_event_open: tasks in alive succeed, others fail with ESRCH.
func opener(alive ...libpf.PID) (func(tid int) (string, error), *[]int) {
	var calls []int
	return func(tid int) (string, error) {
		calls = append(calls, tid)
		for _, a := range alive {
			if libpf.PID(tid) == a {
				return fmt.Sprintf("link-%d", tid), nil
			}
		}
		return "", fmt.Errorf("opening perf event: %w", unix.ESRCH)
	}, &calls
}

func TestOpenLeaderAlive(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'S', 101: 'S'})
	open, calls := opener(100, 101)
	v, tid, err := Open(100, 0, open)
	require.NoError(t, err)
	assert.Equal(t, "link-100", v)
	assert.Equal(t, libpf.PID(100), tid)
	assert.Equal(t, []int{100}, *calls)
}

func TestOpenZombieLeader(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z', 103: 'S', 102: 'S'})
	// 102 exits between listing and opening.
	open, calls := opener(103)
	v, tid, err := Open(100, 0, open)
	require.NoError(t, err)
	assert.Equal(t, "link-103", v)
	assert.Equal(t, libpf.PID(103), tid)
	assert.Equal(t, []int{100, 102, 103}, *calls)
}

func TestOpenHint(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z', 102: 'S', 103: 'S'})
	open, calls := opener(102, 103)
	_, tid, err := Open(100, 103, open)
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(103), tid)
	assert.Equal(t, []int{103}, *calls)

	// A stale hint falls back to the leader and then to the live threads.
	open, calls = opener(102)
	_, tid, err = Open(100, 103, open)
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(102), tid)
	assert.Equal(t, []int{103, 100, 102}, *calls)
}

func TestOpenProcessGone(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z'})
	open, calls := opener()
	_, _, err := Open(100, 0, open)
	require.ErrorIs(t, err, unix.ESRCH)
	assert.Equal(t, []int{100}, *calls)

	_, _, err = Open(200, 0, open)
	require.ErrorIs(t, err, unix.ESRCH)
}

func TestOpenOtherErrorStops(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z', 101: 'S'})
	calls := 0
	_, _, err := Open(100, 0, func(int) (string, error) {
		calls++
		return "", errors.New("permission denied")
	})
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
