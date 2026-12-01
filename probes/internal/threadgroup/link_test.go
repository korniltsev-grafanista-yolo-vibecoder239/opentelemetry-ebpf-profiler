// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package threadgroup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func writeProcStat(t *testing.T, pid libpf.PID, state byte, start uint64) {
	t.Helper()
	// Fields 3 (state) to 22 (starttime).
	stat := fmt.Sprintf("%d (zl) %c 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 %d 0 0\n",
		pid, state, start)
	require.NoError(t, os.WriteFile(filepath.Join(procRoot, fmt.Sprint(pid), "stat"),
		[]byte(stat), 0o644))
}

type fakeEvent struct {
	tid    int
	closed atomic.Bool
}

func (e *fakeEvent) Close() error {
	e.closed.Store(true)
	return nil
}

type fakeFile struct{ closed atomic.Bool }

func (f *fakeFile) Close() error {
	f.closed.Store(true)
	return nil
}

// liveOpener opens events for tasks that have a task directory and are not zombies.
func liveOpener(pid libpf.PID, events *[]*fakeEvent) func(int) (io.Closer, error) {
	return func(tid int) (io.Closer, error) {
		if !Alive(pid, libpf.PID(tid)) {
			return nil, fmt.Errorf("opening perf event: %w", unix.ESRCH)
		}
		e := &fakeEvent{tid: tid}
		*events = append(*events, e)
		return e, nil
	}
}

func TestLinkRefresh(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'S', 101: 'S', 102: 'S'})
	writeProcStat(t, 100, 'S', 4242)
	var events []*fakeEvent
	file := &fakeFile{}
	l, err := OpenLink(100, 0, file, liveOpener(100, &events))
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(100), l.TID())

	// Nothing to do while the traced task is alive.
	ok, err := l.Refresh()
	require.NoError(t, err)
	assert.False(t, ok)

	// The leader exits (zombie): the event moves to the lowest live thread.
	writeProcStat(t, 100, 'Z', 4242)
	require.NoError(t, os.WriteFile(filepath.Join(procRoot, "100", "task", "100", "stat"),
		[]byte("100 (zl) Z 1\n"), 0o644))
	ok, err = l.Refresh()
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, libpf.PID(101), l.TID())
	require.Len(t, events, 2)
	assert.True(t, events[0].closed.Load())
	assert.False(t, events[1].closed.Load())

	// That thread exits too (its task directory disappears).
	require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "100", "task", "101")))
	ok, err = l.Refresh()
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, libpf.PID(102), l.TID())

	// A different process instance with the same PID is never attached to.
	require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "100", "task", "102")))
	writeProcStat(t, 100, 'S', 9999)
	ok, err = l.Refresh()
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, libpf.PID(102), l.TID())

	require.NoError(t, l.Close())
	require.NoError(t, l.Close())
	assert.True(t, events[2].closed.Load())
	assert.True(t, file.closed.Load())

	// A closed link is not reopened.
	writeProcStat(t, 100, 'Z', 4242)
	ok, err = l.Refresh()
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Len(t, events, 3)
}

func TestLinkRefreshNoLiveThread(t *testing.T) {
	fakeProc(t, 100, map[libpf.PID]byte{100: 'Z', 101: 'S'})
	writeProcStat(t, 100, 'Z', 7)
	var events []*fakeEvent
	l, err := OpenLink(100, 0, nil, liveOpener(100, &events))
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(101), l.TID())

	// The last thread is exiting: keep the old event and report the error.
	require.NoError(t, os.RemoveAll(filepath.Join(procRoot, "100", "task", "101")))
	ok, err := l.Refresh()
	require.ErrorIs(t, err, unix.ESRCH)
	assert.False(t, ok)
	assert.False(t, events[0].closed.Load())
	require.NoError(t, l.Close())
	assert.True(t, events[0].closed.Load())
}

func TestRefresher(t *testing.T) {
	var n atomic.Int32
	r := StartRefresher(time.Millisecond, func() { n.Add(1) })
	require.Eventually(t, func() bool { return n.Load() >= 3 }, 5*time.Second, time.Millisecond)
	r.Stop()
	r.Stop()
	after := n.Load()
	time.Sleep(10 * time.Millisecond)
	assert.Equal(t, after, n.Load())
	var nilRefresher *Refresher
	nilRefresher.Stop()
}
