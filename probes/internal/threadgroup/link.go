// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package threadgroup // import "go.opentelemetry.io/ebpf-profiler/probes/internal/threadgroup"

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// RefreshInterval is how often the probes check whether the task their
// per-PID events are bound to has exited.
const RefreshInterval = 5 * time.Second

// Link is a per-PID perf event that follows the thread group.
//
// The kernel stops a task-bound uprobe event for good once its task exits,
// even while other threads of the process keep running: the uprobe filter
// compares the mm of the task the event was opened for with the mm of the
// thread that hits the probe, and an exited task has no mm. The breakpoint is
// then removed from the process (and a USDT semaphore decremented). This
// happens to the leader-bound events of every process whose main thread exits
// after the profiler attached, and to a thread-bound event when that thread
// exits. Refresh reopens the event for a live thread in that case.
type Link struct {
	pid  libpf.PID
	open func(tid int) (io.Closer, error)
	// file keeps the backing file open so that open can be called again; it is
	// closed together with the link.
	file io.Closer
	// startTime identifies the process instance (field 22 of /proc/<pid>/stat)
	// so that a reused PID is never attached to.
	startTime uint64

	mu     sync.Mutex
	tid    libpf.PID
	lnk    io.Closer
	closed bool
}

// OpenLink opens a perf event for the thread group pid like Open. file, which
// may be nil, is closed when the link is closed. open must stay usable for as
// long as the link is open.
func OpenLink(pid, hint libpf.PID, file io.Closer, open func(tid int) (io.Closer, error),
) (*Link, error) {
	startTime, err := processStartTime(pid)
	if err != nil {
		// Without a start time the link cannot be refreshed safely, but the
		// attach itself can still work.
		startTime = 0
	}
	lnk, tid, err := Open(pid, hint, open)
	if err != nil {
		return nil, err
	}
	return &Link{pid: pid, open: open, file: file, startTime: startTime, tid: tid, lnk: lnk}, nil
}

// TID returns the task the event is currently bound to.
func (l *Link) TID() libpf.PID {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tid
}

// Close closes the perf event and the backing file. It is safe to call more
// than once and concurrently with Refresh.
func (l *Link) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	var err error
	if l.lnk != nil {
		err = l.lnk.Close()
	}
	if l.file != nil {
		err = errors.Join(err, l.file.Close())
	}
	return err
}

// Refresh reopens the event for another live thread if the task it is bound
// to has exited while the process is still running. It reports whether the
// event was reopened. If no live thread can be attached to, the old event is
// kept and Refresh can be retried later; the process is then usually exiting
// and the probe's Detach follows.
func (l *Link) Refresh() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.startTime == 0 || Alive(l.pid, l.tid) {
		return false, nil
	}
	if st, err := processStartTime(l.pid); err != nil || st != l.startTime {
		// The process is gone (or the PID was reused): Detach will clean up.
		return false, nil
	}
	lnk, tid, err := Open(l.pid, 0, l.open)
	if err != nil {
		return false, fmt.Errorf("reopen for PID %d after TID %d exited: %w", l.pid, l.tid, err)
	}
	// Open the new event before closing the old one so that the breakpoint
	// (and a USDT semaphore) is not dropped in between.
	old := l.lnk
	l.lnk, l.tid = lnk, tid
	if old != nil {
		if err := old.Close(); err != nil {
			return true, fmt.Errorf("close event for exited TID: %w", err)
		}
	}
	return true, nil
}

// processStartTime returns the start time of process pid in clock ticks.
func processStartTime(pid libpf.PID) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", procRoot, pid))
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("malformed stat for %d", pid)
	}
	// Fields after the command name start with field 3 (state); the start
	// time is field 22.
	fields := bytes.Fields(b[i+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("short stat for %d", pid)
	}
	return strconv.ParseUint(string(fields[19]), 10, 64)
}

// Refresher calls a function periodically until it is stopped.
type Refresher struct {
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// StartRefresher calls fn every interval in a new goroutine.
func StartRefresher(interval time.Duration, fn func()) *Refresher {
	r := &Refresher{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-t.C:
				fn()
			}
		}
	}()
	return r
}

// Stop stops the goroutine and waits for a running fn to return. It may be
// called on a nil Refresher and more than once.
func (r *Refresher) Stop() {
	if r == nil {
		return
	}
	r.once.Do(func() { close(r.stop) })
	<-r.done
}
