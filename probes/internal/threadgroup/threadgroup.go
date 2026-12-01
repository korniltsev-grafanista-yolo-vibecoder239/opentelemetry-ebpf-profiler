// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package threadgroup picks the task that a PID-filtered perf uprobe is opened
// for.
//
// perf_event_open(2) binds a uprobe event to a single task, not to a thread
// group. The kernel fires the event for every thread whose mm matches the mm of
// that task (__uprobe_perf_filter in kernel/trace/trace_uprobe.c), so any live
// thread of a process works as the target. Opening the event for the
// thread-group ID fails with ESRCH once the leader thread has exited while
// other threads still run (for example after pthread_exit in main): the leader
// is then a zombie that keeps the TGID but has no mm.
package threadgroup // import "go.opentelemetry.io/ebpf-profiler/probes/internal/threadgroup"

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// procRoot is the procfs mount point. Tests override it.
var procRoot = "/proc"

// threadState returns the state letter from /proc/<pid>/task/<tid>/stat.
func threadState(pid, tid libpf.PID) (byte, error) {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/task/%d/stat", procRoot, pid, tid))
	if err != nil {
		return 0, err
	}
	// The command name in parentheses may contain spaces and parentheses.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return 0, fmt.Errorf("malformed stat for %d/%d", pid, tid)
	}
	return b[i+2], nil
}

func liveState(state byte) bool {
	switch state {
	case 'Z', 'X', 'x':
		return false
	}
	return true
}

// Alive reports whether tid is a thread of pid that has not exited yet.
func Alive(pid, tid libpf.PID) bool {
	state, err := threadState(pid, tid)
	return err == nil && liveState(state)
}

// LiveThreads returns the IDs of the threads of pid that have not exited, in
// ascending order with the leader first if it is alive. The lowest TIDs are
// usually the longest-lived threads of a process.
func LiveThreads(pid libpf.PID) ([]libpf.PID, error) {
	entries, err := os.ReadDir(fmt.Sprintf("%s/%d/task", procRoot, pid))
	if err != nil {
		return nil, err
	}
	tids := make([]libpf.PID, 0, len(entries))
	for _, e := range entries {
		tid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		if Alive(pid, libpf.PID(tid)) {
			tids = append(tids, libpf.PID(tid))
		}
	}
	slices.SortFunc(tids, func(a, b libpf.PID) int {
		switch {
		case a == b:
			return 0
		case a == pid:
			return -1
		case b == pid:
			return 1
		case a < b:
			return -1
		}
		return 1
	})
	return tids, nil
}

// Open opens a perf event for the thread group pid by calling open with a task
// ID, and returns the result and the task ID it used. It tries hint first (if
// non-zero), then pid, then the other live threads of pid in the order of
// LiveThreads. It moves to the next candidate only when open fails with ESRCH,
// that is when the task has already exited; any other error is returned as is.
// If no candidate works, the error of the last attempt is returned.
func Open[T any](pid, hint libpf.PID, open func(tid int) (T, error)) (T, libpf.PID, error) {
	tried := make([]libpf.PID, 0, 4)
	try := func(tid libpf.PID) (T, bool, error) {
		tried = append(tried, tid)
		v, err := open(int(tid))
		return v, err == nil || !errors.Is(err, unix.ESRCH), err
	}

	first := pid
	if hint != 0 {
		first = hint
	}
	v, done, err := try(first)
	if done {
		return v, first, err
	}
	if first != pid {
		if v, done, err = try(pid); done {
			return v, pid, err
		}
	}
	tids, listErr := LiveThreads(pid)
	if listErr != nil {
		// The process is gone: report the original ESRCH.
		var zero T
		return zero, 0, err
	}
	for _, tid := range tids {
		if slices.Contains(tried, tid) {
			continue
		}
		if v, done, err = try(tid); done {
			return v, tid, err
		}
	}
	var zero T
	return zero, 0, err
}
