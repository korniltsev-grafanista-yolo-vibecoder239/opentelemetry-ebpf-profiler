//go:build linux

// Fixed-code variant of ../overlay/asyncupdate_issue121_test.go for
// grafana/opentelemetry-ebpf-profiler#121. It is overlaid together with that
// file (it reuses gatedCtx, liveWorkers and queuedTotal) and only compiles
// against the fixed pool, which has its own ctx field and WaitGroup.
//
// The gate is put on pool.ctx, the context EnqueueUpdate checks in the fixed
// code, before any sender starts. Senders park right after the first
// ctx.Err() returned nil; the pool is stopped and its workers joined; then the
// senders are released into the window that stranded or blocked requests in
// the unfixed code.

package ebpf

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/ebpf-profiler/host"
)

type windowResult struct {
	stuck, stranded, accepted, rejected int
}

func runGatedWindow(t *testing.T, senders int, serialized, useClose bool) windowResult {
	t.Helper()
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := newAsyncMapUpdaterPool(base, 1, 8)
	gate := &gatedCtx{Context: pool.ctx, passed: make(chan struct{}), gate: make(chan struct{})}
	pool.ctx = gate // no sender has started yet, so this write is race free
	gate.armed.Store(true)

	var eimLock sync.Mutex
	var accepted, rejected atomic.Int32
	var wg sync.WaitGroup
	for i := range senders {
		wg.Go(func() {
			if serialized {
				eimLock.Lock()
				defer eimLock.Unlock()
			}
			if pool.EnqueueUpdate(nil, host.FileID(i), nil) == nil {
				accepted.Add(1)
			} else {
				rejected.Add(1)
			}
		})
	}
	parked := senders
	if serialized {
		parked = 1 // the others wait on eimLock
	}
	for range parked {
		<-gate.passed
	}
	gate.armed.Store(false)

	if useClose {
		pool.Close()
	} else {
		cancel()
		pool.wg.Wait()
	}
	close(gate.gate)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var res windowResult
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		res.stuck = senders - int(accepted.Load()+rejected.Load())
		// Unblock so the test binary does not leak goroutines.
		for _, w := range pool.workers {
			w.drain()
		}
		<-done
	}
	res.stranded = queuedTotal(pool)
	res.accepted = int(accepted.Load())
	res.rejected = int(rejected.Load())
	return res
}

func TestIssue121FixedGatedWindow(t *testing.T) {
	const rounds = 200
	for _, tc := range []struct {
		name       string
		senders    int
		serialized bool
		useClose   bool
	}{
		{"ConcurrentCancel", 9, false, false},
		{"ConcurrentClose", 9, false, true},
		{"SerializedCancel", 9, true, false},
		{"SerializedClose", 9, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var total windowResult
			for range rounds {
				r := runGatedWindow(t, tc.senders, tc.serialized, tc.useClose)
				total.stuck += r.stuck
				total.stranded += r.stranded
				total.accepted += r.accepted
				total.rejected += r.rejected
			}
			// accepted counts sends that took the queue branch of the select
			// after the worker had exited; those requests are dropped by the
			// sender's own drain (or Close) and must not stay queued.
			t.Logf("rounds=%d senders=%d stuck_in_send=%d stranded_in_queue=%d "+
				"accepted_in_window=%d rejected=%d",
				rounds, tc.senders, total.stuck, total.stranded, total.accepted, total.rejected)
			if total.stuck > 0 {
				t.Errorf("%d EnqueueUpdate call(s) blocked after the pool stopped", total.stuck)
			}
			if total.stranded > 0 {
				t.Errorf("%d request(s) stranded in the queue of an exited worker", total.stranded)
			}
		})
	}
}
