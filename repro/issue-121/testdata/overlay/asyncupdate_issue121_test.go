//go:build linux

// Reproducer for grafana/opentelemetry-ebpf-profiler#121, injected into
// processmanager/ebpf with `go test -overlay` (see ../README.md). It targets
// the unfixed asyncMapUpdaterPool: EnqueueUpdate checks ctx.Err() and then
// sends on the worker queue without a select.
//
// gatedCtx parks a caller right after ctx.Err() returned nil, which is the
// state of a sender that passed the check just before the cancel and was
// preempted before the channel send. This makes the interleaving
// deterministic instead of relying on scheduler luck.

package ebpf

import (
	"context"
	"log/slog"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"strconv"
	"time"

	cebpf "github.com/cilium/ebpf"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
)

type gatedCtx struct {
	context.Context
	armed  atomic.Bool
	passed chan struct{}
	gate   chan struct{}
}

func (c *gatedCtx) Err() error {
	err := c.Context.Err()
	if err == nil && c.armed.Load() {
		c.passed <- struct{}{}
		<-c.gate
	}
	return err
}

// liveWorkers counts goroutines currently inside asyncUpdateWorker.serve.
func liveWorkers() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "(*asyncUpdateWorker).serve(")
}

// skipIfFixed skips the gated tests on the fixed pool. It checks the pool's
// own derived context in EnqueueUpdate, so the caller's gatedCtx would never
// be consulted and the ungated senders would reach a live worker with a nil
// outer map. The fixed-code variant lives in ../overlay-fixed.
func skipIfFixed(t *testing.T) {
	t.Helper()
	if _, ok := reflect.TypeFor[asyncMapUpdaterPool]().FieldByName("ctx"); ok {
		t.Skip("fixed pool detected; run the overlay-fixed variant")
	}
}

// waitWorkersStarted waits until the pool's workers run serve. A goroutine
// that was created but has not been scheduled yet has no serve frame, so
// waitWorkersGone alone could return before the worker ever ran.
func waitWorkersStarted(t *testing.T, before, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for liveWorkers() < before+n {
		if time.Now().After(deadline) {
			t.Fatalf("pool workers did not start")
		}
		time.Sleep(100 * time.Microsecond)
	}
}

func waitWorkersGone(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for liveWorkers() > before {
		if time.Now().After(deadline) {
			t.Fatalf("pool workers did not exit after cancel")
		}
		time.Sleep(time.Millisecond)
	}
}

func queuedTotal(p *asyncMapUpdaterPool) int {
	total := 0
	for _, w := range p.workers {
		total += len(w.queue)
	}
	return total
}

// TestIssue121ConcurrentSendersBlockAfterCancel: queueCap+1 senders pass the
// ctx check before the cancel and reach the send after the worker has exited.
// The first queueCap sends fill the dead queue, the last one blocks forever.
func TestIssue121ConcurrentSendersBlockAfterCancel(t *testing.T) {
	const queueCap = 8
	const senders = queueCap + 1
	skipIfFixed(t)
	before := liveWorkers()

	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &gatedCtx{Context: base, passed: make(chan struct{}), gate: make(chan struct{})}
	pool := newAsyncMapUpdaterPool(ctx, 1, queueCap)
	waitWorkersStarted(t, before, 1)
	ctx.armed.Store(true)

	var returned atomic.Int32
	var wg sync.WaitGroup
	for i := range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Deletion request (inner == nil); the outer map is never used
			// because the worker is gone before the request is queued.
			_ = pool.EnqueueUpdate(nil, host.FileID(i), nil)
			returned.Add(1)
		}()
	}
	for range senders {
		<-ctx.passed
	}
	ctx.armed.Store(false)

	cancel()
	waitWorkersGone(t, before)
	close(ctx.gate)

	time.Sleep(2 * time.Second)
	stuck := senders - int(returned.Load())
	stranded := queuedTotal(pool)
	t.Logf("senders=%d returned=%d stuck_in_send=%d stranded_in_queue=%d",
		senders, returned.Load(), stuck, stranded)

	// Unblock the stuck sender so the test binary does not leak it.
	for _, w := range pool.workers {
		for len(w.queue) > 0 {
			<-w.queue
		}
	}
	wg.Wait()

	if stuck > 0 {
		t.Errorf("%d EnqueueUpdate call(s) blocked forever after cancel", stuck)
	}
	if stranded > 0 {
		t.Errorf("%d request(s) stranded in the queue of an exited worker; "+
			"their inner maps are never closed by the pool", stranded)
	}
}

// TestIssue121SerializedSenderStrandsRequest mirrors production, where every
// EnqueueUpdate runs under the ExecutableInfoManager state write lock, so at
// most one sender is between the check and the send. Nothing blocks, but the
// request of the one sender caught in the window is accepted (nil error) and
// then never executed or closed.
func TestIssue121SerializedSenderStrandsRequest(t *testing.T) {
	skipIfFixed(t)
	before := liveWorkers()
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &gatedCtx{Context: base, passed: make(chan struct{}), gate: make(chan struct{})}
	pool := newAsyncMapUpdaterPool(ctx, 1, 8)
	waitWorkersStarted(t, before, 1)
	ctx.armed.Store(true)

	var eimLock sync.Mutex // stands in for ExecutableInfoManager.state
	errc := make(chan error, 1)
	go func() {
		eimLock.Lock()
		defer eimLock.Unlock()
		errc <- pool.EnqueueUpdate(nil, 1, nil)
	}()
	<-ctx.passed
	ctx.armed.Store(false)
	cancel()
	waitWorkersGone(t, before)
	close(ctx.gate)

	var firstErr error
	select {
	case firstErr = <-errc:
	case <-time.After(5 * time.Second):
		t.Fatal("serialized sender blocked")
	}

	// The next serialized caller sees the cancelled context and is rejected.
	eimLock.Lock()
	secondErr := pool.EnqueueUpdate(nil, 2, nil)
	eimLock.Unlock()

	stranded := queuedTotal(pool)
	t.Logf("first_err=%v second_err=%v stranded_in_queue=%d", firstErr, secondErr, stranded)
	if firstErr == nil && stranded > 0 {
		t.Errorf("request accepted after cancel (nil error) but stranded in the queue " +
			"of an exited worker; its inner map is never closed by the pool")
	}
}

// TestIssue121UngatedShutdownWindow measures how often the window is hit
// without the gate: one serialized sender hammers EnqueueUpdate (deletes on
// a real map-in-map) while the context is cancelled at a random point.
// Needs root for the BPF map. RH121_TRIALS sets the trial count.
func TestIssue121UngatedShutdownWindow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF maps")
	}
	trials := 2000
	if v := os.Getenv("RH121_TRIALS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
		trials = n
	}
	log.SetLevel(slog.LevelError) // deletes of absent keys warn on every request

	restore, err := rlimit.MaximizeMemlock()
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	outer, err := cebpf.NewMap(&cebpf.MapSpec{
		Type: cebpf.HashOfMaps, KeySize: 8, ValueSize: 4, MaxEntries: 16,
		InnerMap: &cebpf.MapSpec{Type: cebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1},
	})
	if err != nil {
		t.Fatal(err)
	}

	before := liveWorkers()
	hits, stranded := 0, 0
	for trial := range trials {
		ctx, cancel := context.WithCancel(context.Background())
		pool := newAsyncMapUpdaterPool(ctx, 1, 8)
		waitWorkersStarted(t, before, 1)
		var mu sync.Mutex
		var stop atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; !stop.Load(); i++ {
				mu.Lock()
				_ = pool.EnqueueUpdate(outer, host.FileID(i), nil)
				mu.Unlock()
			}
		}()
		time.Sleep(time.Duration(trial%200) * time.Microsecond)
		cancel()
		waitWorkersGone(t, before)
		stop.Store(true)
		<-done
		// Anything still queued was sent after the worker's final drain,
		// by a sender that passed the ctx check before the cancel.
		if q := queuedTotal(pool); q > 0 {
			hits++
			stranded += q
		}
	}
	// outer is deliberately not closed: the unfixed pool gives no
	// happens-before edge with the exited workers (the issue 121 race).
	t.Logf("trials=%d trials_with_stranded_request=%d stranded_requests=%d",
		trials, hits, stranded)
}
