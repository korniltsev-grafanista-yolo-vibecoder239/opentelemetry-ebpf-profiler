//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sync/errgroup"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
	"go.opentelemetry.io/ebpf-profiler/support"

	"github.com/stretchr/testify/require"
)

func prepareMapInMap(t *testing.T) *ebpf.Map {
	t.Helper()

	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)
	outerMapSpec := coll.Maps["exe_id_to_8_stack_deltas"]

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	outerMap, err := ebpf.NewMap(outerMapSpec)
	require.NoError(t, err)
	return outerMap
}

func TestAsyncMapUpdaterPool(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	amup := newAsyncMapUpdaterPool(ctx, updatePoolWorkers, updatePoolQueueCap)

	outer := prepareMapInMap(t)
	defer outer.Close()
	// Join the workers before outer is closed.
	defer amup.Close()

	defer func() {
		// If EnqueueUpdate() panics, recover() will return a non nil value.
		r := recover()
		require.Nil(t, r)
	}()

	g, _ := errgroup.WithContext(ctx)
	// For every worker start a Go routine that tries to send updates.
	for range updatePoolWorkers {
		g.Go(func() error {
			for j := range updatePoolQueueCap * 42 {
				// After some time, cancel the context to stop asyncUpdateWorker.
				if j%updatePoolQueueCap == 0 {
					cancel()
				}

				fileID := host.FileID(j)
				// Simulate a delete attempt for fileID after the worker context expired.
				amup.EnqueueUpdate(outer, fileID, nil)
			}
			return nil
		})
	}

	err := g.Wait()
	require.NoError(t, err)
}

// TestAsyncMapUpdaterPoolClose checks that stopping the pool, with Close or by
// cancelling its context, while senders are blocked on full queues neither
// blocks a sender nor leaks the inner map of any request.
func TestAsyncMapUpdaterPoolClose(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)
	innerSpec := coll.Maps["exe_id_to_8_stack_deltas"].InnerMap

	restoreRlimit, err := rlimit.MaximizeMemlock()
	require.NoError(t, err)
	defer restoreRlimit()

	for _, tc := range []struct {
		name string
		stop func(cancel context.CancelFunc, pool *asyncMapUpdaterPool)
	}{
		{"Close", func(_ context.CancelFunc, pool *asyncMapUpdaterPool) { pool.Close() }},
		{"Cancel", func(cancel context.CancelFunc, pool *asyncMapUpdaterPool) {
			cancel()
			pool.wg.Wait()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const senders = 8
			const perSender = 32

			outer := prepareMapInMap(t)
			defer outer.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// One worker with a single queue slot, so that senders are
			// blocked on the full queue when the pool is stopped.
			pool := newAsyncMapUpdaterPool(ctx, 1, 1)
			defer pool.Close()

			inners := make([][]*ebpf.Map, senders)
			for i := range inners {
				for range perSender {
					inner, err := ebpf.NewMap(innerSpec)
					require.NoError(t, err)
					inners[i] = append(inners[i], inner)
				}
			}

			var wg sync.WaitGroup
			started := make(chan struct{}, senders)
			for i := range senders {
				wg.Go(func() {
					started <- struct{}{}
					for j, inner := range inners[i] {
						pool.EnqueueUpdate(outer, host.FileID(i*perSender+j), inner)
					}
				})
			}
			for range senders {
				<-started
			}
			tc.stop(cancel, pool)

			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("EnqueueUpdate blocked after the pool was stopped")
			}

			// Every request either ran or was dropped; both close the inner map.
			for i := range inners {
				for j, inner := range inners[i] {
					require.Equalf(t, -1, inner.FD(), "inner map %d/%d left open", i, j)
				}
			}

			// Requests after the stop are rejected and their maps closed.
			inner, err := ebpf.NewMap(innerSpec)
			require.NoError(t, err)
			require.Error(t, pool.EnqueueUpdate(outer, 0, inner))
			require.Equal(t, -1, inner.FD())
		})
	}
}
