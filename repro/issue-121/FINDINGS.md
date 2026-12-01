# Issue 121: asyncMapUpdaterPool workers are never joined

Issue: https://github.com/grafana/opentelemetry-ebpf-profiler/issues/121
Base: open-telemetry main 36fadc88. Environment: `evidence/environment.txt`.
Line numbers refer to 36fadc88 unless stated otherwise.

## Summary

`newAsyncMapUpdaterPool` (processmanager/ebpf/asyncupdate.go:51-61) starts its
workers with a bare `go worker.serve()` and keeps nothing to wait on. This has
two consequences.

1. Data race (test only). In `TestUpdateExeIDToStackDeltas`, the deferred
   `outerMap.Close()` (ebpf_integration_test.go:116) writes the cilium `FD.raw`
   field. The pool worker reads that field in `Map.Delete`
   (asyncupdate.go:116). The test waits for the delete with `assert.Eventually`
   on kernel state, which gives no Go happens-before edge with the worker. The
   race detector flags it in every `-count=50` process and in 55-72% of
   single runs.
2. Shutdown window in `EnqueueUpdate` (asyncupdate.go:72-85). It calls
   `ctx.Err()` and then does a plain channel send. Take a sender that passes
   the check before the cancel but reaches the send after the worker has
   drained its queue and exited. Its request goes into a queue that nobody
   reads. It gets a nil error, and the pool never closes its inner map. Once 8
   such requests fill the queue, the next sender blocks forever.

Hazard 2 needs 9 senders in that window on one worker to block anyone. In
production, every `EnqueueUpdate` call runs under the ExecutableInfoManager
state write lock, so at most one sender is ever in the window. The block cannot
happen with today's callers. What can happen is that one request per shutdown
is accepted and stranded. That leaks one inner stack-delta map fd until the
pool is garbage collected (cilium's `runtime.Cleanup` on the FD) or the
process exits.

No production path closes the stack-delta maps or joins the pool while workers
can run. The receiver's Shutdown and `Tracer.Close` close neither, so the race
cannot occur in production today.

Fix (separate commit on this branch):
- Give the pool `Close()`: it cancels a derived context, waits for the workers
  with a `sync.WaitGroup` and drains the queues, closing the inner maps.
- Make the `EnqueueUpdate` send a `select` with `ctx.Done()`.
- After a successful send, drain the queue if the context is already
  cancelled. This leaves no stranded request even when only the context is
  cancelled (the production path).
- Have the tests call `Close()` before closing the maps.

## 1. The data race

### Reproduced with the exact command

`repro/issue-121/run.sh race`. It builds with `-race -tags osusergo,netgo,integration`,
runs as root and runs `-test.run TestUpdateExeIDToStackDeltas$ -test.count=50` at
`-test.cpu` 1, 2, 4 and 16 (`evidence/unfixed/count50.txt`):

    count50 cpu=1 races=1 pass=49 fail=1
    count50 cpu=2 races=1 pass=49 fail=1
    count50 cpu=4 races=1 pass=49 fail=1
    count50 cpu=16 races=1 pass=49 fail=1

The race detector reports a given pair of stacks once per process, so `races=1`
means the process hit it. One test run per process gives the hit rate
(`evidence/unfixed/perproc.txt`): 26/30 at cpu=1, 22/30 at cpu=2, 19/30 at
cpu=4 and 19/30 at cpu=16. An earlier run of the same binary gave 18/30, 13/30,
18/30 and 17/30. The whole package (`-count=10 -cpu=1,2,4,16`) reports it too
(`evidence/unfixed/package.txt`).

Full report: `evidence/unfixed/race-report.cpu16.txt`. Every process shows the
same stacks:

    Write at ... by goroutine 34:
      cilium/ebpf/internal/sys.(*FD).Disown()          internal/sys/fd.go:55
      cilium/ebpf/internal/sys.(*FD).Close()           internal/sys/fd_other.go:43
      cilium/ebpf.(*Map).Close()                       map.go:1525
      TestUpdateExeIDToStackDeltas.deferwrap1()        ebpf_integration_test.go:116
    Previous read at ... by goroutine 35:
      cilium/ebpf/internal/sys.(*FD).Uint()            internal/sys/fd.go:41
      cilium/ebpf.(*Map).Delete()                      map.go:1089
      (*asyncUpdateWorker).serve()                     asyncupdate.go:116
      newAsyncMapUpdaterPool.gowrap1()                 asyncupdate.go:57

### Why

The test enqueues a delete through `DeleteExeIDToStackDeltas`. It then polls
`outerMap.Lookup` until the kernel reports `ErrKeyNotExist` and returns, which
runs `outerMap.Close()`. The worker's `Delete` returned after the kernel
deletion, but nothing in Go orders the worker's read of `FD.raw` before the
test's write. In this test the syscall has already finished, so the race is
harmless in effect. In general a close that overlaps a worker's map operation
can let the fd number be reused under the worker. The race detector is right
to flag it, and the fix is a join before the close.

`TestAsyncMapUpdaterPool` (asyncupdate_integration_test.go) has the same
pattern: a deferred `outer.Close()` while workers may still run. It did not
race in these runs, because every sender cancels before its first enqueue. It
now calls `Close()` as well.

## 2. The EnqueueUpdate window after cancel

### Reproducer

`repro/issue-121/run.sh window` overlays
`testdata/overlay/asyncupdate_issue121_test.go`. `gatedCtx` parks a sender
right after `ctx.Err()` returned nil, then the test cancels, waits for the
worker to exit and releases the sender. Unfixed (`evidence/unfixed/window.txt`):

    TestIssue121ConcurrentSendersBlockAfterCancel:
      senders=9 returned=8 stuck_in_send=1 stranded_in_queue=8         FAIL
    TestIssue121SerializedSenderStrandsRequest:
      first_err=<nil> second_err=context canceled stranded_in_queue=1  FAIL

Without the gate (`TestIssue121UngatedShutdownWindow`), a single serialized
sender keeps enqueueing deletes on a real map-in-map while the context is
cancelled at a random point. Trials that stranded a request: 2/2000 and 13/10000
unfixed, 0/2000 and 0/10000 fixed (`evidence/*/window*.txt`). So the window is
real without any test hook, but narrow. The sender here enqueues in a tight
loop. In production a request is enqueued only when an executable is first
loaded or finally unloaded, so a hit at shutdown is much rarer than these rates.

### Who calls EnqueueUpdate, and under which lock

Verified by reading the code:

- `UpdateExeIDToStackDeltas` (ebpf.go:499, plus the error-path delete at :504)
  is called only from `executableInfoManagerState.loadDeltas`, and that only
  from `ExecutableInfoManager.AddOrIncRef` (execinfomanager/manager.go:174),
  under `mgr.state.WLock()` (:163).
  `AddOrIncRef` is called from `ProcessManager.newFrameMapping`
  (processinfo.go:435) on the PID goroutine
  (`tracer.processPIDEvents` -> `SynchronizeProcess` -> `IterateMappings` callback).
  `pm.mu` is not held there: it is taken only afterwards (processinfo.go:447).
- `DeleteExeIDToStackDeltas` (ebpf.go:586) is called only from `unloadDeltas`,
  which only `ExecutableInfoManager.CleanupUnused` calls (manager.go:247), under
  `mgr.state.WLock()` (:228). That runs on the periodiccaller goroutine
  started in `processmanager.New` (manager.go:105) with the tracer's lifecycle
  context. `pm.mu` is not involved.
- `tools/coredump` has its own `EbpfHandler` without a pool.

So production has two calling goroutines, and the eim state write lock
serializes them. Neither holds `pm.mu`. With at most one sender in the window,
the 8-slot queue can never be full when it arrives, so nobody blocks.
`TestIssue121SerializedSenderStrandsRequest` shows exactly this outcome:
nothing blocks, one request is stranded, and the next serialized call is
rejected.

A sender that is blocked in the send because the queue is full when the cancel
comes does not hang either. The worker's exit drain receives from the full
buffer, and the runtime moves the blocked sender's value into it. The drain
closes that value as well.

The blocking case needs 9 or more concurrent senders on one worker. That would
take new callers outside the eim lock, which is what the old comment ("a
pool of goroutines for doing non-blocking updates") invites.

### Does shutdown wait for these goroutines?

No (verified by reading; the goroutine dumps from the profiler race hunt agree):

- `profilesReceiver.Shutdown` (collector/receiver_linux.go:123-135) unloads the
  probes and then calls `stopProfiler` (:228-241). That calls `cancelFunc()`,
  `reporter.Stop()` and then `tracer.Close()`.
- The pool gets the receiver's context, the `ctx` passed to `NewTracer`
  (tracer.go:359). It does not get the tracer's `lifecycleCtx`, which is
  derived later (:365). `cancelFunc()` is what stops the workers.
- `Tracer.Close` (tracer.go:418-449) cancels `lifecycleCtx` and closes the mmap
  reader, the perf events and the hooks. It then calls `processManager.Close()`,
  which is empty (manager.go:225), and `kernelSymbolizer.Close()`. It waits
  for none of: the PID goroutine, the CleanupUnused periodiccaller and the pool
  workers.
- `evidence/hunt-shutdown-dump-excerpt.txt` comes from dumps taken 30 s after
  SIGINT in the race hunt. Goroutine 1 is inside `Shutdown` -> uprobe `Unload`.
  The PID goroutine is still in `SynchronizeProcess` -> `newFrameMapping`. All
  16 pool workers sit in their select. So the PID goroutine keeps loading
  executables right up to the cancel, and the window in section 2 is reachable
  during a normal collector shutdown. The one dump whose receiver had already
  shut itself down (hang-12, issue A0 in the hunt FINDINGS) has no pool workers
  left, which shows the workers do exit after the cancel.

Inferred, not tested: an embedder that calls `Tracer.Close()` without
cancelling the context it passed to `NewTracer` leaves the 16 workers running
forever. The collector always cancels first.

## 3. Do production shutdown paths close the maps or the pool while workers run?

No (verified by reading):

- `ebpfMapsImpl` has no `Close`, and `processManager.Close()` is empty.
- `Tracer.Close` does not close `t.ebpfMaps` or the stack-delta outer maps. The
  maps live until the process exits (or the tracer is garbage collected).
- `closeEBPFResources` runs only on `NewTracer` error paths:
  - tracer.go:361, when `LoadMaps` failed. The pool is the last thing
    `LoadMaps` creates (ebpf.go:126), so it does not exist yet.
  - tracer.go:382, when `pm.New` failed. Here the maps are closed while the 16
    workers are alive. Nothing can have been enqueued yet: the only callers are
    `AddOrIncRef` and `CleanupUnused`, and neither has run before
    `NewTracer` returns. The workers stay idle in their select and never touch
    the closed maps. They do stay alive until the receiver context is
    cancelled, which the collector does when it calls Shutdown after a failed
    Start (inferred from the collector contract quoted in receiver_linux.go:97-108).
  - tracer.go:496 and systemconfig.go, which run before `LoadMaps`.

The race in section 1 is therefore test-only today. It becomes a production
race as soon as shutdown starts closing maps without joining the pool first.

## 4. Fix

Commit "Join asyncMapUpdaterPool workers on Close and never block or strand
EnqueueUpdate requests after cancel" (processmanager/ebpf only):

- `newAsyncMapUpdaterPool` derives `ctx, cancel := context.WithCancel(ctx)` and
  starts the workers with `wg.Go(worker.serve)`.
- `Close()` calls `cancel()`, waits with `wg.Wait()` and drains every queue,
  closing the inner maps of dropped requests. After `Close` returns, no worker
  touches an outer map. It is idempotent.
- `EnqueueUpdate` checks `ctx.Err()`, then sends in a `select` with
  `ctx.Done()`, so a sender never blocks on a stopped pool. If the context is
  cancelled after a successful send, the sender drains that worker's queue
  itself, because the worker may already have done its final drain. This closes
  the stranding window without any lock and without `Close`, so the production
  cancel-only path is fixed too. The argument: if the post-send check sees the
  context still live, the cancel comes after the send, so the worker's exit
  drain, which runs after the cancel, finds the request. Otherwise the sender
  drains it.
- `TestUpdateExeIDToStackDeltas` and `TestAsyncMapUpdaterPool` call `Close()`
  before the deferred map closes run.
- New `TestAsyncMapUpdaterPoolClose/{Close,Cancel}` (integration, root) uses 8
  senders on one worker with a one-slot queue and real inner maps, then stops
  the pool mid-stream. It asserts that no sender blocks, that every inner map
  handed to the pool ends up closed (`FD() == -1`), and that later requests
  are rejected and closed.

Production callers do not call `Close` yet. Nothing in production closes these
maps, and with the post-send drain the cancel path no longer leaks. If shutdown
ever closes the maps, it must join the pool first, for example with an
`ebpfMapsImpl.Close()` called from `Tracer.Close`. Passing the tracer's
`lifecycleCtx` to `LoadMaps` would also make `Tracer.Close` alone stop the
workers. Both are suggestions and not part of this change.

### Before and after

All runs are on the same tree: `UNFIXED=1` overlays the 36fadc88 pool and tests.

| | unfixed | fixed |
|---|---|---|
| `-count=50`, cpu 1/2/4/16 | race in 4/4 processes | 0/4 (`fixed/count50.txt`) |
| one run per process | 26+22+19+19 of 120 | 0 of 200 (50 per cpu value, `fixed/perproc.txt`) |
| package, `-count=10 -cpu=1,2,4,16` | 1 race, 1 FAIL | 0 races, 520 PASS |
| soak, `-count=500 -cpu=1,2,4,16` (TestUpdateExeIDToStackDeltas, TestAsyncMapUpdaterPool, TestAsyncMapUpdaterPoolClose) | - | 6000 PASS, 0 races (`fixed/soak.txt`) |
| gated window, 9 concurrent senders | 1 blocked, 8 stranded | 0 blocked, 0 stranded in 200 rounds each, cancel and Close |
| gated window, serialized sender | 1 stranded (nil error) | 0 stranded in 200 rounds each, cancel and Close |
| ungated window | 13/10000 trials stranded | 0/10000 |

The fixed gated runs come from `testdata/overlay-fixed`, which puts the gate on
the pool's own context. Across the four modes, 97-925 sends per mode took the
queue branch of the `select` after the worker had exited, which exercises the
post-send drain (`evidence/fixed/window.txt`).
`go test ./processmanager/... ./tracer/` and `go vet` (with and without the
integration tag) on processmanager/ebpf pass.

## Verified vs inferred

Verified by running:
- the race, with the exact command, at four `-cpu` values, with the full stacks;
- the blocked sender and the stranded requests on the unfixed pool
  (deterministic, gated);
- the ungated stranding rate;
- all after-fix results above.

Verified by reading the code:
- the call graph and locks of `EnqueueUpdate` callers (eim state write lock,
  no `pm.mu`);
- the shutdown order and that nothing waits on the PID goroutine,
  periodiccaller or pool workers;
- that no production path closes the stack-delta maps while workers run;
- that the pool context is the receiver context and not `lifecycleCtx`.

The race-hunt goroutine dumps agree with the shutdown order.

Inferred:
- the production stranding rate at shutdown, which is far below the ungated
  test rate (one enqueue per new executable versus a tight loop);
- the leak's lifetime (cilium `runtime.Cleanup` on garbage collection, or
  process exit);
- that the `pm.New` failure path is harmless;
- that `Tracer.Close` without a parent cancel leaves workers running.

Confidence: high for the root cause of the race and for the fix. High that the
permanent block cannot happen with today's callers: the call graph is small and
the serialized test shows the outcome. Medium for how often a request is
stranded in real shutdowns.
