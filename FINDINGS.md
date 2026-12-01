# kallsyms "read /proc/kallsyms: bad file descriptor": root cause

Verdict: a real bug, in a dependency. It is not a test artefact and not a
profiler bug.

cilium/ebpf `internal/sys.(*FD).Disown` (v0.20.0 through v0.22.0, and main as
of 2026-12-01) calls `fd.cleanup.Stop()` after its last use of `fd`. The Go
runtime documents that `Stop` "will have no effect if the cleanup call has
already been queued for execution (because ptr became unreachable)", and that
the caller must keep the pointer reachable across the call. Nothing in
`Disown`, `FD.Close` or the usual callers (`Program.Close`, `Map.Close`,
`Link.Close` on an object nobody else references) keeps the FD alive. So a GC
cycle that completes inside that window can still queue the cleanup with the
old raw number. `Close` then closes the number, and later the queued cleanup
runs `unix.Close(raw)` on the same number again. If the number has been
reused by then, the cleanup closes someone else's file. In the stress test
that file was the `/proc/kallsyms` fd the writer goroutine had just opened.

The fix (prototype in `repro/kallsyms-ebadf/cilium-ebpf-fd-disown-keepalive.patch`)
is a single `runtime.KeepAlive(fd)` after `fd.cleanup.Stop()` in `Disown`.

The bug arrived with cilium/ebpf "all: use runtime.AddCleanup" (dad18d70,
v0.20.0). The older code called `runtime.SetFinalizer(fd, nil)`, which takes
`fd` as an argument and so kept it reachable. The profiler has depended on
v0.20.0 or later since 0c768e81 (2025-11-03). No upstream issue or PR mentions
it (searched cilium/ebpf for AddCleanup, Disown, KeepAlive and bad file
descriptor).

## Evidence

All runs: kernel 7.0.0-42, Go 1.27.4, cilium/ebpf v0.22.0, GOGC=20,
GOMAXPROCS=4, CPUQuota=300%, on the shared box while the 24 h race hunt was
running. Logs are in `repro/kallsyms-ebadf/evidence/`.

1. Focused test, instrumented cilium (`TestRHDisownCleanupRace`, `trace`
   variant). The cleanup prints `RH_STALE_CLEANUP` when it runs for an FD whose
   `Disown` already ran. The race window is unchanged. Results: 10 runs of
   30 s, 9 stale cleanups, 4 runs failed. Two of those runs failed with the
   exact production symptom:

       RH_STALE_CLEANUP n=1 raw=207: FD cleanup ran after Disown
       victim: read /proc/kallsyms: bad file descriptor
       victim: close /proc/kallsyms: bad file descriptor

   In the other two failing runs the stale close hit a freshly created map, and
   that map's own `Close` returned EBADF (`closerEBADF=1`).
   (evidence/trace-a.index, evidence/trace-a.run.{0,1,5,8}.log)

2. Same test, instrumented cilium plus the fix (`tracefix`): 10 runs of 30 s,
   0 stale cleanups, 0 failures, with the same amount of work (about 3.6M map
   closes, 800 `loadBPFPrograms` scans, 7000 GC cycles and 930k
   `/proc/kallsyms` opens per run). (evidence/tracefix-a.index)

3. Same test, no instrumentation. Unpatched cilium (`orig`): 2 failures in 20
   runs of 30 s (orig-a with the fdtrace.bt tracer attached, which slowed it
   to about 2.4M map closes per run; orig-b with the uprobe tracer from item 4).
   Both failures were `victim: close /proc/kallsyms: bad file descriptor`.
   cilium with only the fix (`fix`): 0 failures in 10 runs.
   (evidence/orig-a.*, evidence/orig-b.*, evidence/fix-a.index)

4. Unpatched binary, no instrumentation, traced with an entry uprobe on the
   cleanup closure `github.com/cilium/ebpf/internal/sys.newFD.func1`
   (`cleanuptrace.bt`). The test never leaks an FD explicitly, so every call is
   a stale cleanup. In the 10 orig-b runs it fired 4 times, always from
   `runtime.runCleanups`. Three of those closes hit a live file someone else
   owned at that moment: a `bpf-prog` fd, a `bpf-map` fd, and `206`, which is
   cilium's own `/proc/self/fdinfo/206` reader. The fourth found the number
   free and got EBADF:

       FD_CLEANUP 15:47:57.487191 pid=3717249 tid=3717273 raw=207
         github.com/cilium/ebpf/internal/sys.newFD.func1+0
         runtime.AddCleanup[...].func1+37
         runtime.runCleanups+212
         close(207) from the cleanup hits a live file: name=bpf-prog

   That run (orig-b run 2) then failed with
   `victim: close /proc/kallsyms: bad file descriptor` (the log does not
   timestamp the victim error; the run ended 3 s after the cleanup). My reading
   of the sequence, which I did not trace: the program's owner kept using
   number 207 after it had been taken from it, and its own later close freed
   whatever held 207 next. That is the cascade described under Production
   impact. (evidence/orig-b.cleanuptrace.log, evidence/orig-b.run.2.log)

5. The original race-hunt test `TestRHStressKallsyms` (unchanged test code,
   -race, GOGC=20, 200 programs, 2 readers). With the instrumented cilium
   (`race.trace`), 20 runs showed 6 stale cleanups (raw fds 27, 38, 45, 111,
   216 and 222) but no EBADF: none of them landed on a live kallsyms fd in those
   runs. Unpatched binary (no instrumentation at all) under the uprobe
   tracer: 0 cleanups in a first batch of 20 runs, then 6 in the next 60. Five
   of those closed a live `bpf-prog` fd that some other part of the test still
   owned (raw 8, 9, 201, 210, 234), and one found the number free. None of the
   80 runs failed. That fits the 1 in 89 of the original hunt: a stale close
   only turns into the kallsyms symptom when the number, or a number freed
   later in the cascade, belongs to the writer's freshly opened
   `/proc/kallsyms` fd at that moment.
   (evidence/stress-trace.*, evidence/stress-orig*.index,
   evidence/stress-orig2.cleanuptrace.log)

6. A minimal program with no BPF and no root (`addcleanup-minimal`). It has the
   same `newFD`/`Disown` shape with fake fds, closer goroutines, and one
   goroutine looping on `runtime.GC()`. It counts cleanups that run after
   `Disown`. Nothing in it leaks, so every cleanup that runs is stale:

       fix=false closes=61694388  stale_cleanups_after_disown=3   (20 s, 2 closers)
       fix=false closes=144288268 stale_cleanups_after_disown=1   (90 s, 1 closer)
       fix=true  closes=61490047  stale_cleanups_after_disown=0   (20 s, 2 closers)
       fix=true  closes=139655014 stale_cleanups_after_disown=0   (90 s, 1 closer)

   The per-close rate is very low (4 in about 206M closes), but the program
   shows that the Go lifetime pattern alone is enough, with no kernel
   involvement. It is the repro to hand to cilium/ebpf.
   (evidence/addcleanup-minimal.txt)

## What was ruled out

- go-perf (`elastic/go-perf`): `Event.Close` closes `perffd` and `wakeupfd`
  once. It would panic on a second call (`close(ev.pollreq)` twice) rather
  than close silently. perfutil only calls it after the reader goroutines have
  exited (`cancel`, `wg.Wait`, then `closeEvents`, which sets `r.events = nil`),
  so repeated `PerfSidebandReader.Close` calls are no-ops. go-perf does not use
  finalizers or cleanups. `bpfSymbolizer.close` does not clear
  `s.platform.reader`, but a repeat close of the same reader is a no-op, so
  that is not a double close either.
- The test's own program closes: `progs[k].Close()` runs while the slice still
  references the program, so that FD stays reachable across `Stop` and is safe.
  The FDs that are exposed are the ones closed with no other reference: in the
  test, `loadBPFPrograms` (`NewProgramFromID` + `Info` + `Close`), the final
  `for _, p := range progs { p.Close() }`, and cilium-internal temporaries.
- Kernel: `vfs_read` returns EBADF only for an fd that is not open or not
  opened for reading, and the kallsyms seq_file never returns EBADF. The Go
  side would report `use of closed file`, not EBADF, if the `os.File` itself
  had been closed. So the number was closed underneath the `os.File`.
- Other `runtime.AddCleanup` + `Stop` users in cilium v0.22.0 (perf ring,
  ringbuf ring, epoll poller, `Memory`, tracefs `Event`) all touch the object
  after `Stop`, which keeps it reachable. `sys.FD.Disown` is the only one that
  does not.
- `fdtrace.bt`, the first kernel-side tracer (kallsyms fd ownership and close
  EBADF), drops millions of events at the close rate of the focused test and
  produced false positives from stale ownership entries. It was not used for
  any conclusion.

## Verified versus inferred

Verified:
- FD cleanups do run after `Disown` in unpatched cilium v0.22.0, and every such
  run closes a number the FD no longer owns (items 1, 4, 5, 6).
- When that number has been reused, the new owner gets EBADF. This reproduced
  the exact error string of the anomaly on `/proc/kallsyms`, and also hit a
  freshly created BPF map (item 1).
- Adding `runtime.KeepAlive(fd)` after `Stop` removes both the stale cleanups
  and the EBADF failures under the same load (items 2, 3, 6): 0 stale and
  0 failures in 20 fixed runs, against 9 stale (instrumented) and 6 failures
  in 30 unfixed runs of the focused test.

Inferred, not directly observed:
- That run 52 of the original hunt was this bug. Stale cleanups do occur in the
  unmodified `TestRHStressKallsyms` (item 5: 6 in 60 runs, five of them closing
  another owner's live fd). The symptom string, the conditions (GOGC=20, heavy
  FD churn through `loadBPFPrograms`) and the missing race report all fit. But
  the original process is gone and had no tracer attached, and none of my 80
  runs of that test hit the kallsyms fd itself. I got that exact hit only in
  the focused test. Confidence that this is the cause of run 52: high, not
  certain.
- The cascade step: a stale close hits fd N of owner A, and A's own later
  close of N frees a number that now belongs to B. That is the simplest
  reading of orig-b run 2, but I did not trace it close by close.
- The production frequency. It needs a GC cycle to finish inside a window of a
  few instructions in `Disown`, so it is rare per close. The focused test with
  a GC loop sees about one per 30 s with roughly 4M closes, and a normal
  profiler GCs and closes FDs far less often. Expect it to be rare per host
  but non-zero across a fleet of long-running agents.

## Production impact

This is not limited to shutdown or monitor restarts. Every cilium FD close in
the profiler goes through `Disown`, and many happen during steady state:

- `kallsyms.loadBPFPrograms`: `NewProgramFromID` + `Info` + `Close` for every
  loaded BPF program. It runs when the monitor starts and again after every
  lost ksymbol record (reloadWorker), so the work grows with the number of BPF
  programs on the host.
- `processmanager/ebpf.UpdateExeIDToStackDeltas`: per new executable it creates
  an inner map, `Clone`s it, closes the original (deferred), and the async
  worker closes the clone after the outer-map update.
- uprobe/kprobe link closes, offcpu, tracer program and map closes, and
  `defer m.Close()` probe paths.

A stale cleanup closes whatever then holds the number, and it is the live owner
that breaks:
- an `os.File` being read (`/proc/kallsyms`, `/proc/PID/maps`, an ELF file, a
  `/proc/PID/mem` handle) gets EBADF or truncated data;
- a BPF map or program FD held by cilium: operations fail with EBADF, or, if
  the number is reused again before they run, silently act on a different
  object. For example, the async worker inserts fd N into the stack-delta
  outer map after N has been closed and reused, so another inner map gets
  attached to that executable's file ID. The owner's own `Close` then closes
  the new holder's fd, and the damage can cascade;
- go-perf perf event fds and eventfds (raw ints, no cleanup) used by the
  ksymbol monitor and the trace/mmap readers: ppoll gets POLLNVAL or works on
  the wrong file, and records are lost;
- the kobject netlink socket, and the cilium perf reader's epoll fd.

## Recommended fix

Upstream in cilium/ebpf, `internal/sys/fd.go`:

```go
func (fd *FD) Disown() int {
	value := fd.raw
	testmain.ForgetFD(value)
	fd.raw = invalidFd

	fd.cleanup.Stop()
	runtime.KeepAlive(fd)
	return value
}
```

Then bump cilium/ebpf in the profiler. Until a release has the fix, there is
no clean profiler-side workaround: a `runtime.KeepAlive(obj)` after each
`obj.Close()` would cover only the call sites we own. If an interim
mitigation is wanted, the highest-volume sites are `loadBPFPrograms` and
`UpdateExeIDToStackDeltas`, so start there. Upstream also has
`internal/testutils/fdtrace` hooks that a regression test could use: close an
FD while a GC loop runs, then assert that no cleanup ever fires for a disowned
FD.
