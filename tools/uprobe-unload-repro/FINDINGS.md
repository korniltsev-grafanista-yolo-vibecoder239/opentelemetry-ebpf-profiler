# Issue 114: slow collector shutdown with the uprobe probe

Branch kk/issue-114-uprobe-unload-repro, based on open-telemetry main 36fadc88.
Measured on 7.0.0-42-generic x86_64 (PREEMPT_DYNAMIC, full/lazy) on a shared 16-core box
with background load 6 to 17 from other agents. Numbers vary with that load by about 2x;
the trends do not.

## Root cause

The issue's reading is right about the symptom and wrong about the cost model. The
mutex is a secondary problem; the primary one is the kernel cost of PID-filtered perf
uprobe links, which probes/uprobe creates once per process.

1. Closing one PID-filtered perf uprobe link costs 50 to 230 ms of kernel time, and the
   cost grows with the number of such links. One `Close` of a cilium/ebpf perfEventLink is
   two fd closes:
   - The bpf_link fd: `bpf_perf_link_release` → `perf_event_free_bpf_prog` →
     `perf_event_detach_bpf_prog` → `synchronize_rcu_tasks_trace()`, which on 7.0 is
     `synchronize_srcu(&rcu_tasks_trace_srcu_struct)`. That is a normal (non-expedited)
     SRCU grace period of about 40 ms on every close. It runs after `bpf_event_mutex` is
     dropped (kernel/trace/bpf_trace.c:1995-2003).
   - The perf event fd: `perf_release` → `perf_uprobe_destroy`, which holds the global
     `event_mutex` (kernel/trace/trace_event_perf.c:341-349) while it runs:
     `uprobe_perf_close` → `uprobe_apply` → `register_for_each_vma`; then
     `__probe_event_disable` → `uprobe_unregister_nosync` (another `register_for_each_vma`)
     plus `uprobe_unregister_sync` (tasks-trace SRCU + uretprobes SRCU); then
     `tracepoint_synchronize_unregister` (tasks-trace SRCU + tracepoint SRCU).
     `register_for_each_vma` takes `dup_mmap_sem` for writing (an RCU grace period of
     8 to 11 ms via rcu_sync, and it blocks fork() on the whole host while held). It also
     takes `mmap_write_lock` on every mm that maps the target (libc: every process) and,
     on unregister, runs `filter_chain` over every consumer of the uprobe for each mm.
     probes/uprobe creates one consumer per PID, so this walk is O(mms × consumers) per
     close and the whole Unload is superlinear.
   Measured (bench, serial close of N links on libc _Fork): N=100 5.3 s (p50 51 ms),
   N=1000 130.5 s (p50 140 ms), N=2000 460.2 s (p50 227 ms). Attach is cheap
   (0.1 to 1.4 ms).

2. Parallel closing does not help much, because the perf half of every close is
   serialised on `event_mutex` across several grace periods. 64 goroutines: 100 links in
   2.9 to 6.4 s against 5.3 to 10.6 s serial, with 314 s of summed mutex wait in
   `perf_uprobe_destroy`. 8 goroutines at N=1000: 101 s against 130 s.

3. The profiler does these closes while holding locks, so the cost becomes a pipeline
   stall during normal operation, not only at shutdown.
   `ProcessManager.processPIDExit` calls `Detach` with `pm.mu` held
   (processmanager/processinfo.go:504-538), so every process exit holds the process
   manager write lock for one or two slow closes. `HandleTrace`/`metaForPID` block on it,
   and so do the trace event monitor (channel send) and the mmap event readers, which is
   where the flood of "Lost N perf mmap events" warnings comes from. With background
   churn on this box (about 9 exits/s), the PID event goroutine was already saturated
   before any test processes were started. The kernel side shows 41 to 46 closes per 5 s
   taking 4.4 to 4.9 s of close time per 5 s. The Go mutex profile over the first 64 s
   shows 29.9 s of `pm.mu` wait caused by `processPIDExit`, with `HandleTrace` blocked
   29.6 s and 2337 mmap-loss warnings. At SIGINT, Unload holds `p.mu` across all closes.
   `processPIDEvents` then blocks in `Detach`/`Attach` on `p.mu` while holding `pm.mu`, and
   `HandleTrace` blocks behind it (goroutine dump, evidence/e2e/base-n1000). No traces are
   processed for the whole shutdown.

4. Exec makes it worse: a perf event opened for a PID survives `execve`, and its uprobe
   keeps firing for the new image. SynchronizeProcess sees the new libc mapping (new
   address) as a new mapping and calls `Attach` again without detaching, so one PID ends
   up with two or three links. Every `_Fork` in that process is then counted two or three
   times, and every extra link costs another slow close. This is verified by execdup: after
   exec both links counted both forks (hits 2 and 2). In e2e runs, 30 to 176 duplicate
   attaches were seen per run (114 links for 71 PIDs in one N=100 run). These come from
   ordinary fork+exec, where the profiler syncs the child before it execs.

No link leak beyond that: every attached link was closed in the end (kernel attach and
close totals match in every run). Links of exited PIDs are not leaked, but they are
detached late. Under churn the backlog of exited-but-not-detached PIDs grows by as much
as the exit rate exceeds about 9/s. Links of exited PIDs cost the same to close as live ones
(bench -exited: N=100 5.7 s, N=1000 104 s).

## Is it a real failure in deployments?

Yes, and SIGKILL does not rescue it. Verified:
- The otelcol service has no shutdown timeout. `Service.Shutdown` shuts receivers down
  first, then processors, exporters and extensions (service@v0.166.0 service.go:291-310).
  A second SIGINT/SIGTERM is ignored. So the exporters only flush after the uprobe
  Unload returns.
- During Unload no traces are handled (point 3), so the data from the shutdown window is
  lost even when shutdown completes.
- SIGKILL 10 s after SIGINT, with 1032 links (evidence/e2e/base-kill10): the main thread
  became a zombie at once, but the process lingered for another 86 s. Two threads stayed in
  `do_exit` → `task_work_run` → `__fput` → `bpf_perf_link_release` →
  `perf_event_free_bpf_prog` → `synchronize_srcu` while the kernel closed the remaining
  links one by one. The PID disappeared 95.9 s after SIGINT. A supervisor kill therefore
  does not free the node sooner; it only loses the exporters' final flush. Kubernetes
  (30 s grace period), docker stop (10 s) and systemd (90 s) all hit this range at a few
  hundred to a thousand links.
- BPF state: these links are only fd-owned, so the kernel cleans them up on exit. Nothing
  is pinned under bpf_fs_root unless `obi_process_ctx` is enabled. No unclean pins were
  found.
- Not specific to this bug: `reporter.Stop` does not flush the last partial reporter
  interval (reporter/runloop.go), so up to one interval is lost on every shutdown.

Side effects on the host (inferred from kernel source, partly measured):
- Every attach and close takes `dup_mmap_sem` for writing, which blocks every fork() on
  the host for the duration.
- It also takes `mmap_write_lock` of every process that maps libc.
- The global `event_mutex` is held across several grace periods, which delays other
  tracing tools. A single unrelated uprobe attach took 67 ms during a baseline Unload,
  against about 10 ms when idle.
- When my 5000-link bench was killed (30-minute task limit), its mass exit pushed the
  host's 1-minute load to about 270 for a minute.

## pyroscope_alloy (upstream 01c49966)

Same behaviour expected, from source (not run):
- probes/uprobe/uprobe.go Unload is identical, and Attach also uses
  `link.UprobeOptions{PID}`.
- The only difference is that Attach has no fileID parameter.
- processPIDExit calls `Detach` with `pm.mu` held (processmanager/processinfo.go:528 on
  that branch).
- collector/internal/controller.go Shutdown unloads probes before `ctlr.Shutdown()`, the
  same order as receiver_linux.go here.
- The kernel cost does not depend on the branch.
The fix2 prototype keys files by device and inode from the RawMapping, so it ports
without the fileID parameter.

## Fixes prototyped and measured

All runs use the same harness: collector with only `uprobe/fork` on libc `_Fork`,
spawner starting the processes, then SIGINT; Unload time from instrumentation logs.

| build | scenario | links at Unload | Unload | SIGINT to exit | mmap-loss warnings |
|---|---|---|---|---|---|
| base | 100 live, 30 s | 60 to 114 | 6.7 to 13.1 s | 7.0 to 13.3 s | many |
| base | 1000 live, 60 s | 469 (466 PIDs) | 57.5 s | 57.6 s | 2337 |
| base | 1000 live, SIGKILL at 10 s | 1032 | n/a | 95.9 s | 0 |
| base | churn 20/s × 60 s, life 1 s | 158 (106 PIDs) | 16.9 s | 17.1 s | 2330 |
| fix1 | 1000 live, 60 s | 911 | 87.8 s | 88.1 s | 853 |
| fix2 | 1000 live, 60 s | 2 (1160 PIDs) | 0.27 s | 0.46 s | 0 |
| fix2 | churn 20/s × 60 s, life 1 s | 2 (74 PIDs) | 0.27 s | 0.45 s | 0 |

fix1 (commit "Close uprobe links outside the probe lock..."):
- Unload swaps the map out under `p.mu` and closes outside it with 8 workers.
- Detach hands links to the same background workers instead of closing under `pm.mu`.
- Attach skips a second link for the same PID and file (device, inode).

Result: the lock stall at shutdown is gone and more processes get attached, because the
PID pipeline is no longer blocked in Detach. But shutdown is not faster: 911 links took
88 s, because the workers are serialised on `event_mutex`. And the runtime stall moved:
`perf_uprobe_init` (Attach) also takes `event_mutex`, so Attach, which runs under `pm.mu`
in newFrameMapping, now waits behind the background closes. The mutex profile shows
29.5 s of `pm.mu` wait from newFrameMapping in place of processPIDExit. fix1 alone is not
sufficient.

fix2 (commit "Share one system-wide uprobe link per target file...", recommended):
- One system-wide uprobe link (no PID filter) per distinct target file, keyed by device
  and inode, because uprobes are per inode and identical libc copies in different
  container layers need their own link.
- The PIDs that map the file are refcounted; Detach only touches maps, and the link is
  closed in the background when the last PID that maps the file goes away. Unload closes
  one link per file.
- This removes the per-PID consumers, so the O(mms × consumers) walk and the per-exit
  grace periods disappear. It also fixes the exec double-count for free.

Measured: 2 links for 1160 PIDs, Unload 0.27 s, no mmap-loss warnings, `pm.mu` contention
gone (mutex profile total 147 ms against 31.7 s). A unit test covers the refcounting
(probes/uprobe/uprobe_test.go).

Semantic change to review: a system-wide uprobe fires in every process that maps the
file, including processes the profiler has not synchronised yet (for example very
short-lived ones that exit before their first sync, which today produce the
"attach to PID N: no such process" errors). For a probe whose purpose is "every process
that maps the target" that is arguably more complete. If PID scoping is required, the
eBPF program would need a PID filter map instead of the kernel's per-consumer filter.

Options evaluated and not recommended:
- Parallel close alone: bounded by `event_mutex` (about 1.3x at N=1000).
- uprobe_multi links per PID: much cheaper at small N (100 links closed in 84 ms). But
  each link is still one consumer with a PID filter, so the per-mm walk remains: N=500
  took 1.4 s and N=1000 took 42.8 s (p50 46 ms). Also, on kernel 7.0 a program that
  tail-calls a prog array must have the same expected_attach_type as the array's owner
  (kernel/bpf/core.c `__bpf_prog_map_compatible`). `kprobe__generic` tail-calls the
  shared kprobe_progs unwinders, so loading it as BPF_TRACE_UPROBE_MULTI would need a
  separate unwinder set. That is from source; I did not try it.
- Stopping PID event processing before unloading probes: removes the Attach/Detach
  contention during Unload but not the kernel cost; fix2 makes it unnecessary.
- Independently of the probe, `processPIDExit` calling attachers' `Detach` under `pm.mu`
  is a trap for any attacher with slow teardown (the heap probe's per-PID USDT links have
  the same kernel cost). Calling `Detach` after `pm.mu` is released would be a good
  hardening on its own.

## Verified vs inferred

Verified by measurement:
- per-close latency and its growth with N, and the split between the bpf_link half
  (one ~40 ms normal SRCU grace period) and the perf half (`event_mutex`, rcu_sync GP)
- the per-mm `filter_chain` growth (31k calls for 100 closes, 572k for 500)
- that parallel close is bounded
- the runtime pipeline stall (mutex/block profiles, kernel close counters, goroutine dumps)
- exec double counting
- that SIGKILL does not shorten the exit
- before/after numbers for fix1 and fix2

Verified from v7.0 source: the call chains, the locks held, that `perf_uprobe_init` takes
`event_mutex`, and the tail-call attach-type rule.

Inferred, not measured:
- the fork() stall on the host while `dup_mmap_sem` is held
- that pyroscope_alloy behaves the same (code is the same, not run)
- why some SRCU grace periods are expedited and others normal (srcu_might_be_idle
  heuristics)

## Evidence

- evidence/bench-results.txt: all bench runs.
- evidence/bpftrace/: kernel attribution. close-latency (per-function time and stacks
  into grace-period waits), close-contention (`event_mutex` waits, normal vs expedited
  SRCU, serial vs 64 parallel), vma-walk (filter_chain / register_for_each_vma cost at
  N=100 and 500).
- evidence/execdup.txt: double counting after exec.
- evidence/e2e/<run>/: summary (timeline), link-churn (kernel attach/close counts per
  5 s), collector-log-excerpt (warning counts, instrumentation lines, shutdown sequence),
  pprof mutex/block top before SIGINT and 5 s into shutdown, the relevant goroutines from
  the 5 s dump, and the kernel stacks after SIGKILL for base-kill10.
- evidence/e2e/results.txt: one line per run.
