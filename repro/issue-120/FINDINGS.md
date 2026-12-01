Issue 120: per-PID uprobe probes and processes whose main thread has exited

Base: open-telemetry/opentelemetry-ebpf-profiler main 36fadc88. Machine: kernel
7.0.0-42-generic x86_64 (preempt=full), cilium/ebpf v0.22.0. How to run
everything: README.md. Raw outputs: evidence/.

Summary

probes/uprobe and probes/heap open one perf uprobe event per process with
link.UprobeOptions{PID: tgid}. cilium/ebpf passes that value unchanged as the
pid argument of perf_event_open(2), which binds the event to a single task:
the thread-group leader. Two things follow.

1. Attach fails (the issue as filed). If the leader has already exited while
   other threads run (a zombie leader, e.g. after pthread_exit in main),
   perf_event_open returns ESRCH. The failure is logged and never retried,
   because ProcessManager only calls Attach for mappings it has not seen
   before and caches the mapping even when Attach failed
   (processmanager/processinfo.go, newFrameMapping and attachProbesForMapping).
   The process is never instrumented.

2. Attached events die with their task (not in the issue, and silent). The
   kernel fires a task-bound uprobe event only for threads whose mm equals the
   mm of the task the event was opened for (__uprobe_perf_filter in
   kernel/trace/trace_uprobe.c compares event->hw.target->mm with current->mm).
   An exited task has no mm, so as soon as the leader exits the filter fails
   for every remaining thread, uprobe_perf_func returns UPROBE_HANDLER_REMOVE,
   the breakpoint is removed from the process and a USDT semaphore is
   decremented. No error is reported anywhere. Every process whose main
   thread exits after the profiler attached loses its uprobe and heap events
   for the rest of its life. Passing a TID instead of the TGID (the fix the
   issue suggests) works, but moves the same problem to that thread.

Confidence: high. Both effects are reproduced deterministically with a
standalone kernel test (same cilium/ebpf calls as the probes) and end to end
with the real profiler; the kernel source matches the observations.

Fix (prototyped on this branch, two commits):
- eb26dc0d "Open per-PID uprobe events for a live thread when the
  thread-group leader has exited": new package probes/internal/threadgroup.
  Open() tries the TGID first and, only on ESRCH, the live threads of the
  group from /proc/<pid>/task (zombie and dead threads skipped, lowest TID
  first). Both probes use it; the heap probe reuses the chosen TID for the
  remaining USDT sites of the same Attach call.
- 9310686f "Reopen per-PID uprobe events for a live thread when the traced
  thread exits": threadgroup.Link wraps the event, keeps the mapping file
  open (the uprobe probe keeps the mapping file it already had, the heap probe
  a dup of it per site) and remembers the process start time. A goroutine per
  probe (threadgroup.Refresher, every 5 s) calls Link.Refresh, which reopens
  the event for another live thread when the traced task has exited and the
  process (same start time) is still running. The new event is opened before
  the old one is closed, so the breakpoint and the semaphore stay in place.

Evidence: kernel behaviour (kerneltest, evidence/kerneltest.txt)

zl workers call zl_tick and the otel_memory:alloc USDT site every 20 ms; the
test counts BPF hits per thread. Each scenario attaches at t=1 s.

Each window is about 100 hits per worker per 2 s; "-" means no hits at all.

  scenario                           event opened for     attach   before exit    after exit
  S1  leader alive (control)          TGID                ok       w0+w1          (no exit) w0+w1
  S2  zombie leader                   TGID                ESRCH    -              -
  S3  zombie leader                   TID of w1           ok       w0+w1          (no exit) w0+w1
  S4  zombie, w0 exits at t=4         TID of w0           ok       w0+w1          -  (w1 still runs)
  S5  zombie, w0 exits at t=4         TID of w1           ok       w0+w1          w1
  S6  leader exits at t=4             TGID                ok       w0+w1          -
  S7  USDT+ref_ctr, zombie leader     TGID                ESRCH    -              -
  S8  USDT+ref_ctr, zombie leader     TID of w1           ok       w0+w1, sem=1   (no exit)
  S9  USDT+ref_ctr, leader exits t=4  TGID                ok       w0+w1, sem=1   -, sem=0
  S10 uprobe_multi, zombie leader     TGID                ok       -              -
  S11 uprobe_multi, zombie leader     TID of w1           ENOENT   -              -
  S12 uprobe_multi, leader exits t=4  TGID                ok       w0+w1          w0+w1
  S13 as S9, reopen for w1 at t=5.8   TGID, then w1       ok       w0+w1, sem=1   - until t=5.8, then w0+w1, sem=1
  S14 as S4, reopen for w1 at t=5.8   w0, then w1         ok       w0+w1          - until t=5.8, then w1

In S4 and S6 the zl_tick byte goes from cc back to 48 at t=4-5 (the
breakpoint is gone, see the "| T" lines in evidence/kerneltest.txt).

Verified:
- perf_event_open(uprobe, pid = TGID of a zombie leader) fails with ESRCH on
  this kernel, for plain uprobes (S2) and for USDT uprobes with a ref_ctr
  offset (S7). This is exactly the error in the race-hunt logs.
- cilium/ebpf UprobeOptions.PID is passed unchanged to perf_event_open
  (link/uprobe.go and link/kprobe.go in v0.22.0: pid = opts.PID, then
  unix.PerfEventOpen(&attr, args.Pid, cpu=-1, ...)), so a TID is accepted.
- An event opened for any live thread counts the hits of every thread of the
  process, not only of that thread (S3, S8: w0 and w1 both counted with the
  event bound to w1). The filter is per mm.
- When the task the event is bound to exits, the event stops for all
  remaining threads: the TID case (S4) and the leader-exits-after-attach case
  (S6, S9). The workload's own canaries show the kernel removes the int3
  (zl_tick byte back from cc to 48) and decrements the USDT semaphore (1 to 0)
  right at the exit. The exit of a thread the event is not bound to does not
  matter (S5).
- Opening a new event for a live thread and then closing the old one brings
  the events and the semaphore back, with no double decrement (S13, S14).
- poll(2) on the perf event fd is not a usable exit notification: it reports
  POLLHUP all the time (no ring buffer is mmap'ed), also while the target is
  alive.
- uprobe_multi (kernel 6.6+) behaves differently: with PID = TGID it keeps
  firing after the leader exits (S12; presumably the uprobe_multi run-time
  check compares thread groups rather than mm, kernel/trace/bpf_trace.c not
  read), but attaching it with PID = TGID of an already-zombie leader is
  accepted and never fires (S10), and PID = a non-leader TID is rejected
  (S11, ENOENT "specified pid not found"). So uprobe_multi alone does not fix
  case 1.

Kernel source (v7.0, kernel/trace/trace_uprobe.c, read): __uprobe_perf_filter
returns true only if event->hw.target->mm == mm for some event on the
filter; uprobe_perf_func returns UPROBE_HANDLER_REMOVE when the filter fails,
before the BPF program runs. Inferred, not read: that an exited task has
hw.target->mm == NULL (exit_mm), that UPROBE_HANDLER_REMOVE makes
kernel/events/uprobes.c remove the breakpoint from that mm and decrement the
ref_ctr, and where exactly kernel/events/core.c returns ESRCH for the zombie
leader (core.c and uprobes.c could not be fetched, HTTP 429). The canary
bytes and semaphore values above are consistent with all three.

Evidence: end to end (real profiler, evidence/e2e-*.txt)

e2e/run.sh runs the collector with probes [heap, uprobe/tick] (uprobe/tick =
zl_tick in the zl binary), sampling only CPU 15, and six zl processes with
2 workers at 10 iterations/s each, so a fully instrumented process produces
20 uprobe events and 20 heap events per second. "pre-*" processes start before
the profiler and are kept off CPU 15; the profiler does not scan /proc at
startup, so it first synchronizes them at t=30 s when their reporter thread
dlopen()s libz (an mmap event with that thread's TID). "live-*" start 5 s
after the profiler is ready.

uprobe/tick events per process (heap alloc events are identical in every
row), from evidence/e2e-base.txt, e2e-fix1.txt and e2e-fix2.txt:

  process     zl args                      leader      expected   base  fix1  fix1+2
  pre-keep    -m keep -D 30                alive         ~2800    2780  2785    2783
  pre-exit    -m exit -D 30                zombie        ~2800       0  2778    2778
  pre-exitx   -m exit -D 30 -x 70          zombie        ~1800       0   793    1750
  live-keep   -m keep                      alive         ~1200    1192  1194    1192
  live-late   -m late -L 20                exits t=20    ~1200     396   398    1096
  live-exit   -m exit -D 5                 exits ~t=0    ~1100       2  1092    1088

"expected" is 20 events/s from the first synchronization (t=30 for pre-*,
t=0 or t=5 for live-*) to the end, 10 events/s after worker 0 exits in
pre-exitx. The per-10-s buckets in the evidence files show where events stop:
pre-exitx on fix1 stops at t=70 (worker 0, the thread its events were opened
for, exits), live-late on base and fix1 stops at t=20, and on fix1+2 both
continue after a gap of up to one refresh interval (5 s). The zl canaries in
the same rows show the kernel side: semaphore 1 to 0 and zl_tick byte cc to
48 at the moment events stop, and back to 1 and cc after the refresh.

A second base run (evidence/e2e-base2.txt, same binary, 10 minutes later)
gave the same picture: 2785, 0, 0, 1183, 397 and 0 events.

All runs logged many "Lost N perf mmap events" warnings (race-hunt finding
A1) once the machine load rose above about 15: 1023 lines for fix1 and 2018
for fix1+2, but also 1779 for the second base run under the same load, so
they come from load on the shared machine, not from the fix. The zl
processes were not affected (their counts match the expected values).

live-exit is timing dependent: on base its first synchronization happened
while the leader was still alive (attach succeeded, 2 events, then nothing
and no error: case 2), on fix1 and fix1+2 it happened at the dlopen at t=5
with the leader already a zombie (case 1, fixed by part 1).

Base (36fadc88): ESRCH at attach for every zombie-at-sync process (log lines
in evidence/e2e-base.txt), and live-late reports events only until its leader
exits at t=20. Fix part 1 only (eb26dc0d): zombie-at-sync processes are
instrumented, but pre-exitx loses its events when worker 0 (the thread the
events were opened for) exits at t=70, and live-late still stops at t=20.
Fix parts 1 and 2 (9310686f): every process reports events for its whole
life after its first synchronization; the refresh moves the events within
5 s of the traced thread's exit.

What the race hunt saw (from .racehunt/h24/rounds/r04/w2-pidreuse-threads/
REPORT.md anomaly B, not re-run here): 13 of 16 "zlong" processes (leader
exits within 20 ms, process lives 8-40 s) were in the _Fork attach-failure
list. Those match case 1. The remaining 3 either were never synchronized
(that round had a minutes-long PID-event backlog) or were synchronized before
their leader exited, which by case 2 means they lost their probe silently a
few milliseconds later, as live-exit did in the base run here. The race hunt
could not tell these apart because nothing is logged in case 2.

Other observations

- A process whose first synchronization runs after its leader has exited,
  with the leader's TID in the triggering event (for example the startup
  mmap events of a process whose main thread exits right away), is not
  synchronized at all: /proc/<pid>/maps is empty, process.IterateMappings
  sets mainThreadExit and returns ErrNoMappings because pid == tid, and
  SynchronizeProcess waits for a later event from another thread
  (process/process.go IterateMappings and processmanager/processinfo.go, the
  ErrNoMappings case; read in the source, and consistent with live-exit in
  the second base run: 0 events and no log line, but not confirmed with debug
  logging). In normal operation a CPU sample of a worker thread provides that
  event; in this harness only CPU 15 is sampled, which is why live-exit uses
  a dlopen at t=5. Not a probe problem and not changed here; picking a live
  TID from /proc/<pid>/task in IterateMappings would remove the wait.
- The refresh costs one read of /proc/<pid>/task/<tid>/stat per link every
  5 s, and one extra open file per link (the kept mapping file). With
  uprobe/fork on libc that is one per process that maps libc.
- Attach failures for processes that have really exited are still logged at
  error level (A3 in the race-hunt FINDINGS); after the fix an ESRCH from
  threadgroup.Open means that no thread of the process is alive, so it could
  be logged at debug level.
- The pyroscope_alloy branch has the same probes/uprobe Attach according to
  the issue (not checked here) and would need part 1 and part 2 for
  probes/uprobe.

Recommendation

Take both commits (or equivalent). Part 1 alone fixes the reported ESRCH but
leaves the larger silent loss (case 2) in place, and part 1 even creates a
new instance of it when the chosen thread exits. Alternatives considered:
- uprobe_multi with PID = TGID survives a later leader exit, but cannot be
  attached usefully once the leader is a zombie, needs kernel 6.6+ and a
  different program attach type, so it would still need the part 1 path.
- A system-wide uprobe (pid = -1) per target file with a PID filter in BPF
  would avoid per-PID events entirely (and the slow per-PID link close seen in
  the race hunt, issue 114), at the cost of trapping every process that maps the target.
- Watching the perf fd for POLLHUP does not work (see above).
