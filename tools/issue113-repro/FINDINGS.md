# Issue 113: malformed trace records with the off-CPU and heap probes

https://github.com/grafana/opentelemetry-ebpf-profiler/issues/113, investigated
at open-telemetry main 36fadc88 and grafana pyroscope_alloy 01c49966.

Test box: kernel 7.0.0-42-generic x86_64, `preempt=full (lazy)`,
CONFIG_PREEMPT_RCU=y, CONFIG_HZ=1000, 16 CPUs, shared with a race hunt (load
average 10 to 40 during the runs). How to run everything is in README.md. Raw
counters and logs are in evidence/.

## Root cause

All probe programs share one per-CPU scratch record, `per_cpu_records_kp`:
the heap USDT uprobe, the generic kprobe and uprobe probes and the off-CPU
kprobe on `finish_task_switch`. A probe program attached as a uprobe runs
preemptible. On this kernel `bpf_prog_run_array_uprobe()`
(include/linux/bpf.h) only calls `migrate_disable()` and, for non-sleepable
programs, `rcu_read_lock()`, which does not disable preemption with
PREEMPT_RCU. It also does not take `bpf_prog_active`.

So when a task is preempted in the middle of its uprobe unwind (or inside
`send_trace`), whatever runs next on that CPU can reset the shared record and
unwind into it. That can be the off-CPU kprobe for the incoming task, any
kprobe probe that the next task hits, or another uprobe hit. When the
preempted unwind resumes, it carries on with another unwind's record. It
appends its own frames or context values behind the other unwind's sections,
re-sets some section ends but not others, and sends the result.

Depending on where the first unwind was preempted, the sent record:

- fails a decoder check and, before this branch, stopped profiling for good,
- copies in torn (the header was rewritten during the ring buffer copy),
- or decodes fine and carries another task's PID, TID, origin, timestamp and
  context value with a mix of both tasks' frames (silent corruption).

Some of the silently corrupted records also have frame data that
`ProcessManager.HandleTrace` cannot walk, and those crash the whole collector
process with a panic.

The hypothesis in the issue is confirmed, but it is broader than stated. It is
not specific to the off-CPU probe: heap plus a plain kprobe fails even faster,
and two uprobes on one CPU corrupt each other silently. It also affects
pyroscope_alloy.

## What was verified (direct evidence)

### Reproducer

`run.sh` pins `heapusdt` (a C loop that fires `otel_memory:alloc`) and a Go
task (`goclobber`: 300 µs spin, 1 ms sleep, pprof labels) to one CPU. It then
runs a collector built from 36fadc88 (evidence/matrix-baseline.txt,
evidence/fatal-lines-baseline.txt):

| probes, other task | runs | receiver stopped | time to failure |
|---|---|---|---|
| offcpu (threshold 0.05, as in the issue) + heap, Go | 3 | 3 | 6, 8, 11 s |
| offcpu (threshold 1.0) + heap, Go | 5 | 4 | 6, 10, 14, 17 s; one run clean for 60 s |
| heap + kprobe on `do_epoll_wait`, Go | 3 | 3 | ≤ 2 s |
| offcpu 1.0 + heap, no other task pinned | 1 | 0 | clean for 60 s |
| heap only, Go | 2 | 0 | clean for 60 s |
| heap + a second heapusdt process | 2 | 0 | clean for 60 s (but see silent corruption below) |
| offcpu only, Go | 2 | 0 | clean for 60 s |

The issue's exact signatures came back: `golang label end 208: not in range
[216, 216]` (and `[224, 224]`, `[232, 232]`). Two new variants also showed up:
`kernel_frame end 128: not in range [264, 376]` and `216 < 312: unexpected
record size`.

### Mechanism, from inside the kernel

debug-instrumentation.patch adds per-CPU maps that record each
`prepare_trace` and `send_trace` of the probe path. It logs an event when
`prepare_trace` finds another task's unwind in flight on the same CPU
(OVERLAP), and when a task sends a record whose TID is not its own (FOREIGN
SEND). dbgdump.py runs the userspace decoder's checks over every logged
foreign send.

Baseline debug build (36fadc88 plus that patch, with the Go-side fix so that
the receiver keeps running), 60 s per scenario (evidence/matrix-debug.txt,
evidence/dbg-base-*.txt):

| scenario | overlaps | foreign sends | rejected by decoder | accepted (silent) |
|---|---|---|---|---|
| offcpu 0.05 + heap, Go task | 22 | 22 | 17 | 5 |
| offcpu 0.05 + heap, C task | 16 | 15 | 1 | 14 |
| heap + kprobe `do_epoll_wait`, Go task | 133 | 137 | 124 | 13 |
| heap + heap (two C processes, uprobes only) | 6 | 6 | 0 | 6 |
| offcpu 1.0 + heap, Go task | collector process panicked, see below | | | |

Every foreign send has the same pattern (evidence/dbg-base-offcpu0.05-heap-go-events.txt):

```
OVERLAP      cpu=13 new_tid=3044619 new_origin=2(offcpu) inflight_tid=3044623 inflight_origin=3(heap) inflight_age=28us
FOREIGN_SEND cpu=13 sender_tid=3044623 sender_origin=3(heap) prepare->send=346us | record: tid=3044619 origin=2(offcpu)
             ctx=8 kern=96 frame=216 golang=208 vend=216 frames=8 malformed=1
```

- The off-CPU kprobe ran on CPU 13 for the Go task 20 to 50 µs after a heap
  uprobe unwind had started on that CPU.
- The heap task later sent a record with the Go task's TID and the offcpu
  origin. Its prepare-to-send time was about 340 µs, matching the Go task's
  300 µs spin, against tens of µs normally. In the heap+heap case it was 3.5
  to 5.5 ms, which is one scheduler slice of the other CPU-bound process.
- The sending task prepared on the same CPU. The migrated counter stayed at 0
  in all runs.

This is direct evidence that the uprobe BPF program is preempted mid-unwind
and that a kprobe (or another uprobe) runs on the same CPU in between, on the
same record.

Separately, the `origin_mismatch` counter (1 or 2 per run) caught the same
clobbering within one task. The preempted heap task's own `finish_task_switch`
kprobe fires when the task is switched back in, unwinds into the record and
returns, then the uprobe resumes. The TID matches, so only the origin gives it
away. That is why the fix identifies an unwind by its stack pointer as well as
by `pid_tgid`.

### How each error message comes about

These are read off the logged section ends.

- `golang label end 208: not in range [216, 216]`: the clobbering Go task's
  unwind finished with `golang_label_end = variable_data_end = 208`. The
  resumed heap unwind appended 8 or 16 bytes (an error frame or one native
  frame) and re-set `frame_data_end` in `unwind_stop`. It did not re-set
  `golang_label_end`, because its `go_get_m_ptr` used the Go task's offsets on
  the C task and failed. The thread-label variant in the issue is the same
  thing with a thread-context section; I did not reproduce that one.
- `kernel_frame end 128: not in range [264, 376]`: the heap unwind was
  preempted between `prepare_trace` and `push_context_values`. It then pushed
  its three context values after the off-CPU record's data
  (`context_value_end` 192 or 264) while the off-CPU record's
  `kernel_frame_end` (72 or 128) stayed in place.
- `216 < 312: unexpected record size`: the sender was preempted inside
  `send_trace` after computing the send size. The record was rewritten before
  `bpf_ringbuf_output` copied the header, so the copy is torn.

### Silent corruption is common, and can crash the collector

Whether a clobbered record is rejected depends on the clobbering task. A Go
task sets `golang_label_end`, which the resumed unwind leaves stale, so most of
its records are rejected. A C task does not, so 14 of 15 of its clobbered
records passed the decoder, and so did 6 of 6 in the uprobe-only heap+heap
case.

A silent record is the other task's record: its PID, TID, origin, timestamp
and off-CPU duration, plus whatever frames the resumed unwind appended. When
nothing was appended, it is an exact duplicate of the other task's off-CPU
sample, so off-CPU time is double-counted. In every case the heap sample is
lost.

With the decoder made non-fatal, such a record still crashed the collector:
`panic: runtime error: slice bounds out of range [:15] with capacity 6` in
`ProcessManager.HandleTrace` (offcpu 1.0 + heap, evidence/panics.txt). The
frame walk trusts each frame header's length. So the per-record Go fix alone
turns some "profiling stops" into "process crashes" unless the frame lengths
are validated too.

At these rates about 20 to 140 of roughly 500,000 probe traces per minute were
corrupted. That is a small fraction, but every corrupted record either ended
profiling or crashed the process (before the fix), or sits in the data
unnoticed.

### pyroscope_alloy (01c49966)

pyroscope_alloy has no heap probe, but its off-CPU probe and its generic
uprobe probe share `per_cpu_records_kp` the same way. With `offcpu`
(threshold 0.05) plus `uprobe/alloc` on `heapusdt`'s `traced_alloc`, an
unmodified build stopped profiling after 3 s and after 11 s. The message is
`840 < 928: unexpected record size`, the torn-copy variant, because its
fixed-size record has no section ends to contradict each other
(evidence/alloy-results.txt).

A debug build (alloy-debug-instrumentation.patch) that does not stop on
malformed records crashed with `index out of range [0] with length 0` in
`HandleTrace`, about 1 s in, in 2 of 2 runs. With frame lengths validated as
well, it survived 60 s:

| alloy, 60 s | foreign sends | accepted by decoder | rejected as unwalkable frames |
|---|---|---|---|
| Go task | 12 | 12 | 2 |
| C task | 15 | 15 | 2 (+1 torn copy) |

So on pyroscope_alloy the corruption is mostly silent, and the rest either
stops profiling or crashes the process. The overlap counter there is
inflated, because the alloy port does not clear the in-flight marker on early
exits. Trust the foreign-send counts instead.

## What is inferred, not verified

- I read the uprobe run path in the installed 7.0 headers. I did not read the
  kprobe side (`trace_call_bpf` and `bpf_prog_active` in
  kernel/trace/bpf_trace.c). That kprobe programs do not nest with each other,
  and that a perf NMI does not touch this record (it uses `per_cpu_records`),
  follows from the source of earlier kernels and from the counters: every
  overlap involved a uprobe.
- The thread-label variant and the race hunt's failures under heavy load are
  explained by the same mechanism, but I did not reproduce those exact
  records.
- Kernels without full preemption (`preempt=none` or `voluntary`) should hit
  this much less often, because a uprobe program can then only lose the CPU at
  explicit scheduling points. Not tested.
- I did not test arm64. The fixed arm64 blob is built but not loaded.

## Fix (prototyped on this branch)

### Go side: commit "Skip malformed trace records instead of stopping the tracer"

- tracer/events.go: `errRecordTooSmall` and `errRecordUnexpectedSize` no
  longer call `signalDone()`. The record is counted (new metric
  `agent.errors.trace_event_malformed`, ID 316) and skipped, with at most one
  warning every 10 s.
- tracer/tracer.go `loadBpfTrace`: reject frame data whose frame headers do
  not tile it exactly (zero length, or a length past the end), so that
  `HandleTrace` cannot panic on it. This also covers corruption from any other
  source.

### eBPF side: commit "Abandon probe unwinds whose per-CPU record another program took over"

- `PerCPURecord` gets an owner identity, `owner_pid_tgid` and `owner_sp`
  (`ctx->sp` of the probe program), stamped by `prepare_trace()`. The stack
  pointer separates a uprobe from a kprobe that runs in the same task, either
  in interrupt context or in `finish_task_switch` when the task is switched
  back in.
- `get_per_cpu_record(ctx)`, which every tail-called unwinder program calls on
  entry, returns NULL when the record is not owned by the calling unwind. The
  unwind is then abandoned. `unwind_trace` and `unwind_stop` check again
  (`unwind_stop` right before sending). On a mismatch the owner is cleared, so
  that the new owner, into whose data the stale unwind may already have
  written, abandons too. This is counted in `bpf.errors.record_taken_over`.
- `unwind_stop` sets `record->sending` around `send_trace`. `prepare_trace`
  refuses to reset a record that another unwind is sending (counted in
  `bpf.errors.record_busy`). That closes the torn-copy window. `sending` is
  set and cleared in the same program, with no early return in between, so it
  cannot leak.
- A new unwind always takes the record over. There is no lease and no busy
  flag for the whole unwind, so an unwind that exits early cannot block a CPU,
  and kprobes are never blocked by a preempted uprobe. The cost is that the
  preempted unwind's trace is dropped and counted.
- The blobs were built with clang-17 in a Debian trixie container (the
  toolchain the Makefile pins). It reproduces the committed 36fadc88 blob bit
  for bit. clang-22 output does not pass the verifier on this kernel, even for
  unmodified sources (python unwinder over 1M instructions).

Before and after with the debug instrumentation, 60 s per scenario
(evidence/matrix-debug.txt):

| scenario | base: foreign sends / decoder errors | fix: foreign sends / decoder errors | fix: record_taken_over / record_busy |
|---|---|---|---|
| offcpu 0.05 + heap, Go | 22 / 15+ | 0 / 0 | 16 / 0 |
| offcpu 1.0 + heap, Go | process panicked | 0 / 0 | 97 / 10 |
| offcpu 0.05 + heap, C | 15 / 2 | 0 / 0 | 19 / 1 |
| heap + heap | 6 / 0 | 0 / 0 | 0 / 0 (no overlap happened in this run) |
| heap + kprobe `do_epoll_wait`, Go | 137 / 89+ | 0 / 0 | 81 / 3 |

The decoder-error counts come from the collector log and miss the last
partial 10 s interval. The fixed build still sees about as many overlaps,
because the clobbering program still runs. The difference is that the
preempted unwind is now abandoned instead of sending a corrupt record.

Non-debug builds, before and after (evidence/matrix-baseline.txt,
evidence/matrix-final.txt):

| scenario | 36fadc88 | Go fix only | both fixes |
|---|---|---|---|
| offcpu 0.05 + heap, Go | stopped 3/3 (6 to 11 s) | 3/3 kept running, 14 to 21 records skipped per 60 s | 3/3 clean for 90 s |
| offcpu 1.0 + heap, Go | stopped 4/5 (6 to 17 s) | not run | 3/3 clean for 90 s |
| offcpu 0.05 + heap, C | not run (debug build: 15 corrupt records per 60 s, 14 silent) | not run | 2/2 clean for 90 s |
| heap + kprobe `do_epoll_wait`, Go | stopped 3/3 (≤ 2 s) | not run | 3/3 clean for 90 s |

After a final clang-format pass, the committed blobs were rebuilt (the code
is the same, only BTF line info differs) and checked once more on heap +
kprobe: clean for 90 s, with `record_taken_over` 352 and `record_busy` 7.

In the 11 fixed runs (16.5 minutes in total) there were no malformed records,
no panics, and profile batches kept being exported throughout. The
ownership checks did not break the perf sampling path, which shares the
unwinder code: with the fix, `record_taken_over` stays at 16 to 97 per
minute, while every perf sample (about 19 Hz times 16 CPUs) would be
abandoned if ownership were broken there.

The tracer integration tests (`go test -tags integration ./tracer`, run as
root) pass with the fixed blob. `TestAllTracers` loads every unwinder program
through the verifier on this kernel. A subset of the tools/coredump unwinding
tests (8 cases: native, signal frame, PLT, Go, cgo, Python, Java, Node), which
compile this C code natively, passes too. I did not run the full coredump
suite.

### Remaining gaps

- An unwind that loses its record still runs the rest of the program it was
  preempted in before its next check, and it can write into the new owner's
  data. Clearing the owner makes a new owner that is still in flight abandon
  at its next check. Only a double preemption inside one program and one
  check window gets past that.
- Dropping the preempted unwind loses that sample, about 15 to 100 per minute
  here. The alternative, a busy flag held for the whole unwind, would instead
  drop every probe event on that CPU while a uprobe unwind is preempted, and
  it can leak on early exits.

### Alternatives considered

- A separate record per program class (uprobe versus kprobe) does not help
  two uprobes on one CPU, which is shown to corrupt silently. It would also
  need a third copy of all unwinder programs.
- A busy flag with a lease: see above.
- Moving the uprobe record to task storage: memory per task for a
  multi-kilobyte record.
- A sequence number checked at send: the preempted unwind has nowhere
  task-private to remember its number between tail calls except the record
  itself, which is what gets clobbered. The owner identity uses the task and
  the context's stack pointer for exactly that reason.

pyroscope_alloy needs the same change, applied to its `collect_trace()`, and
the same Go-side changes.
