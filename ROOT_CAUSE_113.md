# Issue 113: root cause

grafana/opentelemetry-ebpf-profiler#113, "A single malformed trace record stops
profiling permanently; offcpu + heap probes corrupt records".

Code base: open-telemetry main d7fff8f0 (all repo line numbers below refer to
it). Test box: Ubuntu kernel 7.0.0-42-generic, then 7.0.0-44-generic after a
reboot, x86_64, preempt=full (lazy). Evidence is in `evidence-113/`, tools in
`tools/issue113-rootcause/`.

## Verdict

Confirmed, and broader than the issue says.

All probe-path programs share one per-CPU scratch record,
`per_cpu_records_kp`. That covers the heap USDT uprobe, generic uprobes and
kprobes, and the off-CPU kprobe on `finish_task_switch`.

A uprobe BPF program runs preemptible: it only gets `migrate_disable()`, and
it is outside `bpf_prog_active`. A timer interrupt can therefore preempt it in
the middle of an unwind. While it is switched out, any other probe program on
the same CPU resets and reuses the record. Kprobes are allowed to run then
(off-CPU kprobe, generic kprobe), and so are other uprobes. When the preempted
unwind resumes it keeps writing into, and finally sends, a record that is no
longer its own.

The outcome depends on where it was preempted:

- a record whose section ends are inconsistent, so the decoder stops the
  tracer for good ("golang label end X: not in range", "kernel_frame end X",
  "N < M: unexpected record size");
- frame data the frame walk cannot handle, which panics the process (zero
  length frame, or a frame running past the end);
- a well-formed record carrying another task's PID, TID and stack, which is
  silently wrong data.

The off-CPU + heap combination in the issue is the easiest way to hit it.
Off-CPU fires on almost every context switch on the CPU, including the switch
that preempted the uprobe. It is not the only way: heap + generic kprobe, heap
+ heap and generic uprobe + off-CPU all reproduce it.

## Mechanism

### Kernel side (v7.0; excerpts with line numbers in `evidence-113/kernel-source-7.0.txt`)

- uprobe BPF path: `handle_swbp` → `handler_chain` (kernel/events/uprobes.c:2549-2575)
  → `uprobe_dispatcher` (kernel/trace/trace_uprobe.c:1526-1556) → `__uprobe_perf_func`
  (trace_uprobe.c:1386-1409) → `bpf_prog_run_array_uprobe` (include/linux/bpf.h:2493-2529).
  - It runs from `exit_to_user_mode_loop` in task context (uprobes.c:2840-2865).
  - `bpf_prog_run_array_uprobe` does `might_fault()`, `migrate_disable()` and
    `rcu_read_lock()` (preemptible RCU). It takes no `preempt_disable()` and
    does not touch `bpf_prog_active`, so `preempt_count()` is 0 while the
    program runs.
- `raw_irqentry_exit_cond_resched` (kernel/entry/common.c:188-198) calls
  `preempt_schedule_irq()` on any IRQ exit with `preempt_count()==0 &&
  need_resched()`. A timer tick in the middle of a uprobe BPF program
  therefore switches the task out.
  - `migrate_disable()` keeps the task on the same CPU, so when it resumes,
    its cached `PerCPURecord *` still points at the same per-CPU slot that the
    other program reused.
- Preemption points inside helpers: the ring buffer reserve unlock
  (kernel/bpf/ringbuf.c:463-500, a `preempt_enable` point), the reserve-then-copy
  gap in `bpf_ringbuf_output` (ringbuf.c:613-630), and the callchain walk in
  `__bpf_get_stack` (kernel/bpf/stackmap.c:466-512). All three show up in the
  observed preemption stacks.
- kprobe BPF path: `kprobe_perf_func` (kernel/trace/trace_kprobe.c:1673-1690) →
  `trace_call_bpf` (kernel/trace/bpf_trace.c:109-153). It does `cant_sleep()`
  and runs in a non-preemptible context. It also increments `bpf_prog_active`
  and skips the program if that is already non-zero. Two kprobe programs never
  overlap on a CPU, but a kprobe program runs freely while a uprobe program is
  preempted (or interrupted, see below).
- perf_event (sampler) programs also go through `bpf_prog_active`
  (kernel/events/core.c:10584-10609). Since #1605 they have their own record
  (`per_cpu_records`) anyway.
- `uprobe_multi` would behave the same (bpf_trace.c:3078-3118, migrate_disable
  only). The profiler does not use it.

Run-time confirmation: every `preempt-in-bpf.txt` under `evidence-113/runs/`
holds the kernel stacks of tasks switched out while runnable on the pinned CPU
inside a `bpf_prog_*` frame. In sched_switch, `prev_state=256` is
TASK_REPORT_MAX, meaning preempted. These stacks come from the bpftrace script
`tools/issue113-rootcause/sched.bt`, which uses tracepoints only and adds no
kprobe. Typical stack:

```
preempt_schedule_irq < raw_irqentry_exit_cond_resched < irqentry_exit < sysvec_apic_timer_interrupt
  < asm_sysvec_apic_timer_interrupt < bpf_prog_3f27276f01f3695b_unwind_native < __uprobe_perf_func
  < uprobe_dispatcher < handler_chain < handle_swbp < uprobe_notify_resume < exit_to_user_mode_loop < exc_int3
```

Over the runs the switched-out position covers every part of an unwind:
`unwind_native` itself, `trie_lookup_elem`, `array_map_lookup_elem`,
`bpf_probe_read_user`/`copy_from_user_nofault`, `uprobe_heap_alloc`, `unwind_stop`
(`__pi_memcpy`), `__bpf_ringbuf_reserve` (via `preempt_schedule_thunk`) and
`__bpf_get_stack` (via `preempt_schedule_thunk`).

### Repo side (d7fff8f0)

- The shared record: `per_cpu_records_kp` (PERCPU_ARRAY, one entry),
  support/ebpf/interpreter_dispatcher.ebpf.c:22-31. The loader repoints the
  probe unwinders' `get_per_cpu_record()` to it (tracer/tracer.go:988, the
  #1605 change). Every probe program and its tail-call chain (`unwind_native`,
  the interpreter unwinders, `unwind_stop`) reads and writes this map through
  `get_per_cpu_record()` (support/ebpf/tracemgmt.h:465).
- Writers:
  - heap USDT uprobe: `prepare_trace` at support/ebpf/heap_usdt.ebpf.c:59,
    `push_context_values` (tracemgmt.h:652) at :66, `unwind_trace(ctx, record, false)` at :82.
  - generic probe (uprobe or kprobe): support/ebpf/generic_probe.ebpf.c:25, `unwind_trace(ctx, record, true)` at :36.
  - off-CPU kprobe: `SEC("kprobe/finish_task_switch")` support/ebpf/off_cpu.ebpf.c:81,
    `prepare_trace` at :123, `unwind_trace(..., true)` at :132.
  - `collect_trace` (tracemgmt.h:1261) → `prepare_trace` (tracemgmt.h:1175) →
    `get_pristine_per_cpu_record()` (tracemgmt.h:475, called at :1189), which
    resets the record (`variable_data_end = 0` at :505, plus the header and
    section ends).
  - The unwind appends variable data: `reserve_variable_data` reads
    `u16 index = trace->variable_data_end` (tracemgmt.h:616) and returns
    `&variable_data[index]`; `commit_variable_data` (:633) advances it.
  - `push_kernel_frames` (tracemgmt.h:740) passes such a pointer to
    `bpf_get_stack` (:749).
  - `unwind_native` sets `frame_data_end` (interpreter_dispatcher.ebpf.c:533)
    and `maybe_add_golang_labels` (:535 → :460 `go_get_m_ptr`, :470
    `golang_label_end`).
  - `send_trace` (tracemgmt.h:758) computes `send_size` from
    `variable_data_end` (:760) and calls
    `bpf_ringbuf_output(&trace_events, trace, send_size, ...)` (:772).
- Readers (Go):
  - `loadBpfTrace`/`decodeBytes` checks the section ends (tracer/tracer.go:1315
    "not in range", sizes at :1331/:1353).
  - On `errRecordTooSmall`/`errRecordUnexpectedSize`, tracer/events.go:227
    logs "Stop receiving traces" and calls `signalDone()`, so profiling stops
    for good (collector/receiver_linux.go:216).
  - `HandleTrace` walks the frames with
    `frames = frames[frames.Length():]` / `frames[:frames.Length()]`
    (processmanager/manager.go:385-386). It does not validate the lengths, and
    `EbpfFrame.Flags` indexes `f[0]` (libpf/trace.go:237).
  - Probes attach via tracer/probes.go:229 → tracer/probe.go:134
    (`ex.Uprobe`), probes/heap/heap.go:388 (USDT uprobe), and
    probes/offcpu/offcpu.go:149 (`link.Kprobe`).

### Why the resumed unwind corrupts the record

Before it is preempted, the unwind has cached state in registers or on the BPF
stack: the record pointer, `index`, pointers into `variable_data`, and the
pending `send_size`. After the switch-out, some other program on the CPU runs
`get_pristine_per_cpu_record()`, refills the header (pid, tid, origin, ktime,
comm), unwinds and sends.

When the first unwind resumes it carries on from its cached state:

- It writes frames or context values at its old offsets, then commits relative
  to the other program's `variable_data_end`.
- It re-reads `variable_data_end` and appends after the other record's data.
- It hands the ring buffer a copy of the other record, cut to its own old
  `send_size`.
- It sends the record under the other program's header (PID, TID, origin and
  ktime of the other task).

The same task can also do it to itself. A uprobe preempted on CPU N gets its
own `finish_task_switch` off-CPU kprobe on CPU N when it is switched back in,
before the uprobe resumes. Many of the takeovers below are of that kind
(`TAKEOVER` without `TID_MISMATCH`).

## Evidence

### Instrumentation

`tools/issue113-rootcause/instrument/` (applied to a copy of the tree by
`apply.py`):

- Every probe `prepare_trace()` takes a new per-CPU generation number before
  `get_pristine_per_cpu_record()`. It stamps the number with owner
  pid_tgid/sp/origin/time into `t113_cur[cpu]`, and into a task-private slot
  keyed by (tid, user ctx).
- `send_trace()` compares its own generation with the CPU's current one and
  emits one event into its own ring buffer: `BPF_RB_NO_WAKEUP`, lock-free,
  `bpf_ktime_get_ns()` timestamps that line up with bpftrace `nsecs`.
- Flags: `TAKEOVER` means another prepare ran on this CPU during this unwind.
  `TID_MISMATCH` means the record's TID is not the sender's.
- Go side:
  - Every record the decoder rejects is logged with its header, so it can be
    joined to the kernel event by (tid, ktime).
  - `HandleTrace` logs frame data its walk cannot handle before the real panic
    happens.
  - `T113_SKIP_MALFORMED=1` keeps running after a reject, so more cases are
    collected per run.
- `sched.bt`: sched_switch on the pinned CPU with the kernel stack of every
  task switched out while runnable.
- `timeline.py` merges the three logs per takeover.
- `jitline` maps `bpf_prog_<tag>_<name>+<off>` to the BPF source line via the
  JIT line info.

Iterations, and why they matter for reading the evidence:

- v1 logged at prepare with a wakeup. That `irq_work` was itself a preemption
  point.
- v2 stamped after the reset. It missed preemption between the reset and the
  stamp: the r5 case in `evidence-113/pre-reboot-transcribed.txt` was found
  through the decoder log, not the counter.
- v3, used for everything in `evidence-113/runs/`, stamps before the reset and
  has no lock and no wakeup on the hot path.
- Unmodified builds reproduce the same failures (`base-*`, `alloy-*`), so the
  instrumentation is not the cause.

Workloads: `heapusdt` is C and hits the `otel_memory:alloc` USDT site and
`traced_alloc` every spin. `goclobber` is Go with pprof labels, a 300 µs spin
and a 1 ms sleep. Both are pinned to CPU 13. Details are in
`tools/issue113-rootcause/README.md`.

### Run table (`evidence-113/summary.txt`)

`sends`/`takeover`/`tidmism` come from the in-kernel counters. `go_rej` counts
records the instrumented decoder logged as rejected. `inbpf_pre` counts
preemptions inside a BPF frame on the pinned CPU.

```
run                            outcome     t    sends takeover tidmism  go_rej inbpf_pre  first_error
base-offcpu-heap-go-1          fatal     19s        -        -       -       0       11  golang label end 208: not in range [216, 216]
base-offcpu-heap-go-2          fatal     41s        -        -       -       0       31  golang label end 168: not in range [192, 192]
t113-offcpu-heap-go-1          fatal      1s     2309        2       1       1       12  golang label end 208: not in range [224, 224]
t113-offcpu-heap-go-2          fatal     14s   107014        1       1       1       14  golang label end 168: not in range [176, 176]
t113-offcpu-heap-c-1           fatal     10s    72138        2       2       1      110  216 < 328
t113-offcpu-heap-c-2           clean     60s   494411        5       1       0       40
t113-heap-kprobe-go            fatal     10s   154250        5       5       1        8  216 < 272
t113-heap-kprobe-go-2          fatal      2s     7457        1       1       1        1  golang label end 152: not in range [168, 168]
t113-heap-kprobe-go-3          fatal      1s     2457        2       2       1        5  golang label end 152: not in range [160, 160]
t113-heap-kprobe-go-4          fatal      3s    10388        1       1       1        0  golang label end 152: not in range [160, 160]
t113-heap-heap                 clean     60s   558076        3       3       0        3
t113-offcpu1-heap-c-1          clean     60s  1086550       48       0       0       45
t113-offcpu1-heap-c-2          panic      4s        -        -       -       0        6  slice bounds out of range [:9] with capacity 1
t113-skip-offcpu1-heap-go      clean     90s  2654133       95       0       5      141  (skip mode)
t113-skip-offcpu1-uprobe-c-1   panic     63s  1094308       34       0       0       37  index out of range [0] with length 0
t113-skip-offcpu1-uprobe-c-2   clean     90s  2419441       72       0       0       65  (skip mode)
alloy-offcpu-uprobe-go-1/2/3   clean  60-90s        -        -       -       0  70/56/103
alloy-offcpu1-uprobe-go        panic     24s        -        -       -       0       28  index out of range [0] with length 0
```

`offcpu` is threshold 0.05; `offcpu1` is threshold 1.0. "clean" means no
error in the run window, not that no record was wrong (see the silent cases).
In the `t113-offcpu1-heap-c-2` row the dashes are there because the process
panicked before the counters were flushed; its timeline still exists.

### Timeline 1: the issue's message (`runs/t113-offcpu-heap-go-1/timeline.txt`)

Off-CPU 0.05 + heap. heapusdt 318563 is the heap uprobe (origin 3), and
goclobber 318558 triggers the off-CPU kprobe (origin 2). CPU 13.

```
   +0.0us  PREP  tid=318563 heap uprobe gen=463 (record reset)
  +38.4us  SWITCH heapusdt/318563 -> goclobber/318562 prev_state=256 (preempted)
           stack: preempt_schedule_irq < raw_irqentry_exit_cond_resched < irqentry_exit < sysvec_apic_timer_interrupt
                  < asm_sysvec_apic_timer_interrupt < bpf_prog_3f27276f01f3695b_unwind_native < __uprobe_perf_func
                  < uprobe_dispatcher < handler_chain < handle_swbp < uprobe_notify_resume < exit_to_user_mode_loop < exc_int3
  +47.6us  PREP  tid=318558 offcpu kprobe gen=464 <-- resets the shared record
  +55.2us  SEND  tid=318558 offcpu gen=464: ctx=8 kern=96 frame=208 golang=208 vend=208
 +360.9us  SWITCH goclobber/318558 -> heapusdt/318563
 +362.8us  SEND  tid=318563 heap gen=463 but record gen=464 TAKEOVER|TID_MISMATCH:
                 record of tid=318558 origin=offcpu ktime=4675562286029, ctx=8 kern=96 frame=224 golang=208 vend=224 nframes=8
  Go: T113 malformed record: len=304 pid=318558 tid=318558 origin=2 ktime=4675562286029 ... frame=224 golang=208 vend=224:
      golang label end 208: not in range [224, 224]: unexpected record size     -> "Stop receiving traces"
```

heapusdt resumed inside `unwind_native`, pushed one more frame on top of the
kprobe's frames, and set `frame_data_end=224`. It then left the kprobe's
`golang_label_end=208` alone. `maybe_add_golang_labels` only sets
`golang_label_end` at its end (interpreter_dispatcher.ebpf.c:470), and every
early return skips that. Here the record's `goOffsets` were left by the
kprobe's unwind of goclobber, and `go_get_m_ptr` runs against the current
task, heapusdt, which is C. Most likely it fails at :460 and returns; this
step was not traced separately. The decoder reaches the golang label section
at position 224 with end 208.

The same pattern shows up in t113-offcpu-heap-go-2, heap-kprobe-go-2/3/4, both
unmodified `base-*` runs, and pre-reboot r2/r3.

### Timeline 2: torn copy, "216 < 272" (`runs/t113-heap-kprobe-go/torn-copy.txt`)

Heap uprobe + kprobe/do_epoll_wait.

1. heapusdt 320624 entered `send_trace` with its own record (vend 136), so
   `send_size` = 80 + 136 = 216.
2. It was then switched out inside the ring buffer reserve:
   `preempt_schedule_thunk < __bpf_ringbuf_reserve+723 < bpf_ringbuf_output < bpf_prog_7648c59cf2e39983_unwind_stop+7163`,
   which is tracemgmt.h:772.
3. Three do_epoll_wait kprobes (bpftrace 320564, goclobber 320620, bpftrace
   320564) reset and resent the record. The last one has ktime 4714863668947
   and vend 192 (272 bytes).
4. heapusdt resumed 440 µs later and memcpy'd the first 216 bytes of the
   kprobe's record into the slot it had already reserved.
5. Go: `T113 malformed record: len=216 pid=320564 tid=320564 origin=3 ktime=4714863668947 ... vend=192: 216 < 272`, then
   "Stop receiving traces".

The in-kernel generation check had already passed when this happened, which
shows that a check at the start of `send_trace` is not enough. t113-offcpu-heap-c-1
("216 < 328") is the same shape.

### Timeline 3: "kernel_frame end" (`runs/t113-skip-offcpu1-heap-go/`, pre-reboot r5)

`kernel_frame end 136: not in range [272, 384]` (tid 336867, ktime
4841330834774). The heap uprobe was preempted before `push_context_values`,
after its reset, and 135 generations of other prepares ran on the CPU. The
last was its own off-CPU kprobe on switch-in, which sent its record (kern=136,
vend=248). The heap uprobe resumed and pushed its three context values at that
record's `variable_data_end` (248), giving ctx end 272 after the kernel
frames, then its frames (vend 384).

Pre-reboot r5 (heap + kprobe/epoll) is the same case, with the preemption point
mapped by `jitline` to the instruction right after `get_pristine` and the
header fill (`uprobe_heap_alloc+1562`, see `pre-reboot-transcribed.txt`).

### Timeline 4: zero-length frame panic (`runs/t113-skip-offcpu1-uprobe-c-1/timeline.txt`, takeover 32)

Generic uprobe on `traced_alloc` + off-CPU 1.0; heapusdt C tasks only.

```
   +0.0us  PREP  tid=733436 uprobe gen=629166
  +38.5us  SWITCH heapusdt/733436 -> heapusdt/733437 prev_state=256
           stack: preempt_schedule < preempt_schedule_thunk < __bpf_get_stack < bpf_get_stack
                  < bpf_prog_6b4805e3e4acf45e_kprobe__generic < __uprobe_perf_func < uprobe_dispatcher < ...
  +45.1us  PREP  tid=733437 offcpu gen=629167 <-- reset
  +50.4us  SEND  tid=733437 offcpu: ctx=8 kern=80 frame=192 vend=192
 +369.8us  PREP  tid=733436 offcpu gen=629168 <-- its own finish_task_switch kprobe on switch-in
 +375.7us  SEND  tid=733436 offcpu: ctx=8 kern=120 frame=232 vend=232
 +390.3us  SEND  tid=733436 uprobe gen=629166 but record gen=629168 TAKEOVER: ctx=8 kern=120 frame=344 vend=344 nframes=14
  Go: T113 unwalkable frame data: ... nframes=14 kernframes=14 framewords=28 bad_off=0 bad_len=0 words=[0x0 0x0 ...]
      panic: runtime error: index out of range [0] with length 0     (EbpfFrame.Flags <- HandleTrace)
```

The generic probe passes `kernel=true` even for a uprobe
(generic_probe.ebpf.c:36). It was preempted inside `bpf_get_stack`, holding
`data = &variable_data[8]` (computed before the preemption).

For a uprobe ctx, `user_mode(regs)` is true, so the callchain has no kernel
frames and `__bpf_get_stack` returns 0. It memsets the whole 1016-byte buffer
(stackmap.c:503-504), which wipes the off-CPU record's kernel and user
frames from offset 8 on. The unwind then appended its own native frames after
the off-CPU record's `variable_data_end`, keeping the off-CPU header's section
ends.

The frame data starts with zeroed words, so `Length()` is 0 and
`frames[:0]` → `Flags()` reads `f[0]` of an empty slice → panic. The process
dies; the decoder never sees an error.

### Timeline 5: oversized frame panic (`runs/t113-offcpu1-heap-c-2/timeline.txt`)

Heap uprobe + off-CPU 1.0, instrumented build in stop mode, panic in 4 s.

The heap uprobe was preempted at `uprobe_heap_alloc+2161`. `jitline` maps that
to `push_context_values` (tracemgmt.h:658), right after `reserve_variable_data`
read `u16 index = trace->variable_data_end` (tracemgmt.h:616, inlined), see
`evidence-113/jitline-heap-2161.txt`. The cached index was 0, since the record
had just been reset.

Two off-CPU kprobes then reset and sent the record, the second (its own,
on switch-in) with kern=128 and vend=240. The uprobe resumed:

- It wrote its three context values at offset 0 and set
  `context_value_end`/`variable_data_end` to 24, so vend went backwards from
  240.
- It wrote its native frames from offset 24 to 136, over the off-CPU kernel
  frames, and set `frame_data_end` to 136.

The off-CPU `kernel_frame_end=128` survived. The record (ctx=24 kern=128
frame=136) passes the decoder, but the frame section `[128, 136)` is one word:
the tail of the uprobe's own frames, whose length nibble reads 9:

```
T113 unwalkable frame data: ... nframes=14 kernframes=13 framewords=1 bad_off=0 bad_len=9 words=[0xf99bed8b24ce9edb]
panic: runtime error: slice bounds out of range [:9] with capacity 1
```

### Silent wrong data (`runs/t113-heap-heap/`, `t113-offcpu1-heap-c-1`, `t113-skip-*`)

- Heap + heap (two heapusdt tasks, uprobe vs uprobe, no kprobe): 3
  takeovers in 60 s, all `TID_MISMATCH`, 0 rejected.
  - Takeover 1: tid 324808 was preempted (`array_map_lookup_elem < unwind_native`)
    for 3.7 ms. Tid 324810 ran 36 complete heap unwinds in the record in that
    time.
  - 324808 then resumed and sent tid 324810's record with one extra frame
    (frame=136, nframes=7) as a well-formed record. The Go side attributes
    324810's allocation stack, plus one frame from 324808, to PID/TID 324810.
- Off-CPU 1.0 + heap (C): 48 takeovers in 60 s, 0 rejected.
- Skip mode, off-CPU 1.0 + heap (Go): 95 takeovers, 5 rejected.
- Skip mode, off-CPU 1.0 + generic uprobe (C): 72 takeovers, 0 rejected.

So most takeovers produce no error at all, only a wrong sample.

### Symptom map

| symptom | how |
|---|---|
| `golang label end X: not in range` | Resumed unwind re-sets `frame_data_end` past the other record's `golang_label_end` and does not re-set the latter (non-Go task, or `go_get_m_ptr` fails for the other PID) (T1). |
| `kernel_frame end X: not in range` | Preempted before or at `push_context_values`; context values land after the other record's kernel frames (T3, r5). |
| `N < M: unexpected record size` | Torn copy: `send_size` computed from its own record, then preempted in `bpf_ringbuf_output`'s reserve; copies the start of the other record (T2). |
| silently wrong PID/TID/stack | Takeover where all section ends stay ordered: the other task's header plus extra or overwritten frames (heap-heap). |
| zero-length frame panic | Stale `bpf_get_stack` buffer pointer zero-fills the frames (T4); or stale data with length nibble 0. |
| frame past the end panic | Stale `variable_data_end` index moves vend backwards (T5). |

## Other contributing causes

- perf sampler: not a cause since #1605. It has its own record
  (`per_cpu_records`), and perf programs go through `bpf_prog_active`.
- Ring buffer: nothing wrong in the ring buffer itself. The torn copy is the
  same race, landing in the gap between reserve and memcpy in
  `bpf_ringbuf_output`.
- Go decoding: no aliasing bug. Frames are copied into the trace's buffer, and
  labels go through `libpf.Intern`, which copies. What makes things worse is
  the policy:
  - one bad record stops the tracer (tracer/events.go:227);
  - `HandleTrace` trusts frame lengths (manager.go:385), so an unvalidated
    frame header panics the whole collector.
- Also observed:
  - The generic probe pushes kernel frames for uprobe contexts. That is a
    useless 1016-byte `bpf_get_stack` zero-fill on every uprobe hit, and it
    is the widest stale-pointer write.
  - Smaller per-CPU state shared the same way: the `ext_probe_value` per-CPU
    map, and non-atomic per-CPU metric increments. They are minor (wrong
    value or counter, no layout damage).
- Non-preemptible kernels (preempt=none/voluntary): uprobe programs are not
  preempted, so this exact interleaving does not happen. A kprobe on a
  function that runs in hard or soft IRQ context can still interrupt a uprobe
  program and reset the record, because uprobes do not hold `bpf_prog_active`.
  This is inferred from the code and was not tested here.

## pyroscope_alloy

upstream/pyroscope_alloy (01c49966) has the same code: one shared
`per_cpu_records_kp`, the same send path, stop on malformed
(events.go:226-229), and the same frame walk (manager.go:436-437, called from
controller.go:199).

There the off-CPU threshold is a sampling probability:

- At 0.05 + generic uprobe on `traced_alloc` with goclobber, three runs (60,
  60 and 90 s) stayed clean, despite 70/56/103 in-BPF preemptions. Its uprobe
  averaged 3.7 µs over 227k runs (bpf_stats), so the window is small.
- At 1.0 the collector panicked in 24 s with
  `index out of range [0] with length 0` (libpf/trace.go:242 ←
  processmanager/manager.go:438 ← controller.go:199), see
  `runs/alloy-offcpu1-uprobe-go/`.

It is affected.

## Upstream status (open-telemetry/opentelemetry-ebpf-profiler)

- #1605 (merged 2026-07-21) gave the probe unwinder its own record, separate
  from the perf sampler. That fixed sampler vs probe. Probe vs probe is still
  shared.
- #2115 "refactor passing of ebpf traces" was merged on 2026-12-02 as c2f4f1ab,
  after this investigation's base.
  - It moves validation into `processmanager/traceevent.go` `validateRecord`
    (same section-order checks), but still stops on the first bad record
    (tracer/events.go:248-251, "A malformed record breaks the trace layout
    contract; stop processing").
  - The frame walk is unchanged (processmanager/manager.go:498-499), so both
    panics still apply.
  - It does not change eBPF code.
- #1829 (open, off-CPU on tracepoints instead of a kprobe) would not fix it.
  A tracepoint program also runs while the uprobe program is preempted.
- No upstream issue or PR covers probe-vs-probe record sharing.

## Fix options

1. Go side, skip instead of stop, and validate frame headers (ef1b7bde on
   kk/issue-113-malformed-record-repro).
   - It is needed whatever the eBPF fix is: it turns "profiling stops forever"
     and "collector panics" into one dropped sample.
   - Not enough alone: silent wrong samples stay, and a stale write can still
     produce frame data that validates.
2. Separate records per program class.
   - Use two entries in `per_cpu_records_kp`, keyed by whether ctx is a user
     mode or kernel mode `pt_regs` (`user_mode(ctx)`: x86 `cs & 3`, arm64
     `pstate`). Pass ctx to `get_per_cpu_record()`; every tail call has it.
   - No second set of unwinder programs is needed. Separate maps per program
     would need one, because all probe programs share one tail-call chain.
   - The kprobe class is then race-free (non-preemptible + `bpf_prog_active`).
     That removes every fatal case seen here, since all of them were a uprobe
     preempted by a kprobe (off-CPU or do_epoll_wait).
   - Uprobe vs uprobe stays (heap-heap).
3. Owner or generation stamp in the uprobe class, taken before the reset (as
   the v3 instrumentation does, b801363d with the stamp moved). Check it at
   every tail-call entry, after `prepare_trace`, and in `send_trace`.
   - The torn copy (T2) happens after the last possible check inside
     `bpf_ringbuf_output`. Closing it needs `bpf_ringbuf_reserve` (constant
     size, so the full `sizeof(Trace)`), then copy, check, and commit or
     discard. Otherwise rely on the Go-side size check from option 1.
   - Cheap.
   - It cannot stop a stale write through a pointer cached before the next
     check (T4, T5). It only stops sending the damaged result, and the
     other program's record may already have been sent with a later damage
     window.
4. Per-task record for uprobes (task storage or a per-tid map). This fully
   removes uprobe-vs-uprobe sharing, but costs a ~record-sized allocation per
   traced task and a lookup per tail call.

Recommendation: 1 + 2 + 3.

- Ship 1 first; it is small and contains the damage.
- Then split the record by ctx class (2), which makes kprobe-class unwinds
  structurally safe.
- Add the generation check (3) for the remaining uprobe class, with the
  reserve/check/commit send.
- Option 4 only if uprobe-vs-uprobe wrong samples turn out to matter.
- Separately, stop pushing kernel frames for uprobe contexts in the generic
  probe.

## Reproduce

Minimal: `tools/issue113-minimal/` (a C uprobe target and a Go task on one
CPU, a uprobe plus a `do_epoll_wait` kprobe, stock collector). It stops
profiling within one or two seconds:

```sh
COLLECTOR=/path/to/otelcol-ebpf-profiler tools/issue113-minimal/repro.sh 3
```

The tracing harness used for the evidence is described in
`tools/issue113-rootcause/README.md`. In short:

```sh
# build: otelcol-base (unmodified), otelcol-t113 (instrumented, clang-17 blob via docker), heapusdt, goclobber, jitline
cd tools/issue113-rootcause
COLLECTOR=../../.scratch/bin/otelcol-base ./run.sh                 # off-CPU 0.05 + heap, Go clobber: fatal in ~20-40 s
./run.sh                                                            # same, instrumented (t113.log + sched.log)
PROBES=heap,kprobe/epoll KPROBE_SYMBOL=do_epoll_wait ./run.sh       # heap + plain kprobe
STOP_ON_FATAL=0 PROBES=heap CLOBBER=heap ./run.sh                   # uprobe vs uprobe, silent
OFFCPU_THRESHOLD=1.0 CLOBBER=c ./run.sh                             # panic in HandleTrace
SKIP_MALFORMED=1 PROBES=offcpu,uprobe/alloc OFFCPU_THRESHOLD=1.0 CLOBBER=c ./run.sh
python3 -I timeline.py ../../.scratch/runs/<run>
python3 -I collect-evidence.py ../../.scratch/runs/<run> ../../evidence-113/runs
```

Each run pins two busy tasks to one CPU (about one core) plus the collector,
and stops at the first fatal error or panic.

## Evidence directory

- `evidence-113/summary.txt`: the run table.
- `evidence-113/runs/<run>/`: `result.txt`, `collector.yaml`, `collector.log`
  (resource JSON stripped), `timeline.txt`, `t113-flagged.txt` (counters,
  flagged sends and sends joined to Go rejects), `sched-windows.txt`
  (sched_switch ±100 µs around the first takeovers) and `preempt-in-bpf.txt`.
  Also `runs/t113-heap-kprobe-go/torn-copy.txt`.
- `evidence-113/kernel-source-7.0.txt`: kernel excerpts with line numbers.
- `evidence-113/jitline-heap-2161.txt`: JIT offset to source line for T5.
- `evidence-113/pre-reboot-transcribed.txt`: r1/r2/r3/r5 on 7.0.0-42, whose
  raw logs were lost when the box rebooted.

Caveats:

- `timeline.py` follows only sends whose generation check failed, so cases
  like T2 have to be rebuilt by hand.
- One SEND event in `t113-skip-offcpu1-uprobe-c-1` has a garbage timestamp;
  the timeline marks it and uses the record's reset time instead.
- The in-kernel takeover counter also counts benign takeovers, where the
  other program ran but the resumed unwind restarted cleanly. It is an upper
  bound on damaged sends, not an exact count.
