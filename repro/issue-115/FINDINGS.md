# Issue 115: a same-type interpreter swap on one PID deletes the new instance's proc data

Branch kk/issue-115-interp-swap-repro, based on open-telemetry main 36fadc88.
Grafana fork: pyroscope_alloy 01c49966. Kernel 7.0.0-42, x86_64.

## Summary

The root cause in the issue is confirmed. When a PID's mappings switch to a
different file of the same interpreter type, SynchronizeProcess attaches the new
instance from inside the /proc/PID/maps callback (newFrameMapping ->
handleNewInterpreter -> Attach or UpdateLibcInfo -> UpdateProcData(type, pid)).
Only after the walk does it call processRemovedInterpreters, which runs the old
instance's Detach -> DeleteProcData(type, pid). The proc data maps are keyed by
PID alone, so this deletes the entry the new instance has just written. The new
instance stays in pm.interpreters without proc data. Python, Go, V8, Perl and
thread context write their proc data only once per instance, so the data stays missing until
the process exits. At exit the new instance's Detach fails with "failed to
remove info: delete: key does not exist".

Triggers: exec into a different binary of the same type, or a PID reused by such
a binary before the old process's exit was handled. The grafana fork behaves the
same way, except for thread context, which is a stub loader there.

Confidence: high. There is a deterministic unit reproducer for Go, Python, V8,
Perl and thread context, an end-to-end reproduction with a real profiler for
Python and Go, and a prototype fix that makes both pass.

Three related findings:

- Same binary, PIE: a PIE interpreter that execs itself, or a reused PID that
  runs the same PIE binary, keeps the old instance, because the file key
  matches. That instance's proc data holds the old load bias. This is verified
  end to end: python3.11 (PIE) exec'ing python3.11 gets
  ERR_PYTHON_BAD_AUTO_TLS_KEY_ADDR on 237 of 238 samples. The second fix
  commit handles it. A non-PIE same-binary swap produced no wrong or missing
  frames in the controls.
- Wrong executable: interpreter frames are attributed to the wrong executable
  after PID reuse or exec. The cause is not stale proc data. HandleTrace looks
  up process metadata when the trace is processed, not when it was captured.
  Verified: python3.11 cpython frames reported with the executable `burn` (a
  native program) after PID reuse, and python3.12 frames reported as `perl`
  after an exec. The fixes here do not change this. The stale `py_procs[pid]`
  entry left behind by a python-to-perl exec (seen by the race hunt for 1-2 s)
  lasted under 0.1 s here and produced no cpython frames on the perl image.
- Two instances of one type in one process, for example python3.12 dlopening
  libpython3.11, share one proc data entry. While both are loaded the entry
  belongs to the instance that attached last, and unloading that library
  deletes the entry while the other instance stays attached. Verified with a
  unit test. It is also seen on this box from another workload, and it is not
  fixed by either commit.

## Mechanism, from the source (36fadc88)

1. `SynchronizeProcess` (processmanager/processinfo.go) walks the mappings. A
   mapping whose (vaddr, length, device, inode) does not match an old mapping
   goes through `newFrameMapping`, which, under pm.mu, calls `handleNewInterpreter`
   for files with interpreter data. `handleNewInterpreter` returns early only if
   `pm.interpreters[pid][oid]` exists for the same OnDiskFileIdentifier.
   Otherwise it calls `Attach` and `UpdateLibcInfo`, which write
   `UpdateProcData(type, pid)`.
2. After the walk, `processRemovedInterpreters(pid, interpretersValid)` detaches
   every instance whose file is no longer mapped. For the old binary of the same
   type, `Detach` calls `DeleteProcData(type, pid)`, keyed by PID only
   (processmanager/ebpf/ebpf.go, `pid32` key).
3. The new instance remains attached. Its write-once flags (`procInfoInserted`
   for Python and Perl, `mainMappingsInserted` for HotSpot) or its
   Attach-only write (Go, V8, PHP, BEAM, Ruby) mean nothing rewrites the entry.
   eBPF sees no proc data for the PID until it exits. At exit,
   `processPIDExit -> processRemovedInterpreters -> Detach` fails with
   ErrKeyNotExist.

PID reuse reaches this path when the reused PID is resynchronised before the
old process's exit was handled. The exit is reported by the
sched_process_free tracepoint as a PID event and handled asynchronously. If
`/proc/PID/maps` already shows the new process when that event is handled, the
process manager sees one processInfo whose mappings changed. The control test
shows that once the exit has been handled and ProcessedUntil has run, a reused
PID starts clean. Inferred from support/ebpf/sched_monitor.ebpf.c: with
`pid_namespace_translation_mode` other than none, exit notifications are not
sent at all. A reused PID is also live for CleanupPIDs, so in that mode every
same-type PID reuse takes this path.

## Evidence

All files are in `evidence/`. `base` is 36fadc88. `fix1` adds commit "Attach
new interpreters after detaching removed ones". `fix12` also adds "Re-attach an
interpreter mapped again at a new load bias".

### Unit reproducer (processmanager/interpswap_test.go, deterministic)

The test uses the real ProcessManager, the real loaders and live child
processes. A recorder with BPF hash map semantics stands in for the eBPF maps.
PID reuse is modelled by presenting a second live process under the first
one's PID. Each case is run for exec and for PID reuse.

| case | base | fix1 | fix12 | pyroscope_alloy 01c49966 | fork + port |
| --- | --- | --- | --- | --- | --- |
| Go (two copies of a Go binary) | fail | pass | pass | fail | pass |
| Python 3.11 -> 3.12 | fail | pass | pass | fail | pass |
| V8 (node with a copied libnode.so) | fail | pass | pass | fail | pass |
| Perl (copied perl binary) | fail | pass | pass | fail | pass |
| thread context (otel_thread_ctx_v1 in the exe, then in a linked lib) | fail | pass | pass | skip (stub loader) | skip |
| control: exit handled before reuse | pass | pass | pass | pass | pass |
| same PIE python3.11, exec and reuse | fail | fail | pass | fail | pass |
| two pythons in one process (gated) | fail | - | fail | - | - |

The recorded proc data operations show the order. Before the fix:
`UpdateProcData(new)` comes before the old instance's `DeleteProcData`, and the
final delete at exit fails with "key does not exist". The production error is
logged verbatim:

```
UpdateProcData(cpython, P), UpdateProcData(cpython, P), DeleteProcData(cpython, P),
DeleteProcData(cpython, P) -> failed to remove info: delete: key does not exist
level=ERROR msg="Failed to unload interpreter for PID P: failed to detach pythonInstance
from PID P: failed to remove info: delete: key does not exist"
```

With fix1 the order is Update(old), Delete(old), Update(new), Delete(new) for
all five types (unit-fix1.txt, unit-fix12.txt). Totals: base 5 pass and 12
fail; fix1 15 pass and 2 fail (the same-binary PIE cases); fix12 17 pass. The
fork fails 10 and skips 3; with the port it passes 14 and skips 3.

### End to end (real profiler, repro/issue-115/e2e)

The profiler samples only CPU 15 at 97 Hz with error frames on. The workloads
are pinned to CPU 15. Phase A is before the exec or reuse, phase B after it.
Numbers are phase-B samples of the scenario's PID.

| scenario | base | fix1 | fix12 |
| --- | --- | --- | --- |
| py-exec-diff: python3.11 -> exec python3.12 | 249 samples, 0 cpython, 247 ERR_PYTHON_NO_PROC_INFO | 660/663 b_leaf | 650/651 b_leaf |
| py-reuse-diff: python3.11 reaped, python3.12 on the same PID | 156 samples, 155 ERR_PYTHON_NO_PROC_INFO | 491/493 b_leaf | 485/486 b_leaf |
| go-reuse-diff: burngo-a reaped, burngo-b on the same PID | label issue115=b on 1/100 | 94/94 | 96/96 |
| go-exec-diff: burngo-a -> exec burngo-b | label b on 12/105 (93 lost after the resync) | 63/63 (no resync, see below) | 74/74 (no resync) |
| py-exec-same-pie: python3.11 -> exec python3.11 | 238 samples, 0 cpython, 237 ERR_PYTHON_BAD_AUTO_TLS_KEY_ADDR | 227 ERR_PYTHON_BAD_AUTO_TLS_KEY_ADDR | 603/604 with cpython frames, 0 Python errors |
| control py-exec-same (non-PIE python3.12 -> itself) | 641/643 b_leaf | 638/639 | 663/665 |
| control py-reuse-same | 491/491 | 484/485 | 496/497 |
| control go-exec-same | 64/64 labelled | 71/75 | 63/65 |
| py-exec-perl: python3.12 -> exec /usr/bin/perl (separate run) | 0/367 cpython, 364 perl | - | 0/354 cpython, 353 perl |
| "Failed to unload interpreter" for the scenario PIDs | 4 (py-exec-diff, go-exec-diff, py-reuse-diff, go-reuse-diff) | 0 | 0 |

Profiler-wide metric deltas per scenario agree. For py-exec-diff,
bpf_python_errors_no_proc_info grows by 883 on base and 0 with the fix. For
py-exec-same-pie, bpf_python_errors_bad_auto_tls_key_addr grows by 890 on base,
885 with fix1 and 0 with fix12 (e2e-*.txt). Raw sample lines are in
e2e-base.py-exec-diff.samples.jsonl (`abort-marker:err=2001`, i.e.
ERR_PYTHON_NO_PROC_INFO) and e2e-fix12.py-exec-diff.samples.jsonl (b_leaf frames).

Caveat on go-exec-diff: burngo-a and burngo-b are non-PIE builds with the same
layout. After the exec, the new image sits at the old addresses, so nothing may
trigger a resync. In the fix1 and fix12 runs no resync happened during the
15 s: every phase-B sample still carries the executable burngo-a. Labels kept
working there only because the old instance's Go offsets are identical. Those
two runs therefore do not exercise the fix for Go exec. That case is covered by
go-reuse-diff and by the unit test. In the base run a resync happened, and from
then on the labels were missing. This is the limitation noted in
SynchronizeProcess: an exec is invisible until a sample hits an unknown
address. Until then, the old binary's file and symbols are used for the new
binary's code.

The fix1 run's script was edited while it was running (adding the nopie
scenario). Bash then failed on a syntax error after the last scenario, so that
run has no `final` metrics snapshot or DONE line. All scenarios completed and
the collector shut down normally.

The whole box is affected too. During the base run, the profiler logged 68
"Failed to unload interpreter" lines for 24 other PIDs on this machine (the
race-hunt workloads).

## Affected interpreters

The following are verified. In the unit test, the old instance's Detach
deletes the new instance's entry:

- Python: e2e shows ERR_PYTHON_NO_PROC_INFO on all samples after the swap.
  pythonInstance writes the entry in updateProcInfo, then sets
  procInfoInserted and gilstateSettled, and SynchronizeMappings returns early
  from then on. The loss is permanent.
- Go: Attach writes go_procs (offsets for labels and TLS) and Detach deletes
  it. In e2e, goroutine labels are lost after the swap. Go frames themselves
  are still unwound and symbolized, because they do not need go_procs.
- V8: Attach writes V8ProcInfo and Detach deletes it. Detach also deletes the
  old instance's JIT prefixes. Those are keyed by PID and prefix, so they
  collide only if the new process maps JIT code at the same addresses
  (inferred, not tested).
- Perl: the entry is written once (procInfoInserted) and deleted in Detach.
- Thread context (OTEP 4947 `otel_thread_ctx_v1`): Attach writes the entry, or
  UpdateLibcInfo does once DTV info arrives, and Detach deletes it. The race
  hunt's w2-threadchurn workload (round r02) hit this. An exec from a worker
  thread replaced an image whose `otel_thread_ctx_v1` lived in one module (a
  dlopen'd big-TLS library) with one that has it in another (the executable or
  a linked library). The profiler logged "Failed to unload interpreter for PID
  N: failed to remove info: delete: key does not exist" for that PID 2 s
  later. The unit case reproduces it with an executable that defines the
  variable exec'ing one that gets it from a linked TLSDESC library: on base the
  new image is left without thread-context proc data, for both exec and PID
  reuse, and both fixes pass. Without that entry, eBPF reads no thread context
  (trace and span IDs, thread labels) for the process (inferred from
  maybe_add_thread_context_info).

The following are inferred from Attach and Detach, with the same pattern and
not run:

- PHP: Attach writes and Detach deletes. The opcache instance is separate.
- BEAM: Attach writes and Detach deletes.
- Ruby: Attach writes. Detach deletes the entry and the JIT prefixes. Ruby
  rewrites the entry when the JIT range changes or late DTV info arrives, so it
  can recover partly.
- HotSpot: the entry is written once in SynchronizeMappings
  (mainMappingsInserted), and Detach deletes it and the prefixes.

Not affected: .NET and LuaJIT. Their Detach does not delete PID-keyed proc
data.

Realistic triggers (inferred): Go wrappers that exec a Go server, such as gosu,
su-exec or custom entrypoints; version launchers that exec another Python; and
PID reuse on busy hosts or with PID namespace translation.

## The same-binary case

If the swap keeps the same file (same device and inode), handleNewInterpreter
keeps the old instance.

- PIE interpreters: bias-relative fields in the proc data stay at the old load
  address. Python's AutoTLSKeyAddr and NoneStructAddr are examples. So are
  PHP's executor globals, Ruby's current_ctx_ptr, BEAM's addresses and V8's
  isolate group when leaptiering is used. Verified for python3.11 (uv build,
  PIE), both exec and PID reuse: unit test, and e2e with
  ERR_PYTHON_BAD_AUTO_TLS_KEY_ADDR on 237 of 238 samples. Debian's libnode.so
  is also position independent and loads at a random base, so node execing node
  keeps a V8 instance with the old bias. The Node 22 V8 proc data has no
  bias-relative field without leaptiering (inferred).
- Non-PIE interpreters, for example python3.12 from uv: nothing in the proc
  data depends on the old process, and the controls show no wrong or missing
  frames (py-exec-same 641/643, py-reuse-same 491/491, go-exec-same 64/64). The
  kept instance still carries per-process caches, such as the Python
  code-object cache keyed by address. A stale hit needs a code object at the
  same address with the same checksum. I did not observe one, and I consider
  the risk low but not zero (inferred). Detecting this case needs exec
  detection (a sched_process_exec hook), as the SynchronizeProcess comment
  already says.

## Wrong executable for interpreter frames

HandleTrace calls metaForPID(pid) when the trace is processed. Samples captured
before a PID switches binaries, but processed after SynchronizeProcess updated
info.meta, get the new executable. Samples of the new process captured before
the resync get the old one. All three e2e runs show it, unaffected by the fix:

- "python3.11 frames on exe burn": 2 samples on base, 6 on fix12. A native
  program reused the PID of a python3.11 process.
- "python3.12 frames on exe burn-nopie": 3 samples (e2e-base-nopie.txt).
- "python3.12 frames on exe perl": 5 samples on base, 2 on fix12, after an exec
  (e2e-*-perl.txt).
- Also python3.11 frames on python3.12, and burngo-a frames on burngo-b.

This matches the race-hunt observation of cpython frames on non-Python
executables. I also tested the other possible mechanism, where stale proc data
and stale pid_page_to_mapping_info make the native process unwind through
Python. I used a non-PIE python3.12 replaced by a non-PIE native burner, both
at 0x400000. It produced no cpython frames for the native process (0 of 73
phase-B samples on base). The attribution comes from the timing of the
metadata lookup, not from the proc data bug.

The race hunt's w3-fakeinterp workload (round r02) reported a second effect.
After a python-to-perl exec on one PID, `py_procs[pid]` stayed for about 1-2 s
(bpftool lookups), and the sink showed 13.4k cpython frames under
"python3.12", which in those exec chains was a copy of perl. I checked both
parts with the py-exec-perl scenario. `e2e/poll_procdata.py` looks up my
profiler's `py_procs[pid]` every 100 ms.

- The entry was present in 38 of 39 polls before the exec and absent from the
  first poll after it, at +0.05 s on base and +0.07 s on fix12
  (e2e-*-perl.poll.txt). The window is the exec-detection latency: an exec is
  invisible until a sample of the new image hits an unknown address and the
  PID is resynchronised. Perl is PIE, so that happens almost at once here.
  Under the race hunt's load (a race-build profiler, a long PID event backlog)
  it plausibly takes 1-2 s. I could not reproduce that duration on an idle
  profiler.
- During the window no sample of the perl image carried cpython frames: 0 of
  367 phase-B samples on base, 0 of 354 on fix12, all identified by comm
  `perl`. For the Python unwinder to run on the new image, a PC of the new image
  would have to fall inside a stale Python-marked range in
  pid_page_to_mapping_info. Otherwise the native unwinder reports an unknown
  mapping and triggers the resync. The non-PIE nopie scenario tried that overlap
  and also produced none.
- The cpython frames reported under the new executable are explained by the
  timing of the metadata lookup above: samples of the python image processed
  after the resync. In w3's chains the perl copy was named python3.12, so comm
  could not tell the two images apart. Deep recursive Python stacks make
  13.4k frames a few hundred samples.

So the stale entry is real, but I found no evidence that it produces frames on
the new image. The wrong-executable cpython frames come from the metadata
lookup. Both effects are independent of the ordering bug and of the fixes.
Detecting exec in eBPF would shrink both windows: a sched_process_exec hook
that reports the PID for an immediate resync. It would also cover the non-PIE
same-binary case. A fix for the attribution would capture metadata per
process incarnation, for example by keeping the old processInfo until
ProcessedUntil passes the swap time, as is done for exits.

## Two instances of one type in one process

With fix1, and with both fixes, this box's other workloads still produced
"Failed to unload interpreter ... pythonInstance" lines: 30 lines for 6 PIDs,
and 23 lines for 7 PIDs (68 lines for 24 PIDs on base). The stack is
`processRemovedInterpreters <- SynchronizeProcess`, not exit, and the lines
repeat on the same PIDs. The one PID with a logged file belongs to the race
hunt's "fakeinterp" workload, which runs copied libpython builds. I infer that
these processes have more than one Python instance at once, but I did not
inspect them. A unit test
reproduces this (unit-coexisting-*.txt): python3.12 dlopens libpython3.11, so
the entry now holds libpython3.11's data and python3.12 is unwound with 3.11
offsets. After dlclose, Detach deletes the entry and python3.12 has none.

The reordering cannot fix this, because both instances are valid at the same
time. A fix needs ownership-aware proc data. One way: the process manager hands
each instance an EbpfHandler wrapper that records the last writer per (PID,
type), turns DeleteProcData into a no-op for non-owners, and asks a surviving
instance to publish again when the owner goes away. Another way is to attach
only one instance per type and PID. This is left as a recommendation.

## Fix

Prototype commits on this branch:

1. "Attach new interpreters after detaching removed ones".
   `newFrameMapping` no longer attaches. It returns a `pendingInterpreter`
   (file id, bias, data). After `processRemovedInterpreters`, still under
   pm.mu, `SynchronizeProcess` calls `handleNewInterpreter` for the pending
   ones. Anonymous-mapping interest is ORed in afterwards, and the mappings
   retained in the first pass are flushed (`interpreterMappings.enable()`), so
   SynchronizeMappings sees the same mappings as before. As a side effect, a
   new instance now always sees the libc info of the whole maps walk at Attach.
   This fixes exec and PID reuse across different files, for every interpreter
   whose Detach deletes PID-keyed proc data.
2. "Re-attach an interpreter mapped again at a new load bias".
   If an attached interpreter file has no unchanged mapping left, its removed
   mappings had one bias, and it is now mapped at a different bias, it is
   dropped from `interpretersValid`. The old instance is then detached and a
   new one attached by the step above. This fixes the PIE same-binary exec and
   PID reuse cases. A non-PIE same-binary swap keeps the instance as before.

Checks: `go vet` and `go test ./processmanager/...` pass. A subset of
tools/coredump TestCoreDumps passes with both commits: python311, python3.14,
python3.15-embed-shared-dlopen, go-cgo, node211, ruby-3.1.4, java20, php-8.3.6,
perl536, beam27 and dotnet8. evidence/pyroscope_alloy-port.patch is the same
change on 01c49966. Two hunks needed hand-merging because of the fork's
`attachProbesForMapping` signature. With it, all unit cases pass on the fork.

Recommendation: take commit 1 as the fix for this issue. It is small, local to
SynchronizeProcess and covers all affected interpreters. Commit 2 is a cheap,
separate improvement for PIE interpreters. Track the coexisting-instances case
and the executable attribution separately. I would not silence the "key does
not exist" error by ignoring ErrKeyNotExist in Detach: it is the only visible
symptom of these bugs.

## What is verified and what is inferred

Verified by running:

- the mechanism and the operation order (unit, Go, Python, V8, Perl, thread
  context);
- missing Python frames and lost Go labels after exec and after PID reuse
  (e2e);
- the control (exit handled first) is clean;
- the same-binary PIE staleness (unit and e2e);
- the fork behaves the same, and the fix works there (unit);
- wrong-executable attribution after reuse and exec (e2e);
- the stale `py_procs[pid]` window after a python-to-perl exec, and that it
  produced no cpython frames on the perl image (e2e, idle profiler);
- coexisting same-type instances losing proc data (unit);
- both fixes (unit and e2e), and the coredump subset.

Inferred from code, not run:

- PHP, BEAM, Ruby and HotSpot;
- the 1-2 s stale window under the race hunt's load, which comes from w3's
  bpftool measurements; here it lasted under 0.1 s;
- V8 JIT prefix collisions;
- the PID namespace translation mode always taking this path;
- the stale-cache risk for non-PIE same-binary swaps;
- the real-world triggers listed above.
