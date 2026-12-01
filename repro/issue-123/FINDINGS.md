# Issue 123: executable references leak when /proc/PID/maps fails partway through SynchronizeProcess

grafana/opentelemetry-ebpf-profiler#123. Base: open-telemetry main 36fadc88.
Also checked: pyroscope_alloy 01c49966. Branch: kk/issue-123-eim-refcount-leak.

## Root cause

`SynchronizeProcess` builds the new mapping set inside the `IterateMappings`
callback. For every new executable mapping, `newFrameMapping` calls
`pm.eim.AddOrIncRef` and the mapping is appended to `mappings` and `mpAdd`.
Those references are released only through published mappings
(`info.mappings`): by `processRemovedMapping` on a later sync, or by
`processPIDExit`.

When `IterateMappings` returns an error after the callback has already run,
`SynchronizeProcess` returns before publishing:

- ESRCH (default branch) and ENOENT: `processPIDExit(pid); return`.
  `processPIDExit` releases the old `info.mappings` only.
- EACCES: `return`.
- `process.ErrNoMappings`: `RemoveReportedPID(pid); return`.

The references in `mpAdd` are dropped without a `DecRef`. Their counts never
reach zero, so the executables never enter `unusedExecutables`, and
`CleanupUnused` never unloads them. The `exe_id_to_N_stack_deltas` outer
entry and its inner map stay in eBPF, and the eim entry (with its
interpreter `Data`, for example Go's open pclntab) stays in memory for the
life of the profiler. Any later process that maps the same file reuses the
entry, so nothing breaks functionally. The cost is unbounded growth with
every unique executable that is caught this way, against outer maps that
hold 4096 entries per size class.

How the error arises in practice (kernel `fs/proc/task_mmu.c`; from my
reading of recent kernels, not checked against the 7.0 source on this box,
but the e2e results below match it in every detail): every
`read()` of /proc/PID/maps that has to produce new records calls `m_start`,
which does `get_proc_task()` and returns `-ESRCH` once the task is reaped.
The exception is a read after the previous one has already reached the end
of the VMA list (`last_addr == -1`), which returns EOF without looking at the
task. So the leak needs (1) a new executable mapping referenced in an earlier
chunk, (2) more records left to read, and (3) the process reaped between the
two reads. With the 4 KiB scanner buffer on main, (2) means maps text larger
than 4 KiB. pyroscope_alloy reads with a 256-byte buffer (`bufPool`,
`mappingParseBufferSize = 256`), so nearly every process is exposed. A
3.1 KiB maps file takes 2 reads on main (the second is the EOF read, no
window) and 16 reads on pyroscope_alloy (measured with
`readcount_test.go.txt`).

Confidence: high. The unit test isolates the missing `DecRef`, and the
e2e shows the leak in real collectors with exact per-victim correspondence.
The fix makes both go away on main and on pyroscope_alloy.

## What was verified

1. Deterministic unit test (`processmanager/syncleak_test.go`, first commit).
   Real `ProcessManager` and `ExecutableInfoManager`, the Go interpreter
   loader (the test binary is Go, so interpreter instances are attached), a
   counting probe attacher, and an eBPF handler that mirrors
   `exe_id_to_stack_deltas` and per-PID proc data. The fake process delivers
   2 of 3 executable mappings to the callback and then returns ESRCH,
   ENOENT, EACCES or `ErrNoMappings`. After exit handling, `ProcessedUntil`
   and `CleanupUnused(0)`:
   - base 36fadc88: all 10 failing-path subtests fail with the referenced
     executables still in `exe_id_to_stack_deltas` (2 for a first sync, 1 for
     a resync that saw one new library, 2 when a later good sync follows the
     EACCES/ErrNoMappings failure). The no-error control passes.
     (evidence/unit-base.log)
   - Nothing else leaks in those tests: interpreter instances, proc data,
     attached probes and processInfo are all gone after exit. Only the eim
     references stay.
   - fix: all pass; `go test -race ./processmanager/... ./process/...` passes.
     (evidence/unit-fix.log)
   - pyroscope_alloy 01c49966, same test ported
     (`pyroscope_alloy/syncleak_test.go.txt`): same 10 failures; with the
     same fix patch all pass. (evidence/unit-alloy-base.log,
     unit-alloy-fix.log)

2. End-to-end with real collectors, deterministic trigger (`run.sh`,
   `fanodrv`). Each profiler is pinned to its own CPU with its own
   `bpf_fs_root`. fanotify `FAN_OPEN_PERM` holds the profiler's 3rd open of a
   victim's ELF (the FileID open in `getELFInfo`, the last one before
   `AddOrIncRef`). While the profiler is blocked, the victim is SIGKILLed and
   reaped, then the open is allowed. Victims are unique static copies; padded
   ones map 200 extra regions (maps > 4 KiB), controls are unpadded
   (< 1 KiB). Presence is checked by FileID in the profiler's
   `exe_id_to_*_stack_deltas` outer maps. `ExecutableUnloadDelay` is not
   configurable in the collector (5 min), so the checks wait out real ticks.
   The first tick that can unload a victim released at T0+TR is the first
   multiple of 300 s that is at least TR+300.

   Victims still in `exe_id_to_*_stack_deltas` (padded out of 16, controls
   out of 8). "Triggered" means held, reaped, and the profiler then logged a
   maps read error for that PID.

   | Run | Build | Triggered (pad / ctl) | Maps error seen | Right after | 1st eligible tick (T0+600) | 2nd tick (T0+900) |
   |---|---|---|---|---|---|---|
   | e2e2 | main base 36fadc88 | 14 / 4 | pad: `read ...: no such process`; ctl: `open ...: no such file` (later resync) | 14 / 4 | 14 / 0 | 14 / 0 |
   | e2e2 | main fix | 13 / 7 | same | 13 / 7 | 0 / 0 | 0 / 0 |
   | e2e1 | main base | 14 / 7 | same | 14 / 7 | 14 / 0 | (check failed, see NOTE) |
   | e2e1 | main fix | 16 / 7 | same | 16 / 7 | (check failed) | 0 / 0 |
   | e2e-alloy | pyroscope_alloy 01c49966 | 14 / 7 | pad and ctl: `read ...: no such process` | 14 / 7 | 14 / 7 | 14 / 7 |
   | e2e-alloy | pyroscope_alloy + fix | 13 / 7 | same | 13 / 7 | 0 / 0 | 0 / 0 |

   (evidence/e2e1, e2e2, e2e-alloy: run.log, victim-errors.txt,
   *.presence.*.txt, *.fanodrv.log, *.victim-lines.log, configs)

   On main the controls fit in one read. The profiler got the whole list,
   published it (`+ PID`), and released it on exit, so they were unloaded at
   the first tick. On pyroscope_alloy the same 700-byte maps take several
   256-byte reads, so the controls hit ESRCH mid-read and leak too.

   In all 10 completed post-tick checks, the set of victims still present
   is exactly the set whose profiler log shows
   `removing pid due to mappings read error: read /proc/PID/maps: no such process`
   for unfixed builds, and empty for fixed builds (evidence/*/victim-errors.txt
   vs *.presence.t1/t2.txt). Victims marked
   NOT-TRIGGERED were not synced by that profiler within 20 s (PID event
   backlog on the busy host) and were never referenced.

3. Realistic churn (`churn.sh`): four collectors side by side for 29 min on
   CPUs 0-5 of this shared 16-core host (the 24 h race hunt workloads plus
   other agents), 19 Hz, no trigger. The "fixcount" builds are the fix plus
   one info line per abandoned pass listing the references it released, so
   each listed reference is one that the unfixed build of the same tree
   leaks for good. (evidence/churn1)

   | Build | ESRCH (29 min) | Abandoned passes with refs | References leaked by the unfixed build | Distinct executables pinned forever |
   |---|---|---|---|---|
   | main fixcount | 23 | 22 (0.8/min) | 226 (7.8/min) | 57 (2.0/min, about 118/h) |
   | pyroscope_alloy fixcount | 37 | 32 (1.1/min) | 311 (10.7/min) | 76 (2.6/min, about 157/h) |

   "Pinned forever" counts every distinct FileID, including ones like libc
   that stay loaded anyway while other processes use them. The harm is in
   the unique ones (per-build binaries, container copies, test
   executables), which would otherwise be unloaded. The leaked executables
   are real binaries and libraries: curl and
   libp11-kit, python3.14, gawk with libc, libm, libtinfo and libgmp, and the
   hunt's many-library workloads (`mmexit` and its `uNN` libraries, up to 42
   references in one pass). The rate scales with how often processes with
   large maps exit while being synced. On this host that happens mostly
   during the hunt's mass-exit phases, so it comes in bursts.

   The side-by-side comparison could not resolve the leak on its own. Each
   profiler races against different processes (only 3 of the 23
   base-only `exe_id` keys were among the fixcount releases), and
   `agent_num_exe_id_loaded_to_ebpf` (749 base vs 752 fixcount at the end)
   is dominated by executables still inside the 5-10 min unload window.
   The growth rate above therefore comes from the fixcount logs, not from
   the base gauge.

## Every early return in SynchronizeProcess and its callees

| Path | Reachable after callbacks ran? | What was left behind (base) | With the fix |
|---|---|---|---|
| `exitEvents[pid]` set: early return | no, before the callback | nothing | same |
| `getOrCreateProcessInfo` nil (dummy prefix update failed) | no, before the callback | nothing | same |
| ESRCH (default branch) | yes, the common case: task reaped between two maps reads | eim refs of `mpAdd` | released |
| ENOENT | in practice only from `open` of maps, before callbacks; mid-read only for other `Process` implementations | eim refs of `mpAdd` | released |
| other read errors (default branch, e.g. EIO, `bufio.ErrTooLong`) | theoretically; a maps line can't exceed 8 KiB because paths are ≤ 4 KiB | eim refs | released |
| EACCES | not for `systemProcess` as far as I can tell from the kernel source: permission is checked at open (`proc_mem_open`), not tested; possible for other `Process` implementations | eim refs; the PID stays tracked | released |
| `ErrNoMappings` | yes: zombie leader, `task/TID/maps` fallback read fails after delivering mappings (the error is folded into `ErrNoMappings`); the process can still be alive | eim refs; every later good sync references the same files again, so the leak is permanent | released |
| `ErrCallbackStopped` | the callback never returns false | treated as success, partial set published | same |
| 2nd `getOrCreateProcessInfo` nil after `processNewMapping` | not reachable: `pidToProcessInfo[pid]` is removed only by `ProcessedUntil` for PIDs in `exitEvents`, which only `processPIDExit` sets, on the same PID event goroutine | would leave refs and `pid_page_to_mapping_info` entries | unchanged (noted only) |

Other per-mapping state created inside the callback, on those paths:

- `pid_page_to_mapping_info`: not affected. `processNewMapping` runs only
  after the error switch, so an abandoned pass inserts nothing. The unit
  test asserts that only the dummy prefix was written, and this passes on
  base.
- Interpreter instances (`handleNewInterpreter`) and probe attachments
  (`attachProbesForMapping`): on ESRCH/ENOENT, `processPIDExit` detaches all
  of them (verified in the unit test: no instances, proc data at zero,
  attacher `Detach` called). On EACCES/`ErrNoMappings` the process is alive
  and they stay attached until exit. The next good sync finds the instance
  by OnDiskFileIdentifier and keeps it, and the attacher contract allows
  repeated `Attach`. That is stale but bounded per-PID state, not a leak.
  The anonymous-mapping interest bit is not pushed on these paths, and the
  next good sync updates it.
- `assignLibcInfo`, `elfInfoCache` (LRU) and `ReportExecutable`: per-PID or
  bounded, no leak.

With the fix, on the alive paths an interpreter instance can stay attached
while its executable's count drops to zero, so after 5 min `CleanupUnused`
can unload that executable's deltas and call `Data.Unload`. This is safe:
Go's `goData` refcounts its pclntab per attached instance, and every other
`Unload` implementation in this tree is empty. The
mapping is not in `pid_page_to_mapping_info` either, and the next good sync
reloads it.

## pyroscope_alloy (01c49966)

Same `SynchronizeProcess` error handling and `processPIDExit`, so the same
leak (unit test and e2e above). It is more exposed: its 256-byte maps read
buffer gives many more `m_start` calls per maps file, so small processes
leak too. In the e2e the unpadded controls (< 1 KiB maps) leaked on alloy
and not on main. Leaked executables there also keep their
`stack_delta_page_to_info` pages (`unloadDeltas` is never reached). The same
patch applies with offsets only and fixes it.

## Fix (second commit)

`releaseUnpublishedMappings(mpAdd)` DecRefs every newly referenced mapping
of the abandoned pass. It is called on the EACCES, `ErrNoMappings`,
ENOENT and default (ESRCH) paths, before `processPIDExit` where there is
one. Reused mappings (found in `mpRemove`) are not in `mpAdd`, so their
references stay owned by `info.mappings` and are released by
`processPIDExit` or the next sync. This is 19 lines and doesn't change the
behaviour of any successful path.

Alternatives considered: publishing the partial `mappings` before
`processPIDExit` would also release them, but on the alive paths it would
publish an incomplete set and drop the old mappings that were not seen yet
(their references would then leak through `mpRemove`). Rolling back
interpreter attachments on the alive paths is possible (detach instances
whose key is not backed by an old mapping) but is not needed for
correctness.

## Inferred, not verified

- That the hunt's r06 leak (16/16 padded copies stuck) is the same
  mechanism. It matches exactly (same path, same timing window), but those
  runs had no per-PID logs.
- Long-term effects of the outer maps filling up (4096 entries per size
  class, scaled by `map_scale_factor`) on very busy hosts. Not run to
  exhaustion.
- Memory cost per leaked executable in the profiler (eim entry, interpreter
  Data, e.g. an open Go pclntab). Not measured.

## Relation to the race hunt evidence

The hunt's r06 w1-oomkill report found this leak with an inotify timing
trigger (16/16 padded copies stuck after two ticks, 8/8 small-maps controls
unloaded). That matches main exactly: the controls fit in one read. The
profiler FINDINGS.md sections A0 (receiver killed by a malformed trace
record) and A7 (slow uprobe shutdown) are separate mechanisms and do not
interact with this one.

## Side observations (not this issue)

- "Failed to delete mappings for PID N: batch delete: key does not exist"
  errors from `processRemovedMapping` show up about 38,000 times in 29 min on
  every build, base and fix alike, concentrated on a few PIDs that are
  resynced thousands of times (evidence/churn1/side-observation-delete-errors.txt).
  Not investigated.
- The hunt's `w1-hugemaps` workload makes the profiler log about 900
  "Failed to map file offset" debug lines per second.
- With debug logging and zap's default sampling, per-PID debug lines are
  dropped once something floods the log. The e2e config disables sampling.
