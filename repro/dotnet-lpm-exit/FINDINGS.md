.NET pid_page_to_mapping_info entries at process exit, and the "batch delete: key does not exist" errors

Result in short

Lead 1 is a real bug, confirmed with a unit test and end to end with a real .NET 8
process. The .NET interpreter never deletes the pid_page_to_mapping_info prefixes it
inserts for its JIT/stub/R2R ranges. They outlive the process, and a process that
later gets the same PID has native code that lies under them routed to the .NET
unwinder: 43 to 77% of its samples were lost in the runs. Same on main (36fadc88)
and pyroscope_alloy (01c49966).

Lead 2: the errors have two causes, and neither is .NET. Every one of the ~38,000
lines per 29 min seen by the issue 123 agent (all four builds) came from the race
hunt's node + hugemaps-preload processes, i.e. issue 125. The second cause is
independent of issue 125: when a native pid_page_to_mapping_info insert fails
(map full, or a bias that does not fit), SynchronizeProcess still records the
mapping as synchronized. It never retries the missing prefixes, and it deletes
them when the mapping goes away. On this box today that produced 152,068 errors in
20 minutes from 135 different executables, because the race hunt's r09 `lpmfill`
workload fills the map. Same on pyroscope_alloy.

Prototype fixes for both are on this branch, as separate commits. Before the fixes
all three unit reproducers fail on main and on pyroscope_alloy; with the fixes they
pass. The end-to-end checks pass with the fixes too.


Lead 1: .NET prefixes are never deleted

Root cause

- interpreter/dotnet/instance.go addRange inserts the prefixes of every range
  section, stub range list and R2R image with UpdatePidInterpreterMapping
  (prog 8, or 9 for .NET 10). It records them in i.ranges, which nothing else reads
  for deletion.
- dotnetInstance has no Detach on main: #1983 (7a4766fe) removed the only one,
  which deleted the per-PID proc data. InstanceStubs.Detach is a no-op.
  pyroscope_alloy still has the old Detach, which only calls
  DeleteProcData(libpf.Dotnet). No code path has ever called
  DeletePidInterpreterMapping for .NET (`git log -S` on interpreter/dotnet).
- processPIDExit deletes only the dummy prefix and the prefixes of the native
  file mappings in info.mappings, then calls Detach through
  processRemovedInterpreters. So the .NET prefixes stay in the map for good.

Consequences

1. Leak. Every exited .NET process leaves its prefixes behind: 15 to 49 per run
   for a .NET 8 console app that spins in one method (evidence/e2e-runs.txt).
   Bigger apps have more code heaps and stubs (inferred, not measured). The map
   holds 2^(20+map_scale_factor) entries, about 1M by default. A host that runs
   many short-lived .NET processes (dotnet CLI, build servers, test runners) fills
   it eventually. That turns into cause B of lead 2 for every other process (failed
   inserts, native frames lost). The fill rate is inferred from the per-process
   count; I did not fill a real map with .NET processes.
2. Wrong routing after PID reuse. The leftover keys belong to the PID, so a new
   process with the same PID inherits them. Where its code lies in a leftover
   range, the longest-prefix match picks the .NET entry over its own coarser
   native prefix (.NET ranges are small and so have long prefixes). Verified end
   to end (below). A reused PID that is a .NET process again also cannot insert
   its own entry where a leftover key matches exactly (UpdateNoExist), so stale
   bias and header-map values would win (inferred; ASLR makes exact collisions
   rare).

Verified

1. Unit test interpreter/dotnet/lpm_detach_test.go. TestDotnetDetachRemovesLPMPrefixes
   builds a stub range list, lets the instance insert its prefixes (10), calls
   Detach and checks the map. Unfixed (evidence/unit-base.txt): "after Detach: 10
   prefixes left for PID 4242; lookup(0x7f1234560010) routed=true prog=8" -> FAIL.
   Same on pyroscope_alloy (evidence/unit-pyroscope_alloy-01c49966-base.txt).
2. End to end, e2e/run.sh: a real profiler (non-race build of this tree, own
   bpf_fs_root, CPU 12 only) and a .NET 8 app in mcr.microsoft.com/dotnet/sdk:8.0
   (--pid=host). Then a native process reuses the PID with clone3(set_tid) and
   spins in a 2 MiB NOP sled of libsled.so mapped over the window that held most
   .NET entries. Six unfixed runs (evidence/e2e-runs.txt, details in
   evidence/e2e-base and e2e-base-4):
     live:  15-49 .NET entries; 15 s after exit: all still there, native ones and
            the dummy gone (e.g. 46/130 -> 46/46)
     reuse: 224-399 of the 512 sled pages resolve to the .NET unwinder; 620-1125
            of ~1450 samples (43-77%) end as ERR_DOTNET_BAD_FP (6001);
            bpf_dotnet_attempts +1120 and bpf_errors_empty_stack +1122 during the
            reuse phase of e2e-base; the rest are correct libsled.so frames
     after the reuse process exited: the same .NET entries are still there
   pyroscope_alloy 01c49966 (evidence/e2e-alloy-base): same leak (16/80 -> 16/16),
   224/512 pages misrouted, and 657 of 1454 samples end as ERR_DOTNET_NO_PROC_INFO
   (6000). Its .NET unwinder checks the per-PID proc data first, which Detach did
   delete.
3. With the fix (evidence/e2e-fix3-4, e2e-fix3-5, e2e-alloy-fix, plus the three
   side-by-side rounds and three runs of an earlier fix version): 0 entries after
   exit in every run; during reuse all 512 sled pages are native, no .NET attempts,
   1439-1451 of 1441-1454 samples are libsled.so frames (the rest kernel), 0 .NET
   errors.

Fix (commit "Delete .NET pid_page_to_mapping_info prefixes when the instance detaches")

- dotnetInstance.Detach deletes the prefixes recorded in i.ranges, under i.mu, and
  ignores ErrKeyNotExist. That error is expected at exit when a native mapping
  had overwritten a .NET key (processPIDExit deletes the native keys first).
- addRange records only the prefixes whose insert succeeded, so Detach does not
  delete keys it never owned. It also appends to an existing i.ranges entry,
  because addRangeSection calls addRange twice for one range section (stub
  RangeList, then code heap or R2R module) and the second call's inserts fail
  with key-exists. A first version of the fix overwrote the entry there;
  TestDotnetDetachAfterDoubleAddRange covers that case.
- For pyroscope_alloy the existing Detach keeps its DeleteProcData call
  (pyroscope_alloy/fix.patch).

Not fixed, inferred from the code and not tested: i.ranges is never pruned while
the process lives. When .NET frees a code range (collectible AssemblyLoadContext
unload, stub heaps) and the address is reused, the old .NET prefixes keep routing
there until the process exits. Native file mappings overwrite exactly matching keys
(UpdateAny), but longer .NET prefixes inside a native range still win the lookup.
Pruning needs a "seen this sync" generation per range, like V8's, and that brings
in the ownership problem of issue 125. So it should be done together with the
issue 125 fix.


Lead 2: where "Failed to delete mappings for PID N: batch delete: key does not exist" comes from

The message is logged only by processRemovedMapping, when a native mapping is
removed at a sync or at exit and at least one of its prefixes is missing. The
dummy-prefix delete logs a different message. The real handler falls back to
single deletes after BatchDelete stops, so nothing leaks. Something deleted the
key earlier, or it was never inserted.

Breakdown (lead2_breakdown.py, evidence/lead2/breakdown-racehunt-and-issue123.txt)

  issue 123 churn1 logs, 16:37-17:07 UTC, race-hunt round r07:
    base 38467, fixcount 38897, alloy-base 38376, alloy-fixcount 38636 lines.
    100% from 12-14 PIDs, every one a w1-hugemaps "N" worker (node with the hugemaps
    preload, r07/w1-hugemaps/logs/N.log). The top five PIDs give 38,260 lines.
    -> issue 125 (V8 deletes native keys after anon->file reuse).
  race profiler r07 inst-28/29: 545 + 1094 lines, 26 PIDs, all node+hugemaps.
    The race profiler logs with zap sampling, so it under-counts.
  race profiler r08 inst-31: 7 lines. 4 from fuzzed Go ELFs of r08 w3-errorprovoke,
    each preceded by "Failed to update pid_page_to_mapping_info ... unsupported bias
    value (too large)"; 2 from the issue 125 e2e node processes (713701, 747571);
    1 unattributed (401959, no other log line).
  my diagnostic profiler, this tree + diag/diag.patch, all CPUs, 18:15-18:50 UTC,
  round r09 (evidence/lead2/diag-run-summary.txt):
    152,068 lines (0 in the first 15 min; they start once the map is full).
    100% for PIDs whose insert had failed with "no space left on device" (152,113
    insert failures). 151,753 of the missing keys had never been inserted; the
    other 315 were last removed by an earlier native delete of an older mapping
    of that PID at the same address. 0 were deleted by an interpreter. 145,761 lines
    are lpmfill itself (r09 w3-pidreuse maps its ELF thousands of times to fill the
    map); the rest are node, python, java, coreutils, curl, udevadm... 135
    executables.

So the lead's "not only from Node processes" does not hold for the issue 123
numbers: those are all node. It does hold on the box today, through cause B.
.NET contributes nothing directly, because its keys are never deleted. Indirectly
its leak fills the map, and a full map is what drives cause B.

Cause A: issue 125 (V8 deletes native keys). Already reproduced and fixed on
kk/v8-lpm-key-conflict-investigation. Nothing new here.

Cause B: a failed native insert is recorded as success

- processNewMapping (processmanager/processinfo.go) stops at the first
  UpdatePidPageMappingInfo error and returns the count, but SynchronizeProcess
  keeps the mapping in info.mappings exactly as if it were complete.
- Later syncs see an unchanged mapping (same vaddr, length, inode), reuse the
  cached FrameMapping and never insert the missing prefixes again. PCs in the
  uncovered part end in ERR_NATIVE_NO_PID_PAGE_MAPPING (4012) and keep
  requesting resyncs that change nothing, for as long as the mapping lives.
- When the mapping goes away, processRemovedMapping deletes all its prefixes,
  including the ones that were never inserted: "key does not exist".
- Triggers seen: ENOSPC when the map is full (r09 lpmfill; also the end state of
  the .NET leak), and "unsupported bias value (too large)" when an ELF segment's
  vaddr is above the mapping address (r08 fuzzed binaries; deterministic, so it
  can never succeed).

Verified

1. Unit test processmanager/lpm_insert_failure_test.go: real SynchronizeProcess and
   processPIDExit on a fake map with a capacity (ENOSPC when full). Unfixed
   (evidence/unit-base.txt): sync 1 with the map full inserts 2 of 5 prefixes of
   libz; sync 2 with space again still has 2 of 5 ("missing prefixes are never
   retried"); exit returns three "batch delete: key does not exist" -> FAIL. Same on
   pyroscope_alloy.
2. End to end, insertfail/run.sh, with an ELF linked at 0x1000000000000 and mapped
   at 0x7e0000000000. Unfixed (evidence/insertfail-base): one insert failure, 9
   resyncs that add nothing, 762 samples err=4012, and at exit "Failed to delete
   mappings for PID 2680792: batch delete: key does not exist".
3. The diagnostic run above: the failure in the wild, at scale.

Fix (commit "Retry failed native pid_page_to_mapping_info inserts and do not delete keys that were never inserted")

- Mapping gets an lpm state: complete, incomplete (an insert failed: retried at the
  next sync of the PID, and on removal ErrKeyNotExist is expected and logged at
  debug), or none (the bias cannot be encoded: checked once before inserting
  anything; nothing is inserted, nothing is deleted).
- SynchronizeProcess carries the state over for unchanged mappings and re-queues
  incomplete ones. mpAdd now holds indices instead of pointers, because the state
  is written back and the mappings slice can still grow while it is filled (a
  pointer taken before a reallocation would write to the old array).
- Unit test passes (evidence/unit-fix.txt). insertfail e2e with the fix
  (evidence/insertfail-fix): the bias error is logged once and no delete error
  appears at exit. Samples still end in 4012, because a bias of that size cannot
  be represented.
- Known gap: a retry re-inserts prefixes that already exist (UpdateAny) and counts
  them again in pidPageToMappingInfoSize, which already drifts today. Retrying
  every sync of a PID while the map stays full costs one failing update per
  incomplete mapping per sync; the resyncs are already rate limited by
  reported_pids.


Side observations (not fixed)

- .NET frames stay unsymbolized for the process lifetime when the last sync ran
  before the app's assemblies were mapped. dotnetInstance.Symbolize finds the
  module through i.mappings, which is only refreshed at a sync. "failed to find
  mapping for address" does not request a resync, and the JIT ranges are already
  covered, so no other trigger comes. In the separate runs it hit 4 of 5 fixed
  runs and 1 of 6 unfixed ones (plus the pyroscope_alloy base run). Each time the
  last live sync came 5-35 ms after the container started, app.dll was missing
  from the instance's PE list, and 1924-1932 of ~1940 .NET samples were
  unsymbolized (dotnet:0x0). Runs whose last sync came 52 ms or later were fine.
  That ratio looked suspicious, so I ran an unfixed and a fixed profiler side by
  side on the same .NET process, three rounds (evidence/e2e-side-by-side/summary.txt).
  Symbolization failures, unfixed vs fixed: 726 vs 0, 2342 vs 3818, 3506 vs 3520.
  Both builds hit it on the same workload, so it depends on each profiler's sync
  timing, not on the fix. Requesting a resync when Symbolize misses a PE would
  fix it.
- bpftool can return the same LPM key several times when the trie changes during
  the dump (seen as 315 "entries" that were 15 unique keys); ppmi.py de-duplicates.
- The issue 123 FINDINGS figure is per profiler. The race profilers log with zap
  sampling on, so their counts are much lower for the same events.


What is verified and what is inferred

Verified: the .NET leak at exit on main and pyroscope_alloy (unit + e2e); wrong
routing and sample loss for a PID-reuse process (e2e, both trees); the attribution
of every logged lead-2 line in the issue 123 logs, the r07/r08 race logs and my
diagnostic run; cause B (unit + e2e) and that it alone explains the 152,068 lines
of the diagnostic run; that both fixes make the reproducers pass.

Inferred: how fast real .NET workloads fill the map, and what fraction of real
PID reuses land on leftover ranges; stale .NET routing inside a live process after
code ranges are freed; the size of the cause-B effect outside the race hunt (it
needs a full map or an unusual ELF).


Recommendation

1. File the .NET leak (lead 1) as a bug for both trees. The Detach fix is small and
   low risk.
2. File cause B separately: failed native inserts should be retried, not recorded
   as done. Without it, any map-full episode (from the .NET leak, or a process with
   huge numbers of mappings) leaves native mappings uncovered until they change,
   and logs a flood of "key does not exist" when they go away.
3. Lead 2 needs no new issue beyond these two: what remains is issue 125.
