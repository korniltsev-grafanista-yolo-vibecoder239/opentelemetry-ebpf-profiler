V8/native pid_page_to_mapping_info key conflict (race hunt r07, "batch delete: key does not exist")

Result: real bug, confirmed deterministically in a unit test and end to end with
a real profiler and node. Same code and same behaviour in pyroscope_alloy
(01c49966). A prototype fix (one reorder in SynchronizeProcess) makes the unit
reproducer and the end-to-end check pass.


Root cause

SynchronizeProcess (processmanager/processinfo.go) updates pid_page_to_mapping_info
in this order:

  1. processRemovedMapping for native mappings that disappeared (delete their prefixes)
  2. processNewMapping for new file-backed r-x mappings (UpdateAny of their prefixes)
  3. instance.SynchronizeMappings of every attached interpreter

V8 (interpreter/nodev8/v8.go SynchronizeMappings) claims every anonymous r-x
mapping, inserts its LPM prefixes with UpdatePidInterpreterMapping (UpdateNoExist)
and, at the end, deletes every prefix it owns that was not seen in this
generation with DeletePidInterpreterMapping, without checking whose entry the key
now holds. Native and interpreter entries share the same keys: both use
lpm.CalculatePrefixList over the mapping's address range, so the same range
gives identical keys.

When a range that V8 owned as anonymous r-x is reused by a file-backed r-x
mapping (same range, or any shared aligned block), the next sync does:

  step 2: native UpdateAny overwrites V8's keys with native entries (native now
          believes it owns them)
  step 3: V8 sees its anonymous mapping gone and deletes "its" stale keys, which
          are now the native entries

Consequences:

  - The file-backed mapping has no pid_page_to_mapping_info entry. Every sample
    with a PC in it ends in ERR_NATIVE_NO_PID_PAGE_MAPPING (4012); when the code
    is not the leaf, the stack is truncated at that frame.
  - It never heals while the mapping lives. Those samples make eBPF request
    resyncs (metricID_UnwindNativeErrWrongTextSection -> report_pid), but the
    mapping is unchanged, so SynchronizeProcess keeps the cached FrameMapping and
    never re-inserts it ("Added 0 mappings" in every resync).
  - When the mapping goes away (range flips back to anon, munmap, or process
    exit), processRemovedMapping deletes keys that no longer exist: "Failed to
    delete mappings for PID N: batch delete: key does not exist". BatchDelete
    stops at the first missing key and the code falls back to single deletes,
    so the remaining keys are still deleted: no leak.
  - pidPageToMappingInfoSize accounting drifts (it subtracts fewer deletes than
    it added). Minor.

The reverse direction (file -> anon) is safe: native removals (step 1) run
before V8 inserts (step 3).

This matches the r07 observation: the hugemaps preload in node flips slots
between anonymous and file r-x all the time, so every flip back to anonymous (or
to a different file) after a V8-deleted file mapping produced a batch of
"key does not exist" lines at the next sync, and only in V8 processes. Plain C
processes have no interpreter that deletes keys, hence no errors.


Verified

1. Unit test, processmanager/lpm_owner_conflict_test.go (real SynchronizeProcess,
   processPIDExit and V8 loader on the system libnode.so; lpmModel fake with
   kernel LPM semantics that logs every insert/delete with its owner).
   evidence/unit-base.txt, unfixed code:
     sync 1 (anon r-x):    interp insert 0x7f2000000000/48, .../51, .../52
     sync 2 (file r-x):    native overwrite (x3), then
                           interp delete(owner=native) (x3)
     after sync 2: lookup(0x7f2000000123) found=false   -> FAIL
   TestLPMOwnerConflictAnonFileAnon: three anon/file cycles produce three
   "Failed to delete mappings for PID 4242: batch delete: key does not exist"
   (the same log line as r07) -> FAIL. TestLPMOwnerConflictFileToAnon passes.
   evidence/unit-fix.txt: all three pass with the fix.

2. End to end, real profiler (non-race build of this tree, own bpf_fs_root,
   CPU 13 only) and node 22.22.1 (V8 12.4.254) with the flip.so preload
   (e2e/run.sh). Map snapshots of the 6-page window R
   (page, prefix bits, file_id, prog, bias), evidence/e2e-base/summary.txt:
     A1 (anon):              0x...30000/50 prog 7 (V8), 0x...34000/51 prog 7
     B0 (file, no resync):   unchanged, V8 entries over the file mapping
     B1 (after resync):      region [] (no entries at all)
     B2, B3 (30+ s later):   region []
     A2 (anon again):        V8 entries again; collector logs
                             "Failed to delete mappings for PID 713701: batch delete: key does not exist"
     exit:                   0 entries for the PID (no leak)
   Leaf frames of the spinning thread in phase B: 18 of 26 samples
   abort-marker err=4012, none in libflipT.so. (Error frames carry no PC; a
   fresh trigger page is also unknown until its sync, but that accounts for at
   most a sample or two per trigger, see the fix run.) collector-pid.log shows the V8
   "Delete V8 prefix" lines at the resync that added the file mapping, then 8
   resyncs requested by the thread's unknown PCs, each "Added 0 mappings".
   evidence/e2e-fix (same workload, fixed collector): B1-B3 hold native entries
   (prog 1, file_id of libflipT.so, bias), 37 of 48 phase B samples are native
   frames in libflipT.so, one err=4012 (an unsynced trigger page or R before the resync),
   no "key does not exist" line, 0 entries after exit.

3. pyroscope_alloy 01c49966: SynchronizeProcess and v8.go SynchronizeMappings
   are the same code. The unit test (adapted only for the OpenMappingFile
   signature) fails the same way and passes with the same patch applied
   (evidence/unit-pyroscope_alloy-01c49966.txt).

4. processmanager/... and interpreter/... unit tests pass with the fix, except
   interpreter/go TestSchedOffsets, which fails before and after because the
   generated fixture integrationtests/pprof_stable is missing. Root-only tracer
   integration tests were not run.


Also observed (affects base and fix alike, by design of lazy sync)

While R is already file-backed but the map still has the stale V8 entries, its
samples go to the V8 unwinder and end in ERR_V8_BAD_JS_FUNC/ERR_V8_BAD_FP
(5001/5000). Those errors do not request a resync (only
UnwindNativeErrWrongTextSection does), so the stale routing lasts until something
else triggers a sync of the PID. In evidence/e2e-*-notrigger the short trigger
was not sampled and R stayed routed to V8 for the whole 60+ s of phase B, in both
builds. This explains the r07 side observation that "executing in a newly mapped
file page caused no resync for 100 s in V8 PIDs". It is not caused by the key
conflict. A possible improvement is to report_pid on V8 errors when the PC is in
a file-backed VMA (bpf_find_vma), but that is a separate change.

Not observed: wrong symbolization of JIT frames, a wrong mapping info value (a
native entry pointing at the wrong file or bias), or LPM entries leaked after
exit. In this ordering the conflict deletes entries, it does not corrupt them.
V8 losing routing for a JIT region that is still live was not observed and
should not happen from this bug: V8 only deletes prefixes of anonymous mappings
that disappeared.


Other interpreters (from code, not run)

  - BEAM (interpreter/beam/beam.go SynchronizeMappings): the same algorithm as V8
    (claims all anonymous r-x, deletes unseen prefixes unconditionally), so the same
    conflict. Fixed by the same reorder. Present in pyroscope_alloy too.
  - LuaJIT (interpreter/luajit/luajit.go synchronizeMappings): claims anonymous r-x
    regions and deletes the prefixes of regions that disappeared, so the same
    conflict; additionally it returns on the first failed delete, which skips the
    rest of its sync. Fixed by the reorder. pyroscope_alloy has no LuaJIT LPM code.
  - Ruby: inserts one prefix set for the labeled JIT reservation or the envelope
    from the lowest to the highest anonymous r-x mapping, and deletes unseen
    prefixes. The envelope can contain file mappings; keys only collide when a
    file mapping exactly fills one of the envelope's aligned blocks, which is
    rare. With either order a collision is wrong (UpdateNoExist failure aborts
    the Ruby sync in the old order; Ruby later deleting a native key in the new
    one). Not fixed by the reorder; needs ownership tracking if it matters.
  - HotSpot: inserts the code heap reservation ranges once and deletes them only
    in Detach. File mappings cannot appear inside a live reservation, so no
    conflict in practice.
  - .NET: inserts ranges from runtime structures, never deletes them.
    Separate finding: neither main (InstanceStubs.Detach) nor pyroscope_alloy
    (Detach only deletes proc data) deletes the .NET pid_page_to_mapping_info
    prefixes, and processPIDExit only deletes native prefixes and the dummy
    entry, so .NET entries look like they leak per exited PID. Not tested.
  - PHP opcache: one fixed JIT buffer, deleted only in Detach. No conflict.


Recommended fix (prototyped in the fix commit on this branch)

Run the interpreters' SynchronizeMappings after the native removals and before
the native additions. Interpreters then delete their stale prefixes before a
reused range gets its native entries, and native UpdateAny is the last writer.
The change only moves the existing loop (and the snapshot of pm.interpreters[pid])
up in SynchronizeProcess. Interpreter SynchronizeMappings implementations only
see the ebpf handler, the reporter, the process and the collected interpreter
mappings, not pm.mappings, so publishing info.mappings later does not affect
them.

A more general alternative is explicit ownership: let processmanager track which
prefixes native code owns per PID and make DeletePidInterpreterMapping skip (or
the interpreter re-check) keys whose current value is not interpreter-owned, for
example with a lookup of the value's unwind program before deleting. That also
covers the Ruby envelope case and torn /proc/PID/maps reads, at the cost of an
extra map lookup per interpreter delete.

Optionally, native deletes could treat ENOENT as benign, but only together with a
real fix: on its own it would hide the log line and keep the coverage loss.
