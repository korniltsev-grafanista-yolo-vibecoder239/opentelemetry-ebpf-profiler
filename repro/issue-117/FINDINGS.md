# Issue 117: interpreter_offsets fills up and is never cleaned

grafana/opentelemetry-ebpf-profiler#117, open-telemetry main 36fadc88,
grafana pyroscope_alloy 01c49966. Kernel 7.0.0-42 x86_64. Line numbers refer
to main 36fadc88. Commits on branch kk/issue-117-interp-offsets-leak:
5bc6bfc4 reproducers and before evidence, d91b2f32 the fix, and the commit
after it with the after evidence and this file.

Confidence that this is the root cause: high. The failure, the map state and
the missing frames were reproduced with the real eBPF map, the real Python
loader and a real profiler, and the fix makes all three reproducers pass.

## Root cause

`interpreter_offsets` (support/ebpf/native_stack_trace.ebpf.c:127-132) is a
BPF hash map with `max_entries` 32, keyed by the 64-bit FileID of an
interpreter file. tracer/tracer.go `loadAllMaps` resizes several maps with
`map_scale_factor` but not this one, so it is created with 32 entries.

The Python, Perl, PHP, Ruby and V8 loaders insert one entry per interpreter
file as the last step of `Load` (python.go:1021, perl/data.go:291, php.go:376,
ruby.go:1878, v8.go:2408, all via `ebpfMapsImpl.UpdateInterpreterOffsets`,
processmanager/ebpf/ebpf.go:132). If that insert fails, `Load` returns the
error and the file gets no interpreter data.

Nothing deletes from the map. The executable lifecycle is:

1. `ExecutableInfoManager.AddOrIncRef` (processmanager/execinfomanager/manager.go:115),
   called from processinfo.go:435 for every new file-backed executable mapping.
   The first time a FileID is seen it loads stack deltas, runs the loaders
   (manager.go:184; this is where the entry is inserted) and stores the
   result with rc=1. Later mappings only increment rc.
2. `DecRef` (manager.go:201), called from `processRemovedMapping`
   (processinfo.go:359) when a mapping goes away or the process exits. At rc 0
   the FileID goes to `unusedExecutables`.
3. `CleanupUnused` (manager.go:227) runs every `ExecutableUnloadDelay`
   (5 minutes, times/times.go:109; processmanager/manager.go:105) and unloads
   FileIDs unused for 5 minutes or more, so 5 to 10 minutes after the last use.
   It removes the stack deltas (exe_id_to_stackdelta_meta and the inner
   exe_id_to_N_stack_deltas map) and calls `Data.Unload`, then forgets the
   FileID. `Data.Unload` is a no-op for every interpreter
   (python.go:180, perl/data.go:154, php.go:145, ruby.go:377, v8.go:1871), and
   nothing else deletes the interpreter_offsets entry, although the manager's
   doc comment (manager.go:67) lists that map as one it manages.

So the map holds every interpreter FileID the profiler has seen since it
started. From the 33rd distinct one on, the insert fails with E2BIG
("key too big for map: argument list too long"), the loader fails, and
processes using that file are unwound as native code only, until the profiler
restarts. Files already in the map keep working, and so does reloading one of
them after it was unloaded, because the update of an existing key succeeds in
a full map. HotSpot, .NET, BEAM, LuaJIT and Go do not use the map.

A failed load is also sticky per FileID: the manager stores the result
(Data nil) and keeps it while any process uses the file and for 5 to 10
minutes after, so freeing space alone does not repair a file that already
failed. That is unchanged by the fix below.

pyroscope_alloy 01c49966 has the same map declaration, the same insert-only
code and the same `CleanupUnused`; the unit reproducer fails there the same way.

## Verified

Unit reproducer, no root (`processmanager/execinfomanager/interpoffsets_test.go`).
A fake EbpfHandler that rejects a new key in a full 32-entry map, a fake
loader that inserts like the real ones, and the real ExecutableInfoManager.
96 interpreter files are loaded, released and cleaned up one after another,
so at most one is in use at any time.
- main 36fadc88: fails at "interpreter file #33 (32 still in
  interpreter_offsets) failed to load", with the profiler's warning text
  (evidence/before/unit-test.txt). The "kept while in use" test also fails,
  because the entry is never removed.
- pyroscope_alloy 01c49966: same failure (evidence/pyroscope_alloy/unit-test-before.txt).
- With the fix: all three tests pass on both (evidence/after/unit-test.txt,
  evidence/pyroscope_alloy/unit-test-after.txt).

Integration reproducer, root (`processmanager/ebpf/interpoffsets_integration_test.go`).
- `TestInterpreterOffsetsMapCapacity`: the map created from the eBPF blob is a
  Hash map with max_entries 32; 32 inserts succeed, the 33rd fails with
  "key too big for map", an update of an existing key succeeds.
- `TestInterpreterOffsetsRealPython`: the real Python loader through the real
  ExecutableInfoManager against that map, with 40 copies of the host's
  libpython3.14.so.1.0 that differ only in one trailing byte (distinct
  FileIDs). Each copy is loaded, released and cleaned up before the next one.
  Main: the entry count after each unload goes 1, 2, ... 32 and copy #33 fails
  with "interpreter_offsets holds 32 of 32 entries"
  (evidence/before/integration-test.txt). With the fix: all 40 load and the
  count after each unload is 0 (evidence/after/integration-test.txt).

End to end against a real profiler (`e2e/run.sh`, evidence/before/e2e and
evidence/after/e2e). Non-race collector built from this tree, sampling CPU 15
only, own bpf_fs_root. 40 python3.14 copies and 3 perl copies (distinct
FileIDs, real interpreter names) run one after another, 4 s of CPU each in a
function called issue117_burn; then 11 minutes idle; then 3 new python
copies, copy #1 again and a new perl copy. bpftool reads the profiler's
interpreter_offsets after every run (the map is found through the
collector's fds).
- Main (evidence/before/e2e/analyze.txt): the map starts with 1 entry from
  another process seen on CPU 15 and grows by one per python copy. With 2
  foreign entries in it, it is full at 32 after copy #30. Copies #1-#30: about
  99% of samples have cpython frames, including issue117_burn. Copies #31-#40
  and all perl copies: 0 interpreter frames in about 200 samples each, and
  each logs "Failed to load .../python3.14 (0x...): failed to place
  interpreter range in map: update: key too big for map: argument list too
  long" (17 such lines, evidence/before/e2e/collector-load-failures.txt).
  During the 11 idle minutes the count stays at 32 although every process has
  exited and the executables were unloaded; the map content is identical
  before and after the wait (map-dump-after-A.json, map-dump-after-W.json).
  Phase B: the three new copies and the new perl copy still get no
  interpreter frames; copy #1, which is still in the map, gets cpython frames
  again. Sample lines for copy #1 and copy #31: sample-examples.jsonl.
- With the fix (evidence/after/e2e/analyze.txt): the map is created with 256
  entries. All 43 files of phase A get interpreter frames (python copies
  #31-#40 about 99% of samples with cpython frames and issue117_burn, the
  perl copies perl frames in all but at most one sample) and no load failure is logged; the map reaches 46 entries (43
  ours, 3 others). During the idle phase it stays at 46 for 6 minutes and
  then drops to 3 at the first CleanupUnused tick at which the files had been
  unused for 5 minutes; 42 of our 43 entries were deleted (map-dump-after-W.json).
  The entry of copy #1 was still there at the end of the wait. I did not find
  out why; my guess is that its exit was only noticed later, which delays its
  unload by one more 5-minute cycle (not verified, the log is at info level).
  Phase B: the three new copies, copy #1 and the new perl copy all get
  interpreter frames, and the map holds 7 entries at the end.
  The perl frames show up as perl:<top-level> instead of issue117_burn in
  both runs, which I did not look into; what matters here is that perl frames
  are present with the fix and absent without it.

How fast it fills in realistic setups (images/survey.sh, tools/interpcount,
e2e/containers.sh; evidence/survey and evidence/live).
- 30 common images pulled through mirror.gcr.io: python 3.9-3.14 slim, 3.12,
  3.12/3.13 alpine; node 18/20/22/24 slim, 20/22 alpine; ruby 3.1-3.4 slim,
  3.3 alpine; php 8.1-8.4 cli, 8.3 fpm, 8.3 apache, 8.3 cli alpine; perl
  5.36/5.38/5.40 slim. All interpreter loaders were run offline on every file
  in them with an interpreter-like name: 73 (image, file) pairs register an
  entry, 50 distinct FileIDs (44 without Debian's /usr/bin/perl): 10 python,
  6 V8, 5 Ruby, 18 PHP, 11 Perl (evidence/survey/interpcount.tsv).
- No two images share an interpreter FileID, not even python:3.12 and
  python:3.12-slim or ruby:3.3-slim and ruby:3.3-alpine. Only Debian's own
  /usr/bin/perl and libperl.so.5.40.1 are shared between images of the same
  Debian release. A rebuilt tag (new patch release, new base image) gets new
  FileIDs again, so rolling updates on a long-running node keep adding entries.
- One interpreter installation can take several entries, one per file the
  loaders accept: the php images have php, php-cgi and libphp.so (and php-fpm
  in the fpm image, mod_php libphp.so in the apache image), each with its own
  FileID. Python and Ruby images take one entry for libpython/libruby (the
  /usr/local/bin/python3.X and ruby executables there link against the
  library and are rejected by the loaders). A Debian-based image can add its
  system perl, and python:3.12 (full) also has Debian's /usr/bin/python3.13. One file never takes more than one entry, because the key is
  the FileID.
- Live (evidence/live): a fixed profiler (256 entries) sampling CPU 14 while
  one container per image ran its interpreter for 3 s (plus php-fpm and
  apache in those two images): the map went from 1 to 34 entries, 32 of them
  files from the images and 2 the host's python3.14 and perl used by other
  processes on the CPU. So one short run of each of these 30 images already
  needs more than the 32 entries main has, on a quiet node.
- In the race hunt that found this, deliberate churn (trailer-modified
  interpreter copies) filled the map 8-9 minutes after the profiler started,
  and 759 E2BIG failures were logged within the hour, some for other users'
  ordinary processes (rounds/r02 reports).

Other maps the process manager writes (source review). Per-PID maps
(py_procs, perl_procs, php_procs, ruby_procs, v8_procs, ...) are deleted in
Detach; pid_page_to_mapping_info on mapping removal; exe_id_to_stackdelta_meta
and the stack delta maps in `unloadDeltas`; reported_pids via
`RemoveReportedPID`. interpreter_offsets is the only FileID-keyed map without
a delete. `unwind_info_array` (array, 32768 entries) is also never cleared,
by design: it deduplicates unwind info values (`getUnwindInfoIndex`), so it is
bounded by the number of distinct values rather than by file churn. It read
about 7.9k after 16 minutes in my runs and about 10.1k-10.9k over 1.5 hours of
the first race hunt (profiler/metrics); it did not fill. If it did, new
executables would fail to load their stack deltas. Not a demonstrated problem.

## Inferred, not verified

- On a long-running node, entries accumulate across image updates and
  restarts of pods using different builds, so a node running fewer than 32
  interpreter images at a time also fills eventually (weeks rather than
  minutes, depending on rollout frequency). I measured the per-image counts,
  not a real node over time.
- Any local user can fill the map on purpose by mapping 32 interpreter-named
  copies of a library with a changed trailer, as the race hunt did, and so
  disable interpreter profiling for everyone. The fix bounds this to the
  number of files in use within the unload delay, but the user can still keep
  that many copies mapped.
- Resizing is safe for the verifier: programs only call
  `bpf_map_lookup_elem` on the map, and the verifier does not depend on a hash
  map's max_entries. Verified for 256 entries (default) and 1024 entries
  (map_scale_factor 2): the fixed profiler loads and attaches all programs
  (evidence/after/map_scale_factor_2). Not tried at scale factors above 2.

## Fix (commit d91b2f32)

1. `ebpfapi.EbpfHandler.DeleteInterpreterOffsets(fileID)`, implemented in
   `ebpfMapsImpl` (ErrKeyNotExist is not an error) and in the coredump tool.
2. `ExecutableInfoManager.CleanupUnused` deletes the entry when it unloads a
   FileID that had interpreter data, after `Data.Unload`. A failed delete is
   logged and does not stop the cleanup. I put it in the manager rather than
   in the five `Data.Unload` implementations because the manager owns the
   FileID lifecycle and the map, the loaders do not keep their FileID, and it
   covers future loaders. Entries are therefore removed 5-10 minutes after the
   last process using the file stopped, together with the stack deltas.
3. `loadAllMaps` sizes the map `1 << (8 + map_scale_factor)`: 256 by default,
   up to 65536 at the maximum scale factor 8. The map must still hold every
   interpreter file in use plus those released less than 5-10 minutes ago;
   32 is already too small for the 30-image live run above. memlock went from
   17,792 B (32 entries) to 42,880 B (256 entries). This needs no eBPF blob
   change, because the size is set at load time; the C declaration still says
   32 and could get a comment saying it is adjusted at load time (as
   off_cpu.ebpf.c does) the next time the blob is rebuilt.

The fix applies to pyroscope_alloy with one trivial conflict in tracer.go
(evidence/pyroscope_alloy/fix-pyroscope_alloy.patch).

Recommended follow-ups, not in the fix: a metric for interpreter_offsets
failures (today only a warning per file); and retrying interpreter detection
for a FileID whose load failed because of a full map, instead of caching the
failure while the file is in use.

Side observations from the live run, not investigated: python:3.12-alpine,
python:3.13-alpine and ruby:3.3-alpine gave no interpreter frames although
their libraries loaded, and ruby:3.2-slim gave almost none. The 111 errors
"Failed to unload interpreter for PID N: ... key does not exist" in the live
run are the known A2 anomaly from the race hunt.
