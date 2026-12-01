# Issue 116: uprobe probe attaches a second per-PID link after exec

Branch kk/issue-116-uprobe-exec-dup, based on open-telemetry main 36fadc88. Measured on
7.0.0-42-generic x86_64, on the shared race-hunt box (background load 8 to 17).

## Summary

- probes/uprobe: confirmed and fixed. Attach now keeps at most one link per PID and
  target file (device and inode). It no longer attaches again when an exec maps the same
  file. A process that execs into a different file gets a new link; its old link is kept
  until the process exits.
- probes/heap: not affected. It already keys its links by PID, file (device and inode),
  probe name and offset, and reuses the link after exec. Verified end to end.
- probes/kprobe in uprobe/uretprobe mode: not affected. It attaches one system-wide link
  at Load and is not a per-process attacher. Verified end to end.

## Mechanism (from #116, re-verified)

A PID-filtered perf uprobe is registered on (inode, offset) and filtered by the task. It
survives `execve`, and the new image's mapping of the same file gets the breakpoint again.
`SynchronizeProcess` sees the post-exec libc mapping at a new address as new, and calls
`Attach` again. Before the fix, `Attach` appended a second link to `p.links[pid]`.

execdup (evidence/execdup.txt): bash execs bash in the same PID, then forks twice.
- dup (old probe behaviour): link before exec 2 hits, link after exec 2 hits, so 4 hits
  for 2 forks.
- dedupe (fixed behaviour, only the pre-exec link): 2 hits.
- difffile (the exec'd bash loads a copy of libc from another inode through
  LD_LIBRARY_PATH): pre-exec link on the system libc 0 hits, link on the copy 2 hits.
- global (one system-wide link, as the kprobe probe uses): 2 hits.

## Fix (commit "Attach the uprobe probe at most once per PID and target file ...")

- `p.links` is now `map[PID]map[util.OnDiskFileIdentifier]link.Link`, keyed by the
  mapping's device and inode (`RawMapping.GetOnDiskFileIdentifier`).
- Attach first checks `hasLink(pid, file)`, so the common duplicate does not open a perf
  event at all. After opening a link it publishes it with `addLink`, which rejects it
  (and Attach closes it) if the probe was unloaded or another Attach won the race.
- Detach and Unload close every link of the PID, as before.
- Unit test: `TestOneLinkPerPIDAndFile` (probes/uprobe/uprobe_test.go). It covers same
  file rejected, different file accepted, Detach and Unload closing each link once, and
  no attach after Unload.

Device and inode, not the content FileID: uprobes are per inode, so two byte-identical
libc copies in different container layers need separate links, and a FileID key would
merge them.

Decision on exec into a different file at the same path (for example a different
container image's libc, or a package upgrade that replaced the file):
- The key differs, so the fix attaches a new link for the new file.
- The old link is not closed. It is registered on the old inode, which the new image no
  longer maps, so it cannot fire there (difffile: 0 hits) and cannot double count.
- Closing it at exec would need a "mapping removed" callback in the ProbeAttacher
  interface, which does not exist. Attach cannot tell whether the old file is still
  mapped (dlmopen can map a second libc).
- Cost of keeping it: one idle link per such exec until the process exits, closed by
  Detach. That is acceptable for a rare case. If the interface gains a mapping-removed
  hook, that hook is the place to close it.

Known residual, inherited from the existing design and not changed here: a perf event
opened for a PID is bound to that task. If a PID is reused before the profiler processes
the old process's exit, the dedupe would skip attaching to the new process. With the old
code the second attach happened to cover that case. With pid_max at 4194304 and exit
handling in milliseconds to seconds, this needs a PID wrap within that window.
processPIDExit's comment already notes the general PID-reuse race.

## End-to-end results

200 processes that start as bash and exec `/usr/bin/sleep` in the same PID after 10 s,
plus the box's background processes. Collector with only `uprobe/fork` on libc `_Fork`,
40 s, then SIGINT. Both binaries are instrumented (patches/):

| build | duplicate attaches | links at Unload | PIDs at Unload |
|---|---|---|---|
| base 36fadc88 | 107 attached | 366 | 306 |
| fix | 134 skipped, 0 attached | 309 | 309 |

With the fix there is exactly one link per PID. The duplicate counts are not paired
between runs: they include the box's own fork+exec traffic and depend on how many
processes the profiler syncs before they exec. Shutdown is still slow (27 s for 309 links); that is #114, which this fix does not
address beyond removing the duplicates.

heap probe (config/heap.yaml, 100 `usdtexec` processes):
- Each process carries an `otel_memory:alloc` USDT, execs `/proc/self/exe` after 15 s
  (same PID and file, new address), then fires the USDT 1000 times.
- Kernel counters show 100 uprobe registrations, all in the first 6 s (before the exec),
  and none after.
- `scripts/swbp-hits.bt` counted 100,000 breakpoint hits in the exec'd processes
  (100 × 1000). So the single pre-exec link keeps firing in the new image, and no second
  link was created.
- Code: `hp.attachments[pid][attachmentKey{odfi, name, offset}]` already exists after the
  exec, so Attach only registers the new runtime address in the USDT spec map.
- Not verified: that the heap BPF program finds the post-exec spec entry for every event
  (no sample-level check). The code path that adds it is the one used for repeated
  mappings (probes/heap/heap.go, "existing attachment" branch).
- Also seen: closing the 100 heap links at shutdown took 9.7 s. The heap probe's per-PID
  USDT links have the same kernel close cost as #114.

kprobe probe in uprobe mode (config/kprobe-uprobe.yaml, same 200-process exec workload):
1 uprobe registration and 1 close for the whole run (`tracer.AttachProbe` with no PID,
probes/kprobe Load). The extension does not register a ProbeAttacher, so execs cannot
add links. Shutdown took 0.24 s.

## Verified vs inferred

Verified:
- double counting with two links after exec
- that the pre-exec link alone covers the new image
- that a link on another inode does not fire
- that the fix removes duplicates end to end
- that the heap and kprobe probes create no duplicates, and the heap link fires after exec
- the unit test

Inferred:
- the PID-reuse residual (from the perf_event_open task binding; not reproduced)
- that pyroscope_alloy needs the same fix: its Attach is the same per-PID append, but it
  has no fileID parameter, which does not matter because the fix keys on the mapping
- that heap events after exec use the right spec entry

## Evidence

- evidence/execdup.txt: kernel semantics, four modes.
- evidence/e2e/{base,fix}-exec200/: summary, kernel attach and close counts per 5 s, log
  excerpt with the instrumentation lines (duplicates attached or skipped, links and PIDs
  at Unload).
- evidence/e2e/heap-exec100*/ and evidence/heap-swbp-hits.txt: heap probe check.
- evidence/e2e/kprobe-exec200/: kprobe probe check.
- evidence/e2e/results.txt: one line per run.
