# Issue 119: heap probe usdt_specs entries leak for unmapped libraries

Branch `kk/issue-119-usdt-specs-leak`, based on open-telemetry main 36fadc88.
How to run everything: README.md. Raw results: `evidence/`.

## Root cause

`probes/heap` registers one `usdt_specs` entry per USDT site and runtime address.
It does this for every executable mapping it is given, and removes entries only
when the process exits:

- `Attach` (heap.go:356 and :371 at 36fadc88) Puts a spec keyed by (PID, runtime
  address) and records it in the `specKeys` of the per-PID attachment, which is
  keyed by (inode, site offset).
- Entries are deleted only by the uprobe rollback in `Attach` (:402), by `Detach`
  (:476) and by `Unload` (:520). `Detach` is called once, at process exit
  (processinfo.go:536; the interface documents "Detach is called exactly once
  per PID when the process exits").
- `SynchronizeProcess` already knows which mappings went away (`mpRemove`,
  processinfo.go:657 and :792). It uses that for `pid_page_to_mapping_info` and
  interpreters, but `ProbeAttacher` has no callback for removed mappings. The
  heap probe therefore never learns that a site is no longer mapped.

So a PID's entries grow with every distinct address at which a USDT library has
ever been mapped in it. The map is per profiler but shared by all PIDs (1024 base
entries, 4096 with the default `map_scale_factor` 2). Once it is full, every
`Put` fails with E2BIG, which cilium/ebpf reports as "update: key too big for map:
argument list too long". A failed `Put` makes `Attach` skip the site before it
opens the uprobe, so every site a new process cannot register gets no link and
produces no heap samples. This
lasts until enough leaking processes exit or the profiler restarts.

## Verified

Deterministic Go test (`probes/heap/specleak_test.go`, real ProcessManager, real
heap probe Attach/Detach, real BPF hash map, real per-PID uprobes on live helper
processes; `evidence/unit-base.txt`, `evidence/unit-fix.txt`):

| subtest | base | fix |
|---|---|---|
| dlclose: 8 dlopen/dlclose cycles at moving addresses | cycle 1 already has 24 entries for 16 mapped sites (8 stale) | 16 entries per cycle, 0 after the last dlclose |
| map-full: 64-entry map, one leaker, then a new process | leaker holds 56 entries with nothing mapped; the new process gets 8 of 16 | leaker holds 0; new process gets 16 and its uprobes fire (16 hits) |
| partial-munmap (first 3 pages, then last page) | 16 entries for 12 mapped sites | 12, then 8, matching the mappings |
| remap-same-address | 16 entries with nothing mapped | 0 after the unmap, 16 again after the remap, links reused (16) |
| two-mappings, dlmopen: unmap one of two mappings of a file | 32 entries for 16 mapped sites | 16 |
| copy-same-address: other inode, same address | 16 stale entries after the unmap | the copy's entries survive the release of the original's, 0 after the unmap |
| link-outlives-mapping (see below) | passes | passes |

End-to-end, with a real collector (heap probe only, 1024-entry map, two leakers
with 36 cycles each, canaries firing 16 sites at 5 Hz; `evidence/e2e-*/summary.txt`):

| process | base: peak entries / E2BIG warnings / heap samples | fix: peak entries / warnings / heap samples |
|---|---|---|
| canary A (started first) | 16 / 0 / 864 | 16 / 0 / 832 |
| leaker 1 | 511 / 65 / 15 | 16 / 0 / 0 |
| leaker 2 | 496 / 80 / 48 | 16 / 0 / 32 |
| canary B (started while the leakers lived) | 0 / 16 / 0 | 16 / 0 / 336 |
| canary C (started after the leakers exited) | 16 / 0 / 160 | 16 / 0 / 144 |

On base, the map was full 29 s after the collector started (about 11 s after
the leakers started; `specs.py` polls every 2 s). It stayed at 1024 until the leakers were killed, then dropped
to 17. On fix, the map never held more than 69 entries: 16 for each of the four
helpers alive at the time, plus 4 to 5 for other USDT processes on the box
(`specs.jsonl`). Each leaker held at most one mapping's 16
entries. A repeat fix run with the final run.sh gave the same picture
(`e2e-fix/summary-repeat.txt`: peak 48 entries, no warnings, canary B 336 heap
samples). Leaker CPU time is small, so their own heap sample counts are noise.

## When the specs have to be released

The fix releases an entry at the first synchronization of the PID that no longer
finds the site mapped at that address in the same file:

- dlclose or full munmap: all sites of the mapping.
- Partial munmap: only the sites in the removed range. The process manager sees
  the remainder as a new mapping, and `Attach` skips its sites because they are
  already registered at the same address.
- The same file mapped again at the same address: if no sync happened in
  between, the process manager sees no change and the entries stay valid. If a
  sync saw the unmap, the entries are released and registered again on the next
  map. The existing attachment and link are reused.
- dlmopen or any second mapping of one file: entries are per mapping. Releasing
  one mapping keeps the other's entries and the shared links.
- Another file with a site at the same address (`copy-same-address`): the new
  file's `Attach` has already overwritten the entry when the release runs. The
  entry is deleted from the map only if no attachment of the PID still claims it.

Does SynchronizeProcess give the probe enough information? Yes, but not as a
per-removed-mapping callback. `Attach` for new mappings runs inside
`IterateMappings`, before `mpRemove` is processed. A callback that dropped the
sites of each removed mapping would delete entries that the same sync had just
confirmed for a replacement mapping: the partial-munmap remainder, a different
file at the same address. The fix therefore adds an optional interface,
`processmanager.ProbeMappingSynchronizer`. When at least one mapping was removed,
`SynchronizeProcess` calls `SynchronizeMappings(pid, remainingMappings)` under
`pm.mu`, and the probe reconciles its entries against the remaining mappings.
Because the interface is optional, `probes/uprobe` and out-of-tree attachers are
unaffected.

The profiler synchronizes lazily: on new executable mappings (perf mmap2
events), on unknown PCs and at PID start, never on munmap. Entries of an
unmapped library therefore remain until that PID's next sync. Growth needs new
mappings, and those trigger syncs, so with the fix a PID holds at most the sites
it had mapped at its last sync plus new ones. In the fix e2e run, each leaker
kept 16 entries from its last dlclose until it exited.

## Do the per-PID links outlive their mappings?

Yes (verified, `link-outlives-mapping`, same on base and fix). After dlclose and
a sync, all 16 links remain until `Detach`. The kernel registers a PID-scoped
uprobe by inode and offset, so it arms every later mapping of that file in the
process, including ones the profiler has not synced or never attached to. A
dlopen of the same file at a new address had int3 at 16/16 sites, and firing
them gave 16 uprobe hits before any sync; the site was not in `usdt_specs`.

Consequences:

- With no entry at the new address, the heap program returns at
  `bpf_usdt_spec` (heap_usdt.ebpf.c:41) and the call is not sampled until the
  next sync registers the entry. That sync is already triggered by the mmap
  event. The cost is one trap per call in the meantime.
- On base, a stale entry can sit at the address that a later, not yet synced
  mapping hits. For the same file at the same address the spec is identical. For
  a different file whose site lands on another file's stale entry, the arguments
  would be decoded with the wrong layout until the sync overwrites the entry.
  This is inferred from the code and not reproduced; the fix removes such stale
  entries at the sync that sees the unmap.

The fix deliberately keeps the links. They are bounded by the distinct (inode,
site) pairs a process has mapped, they are reused when the library is loaded
again, and closing each one costs about 36 ms in synchronize_srcu on the
PID-event goroutine under `pm.mu` (race hunt r04, finding A). Closing them on
every dlclose would make the dlopen/dlclose pattern pay a close and a reopen per
cycle. The residual is a process that maps many distinct USDT inodes, for
example unique temporary copies: it accumulates links until exit. That is a
per-process fd and uprobe cost, not the host-wide map exhaustion of this issue.
If needed, idle links could be closed later, off the PID-event goroutine.

## The fix (commit "Release heap probe usdt_specs entries...")

- `processmanager`: the optional `ProbeMappingSynchronizer` interface, plus
  `synchronizeProbeMappings`, which calls it for the attached probes of the PID
  after a sync that removed mappings. It passes Vaddr, Length, Flags,
  FileOffset, Device and Inode of the remaining executable file mappings.
- `probes/heap` `SynchronizeMappings`: under `hp.mu` it does nothing once
  unloaded, since Unload owns the map. It skips attachments marked `detaching`,
  whose entries Detach owns. It drops each spec key whose site (attachment
  inode and offset) is not mapped at that address by a current mapping of the
  same inode. It deletes the key from the BPF map only if no other attachment of
  the PID claims it. Links and attachments are kept.
- Reservation and rollback in Attach and Detach are unchanged. The release runs
  under `pm.mu` like `Attach` and `Detach`, so it cannot interleave with the
  unlocked uprobe creation in `Attach`. If an `Attach` rollback runs later, it
  deletes only the keys its pending reservation still holds.
- A full map is now reported as "usdt_specs map is full (N entries): ..." (E2BIG)
  instead of only "key too big for map".

The existing tests pass (`go test ./probes/... ./processmanager/... ./tracer/`).
No eBPF change was needed.

## Other observations

- `agent_errors_usdt_specs_update` undercounts. `Attach` calls `metrics.Add` once
  per failed Put, and `metrics.AddSlice` drops repeated IDs within one second
  ("Metric ID 313:1 reported multiple times", 11 times in the base run). The
  counter showed 3 for 161 failures. Counting per Attach call and adding once
  would fix it.
- `probes/uprobe` (read, not run): `Attach` appends a new link for every
  matching mapping and keeps all of them until exit. A process that dlopens and
  dlcloses a library matching a configured uprobe target gets one more link per
  cycle. Because all of them are registered on the same inode and offset, each
  call would be counted once per accumulated link. Inferred from the code; worth
  its own check.
- On this shared box, the profiler's PID-event goroutine handles about 1100 syncs
  per second from other agents' churn. One e2e attempt saw
  `agent_num_proc_attempts` stuck at 4976 for the whole run and nothing attached.
  The next identical run worked. I did not investigate this further; run.sh now
  records `metrics/poll.txt` so that a stalled run can be recognized.
- Any other heap-probe profiler on the machine attaches to the same helpers and,
  if unfixed, leaks into its own map. The race hunt's race-build profiler (r05)
  reached 1189 of its 4096 entries during the base e2e run and returned to 19
  when the leakers were killed.
