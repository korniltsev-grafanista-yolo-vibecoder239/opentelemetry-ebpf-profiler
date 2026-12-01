# Issue 122: ELF info cache returns a stale entry after inode reuse

Base: open-telemetry/opentelemetry-ebpf-profiler main 36fadc88. Also checked:
grafana pyroscope_alloy 01c49966. Kernel 7.0.0-42, ext4 on a loop device.

## Root cause

`ProcessManager.getELFInfo` (processmanager/processinfo.go:252-283 at 36fadc88,
251-260 at pyroscope_alloy 01c49966) caches per-file data under
`OnDiskFileIdentifier` (device and inode number from /proc/PID/maps) and
accepts an entry when only the file's mtime matches. The cache holds 16384
entries for 6 hours. An inode number identifies a file only while the file
exists. ext4 hands a freed inode number to the next file it creates in the same
group (lowest free bit). Tools that preserve or fix mtimes give the new file the
old file's mtime: tar extraction, cp -p, rsync -t, SOURCE_DATE_EPOCH builds,
and the Nix store (mtime 1). The new file is then served the old file's entry:
FileID, GNU and Go build IDs, file name and address mapper. Because the lookup
hits, the new executable is never reported to the ExecutableReporter either.

Everything downstream is keyed by the FileID and inherits the mistake:

- `execinfomanager.AddOrIncRef(staleFileID)` returns the old file's stack
  deltas and interpreter data (Go pclntab) if they are still loaded. They are
  loaded while another file with the old content is in use, and for
  ExecutableUnloadDelay (5 min, checked every 5 min) after the last user exits.
  The new binary is then unwound with the old binary's stack deltas, and its Go
  frames are named from the old binary's pclntab.
- Samples carry the old FileID and build IDs, so a symbolization backend
  resolves native frames with the old binary's debug info.
- If the old FileID is no longer loaded, execinfomanager extracts the new file
  and stores the result under the old FileID. Unwinding is then correct for
  the new file, but the reported identity is still wrong. A later process that
  really runs the old content, a rollback for example, would get the new file's
  data while it stays loaded. (Inferred from the code, not run.)

## Verified

Unit test (processmanager/elfinfo_inode_reuse_test.go): a fake process
reports the same device, inode and mtime for two different valid ELF files of
the same size. On 36fadc88 the second lookup returns the first file's FileID
(evidence/unit-base.txt). pyroscope_alloy 01c49966 behaves the same
(evidence/unit-pyroscope_alloy-01c49966.txt). A second test checks that an
unchanged file is still a cache hit.

End to end with a real profiler (non-race build of 36fadc88), private ext4
image, see README.md. Inode reuse was deterministic in every run. In the
tables, rel3 ran from rel1's inode with rel1's mtime.

go scenario (evidence/e2e-base.analysis.txt), tar A/B deploy with `--mtime`
and a canary still running rel1:

    go release 3 (service) pid 3250374 inode 26: 96 samples
      real build ID: go=lsy/8Ga4JzPUB5JbpP_5RKRa gnu=dfae35a7...
      reported:      go=WLY/5syEflnVDz2wAmKWg5r8 gnu=9accb4ee... fileid=2b6324dc...   (release 1's)
        37  go:main.r1pad1 < go:main.r1pad3 < go:runtime.main

  The process ran main.release3Inner < main.release3Hot. The names
  main.r1pad1 and main.r1pad3 exist only in release 1. They come from release
  1's pclntab at release 3's PCs. Release 1 and 2 processes were reported
  correctly.

c scenario, the same deploy with a native C service and no canary:

    c release 3 (service) pid 3274036 inode 30: 43 samples
      reported: gnu=e0ba4531... fileid=5e6594af...   (release 1's)
        12  native:0x12f2 < abort-marker:err=4011    real binary: release3_inner | as capp1: pad
      samples with error frames: 43 of 43

  Release 1's stack deltas are applied to release 3's code. Every sample
  stops after one frame with ERR_NATIVE_UNEXPECTED_KERNEL_ADDRESS, and a
  backend using the reported build ID would name the leaf `pad`.

nix scenario (evidence/e2e-base2.analysis.txt), store paths with mtime 1, the
rel1 path deleted (as nix-collect-garbage would) and rel3 added under a new
path, /srv/nix/store/cccccccc-app-3. The new path got rel1's inode 25. Same
result: rel1's build ID, 55 of 55 samples end in unwind errors (4011/4019). A
different path does not help, because the key ignores it.

reload scenario: a single process dlopens plugin v1, dlcloses it, replaces
the file (unlink plus create, new inode allocation, new mtime) and dlopens v2.
v2 was mapped at the same address, with the same length, on the same inode 32.

    reload plugin v2 ... 32 samples
      reported: gnu=c4588415... (plugin v1's)
        12  leaf native:0x2952   as plugin1.so: v1pad2   as plugin2.so: plugin2_inner
      samples with error frames: 32

  This is a different path that does not use mtime at all.
  SynchronizeProcess keeps an existing mapping's FrameMapping when vaddr,
  length, device and inode match (processinfo.go:707 at 36fadc88, 705 at
  01c49966), and never looks at the file. The fix below does not cover it (see
  "After the fix").

Hunt data: in the race hunt's inoloop (cp, then touch -d @1790000000, on the host's
ext4), 245 of 346 consecutive runs of the C binary and 208 of 328 of the Go
binary reused the previous run's inode. agent_go_symbolization_failures grew
while that loop ran. There the builds differed in layout (PIE and non-PIE), so
release N's PCs fell outside the old pclntab and failed. In this reproducer
they fall inside it and get wrong names instead. Both outcomes come from the
same stale entry.

Side observation (evidence/profiler-pins-go-inodes.txt): the profiler keeps
every Go binary it has seen mapped (the gopclntab mapping held through
pfelf.File.Take() in nativeunwind/elfunwindinfo/elfgopclntab.go) while the
FileID's exec info is loaded. That keeps a deleted Go binary's inode allocated
for 5 to 10 minutes after the last process exits, so inode reuse for Go needs
either a later reuse (after unload, which gives the wrong identity but fresh
data) or a second file with the same content seen first (canary, replica,
second container). The first e2e attempt without a canary got a fresh inode
for that reason. Native binaries are not kept mapped and are reused
immediately.

## Other caches with the same key

- interpreter/dotnet/pe.go `peInfoErrCache`: (dev, inode) plus mtime, caches
  only open and parse errors for 6 hours. A valid DLL that reuses a broken or
  missing DLL's inode and mtime is skipped. Inferred from the code. The
  fix applies the same stamp there. The positive `peInfoCache` is keyed by a
  hash of the 4 KiB header and is not affected.
- processmanager/processinfo.go:707 per-PID mapping reuse: vaddr, length,
  dev, inode only. Verified end to end (reload scenario). It is only reachable
  when a process replaces a mapping between two of its syncs, because a sync
  in between drops the old mapping.
- `pm.interpreters[pid][OnDiskFileIdentifier]` and probes/heap
  `attachmentKey`: per PID, same window as the mapping reuse above (a
  process that unmaps an interpreter or USDT library and maps a different one
  on the same inode keeps the old instance or skips the attach). Inferred, not
  run.
- execinfomanager, Go interpreter data, frame cache, reporter: keyed by
  FileID (SHA-256 of the first and last 4 KiB plus the size). They are correct
  for a correct FileID and only consume the stale one. FileID collisions are a
  separate question and not part of this issue.
- tmpfs gives every new file a new inode number (per-sb counter), and the
  reproducer did not reuse inodes there. Other filesystems were not tested.
  XFS also reuses inode numbers; btrfs allocates increasing numbers per
  subvolume.

## Realistic setups

Verified end to end: tarball deploys with a fixed mtime (A/B pattern: release
N+2 reuses release N's inode), and Nix-style store paths with mtime 1 after
garbage collection. The hunt's loop covered cp plus touch -d.

Inferred, not run: rsync -a or install -p deploys (rsync writes a temporary
file and renames it, so the freed inode is reused one deploy later, the same
A/B pattern), cp -p, and container image layers extracted by the runtime after
an older image was removed, when the image builder fixes mtimes. For overlayfs
I did not check which device and inode /proc/PID/maps reports. All of these
need the old file to have been profiled within the cache lifetime (6 hours).
The full damage, wrong unwinding and wrong Go names, also needs the old
FileID's exec info to still be loaded: within 5 to 10 minutes of the old
release exiting, or while another copy of it runs somewhere on the host.
Otherwise only the identity is wrong: FileID, build IDs, file name and the
address mapper, which gives a wrong bias if the segment layout differs.

## Fix (prototype, commit "Validate ELF info cache entries ...")

`process.Process.GetMappingFileLastModified() int64` becomes
`GetMappingFileStamp() process.FileStamp` with st_mtim, st_ctim and st_size from
the same fstat call. getELFInfo and the dotnet error cache compare the whole
stamp. Userspace cannot set ctime. The kernel sets it when the inode is
created and on every content or metadata change, so a reused inode number
always comes with a new ctime. Size is free and also guards against
filesystems with unreliable ctime. Size alone would not be enough: the
unit test and the reload plugins use different files of identical size.

Cost: no extra syscalls. A cache hit (open map_files, fstat, close, LRU
lookup) measured 7.97 us on base and 7.88 us with the fix, averaged over 5
interleaved runs on the loaded machine (evidence/bench-getelfinfo-hit.txt),
with 296 B and 6 allocs per hit in both. That is within noise. The entry grows
by 16 bytes, at most 256 KiB for 16384 entries. ctime also changes on chmod,
chown, link, unlink and rename. Each such change causes one extra miss
(FileID recomputation) for that file, for example when a running binary is
unlinked during a deploy.

Limits: ctime has the granularity of the kernel's timestamp clock (a jiffy,
finer with multigrain timestamps). A stale entry would need a file to be
cached, deleted and its inode reused within one tick. Coredump-based processes
return the zero stamp as before.

pyroscope_alloy: the same change applies with two context-only conflicts
(evidence/pyroscope_alloy-port.patch). The unit test fails on 01c49966 and
passes with the port, and the processmanager, process and dotnet tests pass.

## After the fix

Same scenarios, same binaries, collector built from the fix commit
(evidence/e2e-fix.analysis.txt). The inodes were reused exactly as before
(rel3 on rel1's inode 26, 30 and 35):

    go release 3 (service) inode 26: 80 samples
      reported: go=lsy/8Ga4JzPUB5JbpP_5RKRa gnu=dfae35a7... fileid=4b082c24...  (its own)
        29  go:main.release3Inner < go:main.main < go:runtime.main
    c release 3 (service) inode 30: 43 samples, reported gnu=674e3dcc... (its own)
        13  native:0x12e4 < native:0x134f < native:0x114a   (release3_inner < release3_hot < main)
        samples with error frames: 0
    nix release 3 (service) inode 35: 38 samples, own build ID, 0 error frames

The reload scenario is still stale with the fix (37 of 37 v2 samples carry
plugin v1's build ID and end in unwind errors), as expected. That path never
reaches getELFInfo. Releases 1 and 2 and the canary were reported correctly
in every run.

## Recommendation

Apply the FileStamp validation (or at least add ctime to the existing mtime
check) to getELFInfo and to the dotnet error cache. Separately, the per-PID
mapping reuse in SynchronizeProcess should not keep a FrameMapping for a range
that a new PERF_RECORD_MMAP2 event has just replaced. The mmap2 record already
carries the address, length, inode and inode generation, but tracer/process_events.go
only forwards the PID. Passing the range on and skipping reuse for
overlapping old mappings would close it without stat calls on every sync.
