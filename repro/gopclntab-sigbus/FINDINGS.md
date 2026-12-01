# Profiler killed by SIGBUS when a memory mapped ELF file shrinks

Filed as https://github.com/grafana/opentelemetry-ebpf-profiler/issues/130.
An unprivileged local user can trigger this against the root profiler
(verified below).

Branch kk/gopclntab-sigbus-repro, based on open-telemetry main 36fadc88.
Commits: reproducer, then fix, then this write-up with evidence.

## Root cause

`pfelf.newFile` memory maps every `*os.File` it parses, read-only with
`MAP_SHARED` (libpf/pfelf/file.go:402 -> libpf/pfelf/internal/mmap
`OpenFile`). All `Prog` and `Section` reads go through this mapping
(`File.getReader`). This includes `ReadAt` copies, the zero-copy views returned by
`Prog.Data`, `Section.Data` and `File.VirtualMemory`, and so `File.ReadAt`,
`DynString` and symbol reads too. The file is the inode behind
`/proc/<pid>/map_files/...` of the profiled process. Whoever can write that
inode can shrink it at any time.

When a file shrinks, the kernel drops the page cache pages past the new end of
file, and any later access to them through a mapping raises SIGBUS
(BUS_ADRERR, `code=0x2`). `MAP_PRIVATE` does not help, because pages that were
never written fault the same way. Go code that faults on such an address,
without `debug.SetPanicOnFault`, ends in `runtime.throw("fault")`, which is
`fatal error: fault`. It cannot be recovered and the whole profiler exits.

There are two exposure windows:

1. Persistent, the race hunt crash in r05 inst-21: `NewGopclntab` takes a
   reference on the mapping (`ef.Take()`) and keeps views of `.gopclntab`.
   The Go interpreter loader (interpreter/go/go.go) builds one `goData` per
   FileID from the first file it sees with that FileID. It keeps that file's
   mapping until the last process with that FileID detaches.
   `goInstance.Symbolize` -> `Gopclntab.Symbolize` reads it for every Go frame
   of every process with that FileID. Two files with the same content are
   enough: A is loaded first, A exits, A's file is truncated, and B's next
   new Go frame touches A's mapping.
2. Parse window, the race hunt crash in r05 inst-22 at 14:17:03: every new
   FileID is parsed through the mapping in `newFrameMapping`. That covers
   `getELFInfo`, `ExtractELF` (here `isLibGenericRegsAllowed` ->
   `DynString` -> `File.ReadAt` -> `Prog.ReadAt` -> mmap `ReadAt` memmove),
   `parseGoPclntab` and the interpreter loaders. A file that shrinks
   during that time kills the profiler. In the race hunt this happened while
   a workload rewrote shared libraries in place.

## What was verified

- Unit tests, deterministic, run in a child process
  (libpf/pfelf/truncate_test.go, nativeunwind/elfunwindinfo/truncate_test.go).
  On 36fadc88 all 7 cases die with `fatal error: fault [signal SIGBUS: bus error code=0x2]`
  (evidence/unit-base.txt):
  - Gopclntab.Symbolize after truncation, with the same stack as inst-21
    (`getFuncMapEntry` elfgopclntab.go:547).
  - NewGopclntab after truncation.
  - ExtractELF of a Go binary and of libc after truncation, with the same stack as
    inst-22 (`DynString` <- `isLibGenericRegsAllowed`).
  - File.ReadAt, File.VirtualMemory (the view it returns) and File.DynString.
- End to end against our own non-race profiler (evidence/e2e-base.txt). There
  are three same-content copies of a Go binary, owned by uid 1000 (`user`).
  The workload processes and `truncate -s 0` run as that user without sudo;
  only the profiler runs as root. `/proc/<collector>/maps` shows that our
  collector maps A's file (the pclntab mapping). After A is killed and its file
  truncated, the collector dies 1 s later with the inst-21 stack. A decoy copy
  kept the race hunt and the sibling profilers on a different inode: they
  mapped only D and were not affected.
- ETXTBSY: truncating an exec'd running binary fails with "Text file busy".
  A binary started as `/lib64/ld-linux-x86-64.so.2 ./prog` can be truncated
  while it runs. This was checked with a cgo Go binary, but not run against the
  profiler.
- pyroscope_alloy (upstream/pyroscope_alloy = 01c49966) is affected. The same
  test files give the same 7 crashes (evidence/unit-pyroscope_alloy-01c49966.txt).
  The code there is the older variant: `File.mmapReader`, `Subslice` instead of
  `StableViewAt`, `MAP_SHARED` and `Take()` in NewGopclntab. A hand port of the
  fix makes all tests pass (evidence/pyroscope_alloy-01c49966-fix.patch,
  evidence/unit-pyroscope_alloy-01c49966-fixed.txt).
- Fix, below: the unit tests pass (evidence/unit-fix.txt), and so do the full
  test suites of libpf, nativeunwind, interpreter, processmanager, process,
  reporter and tools/coredump, including the Go coredump symbolization cases
  (after `make test-deps`). In the e2e run (evidence/e2e-fix.txt) the
  collector survives. It logs one "Disabling Go symbolization from .gopclntab:
  memory fault accessing mapped file" warning 26 ms after B switches to new
  frames. agent_go_symbolization_failures=6, and B keeps being profiled, with
  its new Go frames as native addresses.

## Triggers in practice

Verified:
- Identical copies with different inodes, where the first copy is truncated
  after its process exits while another copy runs (e2e).
- Any shrink of a mapped ELF while the profiler parses it (unit tests; also
  inst-22 in the race hunt, where libraries were rewritten in place).

Inferred from code and kernel semantics, not run against the profiler:
- `cp new A` over an existing A, once A no longer executes. cp opens with
  O_TRUNC, which is the same as truncation, and pages past a shorter new size
  keep faulting. Rename-based replacement (go build -o, install, mv, package
  managers) creates a new inode and is safe. `dd conv=notrunc` and sparse
  growth never fault (holes read as zeros) but change the data under the
  profiler: wrong symbols, no crash. The pclntab accessors are bounds checked
  against the slice lengths fixed at load time.
- Container layers: identical binaries in different images or layers share a
  FileID. Files in a lower layer cannot be modified from inside a container,
  because a write copies the file up to a new inode. So the attacker needs a
  file they can write in place: their upper layer, a volume, emptyDir or
  hostPath. Any user in a container, including container root, can do that
  with their own files.
- Exited process with traces still in flight: with a single copy, A exits and
  is truncated before the profiler handles the exit, and a queued A trace
  is then symbolized. The window is small.
- A Go executable started through ld.so is not write-denied, so the
  persistent window does not need the process to exit. For a dynamically
  linked Go binary, `IsExecutable` is true through PT_INTERP, so the Go loader
  keeps its pclntab.
- Shared libraries, including Go c-shared libraries and plugins, are never
  write-denied. The Go loader skips non-executables, so they have no
  persistent pclntab mapping, but they are exposed in the parse window
  (`ExtractELF` -> `parseGoPclntab` reads the mapped `.gopclntab`).
- Network and FUSE filesystems: an I/O error while paging in a mapped page
  also raises SIGBUS. User FUSE mounts are not accessible to root without
  `allow_other`, and `user_allow_other` is commented out in /etc/fuse.conf on
  this box. So that is not an unprivileged vector here, but misbehaving NFS
  servers or allow_other FUSE mounts are. The fix covers them too, because
  any fault on the mapping is handled.

Other long-lived mmap users: none. pfelf's internal mmap is the only file
mapping in the tree (`grep -rn 'syscall.Mmap\|unix.Mmap'`). `Take()` is only
called from NewGopclntab. Before the fix, these view consumers existed:
- `Prog.Data` and `Section.Data`: only from elfgopclntab.
- `File.VirtualMemory`, which returned views from tls_amd64/arm64,
  asm/amd/tls.go, the eh_frame sigreturn check and the entry code check in
  stackdeltaextraction.

The eh_frame, symbol table, notes and `Underlying()` readers go through the
readatbuf page cache (pread), which returns errors on a short file. The .NET
PE reader also uses pread on the opened file. The other interpreter loaders
use `ReadAt`, `VirtualMemory` and the symbol APIs, so the fix covers them.

## Privileges needed

Verified: an ordinary user can crash the root, system-wide profiler using only
files they own and processes they start. No capability or sudo is involved in
the trigger, and nothing beyond write access to an ELF file that one of their
profiled processes maps. The default system-wide profiler samples every
process.

Inferred impact: denial of service. The profiler process exits, and the user
can repeat this after every restart. The fault is a read of a page that no
longer exists, so there is no information disclosure or memory corruption
beyond wrong symbols from rewritten content.

## Fix (commit "Guard reads of memory mapped ELF files ...")

- New package libpf/memfault: `Enable`/`Recover`, `Do` and `Copy`. These use
  `debug.SetPanicOnFault` for the calling goroutine and turn a fault panic
  into `ErrFault`. Faults below 0x1000 (nil dereferences) and other panics
  are re-raised, so real bugs are not hidden.
- mmap `ReaderAt.ReadAt` copies with `memfault.Copy`. This fixes every
  `ReadAt` path, including the inst-22 stack. The overhead is about 7 ns per
  call (3 ns for a plain 64-byte copy versus 10 ns guarded, in
  evidence/unit-fix.txt).
- `File.VirtualMemory` always returns a heap copy capped by maxSize. The new
  `File.VirtualMemoryView` keeps the old zero-copy behavior for the one large
  caller (the .gopclntab found through runtime.pclntab symbols). The docs of
  `Prog.Data`, `Section.Data` and the mmap views state that views must only
  be read with faults guarded.
- Gopclntab: `NewGopclntab`, `LookupSymbol`, `Symbolize` and `parseGoPclntab`
  run guarded. `Symbolize` now interns the names inside the guarded region and
  returns `libpf.String`. Before, it returned `unsafe.String`s pointing into
  the mapping, which `goInstance` interned outside any guard. After the first
  fault, a Gopclntab marks itself faulted, logs one warning and stops
  symbolizing.

Options considered:
- Copy .gopclntab to the heap. This is safe and simple, but it costs
  anonymous RSS per Go FileID instead of reclaimable page cache: 16.4 MiB for
  the collector binary, 7.1 MiB for gh and 4.6 MiB for the sink, so hundreds
  of MiB on a node with tens of Go binaries. It also does not cover the parse
  window.
- Map private copies of files the profiler opened itself and keep the fd. It
  already keeps the fd. A MAP_PRIVATE mapping of the same inode faults the
  same way, and copying the file into a memfd or tmpfs costs the same as the
  heap copy.
- Check size and inode before use. The inode does not change on truncate,
  and a size check is time-of-check to time-of-use: the file can shrink right
  after it. It only helps to detect stale data, not to prevent the crash.
- SetPanicOnFault (chosen). It covers both windows and network or FUSE I/O
  errors, with no memory cost and nanoseconds of overhead.

Recommended follow-ups (not prototyped):
- After a fault, reload the goData of that FileID from a mapping of a live
  process. With the fix, the FileID's new Go frames stay unsymbolized until
  every process with that FileID has exited.
- Detect in-place rewrites without a shrink, for example by checking the
  kept fd's size, mtime and ctime from `ReleaseResources`, and mark the
  pclntab stale on a change.
- pyroscope_alloy needs the same change, adapted to its older API (see the
  patch in evidence/).

## Unrelated

The race hunt profiler FINDINGS.md sections A0 (malformed trace record stops
the receiver) and A7 (slow uprobe Unload) are separate issues and have nothing
to do with this crash.
