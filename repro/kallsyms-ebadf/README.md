# kallsyms EBADF reproducer

Reproduces `loadKallsyms: error scanning /proc/kallsyms: read /proc/kallsyms:
bad file descriptor`, first seen once in 89 runs of a race-hunt stress test. It
also reproduces the root cause: the cilium/ebpf `sys.FD` cleanup closes a raw
fd number a second time. See FINDINGS.md for the analysis.

Everything needs root (BPF program and map creation), except
`addcleanup-minimal`. Output goes to `<repo>/.scratch/kallsyms-ebadf/`, which is
git-ignored.

## Files

- `ks_rhstress_test.go.in`: injected into package `kallsyms` with
  `go test -overlay` as `kallsyms/ks_rhstress_test.go`, so it can reach
  unexported state without editing tracked files. The `.in` suffix keeps
  `go test ./...` from compiling it in place.
  - `TestRHStressKallsyms`: the original race-hunt stress test (unchanged):
    socket-filter program churn, ksymbol monitor restarts every 50-450 ms,
    module and kallsyms reloads on one writer goroutine, and lookup readers.
  - `TestRHDisownCleanupRace`: focused version. Closers churn cilium FDs
    (`ebpf.NewMap` + `Close`, and the production `bpfSymbolizer.loadBPFPrograms`
    path: `NewProgramFromID` + `Info` + `Close`) while a `runtime.GC()` loop runs.
    Victim goroutines open, read and close `/proc/kallsyms` the way
    `loadKallsyms` does. The test fails on any EBADF from a victim's
    read or close, or from a closer's own `Map.Close`.
- `cilium-overlay/{trace,tracefix,fix}/`: patched copies of cilium/ebpf v0.22.0
  `internal/sys/fd.go` (and `fd_other.go`), stored as `.go.in` so the profiler
  module does not compile them. `build.sh` builds against a copy of the module
  through `-modfile` + `replace`, because the Go toolchain does not allow
  overlays of files under GOMODCACHE.
- `cilium-ebpf-fd-disown-keepalive.patch`: the proposed upstream fix.
  - `trace`: prints `RH_STALE_CLEANUP raw=N` when an FD's cleanup runs after
    `Disown` already ran, i.e. when the cleanup is about to close a number the
    FD no longer owns. The race window is unchanged.
  - `tracefix`: `trace` plus the fix.
  - `fix`: only the fix, `runtime.KeepAlive(fd)` after `fd.cleanup.Stop()` in `Disown`.
- `cleanuptrace.bt <binary>`: bpftrace entry uprobe on the cilium FD cleanup
  closure (`internal/sys.newFD.func1`) in an unpatched test binary. Neither
  test leaks an FD, so every hit is a stale cleanup. For each hit it prints the
  user stack and what file currently holds the number it is about to close.
- `fdtrace.bt` + `filter.sh`: the first tracer tried. It tracks closes of
  `/proc/kallsyms` fds and close/read calls that fail with EBADF. At the close
  rate of `TestRHDisownCleanupRace` it drops millions of events and leaves
  stale ownership entries behind, which produce false positives, so it was not
  used for any conclusion. It is kept for the slower `TestRHStressKallsyms`.
- `addcleanup-minimal/`: a standalone program with the same `newFD`/`Disown`
  shape and fake fds. No BPF, no root. It counts cleanups that run after
  `Disown`, with and without `-fix`.
- `build.sh`, `loop.sh`: build and batch-run helpers.
- `evidence/`: trimmed logs from the runs quoted in FINDINGS.md.

## Running

```sh
export PATH=/home/user/.local/go/bin:$PATH   # Go >= 1.24 (runtime.AddCleanup)
repro/kallsyms-ebadf/build.sh norace orig     # also: trace, tracefix, fix; race|norace
repro/kallsyms-ebadf/build.sh norace trace

# Focused test, instrumented cilium: expect RH_STALE_CLEANUP about once per
# 30 s run, and EBADF failures in some runs.
sudo systemd-run --unit=kallsyms-ebadf -p CPUQuota=300% --collect \
  -E RH_DUR=30s repro/kallsyms-ebadf/loop.sh 10 norace.trace RHDisown

# Same with the fix: expect 0 stale cleanups and 0 failures.
repro/kallsyms-ebadf/build.sh norace tracefix
sudo ... repro/kallsyms-ebadf/loop.sh 10 norace.tracefix RHDisown

# Unpatched cilium, no instrumentation, with the uprobe tracer: every
# FD_CLEANUP line is a second close by the cilium FD cleanup.
sudo ... -E CLEANUPTRACE=1 -E RH_DUR=30s repro/kallsyms-ebadf/loop.sh 10 norace.orig RHDisown
grep -A14 FD_CLEANUP .scratch/kallsyms-ebadf/<run>/cleanuptrace.log

# The original stress test (rare, about 1 in 90 runs with -race, GOGC=20):
repro/kallsyms-ebadf/build.sh race orig
sudo ... -E CLEANUPTRACE=1 repro/kallsyms-ebadf/loop.sh 90 race.orig RHStressKallsyms

# No BPF, no root:
go run ./repro/kallsyms-ebadf/addcleanup-minimal -d 20s -w 2
go run ./repro/kallsyms-ebadf/addcleanup-minimal -d 20s -w 2 -fix
```

Test knobs (environment): `RH_DUR`, `RH_PROGS` (live programs), `RH_READERS`,
`RH_CLOSERS`, `RH_SCANNERS`, `RH_VICTIMS`, `RH_GCLOOP` (0 disables the GC
loop), plus `GOGC` and `GOMAXPROCS`. `loop.sh` defaults to GOGC=20 and
GOMAXPROCS=4, and waits while the 1-minute load average is 25 or higher.
