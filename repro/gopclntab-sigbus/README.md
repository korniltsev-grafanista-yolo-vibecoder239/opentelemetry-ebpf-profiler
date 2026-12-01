# SIGBUS on truncated memory mapped ELF files: reproducers

Not public. This is a local-only reproducer for a crash that an unprivileged
local user can trigger against the system profiler. See FINDINGS.md.

## Unit tests (deterministic, no root, no profiler)

The faulting part runs in a child process, so a crash shows up as a test
failure with the child's stack instead of killing `go test`.

    export PATH=/home/user/.local/go/bin:$PATH
    go test ./libpf/pfelf/ ./nativeunwind/elfunwindinfo/ -run AfterTruncate -v
    go test ./libpf/memfault/ -v            # only after the fix commit

- `libpf/pfelf/truncate_test.go` TestReadAfterTruncate: opens a copy of an ELF
  (the test binary, and a copy of the host libc for the DynString case),
  truncates it to 0 bytes, then calls File.ReadAt, File.VirtualMemory and
  File.DynString (the path of the race hunt's second crash).
- `nativeunwind/elfunwindinfo/truncate_test.go`
  - TestGopclntabSymbolizeAfterTruncate: NewGopclntab on a copy of the test
    binary, close the pfelf.File, truncate, Symbolize (the race hunt's first
    crash, goInstance.Symbolize -> Gopclntab.Symbolize -> getFuncMapEntry).
  - TestParseAfterTruncate: truncate between pfelf.Open (which creates the
    mapping) and NewGopclntab / ExtractELF of a Go binary and of libc.

On the base commit (36fadc88) all 7 cases die with
`fatal error: fault [signal SIGBUS: bus error code=0x2]`
(evidence/unit-base.txt). pyroscope_alloy 01c49966 with the same test files
fails identically (evidence/unit-pyroscope_alloy-01c49966.txt). With the fix
commit they pass (evidence/unit-fix.txt,
evidence/unit-pyroscope_alloy-01c49966-fixed.txt for the hand-ported fix in
evidence/pyroscope_alloy-01c49966-fix.patch).

## End-to-end against a real profiler (e2e/run.sh)

Needs passwordless sudo for the profiler only. The workload, the files and the
truncation run as the invoking unprivileged user.

    export PATH=/home/user/.local/go/bin:$PATH
    R=repro/gopclntab-sigbus
    # collector scaffold (git-ignored): copy cmd/otelcol-ebpf-profiler/{*.go,go.mod,go.sum}
    # from a worktree that has them (see cmd/otelcol-ebpf-profiler/README.md), then:
    go -C cmd/otelcol-ebpf-profiler build -o $PWD/$R/out/bin/otelcol-base .
    (cd $R/workload/gospin && CGO_ENABLED=0 go build -o ../../out/bin/gospin .)
    (cd $R/e2e/sink && go build -o ../../out/bin/sink .)
    bash $R/e2e/run.sh $R/out/e2e-base $R/out/bin/otelcol-base
    $R/e2e/collect-evidence.sh $R/out/e2e-base base

What run.sh does:

1. Copies gospin to gospin-D, -A and -B with 16 random bytes appended: same
   content, so the same FileID, but three inodes, all owned by the user.
2. Starts our profiler (own bpf_fs_root /sys/fs/bpf/kk-gopclntab-sigbus/, only
   CPU 13 sampled, sink on 127.0.0.1:48231, metrics on 127.0.0.1:48232).
3. Starts decoy D on CPU 12, which our profiler does not sample. This is for
   the other system-wide profilers on the shared box (race hunt, sibling
   agents): they load the FileID from D, so truncating A does not crash them.
4. Starts A and then B on CPU 13. Our profiler loads the Go pclntab from A.
5. Records which processes map which copy (/proc/*/maps); aborts without
   truncating if anything other than A and our collector maps A.
6. Kills A, runs `truncate -s 0 gospin-A` as the user, then sends SIGUSR1 to B
   so that B runs a function whose frames have not been symbolized yet (without
   this the crash waits for a frame cache miss, 10 to 15 s in earlier runs).
7. Waits 15 s and reports whether the collector survived.

Results: evidence/e2e-base.txt (collector dies 1 s after the truncation with
the same stack as race hunt inst-21) and evidence/e2e-fix.txt (collector alive,
one "Disabling Go symbolization from .gopclntab" warning, 6 Go symbolization
failures, B's new frames reported as native addresses).

The shared library (parse window) path is covered only by the unit tests: on
the shared box every other system-wide profiler parses a new inode at the same
moment as ours, so a truncation timed against our parse could also kill theirs.
