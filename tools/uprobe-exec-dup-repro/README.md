# Reproducer for duplicate uprobe links after exec (grafana/opentelemetry-ebpf-profiler#116)

Needs root (`sudo -n`), bpftrace and a kernel with BTF; run on 7.0.0-42-generic x86_64.
Results are in FINDINGS.md and evidence/. The harness is adapted from the issue 114
reproducer (branch kk/issue-114-uprobe-unload-repro).

## Build

```sh
export PATH=/home/user/.local/go/bin:$PATH      # any Go >= 1.25
cd <repo root>
R=tools/uprobe-exec-dup-repro
go build -o $R/bin/execdup ./$R/execdup
go build -o $R/bin/spawner ./$R/spawner
clang -O1 -o $R/bin/usdtexec $R/usdtexec/usdtexec.c     # clang-22 on the test box

make generate-collector                                  # eBPF blob is committed
# before the fix (36fadc88), instrumented: logs duplicate attaches and links at Unload
git checkout 36fadc88 -- probes/uprobe/uprobe.go && git apply $R/patches/instrument-unload-base.patch
go -C cmd/otelcol-ebpf-profiler build -o $PWD/$R/bin/otelcol-base
git checkout HEAD -- probes/uprobe/uprobe.go
# with the fix, instrumented: logs skipped duplicates and links at Unload
git apply $R/patches/instrument-fix.patch
go -C cmd/otelcol-ebpf-profiler build -o $PWD/$R/bin/otelcol-fix
git checkout HEAD -- probes/uprobe/uprobe.go
```

The binary names matter: bpftrace filters on the thread comm (first 15 characters).

## 1. Kernel semantics (execdup)

```sh
cd tools/uprobe-exec-dup-repro
for m in dup dedupe difffile global; do sudo env SCRATCH=$PWD/out ./bin/execdup -mode $m; done
```

A bash waits on a fifo, execs another bash (same PID, new mm, new libc address), which
then forks twice. Each mode attaches libc `_Fork` links the way one variant of the
probe code would and prints the hits per link:

- `dup`: one link before and one after the exec (the old probes/uprobe).
- `dedupe`: only the pre-exec link (the fixed probe).
- `difffile`: the exec'd bash loads a copy of libc, so the same soname comes from a
  different inode; one link on each file.
- `global`: one system-wide link, as the kprobe probe attaches it in uprobe mode.

## 2. End to end (e2e.sh)

```sh
# uprobe probe, 200 processes that exec bash -> sleep after 10 s in the same PID
./scripts/e2e.sh base-exec200 bin/otelcol-base 40 -- -live 200 -rate 50 -exec-after 10s
./scripts/e2e.sh fix-exec200  bin/otelcol-fix  40 -- -live 200 -rate 50 -exec-after 10s
# heap probe, 100 usdtexec processes that exec themselves after 15 s
CFG=$PWD/config/heap.yaml ./scripts/e2e.sh heap-exec100 bin/otelcol-base 45 -- \
  -live 100 -rate 50 -child $PWD/bin/usdtexec -live-arg 15
sudo bpftrace scripts/swbp-hits.bt exe     # in parallel: uprobe hits in the exec'd image
# kprobe probe in uprobe mode on libc _Fork, same exec workload as the uprobe probe
CFG=$PWD/config/kprobe-uprobe.yaml ./scripts/e2e.sh kprobe-exec200 bin/otelcol-base 40 -- \
  -live 200 -rate 50 -exec-after 10s
```

e2e.sh does the following:
- starts the collector with its own bpf_fs_root (/sys/fs/bpf/kk-issue-116/) and pprof
  on 127.0.0.1:48116;
- counts uprobe registrations and closes made by the collector with
  `scripts/link-churn.bt`;
- starts `spawner`, waits, sends SIGINT and writes `out/e2e-<label>/`.

`usdtexec` carries an `otel_memory:alloc` USDT note written by hand (no sys/sdt.h
needed). It sleeps, execs `/proc/self/exe` (same PID and file, new address), sleeps
again and then fires the USDT 1000 times.

## Cleanup

spawner kills its children, and e2e.sh removes /sys/fs/bpf/kk-issue-116. out/ and bin/
are git-ignored.
