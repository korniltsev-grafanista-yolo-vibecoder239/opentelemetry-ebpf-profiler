# Reproducer for grafana/opentelemetry-ebpf-profiler#115

When a PID switches to a different binary of the same interpreter type (exec,
or a reused PID whose exit was not handled yet), `SynchronizeProcess` attached
the new interpreter instance first and `processRemovedInterpreters` detached the
old one afterwards. The old instance's `Detach` deleted the PID-keyed eBPF proc
data the new instance had just written. See FINDINGS.md for the analysis.

There are two reproducers: a deterministic Go test in `processmanager` and an
end-to-end run against a real profiler.

## 1. Go test (deterministic)

`processmanager/interpswap_test.go` drives the real `ProcessManager`, the real
interpreter loaders and live child processes. Only the eBPF maps are replaced by
a recorder with BPF hash map semantics: `UpdateProcData` overwrites,
`DeleteProcData` of a missing key fails with `ErrKeyNotExist`. PID reuse is
modelled by presenting a second live process under the first one's PID, which
is exactly what the process manager sees.

The test needs root, because the process manager opens mapped files through
`/proc/PID/map_files`. Without root it skips. Build it as your user and run the
binary with sudo:

```sh
export PATH=$HOME/.local/go/bin:$PATH
go test -c -o .scratch/pm.test ./processmanager/
cd .scratch && sudo -n env TMPDIR=$PWD/tmp HOME=$HOME \
  ./pm.test -test.run TestIssue115 -test.v
```

Cases, each for exec and for PID reuse:

- go: two copies of the test binary (same content, different inodes).
- python3.11-to-3.12: uv-installed CPython; override with
  `ISSUE115_PYTHON311=/path ISSUE115_PYTHON312=/path`.
- node-copy: `node` plus a copy of `libnode.so` loaded through `LD_LIBRARY_PATH`
  (or a copy of `node` itself if it is statically linked).
- perl-copy: a copy of `perl` (or of `libperl.so` if perl links it).
- threadcontext-exe-to-lib: two small C programs compiled at test time (needs
  `cc`, `gcc` or `clang`). The first defines `otel_thread_ctx_v1` in the
  executable; the second gets it from a linked `libtctx.so` (TLSDESC). This is
  the thread-context variant found by the race hunt's w2-threadchurn
  workload. It skips where the thread-context loader is a stub (the grafana fork
  at 01c49966).
- `TestIssue115PIDReuseAfterHandledExit` is the control: the exit is handled
  before the PID is resynchronised, which passes with or without the fix.
- `TestIssue115SameBinaryRefreshesProcData`: a PIE python3.11 execs, or a
  reused PID runs, the same binary. `PyProcInfo.AutoTLSKeyAddr` must point into
  the new image. Override the version with `ISSUE115_PIE_PYTHON`.
- `TestIssue115CoexistingSameTypeInstances` (only with `ISSUE115_KNOWN_GAPS=1`):
  python3.12 dlopens and later dlcloses libpython3.11. This documents a gap
  that neither fix closes, so it fails on every build.

The test logs every proc data operation. Before the fix:
`UpdateProcData(old), UpdateProcData(new), DeleteProcData(old's Detach),
DeleteProcData(new's Detach) -> key does not exist`. With the fix:
`Update(old), Delete(old), Update(new), Delete(new)`.

Results are in `evidence/unit-*.txt`. `base` is open-telemetry main 36fadc88,
`fix1` adds the reordering, `fix12` adds the PIE re-map handling. The
`pyroscope_alloy` results are for grafana fork commit 01c49966, unmodified and
with `evidence/pyroscope_alloy-port.patch` applied.

## 2. End-to-end run (real profiler)

`e2e/run.sh OUTDIR [COLLECTOR]` starts the collector as root with
`e2e/profiler.yaml`, which samples only CPU 15, sends error frames and exports
OTLP to `e2e/sink` on 127.0.0.1:48916, with metrics on 127.0.0.1:48915. It then
runs each scenario pinned to CPU 15, stops the collector and removes
`/sys/fs/bpf/kk-issue-115`. `e2e/analyze.py OUTDIR` splits every scenario's
samples at the exec (or, for PID reuse, at the reap of the first process) and
prints frame types, error frames, Go labels and the reported executable per
phase.

Build the pieces first (paths are the defaults used by run.sh):

```sh
export PATH=$HOME/.local/go/bin:$PATH
mkdir -p .scratch/bin
# collector: copy the generated cmd/otelcol-ebpf-profiler/{*.go,go.mod,go.sum}
# from an ocb run (make generate-collector), then
go -C cmd/otelcol-ebpf-profiler build -o $PWD/.scratch/otelcol-ebpf-profiler
go -C repro/issue-115/e2e/sink build -o $PWD/.scratch/bin/sink .
for v in a b; do
  go -C repro/issue-115/e2e/workload/burngo build -ldflags "-X main.variant=$v" \
    -o $PWD/.scratch/bin/burngo-$v .
done
clang -O2 -o .scratch/bin/reuse repro/issue-115/e2e/workload/reuse.c
clang -O2 -fno-omit-frame-pointer -o .scratch/bin/burn repro/issue-115/e2e/workload/burn.c
clang -O2 -fno-omit-frame-pointer -no-pie -fno-pie -o .scratch/bin/burn-nopie \
  repro/issue-115/e2e/workload/burn.c
repro/issue-115/e2e/run.sh .scratch/e2e-base
python3 -I repro/issue-115/e2e/analyze.py .scratch/e2e-base
```

Scenarios (`SCENARIOS=...` selects a subset):

| scenario | first program | then |
| --- | --- | --- |
| py-exec-diff | python3.11 a.py | exec python3.12 b.py |
| py-exec-same | python3.12 a.py | exec python3.12 b.py (control) |
| py-exec-same-pie | python3.11 a.py | exec python3.11 b.py (same PIE binary) |
| go-exec-diff | burngo-a (label issue115=a) | exec burngo-b (label b) |
| go-exec-same | burngo-a | exec burngo-a (control) |
| py-reuse-diff | python3.11 b.py, reaped | python3.12 b.py on the same PID |
| py-reuse-same | python3.12 b.py, reaped | python3.12 b.py on the same PID (control) |
| go-reuse-diff | burngo-a, reaped | burngo-b on the same PID |
| py-reuse-native | python3.11 b.py, reaped | native burn on the same PID |
| py-reuse-native-nopie | python3.12 b.py, reaped | non-PIE native burn on the same PID |
| py-exec-perl | python3.12 a.py | exec /usr/bin/perl b.pl; `e2e/poll_procdata.py` polls the profiler's `py_procs[pid]` every 100 ms |

`poll_procdata.py` finds the profiler's map through `/proc/<profiler>/fdinfo`,
because this bpftool build reports no map owners. It only runs read-only
`bpftool map show` and `bpftool map lookup`.

`e2e/workload/reuse` starts the second program on the first one's PID with
`clone3(set_tid)` right after reaping it, so it needs root.

Trimmed results are in `evidence/e2e-*.txt` (analyzer output, the profiler's
"Failed to unload interpreter" lines and metric deltas).
