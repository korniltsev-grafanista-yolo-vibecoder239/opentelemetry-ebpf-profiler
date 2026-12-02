# Issue 113 root-cause tooling

Tools behind ROOT_CAUSE_113.md (repository root). They are for reproducing and
tracing the per-CPU probe record takeover. None of them is meant to ship.

- `heapusdt.c`: C loop that hits an `otel_memory:alloc` USDT site (heap probe)
  and the `traced_alloc` symbol (generic uprobe) every `spin_us`. Also usable
  as a plain C spin/sleep task (`heapusdt 1 300 <s> 1000`).
- `goclobber/`: Go task, 300 us spin then 1 ms sleep, with pprof labels.
- `run.sh`: starts one collector with the chosen probes and its own bpffs
  root, optionally bpftrace (`sched.bt`), pins the workloads to `$CPU`, and
  stops on the first fatal decoder error or panic. Knobs: `COLLECTOR`,
  `PROBES`, `KPROBE_SYMBOL`, `OFFCPU_THRESHOLD`, `CLOBBER` (go, c, heap,
  none), `CPU`, `DURATION`, `BPFTRACE`, `SKIP_MALFORMED`, `OUT`.
- `sched.bt`: sched_switch on one CPU, with the kernel stack of every task
  switched out while runnable (prev_state 0 or 256 = preempted in kernel
  mode). No kprobes, so it adds no preemption point.
- `instrument/`: the debug instrumentation. `apply.py <tree>` applies it to a
  copy of the repository (written against d7fff8f0). See the header of
  `issue113_trace.h` for the design (generation stamp before the reset,
  task-private copy, check at send, lock-free on the hot path).
- `timeline.py RUN_DIR`: merges t113.log, sched.log and collector.log into
  one timeline per takeover.
- `collect-evidence.py RUN_DIR DEST`: trims a run directory into evidence.
- `jitline`: maps `bpf_prog_<tag>_<name>+<off>` from a kernel stack to the
  BPF source line via the program's JIT line info.
- `build-blob.sh`, `Dockerfile.clang17`: build the eBPF blob with the pinned
  clang-17 toolchain in docker (clang-22 output does not pass the verifier on
  kernel 7.0).

## Build

```sh
S=$PWD/.scratch; mkdir -p $S/bin $S/runs           # .scratch/ is git-ignored
# unmodified collector
GOARCH=amd64 go tool -modfile=$PWD/internal/tools/go.mod builder --skip-compilation=true \
  --config cmd/otelcol-ebpf-profiler/manifest.yaml
go -C cmd/otelcol-ebpf-profiler build -o $S/bin/otelcol-base .
# instrumented collector
mkdir $S/dbgtree && git archive HEAD | tar -x -C $S/dbgtree
rm -rf $S/dbgtree/tools/issue113-rootcause/goclobber   # nested module, not needed
python3 -I tools/issue113-rootcause/instrument/apply.py $S/dbgtree
cp cmd/otelcol-ebpf-profiler/{components.go,go.mod,go.sum,main*.go} $S/dbgtree/cmd/otelcol-ebpf-profiler/
rm -f $S/dbgtree/support/ebpf/tracer.ebpf.amd64 && tools/issue113-rootcause/build-blob.sh $S/dbgtree
go -C $S/dbgtree/cmd/otelcol-ebpf-profiler build -o $S/bin/otelcol-t113 .
# workloads and helpers
gcc -O1 -g -fno-omit-frame-pointer -pthread -o $S/bin/heapusdt tools/issue113-rootcause/heapusdt.c
(cd tools/issue113-rootcause/goclobber && go build -o $S/bin/goclobber .)
go build -o $S/bin/jitline ./tools/issue113-rootcause/jitline
```

## Run

```sh
cd tools/issue113-rootcause
COLLECTOR=../../.scratch/bin/otelcol-base ./run.sh               # offcpu 0.05 + heap, Go task
./run.sh                                                          # same, instrumented
PROBES=heap,kprobe/epoll KPROBE_SYMBOL=do_epoll_wait ./run.sh     # heap + plain kprobe
STOP_ON_FATAL=0 PROBES=heap CLOBBER=heap ./run.sh                 # uprobe vs uprobe (silent)
OFFCPU_THRESHOLD=1.0 CLOBBER=c ./run.sh                           # panics in HandleTrace
SKIP_MALFORMED=1 PROBES=offcpu,uprobe/alloc OFFCPU_THRESHOLD=1.0 CLOBBER=c ./run.sh
python3 -I timeline.py ../../.scratch/runs/<run>
```

Every run pins two busy tasks to one CPU (about 1 core) plus the collector.
Off-CPU threshold 1.0 unwinds every context switch on the machine; keep those
runs short on a shared box.
