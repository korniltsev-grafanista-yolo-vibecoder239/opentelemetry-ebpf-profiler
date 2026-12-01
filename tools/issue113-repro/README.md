# Issue 113 reproducer: probe unwinds clobber the shared per-CPU record

https://github.com/grafana/opentelemetry-ebpf-profiler/issues/113. Findings are
in FINDINGS.md in this directory.

The reproducer pins two tasks to one CPU:

- `heapusdt` (C): a CPU-bound loop that calls an `otel_memory:alloc` USDT
  site, so the heap probe's uprobe program unwinds it all the time. The USDT
  note is written by hand, so no `sys/sdt.h` is needed.
- `goclobber` (Go): spins about 300 µs, then sleeps 1 ms, in a goroutine that
  carries pprof labels. When it preempts `heapusdt`, the off-CPU kprobe on
  `finish_task_switch` (or any other kprobe probe it hits) unwinds it into the
  same per-CPU record. Because it is a Go process, that record gets a
  `golang_label_end`, and that is what makes the corruption visible to the
  decoder.

`run.sh` starts a collector built from `cmd/otelcol-ebpf-profiler` with the
chosen probes and its own `bpf_fs_root`, waits until it is ready, starts the
workloads and reports whether the receiver hit a malformed record. It stops
only the PIDs it started and removes its bpffs directory.

## Build

```sh
export PATH=/home/user/.local/go/bin:$PATH   # or any Go >= 1.24
mkdir -p .scratch/bin                        # .scratch/ is ignored via .scratch/.gitignore
gcc -O1 -g -fno-omit-frame-pointer -pthread -o .scratch/bin/heapusdt tools/issue113-repro/heapusdt.c
(cd tools/issue113-repro/goclobber && go build -o ../../../.scratch/bin/goclobber .)
# Collector: generate the distribution sources once with the OTel builder
# (go tool builder --config cmd/otelcol-ebpf-profiler/manifest.yaml --skip-compilation), then
(cd cmd/otelcol-ebpf-profiler && go build -o ../../.scratch/bin/otelcol-base .)
```

To see the bug, build the collector from 36fadc88 (upstream main, before the
fixes on this branch). To check the fix, build it from this branch.

## Run

```sh
tools/issue113-repro/run.sh                                   # offcpu + heap, Go task on CPU 13
OFFCPU_THRESHOLD=0.05 tools/issue113-repro/run.sh             # the issue's config
PROBES=heap,kprobe/epoll KPROBE_SYMBOL=do_epoll_wait tools/issue113-repro/run.sh
COLLECTOR=path/to/otelcol tools/issue113-repro/run.sh
```

Environment knobs: `COLLECTOR`, `PROBES` (offcpu, heap, kprobe/<name>,
uprobe/<name> with `UPROBE_TARGET` and `UPROBE_SYMBOL`), `OFFCPU_THRESHOLD`,
`CLOBBER` (go, c, heap, none), `CPU`, `DURATION`, `STOP_ON_FATAL`, `DUMP`.
The result line looks like this:

```
RESULT probes=offcpu,heap clobber=go outcome=fatal t=8s errors=1 first="golang label end 208: not in range [216, 216]: unexpected record size"
```

`outcome=fatal` means the receiver logged "Stop receiving traces" (an unfixed
build). `errors` means a build with the Go-side fix skipped malformed records,
and `clean` means none were seen. On the 16-core test box, an unfixed build
fails within about 2 to 17 s.

`matrix.sh` runs the discriminator set (`MATRIX=default`) or the debug-build
set (`MATRIX=debug`) one run at a time.

## Debug build

`debug-instrumentation.patch` adds maps to the eBPF code that record, from
inside the kernel:

- each `prepare_trace` that finds another task's unwind in flight on the same
  CPU (overlap),
- each `send_trace` of a record that another task prepared (foreign send),
  with the record's section ends.

`dbgdump.py <collector-pid>` reads those maps, and the ownership metrics of
the fixed build, from that collector only, and runs the userspace decoder's
checks on every foreign send. Apply the patch to a copy of `support/ebpf` and
build it with the pinned clang-17 toolchain (clang-22 output does not pass the
verifier on kernel 7.0 even for unmodified sources):

```sh
mkdir -p .scratch/src && git archive HEAD support/ebpf tools/errors-codegen | tar -x -C .scratch/src
(cd .scratch/src && patch -p1 < ../../tools/issue113-repro/debug-instrumentation.patch)
tools/issue113-repro/build-blob.sh .scratch/src      # clang-17 in docker, see Dockerfile.clang17
```

Then embed the blob (`support/ebpf/tracer.ebpf.amd64`), build the collector
and run with `DUMP=1 STOP_ON_FATAL=0`. Use a build that has the
tracer/events.go fix, so that the receiver keeps running after the first
malformed record. `alloy-debug-instrumentation.patch` is the same
instrumentation for the pyroscope_alloy record layout (01c49966).
