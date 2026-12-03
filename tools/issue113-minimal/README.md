# Issue 113 minimal reproducer

Two tasks pinned to one CPU and a collector with one uprobe and one kprobe:

- `target.c`: a C loop that spins for 100 us and then calls `hit()`. The
  uprobe on `hit` unwinds it.
- `clobber/`: a Go loop that spins for 300 us and then sleeps for 1 ms.
  Each time it parks, the runtime calls `epoll_pwait`, so the kprobe on
  `do_epoll_wait` fires on the same CPU.

The two busy tasks make the timer tick preempt the uprobe's BPF unwind, and
the next task to run is usually the Go one. Its kprobe resets the shared
per-CPU record (`per_cpu_records_kp`) before the uprobe unwind resumes and
sends it. The Go side of the record (golang label end) no longer matches
what the C task's unwind writes, so the decoder rejects it and the collector
stops profiling.

```sh
# build the collector (from the repository root)
GOARCH=amd64 go tool -modfile=$PWD/internal/tools/go.mod builder --skip-compilation=true \
  --config cmd/otelcol-ebpf-profiler/manifest.yaml
go -C cmd/otelcol-ebpf-profiler build -o /tmp/otelcol-ebpf-profiler .

COLLECTOR=/tmp/otelcol-ebpf-profiler tools/issue113-minimal/repro.sh 3
# REPRODUCED: Stop receiving traces: golang label end 152: not in range [160, 160]: unexpected record size
```

On kernel 7.0 with preempt=full this takes one or two seconds. With only C
tasks the records still get mixed up, but most of them decode fine and
nothing is reported. See ROOT_CAUSE_113.md for the mechanism.
