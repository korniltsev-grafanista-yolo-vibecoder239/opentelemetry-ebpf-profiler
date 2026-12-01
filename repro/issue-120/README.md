Issue 120 reproducer: per-PID uprobe probes and processes whose main thread has exited

See FINDINGS.md for the analysis and results. Everything here runs on Linux
x86_64 with passwordless sudo; scratch output goes to out/ (git-ignored).

Contents

- workload/zl.c: a multi-threaded process whose thread-group leader stays
  alive (-m keep), calls pthread_exit right away (-m exit) or after -L seconds
  (-m late). Worker threads call zl_tick() (uprobe target), fire the USDT probe
  otel_memory:alloc (the heap probe's provider and name, with a semaphore) and
  fork. -x makes worker 0 exit early, -D makes the reporter thread dlopen
  libz.so.1 at a given time, which gives the profiler an mmap event (and thus
  a synchronization) with that thread's TID. Once per second the process
  prints its own canaries: the USDT semaphore value (the kernel increments it
  for every attached uprobe with a ref_ctr_offset) and the first byte of
  zl_tick and of libc _Fork (cc = an int3 uprobe breakpoint is installed).
- kerneltest/: a Go program (cilium/ebpf, same calls as probes/uprobe and
  probes/heap) that opens PID-filtered uprobe events on zl with different
  UprobeOptions.PID values and counts hits per thread with a tiny BPF program.
  It covers the zombie leader, a TID target, the target exiting later, the
  leader exiting after attach, uprobe_multi, and reopening for another thread.
- e2e/: a real profiler (collector) with the heap probe and uprobe/tick on
  zl_tick, a local OTLP sink that prints every sample, run.sh with six zl
  scenarios and analyze.py, which prints per-process event counts in 10 s
  buckets next to the process's own canaries.
- evidence/: outputs of the runs quoted in FINDINGS.md.

Build

    cd repro/issue-120
    mkdir -p out/bin
    clang -O1 -g -pthread -Wall -o out/bin/zl workload/zl.c      # clang-22 or gcc
    (cd ../.. && go build -o repro/issue-120/out/bin/kerneltest ./repro/issue-120/kerneltest)
    (cd e2e/sink && go build -o ../../out/bin/sink .)

The collector scaffold (cmd/otelcol-ebpf-profiler/{components.go,main*.go,go.mod,go.sum})
is generated and git-ignored; copy it from a checkout that has it (or run the
OTel collector builder with cmd/otelcol-ebpf-profiler/manifest.yaml), then:

    go -C cmd/otelcol-ebpf-profiler build -o ../../repro/issue-120/out/bin/otelcol-base .   # at the base commit
    go -C cmd/otelcol-ebpf-profiler build -o ../../repro/issue-120/out/bin/otelcol-fix2 .   # with the fix

Run

    # kernel behaviour, about 2 minutes
    sudo out/bin/kerneltest -zl $PWD/out/bin/zl            # -run 'S2|S3' to select scenarios

    # end to end, about 3.5 minutes per profiler binary; uses /sys/fs/bpf/kk-issue-120,
    # 127.0.0.1:48120 (sink) and :48121 (metrics), samples only CPU 15
    e2e/run.sh out/e2e-base out/bin/otelcol-base && e2e/analyze.py out/e2e-base
    e2e/run.sh out/e2e-fix2 out/bin/otelcol-fix2 && e2e/analyze.py out/e2e-fix2

Do not run kerneltest and run.sh at the same time: the e2e profiler's heap
probe would also attach to kerneltest's zl processes and change their
semaphore counts.

Reading the e2e output: on the base build the pre-exit, pre-exitx, live-late
and live-exit rows show no "tick" or "alloc" events once the leader is a
zombie (leader column Z), sem drops to 0 and the tick byte is 48 (no
breakpoint). With the fix all six processes report events for their whole
life after the first synchronization.
