#!/usr/bin/env bash
# Runs the probe/workload discriminator matrix of issue 113 sequentially.
# Each line: label REPS env... ; results appended to $RESULTS.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RESULTS=${RESULTS:-$HERE/../../.scratch/matrix-$(date +%H%M%S).txt}
DURATION=${DURATION:-60}
run() { # label reps env...
  local label=$1 reps=$2; shift 2
  for i in $(seq 1 "$reps"); do
    r=$(env DURATION="$DURATION" "$@" "$HERE/run.sh" 2>/dev/null | grep '^RESULT')
    echo "$label #$i $r" | tee -a "$RESULTS"
    out=$(echo "$r" | sed -n 's/.* out=//p')
    if [[ -f $out/dbg.txt ]]; then
      grep -E '^(metric_|prepare |overlap |send |foreign |origin_mismatch|foreign sends logged)' "$out/dbg.txt" |
        sed 's/^/    /' | tee -a "$RESULTS"
    fi
    sleep 2
  done
}
MATRIX=${MATRIX:-default}
if [[ $MATRIX == default ]]; then
run offcpu+heap/go           5 PROBES=offcpu,heap CLOBBER=go
run offcpu0.05+heap/go       3 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=0.05
run offcpu+heap/none         2 PROBES=offcpu,heap CLOBBER=none
run heap/go                  2 PROBES=heap CLOBBER=go
run heap/heap                2 PROBES=heap CLOBBER=heap
run offcpu/go                2 PROBES=offcpu CLOBBER=go
run heap+kprobe-epoll/go     3 PROBES=heap,kprobe/epoll CLOBBER=go KPROBE_SYMBOL=do_epoll_wait
fi
# Before/after with non-debug builds: COLLECTOR_BASE (36fadc88), COLLECTOR_GOFIX
# (tracer/events.go and frame length check only), COLLECTOR_FIX (both fixes).
if [[ $MATRIX == final ]]; then
  G=${COLLECTOR_GOFIX:-$HERE/../../.scratch/bin/otelcol-gofix}
  F=${COLLECTOR_FIX:-$HERE/../../.scratch/bin/otelcol-fix}
  run "gofix offcpu0.05+heap/go"     3 COLLECTOR=$G STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=0.05
  run "fix offcpu0.05+heap/go"       3 COLLECTOR=$F STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=0.05 DURATION=90
  run "fix offcpu1.0+heap/go"        3 COLLECTOR=$F STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=1.0 DURATION=90
  run "fix offcpu0.05+heap/c"        2 COLLECTOR=$F STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=c OFFCPU_THRESHOLD=0.05 DURATION=90
  run "fix heap+kprobe-epoll/go"     3 COLLECTOR=$F STOP_ON_FATAL=0 PROBES=heap,kprobe/epoll CLOBBER=go KPROBE_SYMBOL=do_epoll_wait DURATION=90
fi
# Debug builds (debug-instrumentation.patch, with the tracer/events.go fix so
# the receiver keeps running): DBG_BASE has no eBPF fix, DBG_FIX has it.
if [[ $MATRIX == debug ]]; then
for v in base fix; do
  C=$HERE/../../.scratch/bin/otelcol-dbg-$v
  run "dbg-$v offcpu0.05+heap/go"  1 COLLECTOR=$C DUMP=1 STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=0.05
  run "dbg-$v offcpu1.0+heap/go"   1 COLLECTOR=$C DUMP=1 STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=go OFFCPU_THRESHOLD=1.0
  run "dbg-$v offcpu0.05+heap/c"   1 COLLECTOR=$C DUMP=1 STOP_ON_FATAL=0 PROBES=offcpu,heap CLOBBER=c OFFCPU_THRESHOLD=0.05
  run "dbg-$v heap/heap"           1 COLLECTOR=$C DUMP=1 STOP_ON_FATAL=0 PROBES=heap CLOBBER=heap
  run "dbg-$v heap+kprobe-epoll/go" 1 COLLECTOR=$C DUMP=1 STOP_ON_FATAL=0 PROBES=heap,kprobe/epoll CLOBBER=go KPROBE_SYMBOL=do_epoll_wait
done
fi
