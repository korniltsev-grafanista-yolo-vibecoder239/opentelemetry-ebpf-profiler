#!/usr/bin/env bash
# Issue 113 reproducer harness. See README.md.
#
# Starts one collector (cmd/otelcol-ebpf-profiler build) with the given
# probes, then the workloads pinned to one CPU, and waits until the receiver
# logs a malformed record or the time limit expires. Prints one result line:
#
#   RESULT probes=<p> outcome=<fatal|errors|clean> t=<s> errors=<n> ...
#
# Only processes started by this script are stopped (by recorded PID).
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

COLLECTOR=${COLLECTOR:-$ROOT/.scratch/bin/otelcol-base}
HEAPUSDT=${HEAPUSDT:-$ROOT/.scratch/bin/heapusdt}
GOCLOBBER=${GOCLOBBER:-$ROOT/.scratch/bin/goclobber}
PROBES=${PROBES:-offcpu,heap}          # comma list: offcpu, heap, kprobe/<name>, uprobe/<name>
KPROBE_SYMBOL=${KPROBE_SYMBOL:-hrtimer_nanosleep}
UPROBE_TARGET=${UPROBE_TARGET:-$HEAPUSDT}  # for uprobe/<name>: probes/uprobe extension
UPROBE_SYMBOL=${UPROBE_SYMBOL:-traced_alloc}
OFFCPU_THRESHOLD=${OFFCPU_THRESHOLD:-1.0}
DURATION=${DURATION:-120}              # seconds of workload after the collector is ready
CPU=${CPU:-13}                         # CPU the workloads are pinned to
HEAP_THREADS=${HEAP_THREADS:-1}
HEAP_SPIN_US=${HEAP_SPIN_US:-100}
HEAP_PROCS=${HEAP_PROCS:-1}            # number of heapusdt processes
CLOBBER=${CLOBBER:-go}                 # go | c | heap | none: the other task on $CPU
OUT=${OUT:-$ROOT/.scratch/runs/$(date +%H%M%S)-${PROBES//[,\/]/_}}
BPFFS=${BPFFS:-/sys/fs/bpf/kk-issue-113-malformed-record-repro/}
STOP_ON_FATAL=${STOP_ON_FATAL:-1}

mkdir -p "$OUT"
LOG=$OUT/collector.log
PIDS=()

probe_list=""
ext_list=""
ext_cfg=""
IFS=',' read -ra P <<<"$PROBES"
for p in "${P[@]}"; do
  probe_list+="${probe_list:+, }$p"
  ext_list+=", $p"
  case $p in
  offcpu) ext_cfg+=$'  offcpu:\n    threshold: '"$OFFCPU_THRESHOLD"$'\n' ;;
  heap) ext_cfg+=$'  heap: {}\n' ;;
  kprobe/*) ext_cfg+="  $p:"$'\n    mode: kprobe\n    symbol: '"$KPROBE_SYMBOL"$'\n' ;;
  uprobe/*) ext_cfg+="  $p:"$'\n    target: '"$UPROBE_TARGET"$'\n    symbol: '"$UPROBE_SYMBOL"$'\n' ;;
  *) echo "unknown probe $p" >&2; exit 2 ;;
  esac
done

cat >"$OUT/collector.yaml" <<EOF
receivers:
  profiling:
    samples_per_second: 19
    reporter_interval: 5s
    monitor_interval: 5s
    send_error_frames: true
    bpf_fs_root: $BPFFS
    probes: [$probe_list]
extensions:
$ext_cfg
exporters:
  debug:
    verbosity: basic
service:
  extensions: [${ext_list#, }]
  telemetry:
    logs:
      level: info
    metrics:
      level: none
  pipelines:
    profiles:
      receivers: [profiling]
      exporters: [debug]
EOF

cleanup() {
  if [[ -n ${DUMP:-} && -n ${CPID:-} ]] && sudo -n kill -0 "$CPID" 2>/dev/null; then
    "$HERE/dbgdump.py" "$CPID" 60 >"$OUT/dbg.txt" 2>&1
  fi
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  if [[ -n ${CPID:-} ]]; then
    sudo -n kill -INT "$CPID" 2>/dev/null
    for _ in $(seq 1 60); do sudo -n kill -0 "$CPID" 2>/dev/null || break; sleep 0.5; done
    sudo -n kill -KILL "$CPID" 2>/dev/null
  fi
  wait 2>/dev/null
  sudo -n rm -rf "$BPFFS" 2>/dev/null
}
trap cleanup EXIT

sudo -n bash -c "echo \$\$ > '$OUT/collector.pid'; exec '$COLLECTOR' --config '$OUT/collector.yaml' --feature-gates=+service.profilesSupport" \
  >"$LOG" 2>&1 &
for _ in $(seq 1 50); do [[ -s $OUT/collector.pid ]] && break; sleep 0.1; done
CPID=$(cat "$OUT/collector.pid")

# Wait for the receiver to come up.
for _ in $(seq 1 120); do
  grep -q 'Everything is ready' "$LOG" && break
  sudo -n kill -0 "$CPID" 2>/dev/null || { echo "collector died, see $LOG" >&2; exit 1; }
  sleep 0.5
done
t0=$(date +%s.%N)

for _ in $(seq 1 "$HEAP_PROCS"); do
  taskset -c "$CPU" "$HEAPUSDT" "$HEAP_THREADS" "$HEAP_SPIN_US" "$((DURATION + 5))" 2>>"$OUT/heapusdt.log" &
  PIDS+=($!)
done
case $CLOBBER in
go) taskset -c "$CPU" "$GOCLOBBER" -for "$((DURATION + 5))s" &
  PIDS+=($!) ;;
c) taskset -c "$CPU" "$HEAPUSDT" 1 300 "$((DURATION + 5))" 1000 2>>"$OUT/heapusdt.log" &
  PIDS+=($!) ;;
heap) taskset -c "$CPU" "$HEAPUSDT" "$HEAP_THREADS" "$HEAP_SPIN_US" "$((DURATION + 5))" 2>>"$OUT/heapusdt.log" &
  PIDS+=($!) ;;
none) ;;
esac
echo "${PIDS[*]}" >"$OUT/workload.pids"

outcome=clean
end=$(echo "$t0 + $DURATION" | bc)
while (($(echo "$(date +%s.%N) < $end" | bc))); do
  if grep -q 'Stop receiving traces' "$LOG"; then
    outcome=fatal
    [[ $STOP_ON_FATAL == 1 ]] && break
  fi
  sleep 0.2
done
t=$(printf "%.0f" "$(echo "$(date +%s.%N) - $t0" | bc)")
# Unfixed builds stop at the first malformed record ("Stop receiving traces").
# Builds with the tracer/events.go fix log "Skipped N malformed trace record(s)"
# at most every 10 s, so the total is the sum of N (the last interval may be
# missing from the log).
errors=$(grep -c 'Stop receiving traces' "$LOG")
skipped=$(grep -o 'Skipped [0-9]* malformed' "$LOG" | awk '{s += $2} END {print s + 0}')
errors=$((errors + skipped))
[[ $outcome == clean && $errors -gt 0 ]] && outcome=errors
first=$(grep -m1 -o -E '(Stop receiving traces|last): [^{]*(unexpected record size|trace record too small)' "$LOG" |
  sed -E 's/^(Stop receiving traces|last): //')
echo "RESULT probes=$PROBES clobber=$CLOBBER outcome=$outcome t=${t}s errors=$errors first=\"$first\" out=$OUT" | tee "$OUT/result.txt"
