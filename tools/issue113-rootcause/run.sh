#!/usr/bin/env bash
# Issue 113 root-cause run: one collector + optional bpftrace capture + workloads
# pinned to one CPU. See ROOT_CAUSE_113.md at the repository root.
#
# Prints one RESULT line and leaves in $OUT:
#   collector.log   collector stdout/stderr (Go-side errors and panics)
#   t113.log        in-kernel PREP/SEND events (debug blob only, T113_OUT)
#   sched.log       bpftrace: sched_switch + uprobe_dispatcher on $CPU (BPFTRACE=1)
#
# Only processes started by this script are stopped (by recorded PID).
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$(cd "$HERE/../.." && pwd)/.scratch/bin}
COLLECTOR=${COLLECTOR:-$BIN/otelcol-t113}
HEAPUSDT=${HEAPUSDT:-$BIN/heapusdt}
GOCLOBBER=${GOCLOBBER:-$BIN/goclobber}
PROBES=${PROBES:-offcpu,heap}          # offcpu, heap, kprobe/<name>, uprobe/<name>
KPROBE_SYMBOL=${KPROBE_SYMBOL:-do_epoll_wait}
UPROBE_TARGET=${UPROBE_TARGET:-$HEAPUSDT}
UPROBE_SYMBOL=${UPROBE_SYMBOL:-traced_alloc}
OFFCPU_THRESHOLD=${OFFCPU_THRESHOLD:-0.05}
DURATION=${DURATION:-60}
CPU=${CPU:-13}
HEAP_SPIN_US=${HEAP_SPIN_US:-100}
CLOBBER=${CLOBBER:-go}                 # go | c | heap | none
BPFTRACE=${BPFTRACE:-1}
STOP_ON_FATAL=${STOP_ON_FATAL:-1}      # stop shortly after "Stop receiving traces" or a panic
OUT=${OUT:-$(cd "$HERE/../.." && pwd)/.scratch/runs/$(date +%H%M%S)-${PROBES//[,\/]/_}-$CLOBBER}
BPFFS=${BPFFS:-/sys/fs/bpf/kk-issue-113-root-cause/}

mkdir -p "$OUT"
LOG=$OUT/collector.log
PIDS=()

probe_list="" ext_list="" ext_cfg=""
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
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  if [[ -n ${BTPID:-} ]]; then sudo -n kill -INT "$BTPID" 2>/dev/null; fi
  if [[ -n ${CPID:-} ]]; then
    sudo -n kill -INT "$CPID" 2>/dev/null
    for _ in $(seq 1 60); do sudo -n kill -0 "$CPID" 2>/dev/null || break; sleep 0.5; done
    sudo -n kill -KILL "$CPID" 2>/dev/null
  fi
  if [[ -n ${BTPID:-} ]]; then
    for _ in $(seq 1 20); do sudo -n kill -0 "$BTPID" 2>/dev/null || break; sleep 0.5; done
    sudo -n kill -KILL "$BTPID" 2>/dev/null
  fi
  wait 2>/dev/null
  sudo -n rm -rf "$BPFFS" 2>/dev/null
  sudo -n chown "$(id -u):$(id -g)" "$OUT"/* 2>/dev/null
}
trap cleanup EXIT

sudo -n bash -c "echo \$\$ > '$OUT/collector.pid'; exec env T113_OUT='$OUT/t113.log' T113_SKIP_MALFORMED='${SKIP_MALFORMED:-0}' '$COLLECTOR' --config '$OUT/collector.yaml' --feature-gates=+service.profilesSupport" \
  >"$LOG" 2>&1 &
for _ in $(seq 1 50); do [[ -s $OUT/collector.pid ]] && break; sleep 0.1; done
CPID=$(cat "$OUT/collector.pid")

for _ in $(seq 1 120); do
  grep -q 'Everything is ready' "$LOG" && break
  sudo -n kill -0 "$CPID" 2>/dev/null || { echo "collector died, see $LOG" >&2; exit 1; }
  sleep 0.5
done

if [[ $BPFTRACE == 1 ]]; then
  sudo -n bash -c "echo \$\$ > '$OUT/bpftrace.pid'; exec bpftrace -q -o '$OUT/sched.log' '$HERE/sched.bt' $CPU" 2>"$OUT/bpftrace.err" &
  for _ in $(seq 1 50); do [[ -s $OUT/bpftrace.pid ]] && break; sleep 0.1; done
  BTPID=$(cat "$OUT/bpftrace.pid")
  for _ in $(seq 1 60); do [[ -s $OUT/sched.log ]] && break; sleep 0.5; done
fi
t0=$(date +%s.%N)

taskset -c "$CPU" "$HEAPUSDT" 1 "$HEAP_SPIN_US" "$((DURATION + 5))" 2>>"$OUT/heapusdt.log" &
PIDS+=($!)
case $CLOBBER in
go) taskset -c "$CPU" "$GOCLOBBER" -for "$((DURATION + 5))s" & PIDS+=($!) ;;
c) taskset -c "$CPU" "$HEAPUSDT" 1 300 "$((DURATION + 5))" 1000 2>>"$OUT/heapusdt.log" & PIDS+=($!) ;;
heap) taskset -c "$CPU" "$HEAPUSDT" 1 "$HEAP_SPIN_US" "$((DURATION + 5))" 2>>"$OUT/heapusdt.log" & PIDS+=($!) ;;
none) ;;
esac
echo "${PIDS[*]}" >"$OUT/workload.pids"

outcome=clean
end=$(echo "$t0 + $DURATION" | bc)
while (($(echo "$(date +%s.%N) < $end" | bc))); do
  if grep -q -E 'Stop receiving traces|^panic:' "$LOG" || ! sudo -n kill -0 "$CPID" 2>/dev/null; then
    outcome=fatal
    if [[ $STOP_ON_FATAL == 1 ]]; then sleep 1; break; fi
  fi
  sleep 0.2
done
t=$(printf "%.0f" "$(echo "$(date +%s.%N) - $t0" | bc)")
grep -q '^panic:' "$LOG" && outcome=panic
first=$(grep -m1 -o -E '(Stop receiving traces: [^{]*|^panic: .*)' "$LOG" | sed 's/[[:space:]]*$//')
echo "RESULT probes=$PROBES clobber=$CLOBBER outcome=$outcome t=${t}s first=\"$first\" out=$OUT" | tee "$OUT/result.txt"
