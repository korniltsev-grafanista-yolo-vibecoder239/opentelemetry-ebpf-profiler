#!/usr/bin/env bash
# End-to-end check for issue 120: a real profiler with the heap USDT probe and a
# per-PID uprobe (uprobe/tick on zl_tick), and zl workloads whose thread-group
# leader exits at different times. See ../README.md.
#
#   run.sh OUTDIR COLLECTOR_BINARY
#
# Needs passwordless sudo (the profiler runs as root). Binaries (zl, sink) are
# expected in $BIN (default: ../out/bin). Takes about 3 minutes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$(readlink -f "$2")
BIN=${BIN:-$HERE/../out/bin}
ZL=$(readlink -f "$BIN/zl")
PIN=/sys/fs/bpf/kk-issue-120
SINK_ADDR=127.0.0.1:48120
METRICS=127.0.0.1:48121
EV=$OUT/events.txt
: > "$EV"
ns() { date +%s%N; }

SINK_PID= ; COLL_PID= ; ZL_PIDS=()
cleanup() {
  for p in "${ZL_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 60); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sudo -n kill -KILL "$COLL_PID" 2>/dev/null || true
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

# zl NAME ARGS...: start a workload, log its PID and start time.
zl() {
  local name=$1; shift
  local pre=
  case $name in pre-*) pre=$OFF ;; esac
  $pre "$ZL" -i 100 "$@" > "$OUT/zl-$name.txt" 2>&1 &
  local pid=$!
  ZL_PIDS+=("$pid")
  echo "ZL $name $pid $(ns) $*" >> "$EV"
}

"$BIN/sink" -listen "$SINK_ADDR" -types events,alloc_space > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
echo "SINK $SINK_PID" >> "$EV"

# Started before the profiler and kept off the sampled CPU 15, so the profiler
# first synchronizes them when the reporter thread dlopen()s libz at t=30 (the
# profiler does not scan /proc at startup).
OFF="taskset -c 0-14"
zl pre-keep  -m keep -s 170 -D 30          # control: leader alive at the first sync
zl pre-exit  -m exit -s 170 -D 30          # leader is a zombie at the first sync
zl pre-exitx -m exit -s 170 -D 30 -x 70    # same, and worker 0 (lowest live TID) exits at t=70
sleep 2

sed "s|@ZL@|$ZL|" "$HERE/profiler.yaml" > "$OUT/profiler.yaml"
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$OUT/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
echo "COLLECTOR $COLL_PID $(ns)" >> "$EV"
for _ in $(seq 120); do curl -s -m 2 "$METRICS/metrics" | grep -q '^bpf_' && break; sleep 1; done
echo "READY $(ns)" >> "$EV"
sleep 5

# Started while the profiler runs.
zl live-keep -m keep -s 60           # control
zl live-late -m late -L 20 -s 60     # attached while the leader is alive, leader exits at t=20
zl live-exit -m exit -s 60 -D 5      # leader exits right away; a later dlopen (t=5) syncs it from a worker TID

for p in "${ZL_PIDS[@]}"; do wait "$p" || true; done
echo "WORKLOADS_DONE $(ns)" >> "$EV"
sleep 6
curl -s -m 5 "$METRICS/metrics" | grep -E '^(bpf|agent)_' > "$OUT/metrics.txt" || true
ZL_PIDS=()
