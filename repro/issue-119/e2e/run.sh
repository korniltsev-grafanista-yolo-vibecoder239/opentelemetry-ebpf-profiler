#!/usr/bin/env bash
# End-to-end check for issue 119 against a real profiler (heap probe only).
#
#   run.sh OUTDIR COLLECTOR_BINARY
#
# Timeline: canary A (one process that keeps libu119.so mapped) starts first;
# then LEAKERS processes each dlopen/dlclose libu119.so CYCLES times at a new
# address and stay alive with the library unmapped; canary B starts while they
# are alive; canary C starts after they exited. Each canary fires the 16 USDT
# sites 5 times per second. Output: samples.jsonl (sink), specs.jsonl (usdt_specs
# entries per PID), events.txt, collector.log, metrics/.
#
# Needs passwordless sudo, bpftool and the binaries in $BIN (default
# <repo>/.scratch/bin: u119helper, libu119.so, sink). Other profilers with the
# heap probe also attach to the helpers, and an unfixed one leaks the same
# entries: the run stops the leakers early if another usdt_specs map on the box
# exceeds EXTRA_LIMIT entries.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$2
BIN=${BIN:-$REPO/.scratch/bin}
CPU=${CPU:-15}
LEAKERS=${LEAKERS:-2}
CYCLES=${CYCLES:-36}
EXTRA_LIMIT=${EXTRA_LIMIT:-2500}
PIN=/sys/fs/bpf/kk-issue-119
LIB=$BIN/libu119.so
H=$BIN/u119helper
EV=$OUT/events.txt
: > "$EV"
mkdir -p "$OUT/metrics"

ev() { echo "$(date +%s.%N) $*" >> "$EV"; }
metrics() { curl -s -m 5 127.0.0.1:48918/metrics | grep -E '^(agent|bpf)_' > "$OUT/metrics/$1" || true; }

PIDS=() ; SINK_PID= ; COLL_PID= ; SPECS_PID= ; POLL_PID=
cleanup() {
  [ -n "$POLL_PID" ] && kill "$POLL_PID" 2>/dev/null || true
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  [ -n "$SPECS_PID" ] && sudo -n kill "$SPECS_PID" 2>/dev/null || true
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 60); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

"$BIN/sink" -listen 127.0.0.1:48917 -exe-substr u119helper > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$HERE/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
ev "collector $COLL_PID $COLLECTOR"
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:48918/metrics | grep -q '^agent_' && break; sleep 1; done
sleep 5
sudo -n python3 -I "$HERE/specs.py" "$COLL_PID" 2 > "$OUT/specs.jsonl" 2>&1 &
SPECS_PID=$!
# PID processing progress, to tell a lagging profiler from a missing attach.
( while sleep 5; do
    echo "$(date +%s) $(curl -s -m 3 127.0.0.1:48918/metrics |
      grep -E '^agent_(num_proc_attempts|max_proc_parse_us|errors_usdt)' | tr '\n' ' ')"
  done ) > "$OUT/metrics/poll.txt" 2>&1 &
POLL_PID=$!

start() { # name args...
  local name=$1; shift
  taskset -c "$CPU" "$H" "$@" > "$OUT/$name.out" 2> "$OUT/$name.err" &
  PIDS+=($!)
  ev "start $name $!"
}

stop_leakers() {
  for p in "${PIDS[@]}"; do
    if grep -qa -- "--loop" "/proc/$p/cmdline" 2>/dev/null; then kill "$p" 2>/dev/null || true; fi
  done
}

metrics start
start canaryA --canary "$LIB" 150 5
sleep 8
for i in $(seq "$LEAKERS"); do start "leaker$i" --loop "$LIB" "$CYCLES" 300 1 60; done
# Wait for the leakers to finish their cycles, watching the other profilers' maps.
for _ in $(seq 120); do
  done_n=$(cat "$OUT"/leaker*.out 2>/dev/null | grep -c "cycles done" || true)
  [ "$done_n" -ge "$LEAKERS" ] && break
  over=$(tail -1 "$OUT/specs.jsonl" | python3 -I -c "import json,sys
try: print(max(json.loads(sys.stdin.read()).get('extra',{}).values() or [0]))
except Exception: print(0)")
  if [ "$over" -gt "$EXTRA_LIMIT" ]; then
    ev "abort: another usdt_specs map has $over entries, stopping the leakers"
    stop_leakers
    break
  fi
  sleep 1
done
ev "leakers done"
sleep 6
metrics leakers-done
start canaryB --canary "$LIB" 40 5
sleep 20
curl -s -m 10 "127.0.0.1:48919/debug/pprof/goroutine?debug=2" > "$OUT/goroutines-canaryB.txt" || true
sleep 25
metrics canaryB-done
ev "stopping leakers"
stop_leakers
sleep 10
start canaryC --canary "$LIB" 20 5
sleep 28
metrics end
ev "end"
