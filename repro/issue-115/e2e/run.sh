#!/usr/bin/env bash
# End-to-end check for issue 115: runs a real profiler (sampling CPU 15 only) and
# a set of exec / PID-reuse scenarios pinned to CPU 15, collecting per-sample
# output from the local sink, profiler metrics and the profiler log.
#
#   run.sh OUTDIR [COLLECTOR_BINARY]
#
# Needs passwordless sudo (the profiler and the clone3 PID reuse helper run as
# root). Binaries are expected in $BIN (default: <repo>/.scratch/bin), see README.md.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=${2:-$REPO/.scratch/otelcol-ebpf-profiler}
BIN=${BIN:-$REPO/.scratch/bin}
CPU=${CPU:-15}
P311=${P311:-$(readlink -f ~/.local/share/uv/python/cpython-3.11-linux-x86_64-gnu/bin/python3.11)}
P312=${P312:-$(readlink -f ~/.local/share/uv/python/cpython-3.12-linux-x86_64-gnu/bin/python3.12)}
SCENARIOS=${SCENARIOS:-py-exec-diff py-exec-same py-exec-same-pie go-exec-diff go-exec-same py-reuse-diff py-reuse-same go-reuse-diff py-reuse-native py-reuse-native-nopie py-exec-perl}
PIN=/sys/fs/bpf/kk-issue-115
W=$HERE/workload
EV=$OUT/events.txt
: > "$EV"

ns() { date +%s%N; }
metrics() { curl -s -m 5 127.0.0.1:48915/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics/$1" || true; }
mkdir -p "$OUT/metrics"

SINK_PID= ; COLL_PID=
cleanup() {
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

"$BIN/sink" -listen 127.0.0.1:48916 -exe-substr "python3.1,burngo,/burn,b.py,/usr/bin/perl" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$HERE/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
echo "COLLECTOR $COLL_PID $(ns)" >> "$EV"
# Wait until metrics are served and the tracer has been running for a bit.
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:48915/metrics | grep -q '^bpf_' && break; sleep 1; done
sleep 10

run() { # name cmd...
  local name=$1; shift
  echo "SCN $name start $(ns)" >> "$EV"
  metrics "$name.before"
  "$@" 2>> "$EV" &
  local pid=$!
  echo "PID $name $pid" >> "$EV"
  if [ -n "${POLL_MAP:-}" ]; then # watch the PID's proc data entry in our profiler
    sudo -n python3 -I "$HERE/poll_procdata.py" "$COLL_PID" "$POLL_MAP" "$pid" 25 \
      "$OUT/poll-$name.txt" 2>> "$OUT/poll-$name.txt" &
  fi
  wait "$pid" || true
  sleep 5
  metrics "$name.after"
  echo "SCN $name end $(ns)" >> "$EV"
}
T="taskset -c $CPU"
for s in $SCENARIOS; do
  case $s in
    py-exec-diff)     run $s $T "$P311" -I "$W/a.py" "$P312" ;;
    py-exec-same)     run $s $T "$P312" -I "$W/a.py" "$P312" ;;
    py-exec-same-pie) run $s $T "$P311" -I "$W/a.py" "$P311" ;;
    go-exec-diff)     run $s $T "$BIN/burngo-a" -name a -burn 4s -exec "$BIN/burngo-b" -- -name b -burn 15s ;;
    go-exec-same)     run $s $T "$BIN/burngo-a" -name a -burn 4s -exec "$BIN/burngo-a" -- -name b -burn 15s ;;
    py-reuse-diff)    run $s sudo -n $T "$BIN/reuse" "$P311" -I "$W/b.py" 4 -- "$P312" -I "$W/b.py" 15 ;;
    py-reuse-same)    run $s sudo -n $T "$BIN/reuse" "$P312" -I "$W/b.py" 4 -- "$P312" -I "$W/b.py" 15 ;;
    go-reuse-diff)    run $s sudo -n $T "$BIN/reuse" "$BIN/burngo-a" -name a -burn 4s -- "$BIN/burngo-b" -name b -burn 15s ;;
    py-reuse-native)  run $s sudo -n $T "$BIN/reuse" "$P311" -I "$W/b.py" 4 -- "$BIN/burn" 15 ;;
    # Non-PIE python3.12 and a non-PIE native burner both load at 0x400000.
    py-reuse-native-nopie) run $s sudo -n $T "$BIN/reuse" "$P312" -I "$W/b.py" 4 -- "$BIN/burn-nopie" 15 ;;
    # python3.12 execs perl: how long py_procs[pid] survives, and what the samples show.
    py-exec-perl)     POLL_MAP=py_procs run $s env NEXT_ARGV="/usr/bin/perl $W/b.pl 15" $T "$P312" -I "$W/a.py" x ;;
  esac
done
metrics final
echo "DONE $(ns)" >> "$EV"
