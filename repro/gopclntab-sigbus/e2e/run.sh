#!/usr/bin/env bash
# End-to-end reproducer for the Go pclntab SIGBUS: runs our own profiler
# (root, sampling only $CPU) and, as the invoking unprivileged user, two
# identical copies A and B of a Go binary. The profiler loads the pclntab of
# the FileID from A (first seen). A is killed, then its file is truncated by
# the user; symbolizing B's Go frames then touches A's truncated mapping.
#
#   run.sh OUTDIR COLLECTOR_BINARY
#
# Shared-machine safety: other system-wide profilers (race hunt, sibling
# agents) would crash the same way if they had loaded the pclntab from A. A
# decoy copy D with the same content is started first on $DECOY_CPU, which
# our profiler does not sample, so other profilers load the FileID from D.
# Before truncating A the script checks that no process other than A and our
# collector maps A's file, and aborts without truncating otherwise.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$(readlink -f "$2")
BIN=${BIN:-$HERE/../out/bin}
CPU=${CPU:-13}
DECOY_CPU=${DECOY_CPU:-12}
PIN=/sys/fs/bpf/kk-gopclntab-sigbus
SINK_ADDR=127.0.0.1:48231
METRICS=127.0.0.1:48232
W=$OUT/work
EV=$OUT/events.txt
mkdir -p "$W"
: > "$EV"
ev() { echo "$(date +%T.%N | cut -c1-12) $*" | tee -a "$EV"; }

SINK_PID= ; COLL_PID= ; D_PID= ; A_PID= ; B_PID=
cleanup() {
  for p in $A_PID $B_PID $D_PID; do kill "$p" 2>/dev/null || true; done
  if [ -n "$COLL_PID" ] && [ -d "/proc/$COLL_PID" ]; then
    sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
    for _ in $(seq 30); do [ -d "/proc/$COLL_PID" ] || break; sleep 1; done
  fi
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

# Unique content per run, so no profiler has state for this FileID yet.
cp "$BIN/gospin" "$W/gospin-D"
head -c 16 /dev/urandom >> "$W/gospin-D"
cp "$W/gospin-D" "$W/gospin-A"
cp "$W/gospin-D" "$W/gospin-B"
ev "files $(stat -c '%n:%i:%U' "$W"/gospin-*)"

"$BIN/sink" -listen $SINK_ADDR -exe-substr gospin-B > "$OUT/samples-B.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sed "s#@PIN@#$PIN/#; s#@CPU@#$CPU#; s#@SINK@#$SINK_ADDR#; s#@MPORT@#${METRICS##*:}#" \
  "$HERE/profiler.yaml.in" > "$OUT/profiler.yaml"
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$OUT/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
ev "collector pid $COLL_PID ($COLLECTOR)"
for _ in $(seq 120); do curl -s -m 2 "$METRICS/metrics" | grep -q '^bpf_' && break; sleep 1; done
sleep 5

# Decoy for the other system-wide profilers.
taskset -c "$DECOY_CPU" "$W/gospin-D" -spin 4s -sleep 1h &
D_PID=$!
ev "decoy D pid $D_PID on cpu $DECOY_CPU"
sleep 8

taskset -c "$CPU" "$W/gospin-A" -spin 1h &
A_PID=$!
ev "A pid $A_PID on cpu $CPU"
sleep 4
taskset -c "$CPU" "$W/gospin-B" -spin 1h &
B_PID=$!
ev "B pid $B_PID on cpu $CPU"
sleep 6

# Which processes map which copy (the pclntab mapping shows up in maps).
sudo -n grep -l "$W/gospin-" /proc/[0-9]*/maps 2>/dev/null | while read -r m; do
  p=${m#/proc/}; p=${p%/maps}
  echo "$p $(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | cut -c1-120) -> $(sudo -n grep -o "$W/gospin-[A-D]" "$m" | sort -u | tr '\n' ' ')"
done > "$OUT/maps-before.txt" || true
cat "$OUT/maps-before.txt" | tee -a "$EV"
grep -q "^$COLL_PID .*gospin-A" "$OUT/maps-before.txt" && ev "our collector maps A" || ev "our collector does not map A"
B_GO=$(grep -c '"go:main.gopclntabSpin' "$OUT/samples-B.jsonl" || true)
ev "B samples with symbolized Go frames so far: $B_GO"

others=$(grep "gospin-A" "$OUT/maps-before.txt" | grep -v "^$COLL_PID \|^$A_PID " || true)
if [ -n "$others" ]; then
  ev "ABORT: other processes map A, not truncating: $others"
  exit 3
fi

kill "$A_PID"; wait "$A_PID" 2>/dev/null || true; A_PID=
ev "A killed"
sleep 1
truncate -s 0 "$W/gospin-A"
ev "A truncated by $(id -un) (uid $(id -u)): rc=$? size=$(stat -c %s "$W/gospin-A")"

# Make B run a function it has not run before, so that its next samples need
# a fresh pclntab lookup instead of hitting the profiler's frame caches.
kill -USR1 "$B_PID"
ev "B switched to gopclntabSpinPhase2"

for i in $(seq 15); do
  sleep 1
  if ! [ -d "/proc/$COLL_PID" ]; then ev "collector died ${i}s after truncate"; break; fi
done
if [ -d "/proc/$COLL_PID" ]; then
  ev "collector alive 15s after truncate"
  curl -s -m 5 "$METRICS/metrics" | grep -E '^(bpf_|agent_)' | grep -iE 'go_symbol|golang|_go_' > "$OUT/metrics-go.txt" || true
fi
B_GO2=$(grep -c '"go:main.gopclntabSpin' "$OUT/samples-B.jsonl" || true)
ev "B samples with symbolized Go frames total: $B_GO2"
ev "B samples with symbolized phase 2 frames: $(grep -c '"go:main.gopclntabSpinPhase2' "$OUT/samples-B.jsonl" || true)"
grep -nE "fatal error|SIGBUS|unexpected fault|faulted|truncated" "$OUT/collector.log" | head -5 | tee -a "$EV" || true
