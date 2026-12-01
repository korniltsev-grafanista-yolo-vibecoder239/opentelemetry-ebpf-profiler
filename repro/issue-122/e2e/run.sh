#!/usr/bin/env bash
# End-to-end check for issue 122: runs a real profiler (sampling CPU 13 only),
# then deploy.sh in a private mount namespace, and collects per-sample output
# from the local sink, profiler metrics and the profiler log.
#
#   run.sh OUTDIR COLLECTOR_BINARY
#
# Needs passwordless sudo. Binaries (sink, app1..3) are expected in $BIN
# (default: <repo>/.cache/issue122/bin), see ../README.md.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$2
BIN=${BIN:-$REPO/.cache/issue122/bin}
PIN=/sys/fs/bpf/kk-issue-122
EV=$OUT/events.txt
: > "$EV"
mkdir -p "$OUT/metrics"
metrics() { curl -s -m 5 127.0.0.1:48922/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics/$1" || true; }

SINK_PID= ; COLL_PID=
cleanup() {
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

"$BIN/sink" -listen 127.0.0.1:48923 -exe-substr "/mnt/srv/" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$HERE/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
echo "COLLECTOR $COLL_PID $(date +%s%N)" >> "$EV"
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:48922/metrics | grep -q '^bpf_' && break; sleep 1; done
sleep 10
metrics before
sudo -n env SCENARIOS="${SCENARIOS:-go c nix reload}" unshare --mount --propagation private "$HERE/deploy.sh" "$OUT" "$BIN" "$(id -u)" "$(id -g)"
sleep 6
metrics after
echo "DONE $(date +%s%N)" >> "$EV"
