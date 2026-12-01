#!/usr/bin/env bash
# End-to-end check for the V8/native pid_page_to_mapping_info key conflict.
#
#   run.sh OUTDIR [COLLECTOR_BINARY]
#
# Starts a real profiler (sampling CPU $CPU only, own bpf_fs_root, local sink),
# then node with the flip.so preload pinned to that CPU, and drives the flipped
# window R through:  A (anon r-x, wait until V8 owns R in the BPF map)
#   -> B (same range as file r-x of libflipT.so) -> resync -> observe
#   -> A again -> resync -> exit.
# The BPF map is dumped (ppmi.py) after every step; samples go to samples.jsonl.
# Needs passwordless sudo. Build the workload with workload/build.sh first.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=${2:-$REPO/.scratch/otelcol-base}
BIN=${BIN:-$REPO/.scratch/bin}
CPU=${CPU:-13}
NODE=${NODE:-/usr/bin/node}
PIN=/sys/fs/bpf/kk-v8-lpm-key-conflict
CTL=$OUT/ctl
EV=$OUT/events.txt
mkdir -p "$CTL" "$OUT/metrics"
: > "$EV"
# shellcheck disable=SC1091
. "$BIN/offsets.env"

ns() { date +%s%N; }
ev() { echo "$(ns) $*" | tee -a "$EV"; }
metrics() { curl -s -m 5 127.0.0.1:48932/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics/$1" || true; }

SINK_PID= ; COLL_PID= ; NODE_PID=
cleanup() {
  [ -n "$NODE_PID" ] && kill "$NODE_PID" 2>/dev/null || true
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

"$BIN/sink" -listen 127.0.0.1:48931 -exe-substr "node" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$HERE/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
ev "COLLECTOR $COLL_PID"
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:48932/metrics | grep -q '^bpf_' && break; sleep 1; done
sleep 5

# node: light JS work so V8 frames exist next to the preload thread.
# taskset runs first so the preload is only loaded into node.
taskset -c "$CPU" env FLIP_TARGET="$BIN/libflipT.so" FLIP_TRIG="$BIN/libfliptrig.so" \
  FLIP_CTL="$CTL" FLIP_PAGES=6 FLIP_FN="$FLIP_FN" FLIP_TRIG_FN="$FLIP_TRIG_FN" \
  LD_PRELOAD="$BIN/flip.so" "$NODE" -e '
    function work(n){let s=0;for(let i=0;i<n;i++)s+=Math.sqrt(i)*i%7;return s}
    setInterval(()=>work(2e5), 50); setTimeout(()=>process.exit(0), 600000);' \
  > "$OUT/node.log" 2>&1 &
NODE_PID=$!
for _ in $(seq 50); do [ -s "$CTL/region" ] && break; sleep 0.1; done
read -r RPID LO HI FN < "$CTL/region"
for _ in $(seq 50); do [ -s "$CTL/tid" ] && break; sleep 0.1; done
ev "NODE $NODE_PID region $LO $HI spin $FN tid $(cat "$CTL/tid")"
[ "$RPID" = "$NODE_PID" ] || { echo "pid mismatch $RPID $NODE_PID"; exit 1; }

snap() { # name
  local s
  s=$(sudo -n python3 -I "$HERE/ppmi.py" "$COLL_PID" "$RPID" "$LO" "$HI")
  echo "$(ns) $1 $s" >> "$OUT/ppmi.txt"
  ev "SNAP $1 $s"
}
progs() { sudo -n python3 -I "$HERE/ppmi.py" "$COLL_PID" "$RPID" "$LO" "$HI" |
  python3 -c 'import json,sys; print(" ".join(sorted(set(str(r[3]) for r in json.load(sys.stdin)["region"]))) or "none")'; }
cmd() { # name; waits until the workload executed it
  touch "$CTL/$1"
  for _ in $(seq 100); do [ -s "$CTL/$1.done" ] && break; sleep 0.1; done
  ev "CMD $1 done $(cat "$CTL/$1.done")"
}
T=0
trig() { cmd "T$T"; T=$((T + 1)); }
wait_progs() { # expected-progs timeout-s ; triggers a resync every ~7 s while waiting
  local want=$1 end=$(( $(date +%s) + $2 )) last=0 p
  while [ "$(date +%s)" -lt "$end" ]; do
    p=$(progs)
    [ "$p" = "$want" ] && { ev "PROGS $p"; return 0; }
    if [ $(( $(date +%s) - last )) -ge 7 ]; then trig; last=$(date +%s); fi
    sleep 1
  done
  ev "PROGS $(progs) (wanted $want, timed out)"
  return 1
}

ev "PHASE A1 anon"
wait_progs 7 90 || true
snap A1
metrics A1
sleep 20

ev "PHASE B file (no resync yet)"
cmd B
snap B0
sleep 15
snap B0-late
metrics B0
ev "PHASE B resync"
# The stale V8 entries keep R "known" (its samples fail in the V8 unwinder and
# never request a resync), so trigger resyncs with fresh pages until R changes.
wait_change() { # old-progs timeout-s
  local end=$(( $(date +%s) + $2 )) p
  while [ "$(date +%s)" -lt "$end" ]; do
    trig; sleep 2
    p=$(progs)
    [ "$p" != "$1" ] && { ev "PROGS $p"; return 0; }
    sleep 5
  done
  ev "PROGS $(progs) (no change from $1, timed out)"
  return 1
}
wait_change 7 90 || true
snap B1
sleep 30
# Samples in R now may report unknown PCs and resync themselves; check again.
snap B2
trig
sleep 3
snap B3
metrics B3

ev "PHASE A2 anon again"
cmd A
wait_progs 7 60 || true
snap A2
sleep 10

ev "EXIT"
cmd X
wait "$NODE_PID" || true
NODE_PID=
sleep 5
snap exit
metrics exit
ev "DONE"
sudo -n grep -E "Failed to delete mappings for PID $RPID|Delete V8 prefix lpm.Prefix\{Key:$LO|V8 for $LO" "$OUT/collector.log" \
  | cut -f1-3 > "$OUT/conflict-log.txt" || true
python3 -I "$HERE/analyze.py" "$OUT" | tee "$OUT/summary.txt"
