#!/usr/bin/env bash
# End-to-end check: .NET pid_page_to_mapping_info entries after process exit,
# and what a process that reuses the PID gets routed to.
#
#   run.sh OUTDIR [COLLECTOR_BINARY]
#
# 1. Starts a real profiler (samples CPU $CPU only, own bpf_fs_root, local sink).
# 2. Runs a .NET 8 app (docker, --pid=host, pinned to $CPU) that spins in JIT
#    code for $SPIN s, and dumps the PID's map entries while it runs ("live").
# 3. Dumps them again 15 s after the app exited ("exit").
# 4. Starts spinat with the same PID (clone3 set_tid): it maps the 2 MiB NOP
#    sled of libsled.so over the 2 MiB window that held most of the .NET
#    entries and spins in it. Dumps the entries ("reuse") and records which
#    unwinder each sled page resolves to, plus the samples of that PID.
#
# Needs passwordless sudo and docker. Build first: workload/build.sh, the
# .NET app (README) and the sink (go build in sink/).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=${2:-$REPO/.scratch/bin/otelcol-base}
BIN=${BIN:-$REPO/.scratch/bin}
APP=${APP:-$REPO/.scratch/dotnet-app/out}
IMAGE=${IMAGE:-mcr.microsoft.com/dotnet/sdk:8.0}
CPU=${CPU:-12}
SPIN=${SPIN:-20}
SPORT=${SPORT:-48571}
MPORT=${MPORT:-48572}
NAME=kk-dotnet-lpm-exit-investigation-app
PIN=/sys/fs/bpf/kk-dotnet-lpm-exit-investigation/e2e
EV=$OUT/events.txt
: > "$EV"
# shellcheck disable=SC1091
. "$BIN/offsets.env"

ns() { date +%s%N; }
ev() { echo "$(ns) $*" | tee -a "$EV"; }
metrics() { curl -s -m 5 127.0.0.1:$MPORT/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics-$1.txt" || true; }

SINK_PID= ; COLL_PID=
cleanup() {
  sudo -n docker rm -f "$NAME" >/dev/null 2>&1 || true
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

sed -e "s|@CPU@|$CPU|" -e "s|@PIN@|$PIN|" -e "s|@SPORT@|$SPORT|" -e "s|@MPORT@|$MPORT|" \
  "$HERE/profiler.yaml.tmpl" > "$OUT/profiler.yaml"
"$BIN/sink" -listen 127.0.0.1:$SPORT -exe-substr "dotnet,spinat" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$OUT/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
ev "COLLECTOR $COLL_PID $COLLECTOR"
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:$MPORT/metrics | grep -q '^bpf_' && break; sleep 1; done
sleep 3

snap() { # name pid
  sudo -n python3 -I "$HERE/ppmi.py" "$COLL_PID" "$2" --entries > "$OUT/ppmi-$1.json"
  ev "SNAP $1 $(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d.pop("entries"); print(json.dumps(d))' "$OUT/ppmi-$1.json")"
}

# Phase 1: .NET app.
sudo -n docker rm -f "$NAME" >/dev/null 2>&1 || true
sudo -n docker run -d --name "$NAME" --pid=host --cpuset-cpus "$CPU" --memory 1g \
  -e SPIN_SECONDS="$SPIN" -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -v "$APP:/app:ro" \
  "$IMAGE" dotnet /app/app.dll > /dev/null
DPID=$(sudo -n docker inspect -f '{{.State.Pid}}' "$NAME")
ev "DOTNET $DPID $(sudo -n cat /proc/$DPID/cmdline | tr '\0' ' ')"
sleep $((SPIN - 6))
snap live "$DPID"
metrics live
sudo -n docker wait "$NAME" > /dev/null
ev "DOTNET-EXIT $DPID"
sudo -n docker logs "$NAME" > "$OUT/dotnet.log" 2>&1 || true
sudo -n docker rm -f "$NAME" > /dev/null
sleep 15
snap exit "$DPID"
metrics exit

# Phase 2: reuse the PID with a native process whose code lies over the
# stale .NET entries. Pick the 2 MiB-aligned window with most .NET entries.
read -r ADDR NWIN < <(python3 -I - "$OUT/ppmi-exit.json" <<'EOF'
import json, sys, collections
d = json.load(open(sys.argv[1]))
c = collections.Counter(int(e[0], 16) & ~((2 << 20) - 1) for e in d["entries"] if e[3] in (8, 9))
if not c:
    print("0 0")
else:
    a, n = c.most_common(1)[0]
    print(hex(a), n)
EOF
)
ev "REUSE-WINDOW $ADDR entries=$NWIN"
if [ "$ADDR" = "0" ]; then
  ev "no .NET entries left after exit; mapping the sled at the window of the live snapshot"
  read -r ADDR NWIN < <(python3 -I -c '
import json, sys, collections
d = json.load(open(sys.argv[1]))
c = collections.Counter(int(e[0], 16) & ~((2 << 20) - 1) for e in d["entries"] if e[3] in (8, 9))
a, n = c.most_common(1)[0]
print(hex(a), n)' "$OUT/ppmi-live.json")
  ev "REUSE-WINDOW(live) $ADDR entries=$NWIN"
fi
sudo -n "$BIN/settid" "$DPID" /usr/bin/taskset -c "$CPU" "$BIN/spinat" "$BIN/libsled.so" \
  "$SLED_FILEOFF" "$SLED_FNOFF" "$ADDR" 15 2> "$OUT/spinat.log" &
SETTID=$!
sleep 1
ev "REUSE-START $(cat "$OUT/spinat.log" | tr '\n' ' ')"
sleep 9
snap reuse "$DPID"
metrics reuse
wait "$SETTID" || true
ev "REUSE-EXIT $(tail -1 "$OUT/spinat.log")"
sleep 5
snap reuse-exit "$DPID"
metrics reuse-exit

# Which unwinder each sled page resolves to (longest prefix match).
python3 -I - "$OUT/ppmi-reuse.json" "$ADDR" "$SLED_FNOFF" > "$OUT/sled-routing.txt" <<'EOF'
import json, sys, collections
d = json.load(open(sys.argv[1]))
base = int(sys.argv[2], 16) + int(sys.argv[3], 0)
ents = [(int(e[0], 16), e[1], e[3]) for e in d["entries"]]
cnt = collections.Counter()
for pg in range(512):
    a = base + pg * 4096
    best = None
    for k, bits, prog in ents:
        mask = ((1 << 64) - 1) ^ ((1 << (64 - bits)) - 1)
        if a & mask == k and (best is None or bits > best[0]):
            best = (bits, prog)
    cnt["none" if best is None else f"prog{best[1]}"] += 1
print("sled pages by unwinder (512 pages):", dict(cnt))
EOF
cat "$OUT/sled-routing.txt" | tee -a "$EV"
sleep 4
grep -E "PID: $DPID\b|PID $DPID\b|pid $DPID\b|PID $DPID:" "$OUT/collector.log" | cut -c1-400 > "$OUT/collector-pid.log" || true
python3 -I "$HERE/analyze.py" "$OUT" "$DPID" | tee "$OUT/summary.txt"
