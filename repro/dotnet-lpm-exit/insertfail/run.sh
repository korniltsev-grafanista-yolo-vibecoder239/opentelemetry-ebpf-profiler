#!/usr/bin/env bash
# End-to-end check for the second source of "Failed to delete mappings ... key
# does not exist": a native mapping whose pid_page_to_mapping_info insert fails.
#
#   run.sh OUTDIR [COLLECTOR_BINARY]
#
# spinat maps libsled-hi.so (the NOP sled linked at 0x1000000000000, above every
# user address, like the fuzzed Go binaries of race hunt round r08) at
# 0x7e0000000000 and spins in it for 8 s. The bias (vaddr - ELF vaddr) does not
# fit the 56-bit field, so the insert fails. The script prints the collector
# lines for that PID and the samples' leaf frames.
# Build first: ../e2e/workload/build.sh, then libsled-hi.so (README).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=${2:-$REPO/.scratch/bin/otelcol-base}
BIN=${BIN:-$REPO/.scratch/bin}
CPU=${CPU:-11}
SPORT=${SPORT:-48573}
MPORT=${MPORT:-48574}
PIN=/sys/fs/bpf/kk-dotnet-lpm-exit-investigation/insertfail
SINK_PID= ; COLL_PID=
cleanup() {
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d /proc/$COLL_PID ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT
sed -e "s|@CPU@|$CPU|" -e "s|@PIN@|$PIN|" -e "s|@SPORT@|$SPORT|" -e "s|@MPORT@|$MPORT|" \
  "$HERE/../e2e/profiler.yaml.tmpl" > "$OUT/profiler.yaml"
"$BIN/sink" -listen 127.0.0.1:$SPORT -exe-substr "spinat" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$OUT/profiler.yaml" --feature-gates=+service.profilesSupport \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:$MPORT/metrics | grep -q '^bpf_' && break; sleep 1; done
sleep 3
taskset -c "$CPU" "$BIN/spinat" "$BIN/libsled-hi.so" 0x1000 0 0x7e0000000000 8 2> "$OUT/spinat.log" &
P=$!
wait "$P" || true
sleep 10
{
  echo "spinat PID $P: $(head -1 "$OUT/spinat.log")"
  echo "syncs of the PID: $(grep -c "= PID: $P\b" "$OUT/collector.log" || true)"
  grep -E "(PID|pid:?) $P\b" "$OUT/collector.log" | grep -E "Failed|Added [0-9]+ mappings|- PID" |
    sed 's/\t{"resource.*//' | cut -c1-260 | sort -k3 | uniq -c -f2 | sort -k2
  python3 -I -c '
import collections, json, sys
c = collections.Counter()
for l in open(sys.argv[1]):
    s = json.loads(l)
    if s["pid"] == int(sys.argv[2]):
        f = s["frames"][0] if s["frames"] else "<none>"
        c[f.split("@")[0] if f.startswith("native:0x") else f] += s.get("n", 1)
print("samples by leaf:", dict(c.most_common(5)))' "$OUT/samples.jsonl" "$P"
} | tee "$OUT/summary.txt"
