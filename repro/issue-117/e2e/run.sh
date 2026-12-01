#!/usr/bin/env bash
# End-to-end check for issue 117: runs a real profiler (sampling CPU 15 only),
# then many distinct Python and Perl interpreter files one after another, and
# records the interpreter_offsets map of that profiler with bpftool.
#
#   run.sh OUTDIR COLLECTOR_BINARY [extra collector args]
#
# Phases:
#   A  NPY python3.14 copies then NPL perl copies, each with a distinct
#      trailing byte (distinct FileID), one at a time, BURN seconds each.
#   W  wait WAIT seconds without interpreter activity (the profiler unloads
#      executables ExecutableUnloadDelay = 5 min after their last use, checked
#      every 5 min, so 11 min covers the worst case).
#   B  3 new python copies, python copy #1 again and 1 new perl copy.
#
# Needs passwordless sudo (profiler, bpftool). Binaries: $BIN (default
# ../scratch/bin) must hold sink and fileid, see ../README.md.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(mkdir -p "$1" && cd "$1" && pwd)
COLLECTOR=$2
shift 2
BIN=$(realpath -m "${BIN:-$HERE/../scratch/bin}")
FILES=$(realpath -m "${FILES:-$HERE/../scratch/e2e-files}")
CPU=${CPU:-15}
NPY=${NPY:-40}
NPL=${NPL:-3}
BURN=${BURN:-4}
WAIT=${WAIT:-660}
PYSRC=${PYSRC:-/usr/bin/python3.14}
PLSRC=${PLSRC:-/usr/bin/perl}
PIN=/sys/fs/bpf/kk-issue-117
EV=$OUT/events.txt
: > "$EV"
ns() { date +%s%N; }

# Distinct interpreter files: copies with one extra trailing byte.
mkdir -p "$FILES"
mk() { # src dst byte
  if [ ! -e "$2" ]; then mkdir -p "$(dirname "$2")"; cp "$1" "$2"; printf "\\x$(printf %02x "$3")" >> "$2"; fi
}
for i in $(seq 1 $((NPY + 3))); do mk "$PYSRC" "$FILES/py$(printf %02d "$i")/python3.14" "$i"; done
for i in $(seq 1 $((NPL + 1))); do mk "$PLSRC" "$FILES/pl$(printf %02d "$i")/perl" "$i"; done
find "$FILES" -type f | sort | "$BIN/fileid" > "$OUT/fileids.txt"

SINK_PID= ; COLL_PID=
cleanup() {
  [ -n "${WL_PID:-}" ] && kill "$WL_PID" 2>/dev/null || true
  [ -n "$COLL_PID" ] && sudo -n kill -INT "$COLL_PID" 2>/dev/null || true
  for _ in $(seq 30); do [ -n "$COLL_PID" ] && [ -d "/proc/$COLL_PID" ] && sleep 1 || break; done
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  sudo -n rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$BIN/sink" -listen 127.0.0.1:48171 -exe-substr "$FILES" > "$OUT/samples.jsonl" 2> "$OUT/sink.log" &
SINK_PID=$!
sudo -n mkdir -p "$PIN"
sudo -n "$COLLECTOR" --config "$HERE/profiler.yaml" --feature-gates=+service.profilesSupport "$@" \
  > "$OUT/collector.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 60); do COLL_PID=$(pgrep -P "$SUDO_PID" | head -1 || true); [ -n "$COLL_PID" ] && break; sleep 0.5; done
echo "COLLECTOR $COLL_PID $(ns)" >> "$EV"
for _ in $(seq 120); do curl -s -m 2 127.0.0.1:48172/metrics | grep -q '^bpf_' && break; sleep 1; done

# The collector's interpreter_offsets map, found through its fds.
MAPID=
for id in $(sudo -n sh -c "grep -h '^map_id:' /proc/$COLL_PID/fdinfo/* 2>/dev/null" | awk '{print $2}' | sort -un); do
  if [ "$(sudo -n bpftool map show id "$id" -j | jq -r .name)" = interpreter_off ]; then MAPID=$id; break; fi
done
[ -n "$MAPID" ] || { echo "interpreter_offsets map not found" >&2; exit 1; }
sudo -n bpftool map show id "$MAPID" > "$OUT/map-show.txt"
echo "MAPID $MAPID" >> "$EV"
count() { sudo -n bpftool map dump id "$MAPID" -j | jq length; }
dumpmap() { sudo -n bpftool map dump id "$MAPID" -j > "$OUT/map-dump-$1.json"; }
mc() { echo "MAPCOUNT $1 $(count) $(ns)" >> "$EV"; }
sleep 5
mc start
dumpmap start

run() { # name cmd...
  local name=$1; shift
  echo "RUN $name start $(ns)" >> "$EV"
  taskset -c "$CPU" "$@" 2>> "$OUT/workload.err" &
  local pid=$!
  WL_PID=$pid
  echo "PID $name $pid" >> "$EV"
  wait "$pid" || true
  WL_PID=
  sleep 1
  echo "RUN $name end $(ns)" >> "$EV"
  mc "$name"
}
py() { run "py$(printf %02d "$1")" "$FILES/py$(printf %02d "$1")/python3.14" -I "$HERE/workload/burn.py" "$BURN"; }
pl() { run "pl$(printf %02d "$1")" "$FILES/pl$(printf %02d "$1")/perl" "$HERE/workload/burn.pl" "$BURN"; }

echo "PHASE A $(ns)" >> "$EV"
for i in $(seq 1 "$NPY"); do py "$i"; done
for i in $(seq 1 "$NPL"); do pl "$i"; done
dumpmap after-A

echo "PHASE W $(ns)" >> "$EV"
end=$(( $(date +%s) + WAIT ))
while [ "$(date +%s)" -lt "$end" ]; do sleep 60; mc wait; done
dumpmap after-W

echo "PHASE B $(ns)" >> "$EV"
for i in $(seq $((NPY + 1)) $((NPY + 3))); do py "$i"; done
py 1
pl $((NPL + 1))
dumpmap after-B
curl -s -m 5 127.0.0.1:48172/metrics | grep -E '^(bpf|agent)_' > "$OUT/metrics-final.txt" || true
echo "DONE $(ns)" >> "$EV"
