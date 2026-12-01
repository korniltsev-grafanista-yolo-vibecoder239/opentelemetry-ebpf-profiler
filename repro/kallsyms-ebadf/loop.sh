#!/bin/bash
# Run one of the stress tests N times (as root) and keep logs of failing runs.
# Usage: sudo loop.sh N <mode.variant> <test regexp> [outdir]
#   e.g. sudo loop.sh 40 race.orig RHStressKallsyms     (the original anomaly)
#        sudo loop.sh 20 norace.trace RHDisown          (focused, instrumented)
# Env knobs passed to the test: GOGC GOMAXPROCS RH_DUR RH_PROGS RH_READERS
#   RH_CLOSERS RH_SCANNERS RH_VICTIMS RH_GCLOOP
# Set CLEANUPTRACE=1 to run cleanuptrace.bt (uprobe on the cilium FD cleanup
# closure of $BIN; works on unpatched binaries). BPFTRACE=1 runs fdtrace.bt,
# which drops events at the close rate of RHDisown; use it only for RHStressKallsyms.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
N=${1:-20}; BINV=${2:-race.orig}; TESTRE=${3:-RHStressKallsyms}
OUT=${4:-$ROOT/.scratch/kallsyms-ebadf/run-$BINV-$TESTRE-$(date +%H%M%S)}
BIN=$ROOT/.scratch/kallsyms-ebadf/ks_stress.$BINV.test
mkdir -p "$OUT"
export GOGC=${GOGC:-20} GOMAXPROCS=${GOMAXPROCS:-4} RH_DUR=${RH_DUR:-25s} RH_PROGS=${RH_PROGS:-200} RH_READERS=${RH_READERS:-2}
env | grep -E '^(GOGC|GOMAXPROCS|RH_)' | sort | tr '\n' ' ' > "$OUT/params"; echo "bin=$BINV test=$TESTRE N=$N" >> "$OUT/params"
if [ -n "${BPFTRACE:-}" ]; then
  bpftrace "$HERE/fdtrace.bt" > "$OUT/trace.log" 2>&1 &
  BT=$!; echo $BT > "$OUT/bpftrace.pid"; sleep 5
elif [ -n "${CLEANUPTRACE:-}" ]; then
  bpftrace "$HERE/cleanuptrace.bt" "$BIN" > "$OUT/cleanuptrace.log" 2>&1 &
  BT=$!; echo $BT > "$OUT/bpftrace.pid"; sleep 5
fi
cd "$ROOT/kallsyms"
fails=0; stale=0
for i in $(seq 0 $((N-1))); do
  while la=$(cut -d' ' -f1 /proc/loadavg); [ "${la%.*}" -ge 25 ]; do echo "$(date +%T) load $la, waiting" >> "$OUT/index"; sleep 30; done
  "$BIN" -test.run "$TESTRE" -test.v 2>&1 | grep -v level=DEBUG > "$OUT/run.$i.log"
  rc=${PIPESTATUS[0]}
  s=$(grep -c RH_STALE_CLEANUP "$OUT/run.$i.log"); stale=$((stale+s))
  [ $rc -ne 0 ] && fails=$((fails+1))
  echo "$(date +%T) run $i rc=$rc stale_cleanups=$s $(grep -ho 'loads=.*\|mapCloses=.*\|bad file descriptor' "$OUT/run.$i.log" | sort -u | tr '\n' ' ')" >> "$OUT/index"
  [ $rc -eq 0 ] && [ "$s" -eq 0 ] && rm -f "$OUT/run.$i.log"
done
echo "done fails=$fails/$N stale_cleanups=$stale" >> "$OUT/index"
[ -n "${BT:-}" ] && { kill -INT $BT; wait $BT; }
