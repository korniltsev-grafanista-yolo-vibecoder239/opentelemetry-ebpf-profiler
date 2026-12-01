#!/bin/bash
# End-to-end reproducer for issue 116 (from the issue 114 harness): start the collector with the uprobe/fork probe,
# start processes, then SIGINT the collector and measure how long shutdown takes.
#
#   scripts/e2e.sh <label> <collector-binary> <settle-seconds> [exited] -- <spawner args...>
#
# "exited" kills all spawned children before SIGINT, so the links belong to dead PIDs.
# KILL_AFTER=<s> sends SIGKILL that many seconds after SIGINT (like a stop grace period).
# Output goes to out/e2e-<label>/ (log, goroutine dumps, mutex/block profiles, summary).
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
label=$1; bin=$2; settle=$3; shift 3
exited=no; if [ "${1:-}" = exited ]; then exited=yes; shift; fi
[ "${1:-}" = -- ] && shift
cfg=${CFG:-$(cd "$(dirname "$0")/.." && pwd)/config/uprobe-fork.yaml}
o=$here/out/e2e-$label; mkdir -p "$o"; rm -f "$o"/*
pins=/sys/fs/bpf/kk-issue-116
ts() { date -u +%H:%M:%S.%3N; }

# Kernel-side attach/close counters for the collector threads (comm = binary name, 15 chars).
comm=$(basename "$bin" | cut -c1-15)
sudo -n bpftrace -o "$o/link-churn.txt" "$here/scripts/link-churn.bt" "$comm" 2>"$o/bpftrace.err" &
for i in $(seq 60); do grep -q Attached "$o/bpftrace.err" 2>/dev/null && break; sleep 0.5; done
btpid=$(pgrep -f "^bpftrace -o $o/link-churn.txt")

sudo -n "$bin" --config "$cfg" --feature-gates=+service.profilesSupport > "$o/collector.log" 2>&1 &
spid=$!
for i in $(seq 60); do cpid=$(pgrep -P $spid | head -1); [ -n "$cpid" ] && break; sleep 0.5; done
echo "$(ts) collector sudo=$spid pid=$cpid" | tee "$o/summary.txt"
for i in $(seq 120); do grep -q 'Attached sched monitor' "$o/collector.log" && break; sleep 0.5; done
sleep 3
echo "$(ts) ready" | tee -a "$o/summary.txt"

"$here/bin/spawner" "$@" > "$o/spawner.log" 2>&1 &
wpid=$!
echo "$(ts) spawner pid=$wpid args: $*" | tee -a "$o/summary.txt"
for i in $(seq "$settle"); do
  sleep 1
  [ $((i % 5)) -eq 0 ] && echo "$(ts) t=${i}s load=$(cut -d' ' -f1 /proc/loadavg)" >> "$o/summary.txt"
done
if [ $exited = yes ]; then
  kill -TERM $wpid; wait $wpid; sleep 2
  echo "$(ts) spawner children killed" >> "$o/summary.txt"
fi
echo "$(ts) sending SIGINT" | tee -a "$o/summary.txt"
curl -s -m 10 "127.0.0.1:48116/debug/pprof/mutex" > "$o/mutex-before.pb.gz"
curl -s -m 10 "127.0.0.1:48116/debug/pprof/block" > "$o/block-before.pb.gz"
t0=$(date +%s.%N)
sudo -n kill -INT $cpid
dumped=no
while [ -d /proc/$cpid ]; do
  el=$(echo "$(date +%s.%N) - $t0" | bc)
  if [ $dumped = no ] && [ "$(echo "$el > 5" | bc)" = 1 ]; then
    curl -s -m 10 "127.0.0.1:48116/debug/pprof/goroutine?debug=2" > "$o/goroutines-5s.txt"
    curl -s -m 10 "127.0.0.1:48116/debug/pprof/mutex" > "$o/mutex-5s.pb.gz"
    curl -s -m 10 "127.0.0.1:48116/debug/pprof/block" > "$o/block-5s.pb.gz"
    dumped=yes
  fi
  if [ -n "${KILL_AFTER:-}" ] && [ "${killed:-no}" = no ] && [ "$(echo "$el > $KILL_AFTER" | bc)" = 1 ]; then
    sudo -n kill -KILL $cpid; killed=yes
    echo "$(ts) SIGKILL sent ${el}s after SIGINT" >> "$o/summary.txt"
    sleep 1
    echo "$(ts) after SIGKILL: state=$(awk '{print $3}' /proc/$cpid/stat 2>/dev/null) threads=$(ls /proc/$cpid/task 2>/dev/null | wc -l)" >> "$o/summary.txt"
    sudo -n sh -c "for t in /proc/$cpid/task/*; do cat \$t/stack; echo; done" 2>/dev/null | grep -v '^$' | sort | uniq -c | sort -rn | head -20 > "$o/kernel-stacks-after-sigkill.txt"
  fi
  if [ "$(echo "$el > 600" | bc)" = 1 ]; then echo "$(ts) still alive after 600s, SIGKILL" >> "$o/summary.txt"; sudo -n kill -KILL $cpid; fi
  sleep 0.2
done
wait $spid 2>/dev/null
el=$(echo "$(date +%s.%N) - $t0" | bc)
echo "$(ts) collector exited ${el}s after SIGINT" | tee -a "$o/summary.txt"
kill -TERM $wpid 2>/dev/null; wait $wpid 2>/dev/null
sleep 5; [ -n "$btpid" ] && sudo -n kill -INT $btpid
sudo -n rm -rf "$pins"
g() { grep -m1 "$1" "$o/collector.log" | cut -f1; }
echo "log: shutdown_start=$(g 'Starting shutdown') stop_processing=$(g 'Stop processing') complete=$(g 'Shutdown complete')" | tee -a "$o/summary.txt"
grep -o 'REPRO[^{]*' "$o/collector.log" | tee -a "$o/summary.txt"
nl=$(grep -o 'REPRO uprobe Unload start: [0-9]* PIDs, [0-9]* links' "$o/collector.log" | awk '{print $7}')
ud=$(grep -o 'REPRO uprobe Unload done: .* in [^ 	]*' "$o/collector.log" | awk '{print $NF}')
echo "RESULT label=$label exited=$exited unload_links=${nl:-?} unload_time=${ud:-?} sigint_to_exit_s=$el" | tee -a "$o/summary.txt" >> "$here/out/e2e-results.txt"
