#!/bin/bash
# Realistic-churn measurement for issue 123: run profilers side by side on
# the same CPUs for DURATION seconds against whatever runs on the host.
# A "fixcount" build (the fix plus an info log "issue123-release n=N
# ids=FILEID=name,..." per abandoned SynchronizeProcess pass) shows exactly
# which references an unfixed build leaks. At the end every profiler's
# exe_id_to_*_stack_deltas keys are dumped for comparison.
#
# usage: churn.sh OUTDIR DURATION NAME:BINARY:CPUS:PORT [...]
set -uo pipefail
here=$(dirname "$(readlink -f "$0")")
out=$(readlink -f "$1"); dur=$2; shift 2
BPFFS_BASE=${BPFFS_BASE:-/sys/fs/bpf/kk-issue-123-eim-refcount-leak}
mkdir -p "$out"
log() { echo "$(date +%T) $*" | tee -a "$out/run.log"; }
metrics() { curl -s -m 5 "http://127.0.0.1:$1/metrics" | grep -E '^agent_(errors_proc_esrch|errors_proc_not_exists|num_exe_id_loaded_to_ebpf|num_proc_attempts) ' | awk '{printf "%s=%s ", $1, $2}'; }
declare -A PID PORT
names=()
for spec in "$@"; do
  IFS=: read -r name bin cpus port <<<"$spec"
  names+=("$name"); PORT[$name]=$port
  sed -e "s|@CPU@|$cpus|" -e "s|@BPFFS@|$BPFFS_BASE/$name/|" -e "s|@PORT@|$port|" \
      -e "s|level: debug|level: info|" "$here/profiler.yaml.tmpl" > "$out/$name.yaml"
  sudo -n mkdir -p "$BPFFS_BASE/$name"
  sudo -n bash -c "echo \$\$ > '$out/$name.pid'; exec '$bin' --config '$out/$name.yaml' --feature-gates=+service.profilesSupport" 2>&1 \
    | grep --line-buffered -E 'issue123-release|	(error|warn)	' | cut -c1-2000 > "$out/$name.log" &
done
sleep 2
for name in "${names[@]}"; do PID[$name]=$(cat "$out/$name.pid"); log "started $name pid=${PID[$name]}"; done
T0=$(date +%s)
while [ $(( $(date +%s) - T0 )) -lt "$dur" ]; do
  for name in "${names[@]}"; do
    echo "$(( $(date +%s) - T0 )) $name $(metrics ${PORT[$name]})" >> "$out/metrics.txt"
  done
  # Back off if the shared host is overloaded.
  l1=$(cut -d' ' -f1 /proc/loadavg)
  if [ "${l1%.*}" -ge 30 ]; then log "load $l1 >= 30, stopping early"; break; fi
  sleep 60
done
for name in "${names[@]}"; do
  log "$name end: $(metrics ${PORT[$name]})"
  ids=$(sudo -n sh -c "grep -h '^map_id' /proc/${PID[$name]}/fdinfo/* 2>/dev/null" | awk '{print $2}' | sort -un)
  : > "$out/$name.keys.raw"
  for i in $ids; do
    n=$(sudo -n bpftool -j map show id "$i" 2>/dev/null | python3 -I -c 'import json,sys; m=json.load(sys.stdin); print(m.get("type",""), m.get("name",""))' || true)
    case $n in "hash_of_maps exe_id_to_"*) sudo -n bpftool -j map dump id "$i" >> "$out/$name.keys.raw" 2>/dev/null || echo "[]" >> "$out/$name.keys.raw"; echo >> "$out/$name.keys.raw";; esac
  done
done
for name in "${names[@]}"; do sudo -n kill -INT "${PID[$name]}"; done
sleep 6
for name in "${names[@]}"; do
  sudo -n kill -0 "${PID[$name]}" 2>/dev/null && { log "$name still running, SIGKILL"; sudo -n kill -KILL "${PID[$name]}"; }
  sudo -n rm -rf "$BPFFS_BASE/$name"
done
sudo -n rmdir "$BPFFS_BASE" 2>/dev/null
python3 -I "$here/churn_summary.py" "$out" "${names[@]}" | tee "$out/summary.txt"
log done
