#!/bin/bash
# Deterministic e2e for issue 123: one profiler per build, each pinned to its
# own CPU, fanotify-driven victims on that CPU, presence of the victims'
# FileIDs in exe_id_to_*_stack_deltas checked before and after the
# CleanupUnused ticks (every 5 min, unload age 5 min, not configurable).
#
# usage: run.sh OUTDIR NAME:BINARY:CPU:PORT [NAME:BINARY:CPU:PORT ...]
# env:   NPAD (16), NCTL (8), PAD (200), HOLD_OPEN (3), VICTIM, FANODRV,
#        BPFFS_BASE (/sys/fs/bpf/kk-issue-123-eim-refcount-leak)
set -uo pipefail
here=$(dirname "$(readlink -f "$0")")
out=$(readlink -f "$1"); shift
NPAD=${NPAD:-16}; NCTL=${NCTL:-8}; PAD=${PAD:-200}; HOLD_OPEN=${HOLD_OPEN:-3}
VICTIM=${VICTIM:?build victim.c statically and set VICTIM}
FANODRV=${FANODRV:?build fanodrv/main.go and set FANODRV}
BPFFS_BASE=${BPFFS_BASE:-/sys/fs/bpf/kk-issue-123-eim-refcount-leak}
mkdir -p "$out"
log() { echo "$(date +%T) $*" | tee -a "$out/run.log"; }
metrics() { curl -s -m 5 "http://127.0.0.1:$1/metrics" | grep -E '^agent_(errors_proc_esrch|errors_proc_not_exists|num_exe_id_loaded_to_ebpf|num_proc_attempts) ' | tr '\n' ' '; }

declare -A PID PORT CPU
names=()
for spec in "$@"; do
  IFS=: read -r name bin cpu port <<<"$spec"
  names+=("$name"); PORT[$name]=$port; CPU[$name]=$cpu
  sed -e "s|@CPU@|$cpu|" -e "s|@BPFFS@|$BPFFS_BASE/$name/|" -e "s|@PORT@|$port|" \
    "$here/profiler.yaml.tmpl" > "$out/$name.yaml"
  sudo -n mkdir -p "$BPFFS_BASE/$name"
  # Keep only per-PID lifecycle lines, maps read errors, warnings and errors.
  sudo -n bash -c "echo \$\$ > '$out/$name.pid'; exec '$bin' --config '$out/$name.yaml' --feature-gates=+service.profilesSupport" 2>&1 \
    | grep --line-buffered -E 'PID: [0-9]|removing pid|mappings read error|Failed to release|	(error|warn)	' \
    | cut -c1-400 > "$out/$name.log" &
done
sleep 2
for name in "${names[@]}"; do PID[$name]=$(cat "$out/$name.pid"); log "started $name pid=${PID[$name]} cpu=${CPU[$name]} port=${PORT[$name]}"; done
T0=$(date +%s)
# Wait until every profiler serves metrics (tracer loaded).
for name in "${names[@]}"; do
  until [ -n "$(metrics ${PORT[$name]})" ]; do sleep 2; [ $(( $(date +%s) - T0 )) -gt 120 ] && { log "$name did not come up"; break; }; done
done
log "profilers up after $(( $(date +%s) - T0 ))s"
sleep 20

drivers=()
for name in "${names[@]}"; do
  log "$name before victims: $(metrics ${PORT[$name]})"
  (
    sudo -n "$FANODRV" -profiler-pid "${PID[$name]}" -template "$VICTIM" -dir "$out/victims/$name" \
      -tag pad -n "$NPAD" -pad "$PAD" -cpu "${CPU[$name]}" -hold-open "$HOLD_OPEN"
    sudo -n "$FANODRV" -profiler-pid "${PID[$name]}" -template "$VICTIM" -dir "$out/victims/$name" \
      -tag ctl -n "$NCTL" -pad 0 -cpu "${CPU[$name]}" -hold-open "$HOLD_OPEN"
  ) > "$out/$name.fanodrv.log" 2>&1 &
  drivers+=($!)
done
wait "${drivers[@]}"
TR=$(( $(date +%s) - T0 ))
log "victims done at T0+${TR}s"
check() {
  for name in "${names[@]}"; do
    log "$name $1: $(metrics ${PORT[$name]})"
    "$here/checkids.sh" "${PID[$name]}" "$out/$name.keys.$2.json" "$out/victims/$name"/pad* "$out/victims/$name"/ctl* \
      > "$out/$name.presence.$2.txt"
    [ "$(wc -l < "$out/$name.presence.$2.txt")" -eq $((NPAD + NCTL)) ] || log "$name $1: CHECK INCOMPLETE, ignore this line"
    log "$name $1: padded PRESENT $(grep -c '^pad.* PRESENT' "$out/$name.presence.$2.txt")/$NPAD," \
      "controls PRESENT $(grep -c '^ctl.* PRESENT' "$out/$name.presence.$2.txt")/$NCTL"
  done
}
sleep 5
# Per victim: what the profiler logged for its PID.
for name in "${names[@]}"; do
  while read -r f state pid rest; do
    p=${pid#pid=}
    e=$(grep -E "mappings read error: .*/proc/$p/" "$out/$name.log" | sed -E 's/.*mappings read error: //; s/\t.*//' | head -1)
    echo "$name $f $state $pid ${e:-no-read-error}"
  done < "$out/$name.fanodrv.log" >> "$out/victim-errors.txt"
done
check "right after victims" now
# CleanupUnused ticks at T0+300k (profiler start ~ T0). An executable whose
# last reference went away at T0+TR is unloaded at the first tick >= TR+300.
t1=$(( (TR + 300 + 299) / 300 * 300 + 30 ))
t2=$(( t1 + 300 ))
until [ $(( $(date +%s) - T0 )) -ge $t1 ]; do sleep 5; done
check "after tick T0+$((t1-30))" t1
until [ $(( $(date +%s) - T0 )) -ge $t2 ]; do sleep 5; done
check "after tick T0+$((t2-30))" t2

for name in "${names[@]}"; do
  sudo -n kill -INT "${PID[$name]}"
done
sleep 5
for name in "${names[@]}"; do
  sudo -n kill -0 "${PID[$name]}" 2>/dev/null && { log "$name still running, SIGKILL"; sudo -n kill -KILL "${PID[$name]}"; }
  sudo -n rm -rf "$BPFFS_BASE/$name"
done
sudo -n rmdir "$BPFFS_BASE" 2>/dev/null
log done
