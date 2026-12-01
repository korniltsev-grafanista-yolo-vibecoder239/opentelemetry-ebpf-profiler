#!/bin/bash
# usage: checkids.sh PROFILER_PID OUT_JSON file...
# For each file: its FileID and whether the profiler PROFILER_PID has it in
# any of its exe_id_to_*_stack_deltas outer maps (found via the profiler's
# fdinfo map ids). Needs sudo -n for bpftool and /proc/PID/fdinfo.
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
pp=$1; out=$2; shift 2
ids=$(sudo -n sh -c "grep -h '^map_id' /proc/$pp/fdinfo/* 2>/dev/null" | awk '{print $2}' | sort -un)
: > "$out.tmp"
for i in $ids; do
  # Only the outer exe_id_to_N_stack_deltas maps (hash_of_maps keyed by
  # FileID). Inner maps share the name prefix and can be freed at any time.
  kind=$(sudo -n bpftool -j map show id "$i" 2>/dev/null | python3 -I -c 'import json,sys; m=json.load(sys.stdin); print(m.get("type",""), m.get("name",""))' || true)
  case $kind in "hash_of_maps exe_id_to_"*)
    sudo -n bpftool -j map dump id "$i" >> "$out.tmp" 2>/dev/null || echo "[]" >> "$out.tmp"
    echo >> "$out.tmp";;
  esac
done
python3 -I - "$out.tmp" "$out" <<'PY'
import json, sys
keys = set()
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    for e in json.loads(line):
        keys.add(''.join(x[2:] for x in e['key']))
json.dump(sorted(keys), open(sys.argv[2], 'w'))
PY
rm -f "$out.tmp"
total=$(python3 -I -c "import json; print(len(json.load(open('$out'))))")
python3 -I "$here/fileid.py" "$@" | while read -r n hex le; do
  if python3 -I -c "import json,sys; sys.exit(0 if '$le' in json.load(open('$out')) else 1)"; then s=PRESENT; else s=absent; fi
  echo "$n $hex $s (profiler $pp exe_id keys $total)"
done
