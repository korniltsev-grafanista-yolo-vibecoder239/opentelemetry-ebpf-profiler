#!/usr/bin/env python3
"""Dump one PID's pid_page_to_mapping_info entries from a given profiler.

  ppmi.py PROFILER_PID PID [--entries]

Prints one JSON line: {"total": N, "by_prog": {prog: count}, "dummy": bool,
"entries": [[page, prefix_bits, file_id, prog, bias], ...]} (entries only with
--entries). Keys are de-duplicated: bpftool can return a key more than once when
the LPM trie changes during the dump. prog is the unwinder program (1 = native, 8/9 = .NET, see
support/types.go). The per-PID dummy entry (page 0, all bits) is counted under
"dummy", not in "total". Read-only: reads /proc/PROFILER_PID/fdinfo and runs
`bpftool map dump`. Needs root.
"""
import json, os, subprocess, sys

prof, pid = int(sys.argv[1]), int(sys.argv[2])
want_entries = "--entries" in sys.argv[3:]
owned = set()
for fd in os.listdir(f"/proc/{prof}/fdinfo"):
    try:
        for line in open(f"/proc/{prof}/fdinfo/{fd}"):
            if line.startswith("map_id:"):
                owned.add(int(line.split()[1]))
    except OSError:
        pass
maps = json.loads(subprocess.run(["bpftool", "-j", "map", "show"], capture_output=True, text=True).stdout)
ids = [m["id"] for m in maps if m.get("name", "").startswith("pid_page_to_mapping_info"[:15]) and m["id"] in owned]
if len(ids) != 1:
    sys.exit(f"found {len(ids)} pid_page_to_mapping_info maps owned by {prof}")
dump = json.loads(subprocess.run(["bpftool", "-j", "map", "dump", "id", str(ids[0])],
                                 capture_output=True, text=True).stdout)
total, rows, by_prog, dummy, seen = 0, [], {}, False, set()
for e in dump:
    k = bytes(int(x, 16) for x in e["key"])
    if int.from_bytes(k[4:8], "big") != pid:
        continue
    if k in seen:
        continue
    seen.add(k)
    page = int.from_bytes(k[8:16], "big")
    bits = int.from_bytes(k[0:4], "little") - 32  # prefix length without the PID bits
    v = bytes(int(x, 16) for x in e["value"])
    fid = int.from_bytes(v[0:8], "little")
    bp = int.from_bytes(v[8:16], "little")
    if page == 0 and bits == 64:
        dummy = True
        continue
    total += 1
    prog = bp >> 56
    by_prog[str(prog)] = by_prog.get(str(prog), 0) + 1
    if want_entries:
        rows.append([hex(page), bits, hex(fid), prog, hex(bp & ((1 << 56) - 1))])
out = {"total": total, "by_prog": by_prog, "dummy": dummy}
if want_entries:
    out["entries"] = sorted(rows, key=lambda r: int(r[0], 16))
print(json.dumps(out))
