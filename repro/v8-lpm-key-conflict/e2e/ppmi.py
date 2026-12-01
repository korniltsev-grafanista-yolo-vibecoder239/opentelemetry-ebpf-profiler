#!/usr/bin/env python3
"""Dump one PID's pid_page_to_mapping_info entries from a given profiler.

  ppmi.py PROFILER_PID PID LO HI

Prints one JSON line: {"total": <entries of PID>, "region": [[page, prefix_bits,
file_id, prog, bias], ...]} for the entries whose page is in [LO, HI). Read-only:
reads /proc/PROFILER_PID/fdinfo and runs `bpftool map dump`. Needs root.
"""
import json, os, subprocess, sys

prof, pid, lo, hi = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3], 0), int(sys.argv[4], 0)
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
total, rows = 0, []
for e in dump:
    k = bytes(int(x, 16) for x in e["key"])
    if int.from_bytes(k[4:8], "big") != pid:
        continue
    total += 1
    page = int.from_bytes(k[8:16], "big")
    bits = int.from_bytes(k[0:4], "little") - 32  # prefix length without the PID bits
    v = bytes(int(x, 16) for x in e["value"])
    fid = int.from_bytes(v[0:8], "little")
    bp = int.from_bytes(v[8:16], "little")
    if lo <= page < hi:
        rows.append([hex(page), bits, hex(fid), bp >> 56, hex(bp & ((1 << 56) - 1))])
print(json.dumps({"total": total, "region": sorted(rows)}))
