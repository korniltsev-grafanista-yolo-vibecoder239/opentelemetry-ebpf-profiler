#!/usr/bin/env python3
"""Poll one PID's entry in a proc data map of a given profiler with bpftool.

  poll_procdata.py PROFILER_PID MAP_NAME PID SECONDS OUT

Writes "<unix ns> 1|0" lines (entry present or not) every ~100 ms. Read-only:
it only reads /proc/PROFILER_PID/fdinfo and runs `bpftool map show` and
`bpftool map lookup`. Needs root.
"""
import json, os, subprocess, sys, time

prof, name, pid, secs, out = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
maps = json.loads(subprocess.run(["bpftool", "-j", "map", "show"], capture_output=True, text=True).stdout)
# The maps the profiler holds open, from the map_id lines of its fdinfo.
owned = set()
for fd in os.listdir(f"/proc/{prof}/fdinfo"):
    try:
        for line in open(f"/proc/{prof}/fdinfo/{fd}"):
            if line.startswith("map_id:"):
                owned.add(int(line.split()[1]))
    except OSError:
        pass
ids = [m["id"] for m in maps if m.get("name") == name and m["id"] in owned]
if len(ids) != 1:
    sys.exit(f"found {len(ids)} maps named {name} owned by {prof}")
key = [str(b) for b in pid.to_bytes(4, "little")]
end = time.time() + secs
with open(out, "w") as f:
    f.write(f"# map {name} id {ids[0]} pid {pid}\n")
    while time.time() < end:
        r = subprocess.run(["bpftool", "map", "lookup", "id", str(ids[0]), "key", *key],
                           capture_output=True)
        f.write(f"{time.time_ns()} {1 if r.returncode == 0 else 0}\n")
        f.flush()
        time.sleep(0.1)
