#!/usr/bin/env python3
"""Summarises one run.sh output directory.

For every workload run: the interpreter_offsets entry count after it, the
number of samples, and how many of them have interpreter (cpython/perl)
frames, plus whether the profiler logged a load failure for its FileID.
Then the map contents after each phase, split into our files and others.

    analyze.py OUTDIR
"""
import json
import os
import re
import sys
from collections import defaultdict

out = sys.argv[1]


def read(name):
    with open(os.path.join(out, name)) as f:
        return f.read()


fileids = {}  # hex FileID -> run name
for line in read("fileids.txt").splitlines():
    fid, path = line.split(" ", 1)
    m = re.search(r"/(py|pl)(\d+)/[^/]+$", path)
    fileids[fid] = m.group(1) + m.group(2)

runs = []  # (name, pid, mapcount)
pid_run = {}
phase = ""
phases = {}
for line in read("events.txt").splitlines():
    f = line.split()
    if f[0] == "PHASE":
        phase = f[1]
    elif f[0] == "PID":
        runs.append([phase, f[1], int(f[2]), None])
        pid_run[int(f[2])] = len(runs) - 1
    elif f[0] == "MAPCOUNT":
        if f[1] == "start":
            phases["start"] = int(f[2])
        elif f[1] == "wait":
            phases.setdefault("wait", []).append(int(f[2]))
        elif runs and runs[-1][1] == f[1]:
            runs[-1][3] = int(f[2])

samples = defaultdict(int)
interp = defaultdict(int)
burn = defaultdict(int)
for line in read("samples.jsonl").splitlines():
    s = json.loads(line)
    if s["pid"] not in pid_run:
        continue
    samples[s["pid"]] += 1
    fr = s.get("frames") or []
    if any(x.startswith(("cpython:", "perl:")) for x in fr):
        interp[s["pid"]] += 1
    if any(x.endswith(":issue117_burn") for x in fr):
        burn[s["pid"]] += 1

failed = defaultdict(int)  # run name -> count of "Failed to load" lines
for line in read("collector.log").splitlines():
    if "Failed to load" not in line:
        continue
    m = re.search(r"\(0x([0-9a-f]{16})\)", line)
    if m and m.group(1) in fileids:
        failed[fileids[m.group(1)]] += 1
        if "key too big for map" not in line:
            print("other load failure:", line.strip())

print(f"interpreter_offsets entries at start: {phases.get('start')}")
print(f"{'phase':5} {'run':5} {'pid':>8} {'map':>4} {'samples':>7} {'interp':>6} "
      f"{'burn':>5}  load-failure-logged")
for ph, name, pid, mc in runs:
    print(f"{ph:5} {name:5} {pid:8} {mc if mc is not None else '-':>4} {samples[pid]:7} "
          f"{interp[pid]:6} {burn[pid]:5}  {'yes' if failed.get(name) else 'no'}")
print(f"interpreter_offsets entries during wait (every 60 s): {phases.get('wait')}")

for dump in ("start", "after-A", "after-W", "after-B"):
    p = os.path.join(out, f"map-dump-{dump}.json")
    if not os.path.exists(p):
        continue
    with open(p) as f:
        entries = json.load(f)
    keys = [f"{e['formatted']['key']:016x}" for e in entries]
    ours = sorted(fileids[k] for k in keys if k in fileids)
    print(f"map after {dump}: {len(keys)} entries, {len(ours)} ours "
          f"({' '.join(ours)}), {len(keys) - len(ours)} other")

errs = sum(1 for line in read("collector.log").splitlines() if "key too big for map" in line)
print(f"'key too big for map' lines in collector.log: {errs}")
