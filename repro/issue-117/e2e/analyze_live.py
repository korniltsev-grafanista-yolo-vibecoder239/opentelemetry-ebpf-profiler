#!/usr/bin/env python3
"""Per image of a containers.sh run: map entries after it, samples of the
container's main process and how many have interpreter frames.

    analyze_live.py OUTDIR
"""
import json
import os
import sys
from collections import defaultdict

out = sys.argv[1]
pids, counts, order = {}, {}, []
for line in open(os.path.join(out, "events.txt")):
    f = line.split()
    if f[0] == "PID":
        pids[int(f[2])] = f[1]
        order.append(f[1])
    elif f[0] == "MAPCOUNT":
        counts[f[1]] = f[2]
samples, interp, types = defaultdict(int), defaultdict(int), defaultdict(set)
for line in open(os.path.join(out, "samples.jsonl")):
    s = json.loads(line)
    img = pids.get(s["pid"])
    if img is None:
        continue
    samples[img] += 1
    fr = [x.split(":", 1)[0] for x in s.get("frames") or []]
    kinds = {k for k in fr if k not in ("native", "kernel", "abort-marker")}
    if kinds:
        interp[img] += 1
        types[img] |= kinds
print(f"{'image':20} {'map':>4} {'samples':>7} {'interp':>6}  frame types")
for img in order:
    print(f"{img:20} {counts.get(img, '-'):>4} {samples[img]:7} {interp[img]:6}  "
          f"{','.join(sorted(types[img]))}")
