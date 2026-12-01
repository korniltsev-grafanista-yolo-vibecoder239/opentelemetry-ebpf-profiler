#!/usr/bin/env python3
"""Summarise an e2e run: leaf frames of the flip thread per phase, map snapshots.

  analyze.py OUTDIR

Phases (from events.txt): A1 = anon r-x owned by V8; B-stale = R is file r-x
but not yet resynced; B = after the first resync with R file-backed; A2 = R anon
again. Error frames are abort-marker:err=<code> (support/ebpf/errors.h:
4012 ERR_NATIVE_NO_PID_PAGE_MAPPING, 5000 ERR_V8_BAD_FP, 5001 ERR_V8_BAD_JS_FUNC).
"""
import collections, json, os, sys

out = sys.argv[1]
ev = [l.split(None, 1) for l in open(os.path.join(out, "events.txt"))]
tid = next(l[1].split()[-1] for l in ev if l[1].startswith("NODE "))
pid = next(l[1].split()[1] for l in ev if l[1].startswith("NODE "))
def ts(prefix):
    for t, rest in ev:
        if rest.startswith(prefix):
            return int(t)
    return None
bounds = [("A1", ts("PHASE A1")), ("B-stale", ts("CMD B done")), ("B", ts("CMD T")),
          ("A2", ts("CMD A done")), ("exit", ts("EXIT"))]
# the first trigger after B starts phase B
bstart = next(int(t) for t, rest in ev if rest.startswith("CMD T") and int(t) > bounds[1][1])
bounds[2] = ("B", bstart)

def phase(t):
    cur = None
    for name, b in bounds:
        if b is not None and t >= b:
            cur = name
    return cur

leaf = collections.defaultdict(collections.Counter)
for l in open(os.path.join(out, "samples.jsonl")):
    s = json.loads(l)
    if s["attrs"].get("thread.id") != tid:
        continue
    f = s["frames"] or ["<empty>"]
    # collapse native addresses: keep the mapping file name
    lf = f[0].split("@")[-1] if f[0].startswith("native:") else f[0]
    leaf[phase(s["ts"])][f"{lf} (depth {len(f)})"] += 1
print(f"flip thread tid {tid} of pid {pid}")
for name, _ in bounds:
    c = leaf.get(name)
    if not c:
        continue
    print(f"{name}: {sum(c.values())} samples")
    for k, v in c.most_common(8):
        print(f"  {v:4d} {k}")
print("map snapshots (page, prefix bits, file_id, prog, bias):")
for l in open(os.path.join(out, "ppmi.txt")):
    _, name, js = l.split(" ", 2)
    d = json.loads(js)
    print(f"  {name:8s} pid entries {d['total']:4d} region {d['region']}")
