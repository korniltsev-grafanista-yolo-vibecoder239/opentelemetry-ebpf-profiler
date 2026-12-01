#!/usr/bin/env python3
"""Summarise one run.sh output directory.

  analyze.py OUTDIR PID

Prints the map snapshots (entries per unwinder program) and, for the samples of
PID, the leaf frame of each sample grouped by executable (the .NET app vs the
spinat process that reused the PID).
"""
import collections, json, os, sys

out, pid = sys.argv[1], int(sys.argv[2])
print(f"PID {pid}")
for name in ("live", "exit", "reuse", "reuse-exit"):
    p = os.path.join(out, f"ppmi-{name}.json")
    if os.path.exists(p):
        d = json.load(open(p))
        print(f"  map {name:10s}: total={d['total']:4d} dummy={d['dummy']!s:5s} by_prog={d['by_prog']}")
p = os.path.join(out, "sled-routing.txt")
if os.path.exists(p):
    print("  " + open(p).read().strip())

def metrics(name):
    m = {}
    p = os.path.join(out, f"metrics-{name}.txt")
    if os.path.exists(p):
        for line in open(p):
            k, _, v = line.partition(" ")
            m[k] = float(v)
    return m

m0, m1 = metrics("exit"), metrics("reuse-exit")
if m0 and m1:
    for k in ("bpf_dotnet_attempts", "bpf_errors_empty_stack", "bpf_dotnet_errors_bad_fp",
              "bpf_native_errors_wrong_text_section"):
        print(f"  {k} during reuse: +{m1.get(k, 0) - m0.get(k, 0):.0f}")

leaf = collections.defaultdict(collections.Counter)
n = collections.Counter()
for line in open(os.path.join(out, "samples.jsonl")):
    try:
        s = json.loads(line)
    except ValueError:
        continue
    if s.get("pid") != pid:
        continue
    exe = os.path.basename(s.get("exe", "")) or "?"
    w = s.get("n") or 1
    n[exe] += w
    fr = s.get("frames") or ["<none>"]
    f = fr[0]
    if f.startswith("native:") and "@" in f:
        f = "native:...@" + f.split("@", 1)[1]
    leaf[exe][f] += w
for exe, c in n.items():
    print(f"  samples exe={exe}: {c}")
    for f, k in leaf[exe].most_common(8):
        print(f"    {k:5d}  leaf {f}")
