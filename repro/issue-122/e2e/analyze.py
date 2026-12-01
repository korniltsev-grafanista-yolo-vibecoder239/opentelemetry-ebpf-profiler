#!/usr/bin/env python3
"""Summarizes an issue 122 end-to-end run.

    analyze.py OUTDIR BINDIR

For every service process started by deploy.sh it prints the inode it ran
from, the build IDs of the binary it really ran (read from BINDIR) next to
the build IDs and FileID (htlhash) the profiler reported for its executable
mapping, and the most common leaf frames. A process is STALE when the
reported executable identity differs from the binary it ran.
"""
import collections
import json
import os
import re
import subprocess
import sys

out, bindir = sys.argv[1], sys.argv[2]


def go_build_id(path):
    try:
        return subprocess.run(["go", "tool", "buildid", path], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception:
        return ""


def addr2func(path, addrs):
    if not addrs:
        return {}
    r = subprocess.run(["addr2line", "-f", "-e", path] + [hex(a) for a in addrs],
                       capture_output=True, text=True)
    names = r.stdout.splitlines()[0::2]
    return dict(zip(addrs, names))


def gnu_build_id(path):
    r = subprocess.run(["readelf", "-n", path], capture_output=True, text=True)
    m = re.search(r"Build ID: ([0-9a-f]+)", r.stdout)
    return m.group(1) if m else ""


procs = []  # (kind, release, pid, ino)
for line in open(os.path.join(out, "events.txt")):
    m = re.match(r"START (\w+) rel(\d+) pid=(\d+) (\S+) ino=(\d+)", line)
    if m:
        procs.append((m.group(1), int(m.group(2)), int(m.group(3)), m.group(4), int(m.group(5))))
    elif line.startswith(("DEPLOY", "EXIT")):
        pass

truth = {}
for kind, prefix in (("go", "app"), ("c", "capp"), ("nix", "capp")):
    for n in (1, 2, 3):
        p = os.path.join(bindir, f"{prefix}{n}")
        if os.path.exists(p):
            truth[(kind, n)] = {"go": go_build_id(p) if kind == "go" else "", "gnu": gnu_build_id(p)}

samples = collections.defaultdict(list)
for line in open(os.path.join(out, "samples.jsonl")):
    s = json.loads(line)
    samples[s["pid"]].append(s)

# FileID (htlhash) the profiler reported for the first process of each release.
reported_fileid = {}
for kind, rel, pid, d, ino in procs:
    for s in samples.get(pid, []):
        m = s.get("exe_mapping")
        if m:
            reported_fileid.setdefault((kind, rel, "canary" in d), m["attrs"].get(
                "process.executable.build_id.htlhash", ""))
            break

stale_total = 0
for kind, rel, pid, d, ino in procs:
    if kind == "reload":
        continue
    ss = samples.get(pid, [])
    role = "canary" if "canary" in d else "service"
    t = truth.get((kind, rel), {})
    rep = collections.Counter()
    for s in ss:
        m = s.get("exe_mapping")
        if m:
            a = m["attrs"]
            rep[(a.get("process.executable.build_id.go", ""), a.get("process.executable.build_id.gnu", ""),
                 a.get("process.executable.build_id.htlhash", ""))] += 1
    print(f"== {kind} release {rel} ({role}) pid {pid} inode {ino}: {len(ss)} samples")
    print(f"   real build ID: go={t.get('go', '')[-24:]!s} gnu={t.get('gnu', '')}")
    stale = False
    for (gob, gnub, fid), n in rep.most_common():
        owner = [f"{k}{r}" for (k, r), v in truth.items()
                 if k == kind and ((gob and v["go"] == gob) or (not gob and gnub and v["gnu"] == gnub))]
        mark = ""
        if owner and owner != [f"{kind}{rel}"]:
            mark = "  <-- STALE: identity of " + ",".join(owner)
            stale = True
        print(f"   reported:      go={gob[-24:]} gnu={gnub} fileid={fid} x{n}{mark}")
    if stale:
        stale_total += 1
    frames = collections.Counter(" < ".join(s["frames"][:3]) for s in ss)
    reported_rel = None
    if kind in ("c", "nix") and rep:
        gnub = rep.most_common(1)[0][0][1]
        reported_rel = next((r for (k, r), v in truth.items() if k == kind and v["gnu"] == gnub), None)
    for f, n in frames.most_common(5):
        print(f"   {n:4d}  {f}")
        if kind in ("c", "nix"):
            # Native frames are symbolized by the backend from the reported build
            # ID. Resolve the addresses with the binary that really ran and with
            # the binary the profiler said it was.
            addrs = [int(x.split(":", 1)[1], 16) for x in f.split(" < ")
                     if x.startswith("native:0x")]
            real = addr2func(os.path.join(bindir, f"capp{rel}"), addrs)
            line = "         real binary: " + " < ".join(real.get(a, "?") for a in addrs)
            if reported_rel and reported_rel != rel:
                rep_names = addr2func(os.path.join(bindir, f"capp{reported_rel}"), addrs)
                line += f"   | as capp{reported_rel}: " + " < ".join(rep_names.get(a, "?") for a in addrs)
            print(line)
    errs = sum(1 for s in ss if any(fr.split(":", 1)[1].startswith("err=") for fr in s["frames"]))
    print(f"   samples with error frames: {errs}")
# Reload scenario: one process, plugin v1 then v2 at the same path.
reloads = []
if os.path.exists(os.path.join(out, "app.log")):
    for line in open(os.path.join(out, "app.log")):
        m = re.match(r"RELOAD (v\d) pid=(\d+) ino=(\d+) size=(\d+) ts=(\d+)", line)
        if m:
            reloads.append((m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))))
        elif reloads and line.startswith("  ") and "r-xp" in line:
            reloads[-1] = reloads[-1] + (line.split()[0],)
if reloads:
    pid = reloads[0][1]
    real = {v: gnu_build_id(os.path.join(bindir, f"plugin{v[1]}.so")) for v in ("v1", "v2")}
    for i, r in enumerate(reloads):
        v, _, ino, size, ts = r[:5]
        end = reloads[i + 1][4] if i + 1 < len(reloads) else 1 << 62
        ss = [x for x in samples.get(pid, []) if ts <= x["ts"] < end and "plugin.so" in x.get("mappings", {})]
        print(f"== reload plugin {v} pid {pid} inode {ino} size {size} r-x {r[5] if len(r) > 5 else '?'}: {len(ss)} samples")
        print(f"   real build ID: gnu={real[v]}")
        rep = collections.Counter((x["mappings"]["plugin.so"].get("process.executable.build_id.gnu", ""),
                                   x["mappings"]["plugin.so"].get("process.executable.build_id.htlhash", ""))
                                  for x in ss)
        stale = False
        for (gnub, fid), n in rep.most_common():
            owner = [k for k, b in real.items() if b == gnub]
            mark = ""
            if owner and owner != [v]:
                mark = "  <-- STALE: identity of plugin " + ",".join(owner)
                stale = True
            print(f"   reported:      gnu={gnub} fileid={fid} x{n}{mark}")
        stale_total += stale
        leaf = collections.Counter(x["frames"][0] for x in ss if x["frames"] and x["frames"][0].startswith("native:0x"))
        for f, n in leaf.most_common(4):
            a = int(f.split(":", 1)[1], 16)
            n1 = addr2func(os.path.join(bindir, "plugin1.so"), [a]).get(a, "?")
            n2 = addr2func(os.path.join(bindir, "plugin2.so"), [a]).get(a, "?")
            print(f"   {n:4d}  leaf {f}   as plugin1.so: {n1}   as plugin2.so: {n2}")
        errs = sum(1 for x in ss if any(fr.split(":", 1)[1].startswith("err=") for fr in x["frames"]))
        print(f"   samples with error frames: {errs}")
print(f"STALE processes: {stale_total}")
