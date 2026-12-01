#!/usr/bin/env python3
"""Summarize an issue 120 e2e run directory (see run.sh).

For every zl workload: probe events received by the sink per 10 s bucket since
the workload started ("tick" = uprobe/tick events, "alloc" = heap probe
alloc_space samples), the workload's own canaries (semaphore value and whether
the zl_tick breakpoint byte is 0xcc) per bucket, and profiler log lines that
mention its PID.

  analyze.py RUNDIR
"""
import collections
import json
import re
import sys

run = sys.argv[1]
zls = []  # (name, pid, start_ns, args)
ready = None
for line in open(f"{run}/events.txt"):
    f = line.split()
    if f[0] == "ZL":
        zls.append((f[1], int(f[2]), int(f[3]), " ".join(f[4:])))
    elif f[0] == "READY":
        ready = int(f[1])

counts = collections.defaultdict(lambda: collections.Counter())
for line in open(f"{run}/samples.jsonl"):
    try:
        s = json.loads(line)
    except json.JSONDecodeError:
        continue
    kind = {"events": "tick", "alloc_space": "alloc"}.get(s.get("type"))
    if kind:
        for ts in s.get("tss") or [s["ts"]]:
            counts[(s["pid"], kind)][ts] += 1

log = open(f"{run}/collector.log", errors="replace").read().splitlines()

BUCKET = 10
for name, pid, start, args in zls:
    print(f"== {name} pid={pid} zl {args}")
    if ready:
        print(f"   profiler ready at t={(ready - start) / 1e9:+.1f}s")
    # canaries from the workload's own output
    canary = collections.defaultdict(lambda: {"sem": set(), "tick": set(), "leader": set()})
    notes = []
    for l in open(f"{run}/zl-{name}.txt"):
        m = re.match(r"T t=(\d+) sem=(\d+) tick=(\w+) fork=\w+ threads=\d+ leader=(\w)", l)
        if m:
            b = int(m.group(1)) // BUCKET
            canary[b]["sem"].add(m.group(2))
            canary[b]["tick"].add(m.group(3))
            canary[b]["leader"].add(m.group(4))
        elif l.startswith(("EXIT", "LEADER_EXIT", "DLOPEN", "SUMMARY")):
            notes.append(l.strip())
    buckets = collections.defaultdict(collections.Counter)
    for kind in ("tick", "alloc"):
        for ts, n in counts[(pid, kind)].items():
            buckets[(ts - start) // (BUCKET * 10**9)][kind] += n
    last = max(list(canary) + list(buckets) + [0])
    print(f"   {'t(s)':>9} {'tick ev':>8} {'alloc ev':>8}  sem  tick-byte leader")
    for b in range(0, last + 1):
        c = canary.get(b, {"sem": set(), "tick": set(), "leader": set()})
        print(f"   {b * BUCKET:>3}-{b * BUCKET + BUCKET:<5} {buckets[b]['tick']:>8} {buckets[b]['alloc']:>8}"
              f"  {','.join(sorted(c['sem'])) or '-':>3}  {','.join(sorted(c['tick'])) or '-':>9} "
              f"{','.join(sorted(c['leader'])) or '-'}")
    total = {k: sum(counts[(pid, k)].values()) for k in ("tick", "alloc")}
    print(f"   total: tick={total['tick']} alloc={total['alloc']}")
    for n in notes:
        print(f"   | {n}")
    pat = re.compile(rf"\bPID {pid}\b|pid {pid}\b|PID={pid}\b")
    hits = [l for l in log if pat.search(l)]
    for l in hits[:6]:
        print(f"   log: {l.strip()[:400]}")
    if len(hits) > 6:
        print(f"   log: ... {len(hits) - 6} more lines")
    print()
