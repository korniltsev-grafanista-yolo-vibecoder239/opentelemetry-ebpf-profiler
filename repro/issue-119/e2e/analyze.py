#!/usr/bin/env python3
"""Summarises one run.sh output directory: per workload process, the usdt_specs
entries it held at its peak, the heap probe registration warnings logged for it
and the heap (alloc_space) samples the sink received from it.

    python3 -I analyze.py OUTDIR
"""
import collections
import json
import re
import sys


def main():
    out = sys.argv[1]
    names, times = {}, {}
    for line in open(f"{out}/events.txt"):
        ts, *rest = line.split()
        if rest[0] == "start":
            names[int(rest[2])] = rest[1]
            times[rest[1]] = float(ts)
        elif rest[0] in ("collector", "end", "leakers", "stopping"):
            times[rest[0]] = float(ts)

    peak, total_peak, map_full_at = collections.Counter(), 0, None
    for line in open(f"{out}/specs.jsonl"):
        d = json.loads(line)
        if "by_pid" not in d:
            continue
        total_peak = max(total_peak, d["total"])
        if map_full_at is None and d["total"] >= 1024:
            map_full_at = d["t"]
        for pid, n in d["by_pid"].items():
            peak[int(pid)] = max(peak[int(pid)], n)

    warn = collections.Counter()
    warn_re = re.compile(r"heap probe: register arguments .* PID (\d+) at address")
    first_warn = None
    for line in open(f"{out}/collector.log"):
        m = warn_re.search(line)
        if m:
            warn[int(m.group(1))] += 1
            if first_warn is None:
                parts = line.split("\t")
                first_warn = " ".join(parts[:3]) if len(parts) > 2 else line
    heap = collections.Counter()
    for line in open(f"{out}/samples.jsonl"):
        d = json.loads(line)
        if d.get("type") == "alloc_space":
            heap[d["pid"]] += 1

    t0 = times["collector"]
    print(f"usdt_specs peak: {total_peak} entries"
          + (f", full {map_full_at - t0:.0f} s after the collector started" if map_full_at else ""))
    print(f"heap registration warnings: {sum(warn.values())} for {len(warn)} PIDs")
    if first_warn:
        print(f"first warning: {first_warn.strip()}")
    print(f"{'process':10} {'pid':>8} {'start_s':>8} {'peak_specs':>10} {'warnings':>8} {'heap_samples':>12}")
    for pid, name in sorted(names.items(), key=lambda x: times[x[1]]):
        print(f"{name:10} {pid:8} {times[name] - t0:8.0f} {peak[pid]:10} {warn[pid]:8} {heap[pid]:12}")
    others = {p: n for p, n in warn.items() if p not in names}
    if others:
        print(f"warnings for other PIDs on the box: {sum(others.values())} for {len(others)} PIDs")


if __name__ == "__main__":
    main()
