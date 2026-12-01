#!/usr/bin/env python3
"""Attribute "Failed to delete mappings for PID N: ... key does not exist" lines.

  lead2_breakdown.py NODEPIDS_FILE V8E2E_PIDS_FILE LOG [LOG...]

NODEPIDS_FILE: PIDs of node processes running the r07 w1-hugemaps preload (one per
line); V8E2E_PIDS_FILE: PIDs of the issue 125 e2e node processes. For every log,
prints per class: lines, distinct PIDs. A PID is "insert-failed" when the same log
has a "Failed to update pid_page_to_mapping_info (pid: N" line for it.
"""
import collections, re, sys

node = set(open(sys.argv[1]).read().split())
v8e2e = set(open(sys.argv[2]).read().split())
DEL = re.compile(r"Failed to delete mappings for PID (\d+): (.*?key does not exist)")
UPD = re.compile(r"Failed to update pid_page_to_mapping_info \(pid: (\d+),.*?\): ([^\t{]*)")
for log in sys.argv[3:]:
    dels = collections.Counter()
    upd = {}
    for line in open(log, errors="replace"):
        m = DEL.search(line)
        if m:
            dels[m.group(1)] += 1
            continue
        m = UPD.search(line)
        if m:
            upd.setdefault(m.group(1), m.group(2).strip())
    cls = collections.defaultdict(lambda: [0, 0])
    for pid, n in dels.items():
        if pid in node:
            c = "node+hugemaps preload (V8, issue 125)"
        elif pid in v8e2e:
            c = "issue 125 e2e node"
        elif pid in upd:
            c = "insert failed earlier: " + upd[pid][:60]
        else:
            c = "unattributed"
        cls[c][0] += n
        cls[c][1] += 1
    print(f"{log}: {sum(dels.values())} lines, {len(dels)} PIDs")
    for c, (n, p) in sorted(cls.items(), key=lambda x: -x[1][0]):
        print(f"  {n:6d} lines {p:3d} PIDs  {c}")
