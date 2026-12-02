#!/usr/bin/env python3
"""Copy the interesting parts of a run.sh output directory into an evidence dir.

Usage: collect-evidence.py RUN_DIR DEST_DIR [MAX_TAKEOVERS]

Writes to DEST_DIR/<run name>/:
  result.txt, collector.yaml      as is
  collector.log                   with the per-line resource JSON dropped
  timeline.txt                    timeline.py output
  t113-flagged.txt                COUNTERS lines and every SEND flagged TAKEOVER or
                                  TID_MISMATCH, plus the SENDs whose record the Go side
                                  rejected or could not walk (joined by tid and ktime)
  sched-windows.txt               sched.log lines (with stacks) within 100 us of the
                                  first MAX_TAKEOVERS takeover windows
  preempt-in-bpf.txt              histogram of the kernel stacks of tasks switched out
                                  inside a bpf_prog_* frame
"""
import os
import re
import shutil
import subprocess
import sys
from collections import Counter

KV = re.compile(r'(\w+)=(\S+)')


def kv(line):
    return dict(KV.findall(line))


def main():
    run, dest = sys.argv[1], sys.argv[2]
    max_n = sys.argv[3] if len(sys.argv) > 3 else "8"
    name = os.path.basename(os.path.normpath(run))
    out = os.path.join(dest, name)
    os.makedirs(out, exist_ok=True)
    for f in ("result.txt", "collector.yaml"):
        if os.path.exists(os.path.join(run, f)):
            shutil.copy(os.path.join(run, f), out)
    golines = []
    with open(os.path.join(run, "collector.log"), errors="replace") as src, \
            open(os.path.join(out, "collector.log"), "w") as dst:
        for line in src:
            line = line.split("\t{\"resource\"")[0].rstrip("\n")
            dst.write(line + "\n")
            if "T113 malformed" in line or "T113 unwalkable" in line:
                golines.append(kv(line))
    here = os.path.dirname(os.path.abspath(__file__))
    t113 = os.path.join(run, "t113.log")
    windows = []
    if os.path.exists(t113):
        windows = t113_parts(run, out, t113, max_n, golines, here)
    sched_parts(run, out, windows)


def t113_parts(run, out, t113, max_n, golines, here):
    with open(os.path.join(out, "timeline.txt"), "w") as f:
        subprocess.run([sys.executable, "-I", os.path.join(here, "timeline.py"), run, max_n],
                       stdout=f, check=False)
    windows = []
    joins = {(g.get("tid"), g.get("ktime")) for g in golines}
    with open(t113, errors="replace") as src, open(os.path.join(out, "t113-flagged.txt"), "w") as dst:
        for line in src:
            if line.startswith("T113 COUNTERS"):
                dst.write(line)
                continue
            e = kv(line)
            flagged = "TAKEOVER" in e.get("flags", "") or "TID_MISMATCH" in e.get("flags", "")
            joined = (e.get("rec_tid"), e.get("rec_ktime")) in joins
            if flagged or joined:
                dst.write(line)
            if "TAKEOVER" in e.get("flags", "") and len(windows) < int(max_n):
                end = int(e["ts"])
                start = int(e["prep_ts"]) or end - 1000000
                if not 0 <= end - start < 1000000000:
                    end = max(int(e["cur_ts"]), start) + 1000  # garbage send time
                windows.append((start - 100000, end + 100000))
    return windows


def sched_parts(run, out, windows):
    sched = os.path.join(run, "sched.log")
    if not os.path.exists(sched):
        return
    stacks = Counter()
    with open(sched, errors="replace") as src, open(os.path.join(out, "sched-windows.txt"), "w") as dst:
        in_win = False
        stack = None
        for line in src:
            m = re.match(r'^(SW|PREEMPT) ts=(\d+)', line)
            if m:
                ts = int(m.group(2))
                in_win = any(a <= ts <= b for a, b in windows)
                if m.group(1) == "PREEMPT":
                    stack = []
            elif stack is not None:
                if line.strip():
                    stack.append(line.strip().split("+")[0])
                else:
                    if any(s.startswith("bpf_prog_") for s in stack):
                        stacks[" < ".join(stack[3:])] += 1
                    stack = None
            if in_win:
                dst.write(line)
    with open(os.path.join(out, "preempt-in-bpf.txt"), "w") as dst:
        dst.write(f"# kernel stacks of tasks switched out on the pinned CPU inside a bpf_prog_* frame "
                  f"(sched_switch, prev_state != sleeping): {sum(stacks.values())} total\n")
        for s, n in stacks.most_common():
            dst.write(f"{n:6d}  {s}\n")


if __name__ == "__main__":
    main()
