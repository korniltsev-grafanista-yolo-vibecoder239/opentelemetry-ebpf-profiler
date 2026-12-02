#!/usr/bin/env python3
"""Merge an issue 113 run directory into per-takeover timelines.

Usage: timeline.py RUN_DIR [MAX_TAKEOVERS]

Inputs (written by run.sh):
  t113.log       in-kernel SEND events (one per probe-path send; carries the
                 sender's prepare time and generation)
  sched.log      bpftrace sched_switch lines for the pinned CPU (+ PREEMPT
                 lines with the kernel stack of the task switched out)
  collector.log  Go-side errors ("T113 malformed record", "T113 unwalkable
                 frame data", panics)

For every SEND flagged TAKEOVER it prints, with times relative to the
sender's prepare_trace():
  - the sender's PREP and SEND,
  - every other SEND on that CPU whose unwind overlapped the window (that is
    the program that reset the record), with its own PREP,
  - every sched_switch on that CPU inside the window, and the kernel stack of
    the sender at the switch that took the CPU away from it,
  - the Go-side line for the same record (joined by tid and ktime).
"""
import re
import sys

KV = re.compile(r'(\w+)=(\S+)')
FINISH_TASK_SWITCH = None  # set from the run's kernel symbol if known


def parse_kv(line):
    return {k: v for k, v in KV.findall(line)}


def origin(o):
    return "origin" + o


def prog(s):
    """Label the program class from the ctx kind (origin IDs depend on the probe set)."""
    kind = "uprobe" if s.get("user") == "1" else "kprobe"
    return f"{kind}/origin{s.get('my_origin', '?')}"


def main():
    run = sys.argv[1]
    max_n = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    sends = []
    for line in open(f"{run}/t113.log", errors="replace"):
        if line.startswith("T113 SEND"):
            e = parse_kv(line)
            if "nframes" in e:  # skip a line cut short by a crash
                sends.append(e)
    sched = []  # (ts, text, stack)
    try:
        lines = open(f"{run}/sched.log", errors="replace").read().split("\n")
    except FileNotFoundError:
        lines = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("SW "):
            kv = parse_kv(line)
            sched.append([int(kv["ts"]), line, None, kv])
        elif line.startswith("PREEMPT "):
            kv = parse_kv(line)
            stack = []
            i += 1
            while i < len(lines) and lines[i].strip():
                stack.append(lines[i].strip())
                i += 1
            # bpftrace takes nsecs separately for the two printfs: attach the
            # stack to the preceding SW line of the same task.
            for s in reversed(sched[-3:]):
                if s[3]["prev"].endswith("/" + kv["tid"]) and 0 <= int(kv["ts"]) - s[0] < 50000:
                    s[2] = stack
                    break
        i += 1
    golog = []
    for line in open(f"{run}/collector.log", errors="replace"):
        if "T113 malformed" in line or "T113 unwalkable" in line or line.startswith("panic:"):
            golog.append(line.split("\t{")[0].rstrip())

    takeovers = [s for s in sends if "TAKEOVER" in s["flags"]]
    print(f"run {run}: {len(sends)} SEND events, {len(takeovers)} takeovers")
    for n, t in enumerate(takeovers[:max_n]):
        cpu = t["cpu"]
        t1 = int(t["ts"])
        # NO_OWN sends have no prepare time: show the 1 ms before the send.
        t0 = int(t["prep_ts"]) or t1 - 1000000
        if not 0 <= t1 - t0 < 1000000000:
            # One event in t113-skip-offcpu1-uprobe-c-1 has a garbage send
            # time; fall back to the time its record was reset.
            print(f"(send ts {t1} unusable, window ends at the record's cur_ts)")
            t1 = max(int(t["cur_ts"]), t0) + 1000
        rel = lambda ts: f"{(int(ts) - t0) / 1000:+9.1f}us"
        print()
        print(f"=== takeover {n + 1}: cpu {cpu}, sender tid {t['tid']} ({prog(t)}), gen {t['gen_mine']} -> record gen {t['gen_cur']}")
        ev = []
        ev.append((t0, f"PREP  tid={t['tid']} {prog(t)} gen={t['gen_mine']} "
                       f"(record reset; previous owner tid={t['prev_tid']})"))
        for s in sends:
            if s is t or s["cpu"] != cpu:
                continue
            ps, ss = int(s.get("prep_ts", 0) or 0), int(s["ts"])
            # Keep unwinds on this CPU that overlap [t0, t1]. A SEND without a
            # prepare time (no own slot) only counts if it lies inside it.
            overlaps = ss >= t0 and (ps <= t1 if ps else ss <= t1)
            if not overlaps:
                continue
            if ps:
                ev.append((ps, f"PREP  tid={s['tid']} {prog(s)} gen={s['gen_mine']} "
                           f"ip={s['ip']}  <-- resets the shared record"))
            ev.append((ss, f"SEND  tid={s['tid']} {prog(s)} gen={s['gen_mine']} "
                           f"flags={s['flags']} rec_tid={s['rec_tid']} ends ctx={s['ctx']} "
                           f"kern={s['kern']} frame={s['frame']} golang={s['golang']} vend={s['vend']}"))
        ev.append((t1, f"SEND  tid={t['tid']} {prog(t)} gen={t['gen_mine']} but record "
                       f"gen={t['gen_cur']} flags={t['flags']}: sends record of tid={t['rec_tid']} "
                       f"origin={origin(t['rec_origin'])} ktime={t['rec_ktime']} ends ctx={t['ctx']} "
                       f"kern={t['kern']} frame={t['frame']} golang={t['golang']} "
                       f"thread={t['thread']} vend={t['vend']} nframes={t['nframes']}"))
        for s in sched:
            if t0 - 2000 <= s[0] <= t1 + 2000:
                kv = s[3]
                state = kv["prev_state"]
                note = {"256": " (preempted in kernel mode)", "0": " (runnable)",
                        "1": " (sleeping)"}.get(state, "")
                ev.append((s[0], f"SWITCH {kv['prev']} -> {kv['next']} prev_state={state}{note}"))
                if s[2] and kv["prev"].endswith("/" + t["tid"]):
                    frames = [f.split("+")[0] for f in s[2]][3:]  # drop tracepoint/__schedule
                    ev.append((s[0], "       sender kernel stack: " + " < ".join(frames)))
        for ts, text in sorted(ev, key=lambda e: e[0]):
            print(f"  {rel(ts)}  {text}")
        for g in golog:
            if f"tid={t['rec_tid']} " in g and f"ktime={t['rec_ktime']} " in g:
                print(f"  Go: {g}")


if __name__ == "__main__":
    main()
