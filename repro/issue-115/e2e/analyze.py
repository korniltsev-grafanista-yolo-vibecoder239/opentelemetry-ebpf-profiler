#!/usr/bin/env python3
"""Summarise an issue 115 end-to-end run (output directory of run.sh).

For every scenario the samples of the scenario's PID are split at the exec (or,
for PID reuse, at the reap of the first process) into phase A (before) and B
(after). Per phase it prints the number of samples, the comm and executable seen,
how many samples carry interpreter frames of the expected kind, the error frames
and the Go label values.
"""
import collections, json, os, re, sys

ERRORS_H = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..",
                        "support", "ebpf", "errors.h")


def error_names():
    names = {}
    try:
        for m in re.finditer(r"(ERR_[A-Z0-9_]+)\s*=\s*(\d+)", open(ERRORS_H).read()):
            names[m.group(2)] = m.group(1)
    except OSError:
        pass
    return names


def read_metrics(path):
    m = {}
    try:
        for line in open(path):
            k, v = line.rsplit(" ", 1)
            k = re.sub(r"\{.*\}", "", k)
            m[k] = m.get(k, 0) + float(v)
    except OSError:
        pass
    return m


def main(out):
    errs = error_names()
    scn, cur = collections.OrderedDict(), None
    for line in open(os.path.join(out, "events.txt")):
        f = line.split()
        if not f:
            continue
        if f[0] == "SCN" and f[2] == "start":
            cur = scn[f[1]] = {"start": int(f[3])}
        elif f[0] == "SCN" and f[2] == "end":
            cur["end"] = int(f[3])
        elif f[0] == "PID" and cur is not None:
            cur["pid"] = int(f[2])
        elif f[0] in ("A",) and cur is not None:
            cur["pid"] = int(f[1])  # reuse: the PID that is reused
        elif f[0] in ("EXEC", "EXIT") and cur is not None:
            cur["boundary"] = int(f[2])
            cur["kind"] = f[0]
    samples = collections.defaultdict(list)
    for line in open(os.path.join(out, "samples.jsonl")):
        s = json.loads(line)
        samples[s["pid"]].append(s)

    for name, c in scn.items():
        pid, b = c.get("pid"), c.get("boundary")
        print(f"== {name}: PID {pid}, split at {c.get('kind')}")
        for phase in ("A", "B"):
            sel = [s for s in samples.get(pid, [])
                   if c["start"] <= s["ts"] <= c["end"] and ((s["ts"] < b) == (phase == "A"))]
            comm = collections.Counter(s["attrs"].get("thread.name") for s in sel)
            exe = collections.Counter(os.path.basename(s["exe"]) or "<none>" for s in sel)
            types = collections.Counter()
            leaf = collections.Counter()
            errc = collections.Counter()
            labels = collections.Counter(s["attrs"].get("process.context.label.issue115", "<none>") for s in sel)
            for s in sel:
                ft = {fr.split(":", 1)[0] for fr in s["frames"]}
                for t in ft:
                    types[t] += 1
                for fr in s["frames"]:
                    t, fn = fr.split(":", 1)
                    if fn in ("a_leaf", "b_leaf", "main.burnLeaf", "native_leaf") or fn.endswith("p_leaf"):
                        leaf[f"{t}:{fn}"] += 1
                    if fn.startswith("err="):
                        code = fn[4:]
                        errc[errs.get(code, code)] += 1
            wrong = [s for s in sel
                     if os.path.basename(s["exe"])[:15] != s["attrs"].get("thread.name")]
            wrong_interp = collections.Counter(
                f'{s["attrs"].get("thread.name")} frames on exe {os.path.basename(s["exe"])}'
                for s in wrong if any(fr.split(":", 1)[0] in ("cpython", "go") for fr in s["frames"]))
            print(f"  {phase}: samples={len(sel)} comm={dict(comm)} exe={dict(exe)}"
                  f" exe!=comm={len(wrong)}")
            if wrong_interp:
                print(f"     interpreter samples with the wrong executable: {dict(wrong_interp)}")
            print(f"     frame types (samples containing): {dict(types)}")
            print(f"     leaf frames: {dict(leaf)}")
            print(f"     error frames: {dict(errc)}")
            if name.startswith("go"):
                print(f"     label issue115: {dict(labels)}")
    # Proc data entry lifetime after the exec, from poll_procdata.py.
    for name, c in scn.items():
        path = os.path.join(out, f"poll-{name}.txt")
        if not os.path.exists(path) or "boundary" not in c:
            continue
        rows = [tuple(map(int, l.split())) for l in open(path) if l[0].isdigit()]
        before = [v for t, v in rows if t < c["boundary"]]
        after = [(t, v) for t, v in rows if t >= c["boundary"]]
        last = max((t for t, v in after if v), default=None)
        first_gone = min((t for t, v in after if not v), default=None)
        stale = (f"last present at +{(last - c['boundary']) / 1e9:.2f} s" if last
                 else "never present")
        gone = (f"first absent at +{(first_gone - c['boundary']) / 1e9:.2f} s" if first_gone
                else "never absent")
        print(f"{name}: proc data entry present in {sum(before)} of {len(before)} polls before "
              f"the exec; after it: {stale}, {gone} ({len(after)} polls)")
    # Metric deltas per scenario. The counters are profiler-wide, but only CPU 15
    # is sampled, so they are dominated by the scenario's process.
    keys = ("bpf_python_frames", "bpf_python_errors_no_proc_info", "bpf_perl_frames",
            "bpf_python_errors_bad_auto_tls_key_addr", "bpf_unwind_go_labels_attempts",
            "bpf_unwind_go_labels_failures")
    print("metric deltas per scenario:")
    for name in scn:
        before = read_metrics(os.path.join(out, "metrics", name + ".before"))
        after = read_metrics(os.path.join(out, "metrics", name + ".after"))
        d = {k.replace("bpf_", ""): int(after.get(k, 0) - before.get(k, 0)) for k in keys
             if after.get(k, 0) - before.get(k, 0)}
        print(f"  {name}: {d}")
    # Collector log: unload errors for our PIDs.
    pids = {str(c.get("pid")) for c in scn.values()}
    unload = collections.Counter()
    for line in open(os.path.join(out, "collector.log"), errors="replace"):
        m = re.search(r"Failed to unload interpreter for PID (\d+)", line)
        if m:
            unload["ours" if m.group(1) in pids else "other PIDs"] += 1
            if m.group(1) in pids:
                print("  log:", line.split("\t")[0], line.split("\t")[2][:160] if line.count("\t") > 2 else line.strip()[:200])
    print(f"'Failed to unload interpreter' lines: {dict(unload)}")


if __name__ == "__main__":
    main(sys.argv[1])
