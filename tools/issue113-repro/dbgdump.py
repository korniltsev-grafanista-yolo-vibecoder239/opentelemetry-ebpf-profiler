#!/usr/bin/env python3
"""Dump the issue 113 debug maps (support/ebpf/issue113_debug.h) and the
record-ownership metrics of a running collector via bpftool.

Usage: dbgdump.py <collector-pid> [maxevents]

Only maps held open by <collector-pid> are read, so other profilers on the
machine are not touched. The debug maps exist only in debug builds; the
ownership metrics only in builds with the eBPF fix."""
import json, os, subprocess, sys

NAMES = ["prepare", "overlap", "send", "foreign", None, None, None,
         "origin_mismatch", "migrated", "overlap_young", "no_owner"]
GROUPS = [(16, "send_by_origin"), (32, "prepare_by_origin"), (48, "foreign_by_sender_origin"),
          (64, "foreign_by_record_origin"), (80, "overlap_by_new_origin"),
          (96, "overlap_by_inflight_origin")]

# metricID_UnwindErrRecordTakenOver / metricID_UnwindErrRecordBusy in support/ebpf/types.h
FIX_METRICS = {0x75: "metric_record_taken_over", 0x76: "metric_record_busy"}


def own_maps(pid):
    """Map name -> id for the BPF maps the process holds open."""
    out = subprocess.run(["sudo", "-n", "bash", "-c", f"grep -h '^map_id:' /proc/{pid}/fdinfo/*"],
                         capture_output=True, text=True).stdout
    ids = {int(l.split()[1]) for l in out.splitlines()}
    names = {}
    for m in json.loads(subprocess.run(["sudo", "-n", "bpftool", "-j", "map", "list"], check=True,
                                       capture_output=True, text=True).stdout):
        if m["id"] in ids:
            names[m.get("name", "")] = m["id"]
            MAX_ENTRIES[m.get("name", "")] = m.get("max_entries", 0)
    return names


MAX_ENTRIES = {}


MAPS = {}


def dump(name):
    out = subprocess.run(["sudo", "-n", "bpftool", "-j", "map", "dump", "id", str(MAPS[name])],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def percpu_sum(e):
    f = e.get("formatted", e)
    vals = f["values"]
    total = 0
    for v in vals:
        x = v["value"]
        total += x if isinstance(x, int) else int.from_bytes(bytes(int(b, 16) for b in x), "little")
    k = f["key"]
    if not isinstance(k, int):
        k = int.from_bytes(bytes(int(b, 16) for b in k), "little")
    return k, total

def malformed(v):
    """Mirror of variableDataDecoder in tracer/tracer.go: True if loadBpfTrace
    would reject a record with these section ends."""
    if os.environ.get("DBG113_LAYOUT") == "alloy":
        # pyroscope_alloy: kern_end = num_kernel_frames, frame_end = frame_data_len
        # (in words); tracer.loadBpfTrace rejects num_kernel_frames > frame_data_len.
        return v["kern_end"] > v["frame_end"]
    pos, vend = 0, v["var_end"]
    for key, u64s in (("ctx_end", True), ("kern_end", True), ("frame_end", True),
                      ("golang_end", False), ("thread_end", False)):
        end = v[key]
        if end == 0:
            continue
        if pos > end or end > vend or (u64s and (end - pos) % 8):
            return True
        pos = (end + 7) & ~7
    return False


def main():
    pid = int(sys.argv[1])
    maxev = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    MAPS.update(own_maps(pid))
    # Builds with the fix have metricID_Max = 0x78; older ones reuse 0x75 for
    # metricID_BeginCumulative.
    if "metrics" in MAPS and MAX_ENTRIES.get("metrics", 0) >= 0x78:
        for e in dump("metrics"):
            k, total = percpu_sum(e)
            if k in FIX_METRICS:
                print(f"{FIX_METRICS[k]:24s} {total}")
    if "dbg113_ctr" not in MAPS:
        print("no issue 113 debug maps (not a debug build)")
        return
    ctr = [0] * 128
    for e in dump("dbg113_ctr"):
        k, total = percpu_sum(e)
        ctr[k] = total
    for i, n in enumerate(NAMES):
        if n:
            print(f"{n:24s} {ctr[i]}")
    for base, n in GROUPS:
        d = {o: ctr[base + o] for o in range(16) if ctr[base + o]}
        print(f"{n:24s} {d}")
    evs = []
    for e in dump("dbg113_evt"):
        v = e.get("formatted", e)["value"]
        if v["kind"]:
            evs.append(v)
    evs.sort(key=lambda v: v["ts"])
    print(f"events recorded: {len(evs)}")
    fs = [v for v in evs if v["kind"] == 1]
    bad = sum(1 for v in fs if malformed(v))
    print(f"foreign sends logged: {len(fs)}, decoder rejects: {bad}, decoder accepts (silent): {len(fs) - bad}")
    for v in evs[:maxev]:
        dt = (v["ts"] - v["owner_ts"]) / 1e3 if v["owner_ts"] else -1
        if v["kind"] == 1:
            print(f"FOREIGN_SEND cpu={v['cpu']} sender_tid={v['cur_tid']} sender_origin={v['my_origin']} "
                  f"sender_prepared_on_cpu={v['owner_cpu']} prepare->send={dt:.0f}us | record: tid={v['rec_tid']} "
                  f"origin={v['rec_origin']} ctx={v['ctx_end']} kern={v['kern_end']} frame={v['frame_end']} "
                  f"golang={v['golang_end']} thread={v['thread_end']} vend={v['var_end']} "
                  f"frames={v['num_frames']} malformed={int(malformed(v))}")
        else:
            print(f"OVERLAP cpu={v['cpu']} new_tid={v['cur_tid']} new_origin={v['my_origin']} "
                  f"inflight_tid={v['rec_tid']} inflight_origin={v['rec_origin']} "
                  f"inflight_prepared_on_cpu={v['owner_cpu']} inflight_age={dt:.0f}us")

main()
