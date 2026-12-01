#!/usr/bin/env python3
"""Polls the usdt_specs map of one profiler and prints one JSON line per poll:
time, total entries and entries per PID. The usdt_specs maps of other profilers
on the box are only counted (read-only), under "extra".

    sudo python3 -I specs.py COLLECTOR_PID INTERVAL_S
"""
import collections
import json
import os
import subprocess
import sys
import time


def bpftool(*args):
    return json.loads(subprocess.run(["bpftool", "-j", *args], check=True,
                                     capture_output=True, text=True).stdout or "[]")


def own_map_ids(pid):
    ids = set()
    fdinfo = f"/proc/{pid}/fdinfo"
    for fd in os.listdir(fdinfo):
        try:
            with open(os.path.join(fdinfo, fd)) as f:
                for line in f:
                    if line.startswith("map_id:"):
                        ids.add(int(line.split()[1]))
        except OSError:
            pass
    return ids


def entries(map_id):
    return bpftool("map", "dump", "id", str(map_id))


def main():
    pid, interval = int(sys.argv[1]), float(sys.argv[2])
    mine = None
    while os.path.exists(f"/proc/{pid}"):
        try:
            usdt = {m["id"] for m in bpftool("map", "show") if m.get("name") == "usdt_specs"}
            if mine is None:
                found = usdt & own_map_ids(pid)
                if found:
                    mine = found.pop()
                    print(json.dumps({"t": time.time(), "map_id": mine}), flush=True)
            if mine is not None:
                by_pid = collections.Counter(
                    e["formatted"]["key"]["pid"] for e in entries(mine))
                out = {"t": time.time(), "total": sum(by_pid.values()),
                       "by_pid": {str(k): v for k, v in sorted(by_pid.items())}}
                out["extra"] = {str(i): len(entries(i)) for i in sorted(usdt - {mine})}
                print(json.dumps(out), flush=True)
        except (subprocess.CalledProcessError, KeyError, OSError) as e:
            print(json.dumps({"t": time.time(), "error": str(e)}), flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
