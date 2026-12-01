"""Summarize a churn.sh run: per profiler the metric deltas, and for fixcount
builds the references (and distinct executables) an unfixed build leaks."""
import json
import os
import re
import struct
import sys

out, names = sys.argv[1], sys.argv[2:]


def keys(name):
    ks = set()
    p = os.path.join(out, name + '.keys.raw')
    if not os.path.exists(p):
        return ks
    for line in open(p):
        line = line.strip()
        if line:
            for e in json.loads(line):
                le = bytes(int(x, 16) for x in e['key'])
                ks.add('%016x' % struct.unpack('<Q', le)[0])
    return ks


rows = {}
for line in open(os.path.join(out, 'metrics.txt')):
    parts = line.split()
    t, name = int(parts[0]), parts[1]
    m = dict(kv.split('=') for kv in parts[2:])
    rows.setdefault(name, []).append((t, m))

allkeys = {n: keys(n) for n in names}
for name in names:
    r = rows.get(name, [])
    if not r:
        continue
    (t0, m0), (t1, m1) = r[0], r[-1]
    mins = max(1, (t1 - t0)) / 60
    d = lambda k: int(float(m1.get(k, 0))) - int(float(m0.get(k, 0)))
    print(f'{name}: {mins:.1f} min, esrch +{d("agent_errors_proc_esrch")}, '
          f'not_exists +{d("agent_errors_proc_not_exists")}, '
          f'proc_attempts +{d("agent_num_proc_attempts")}, '
          f'exe_loaded {m0.get("agent_num_exe_id_loaded_to_ebpf")} -> '
          f'{m1.get("agent_num_exe_id_loaded_to_ebpf")}, exe_id keys at end {len(allkeys[name])}')
    passes, refs, ids, names_ = 0, 0, {}, {}
    for line in open(os.path.join(out, name + '.log')):
        mm = re.search(r'issue123-release n=(\d+) ids=(\S+)', line)
        if not mm:
            continue
        passes += 1
        refs += int(mm.group(1))
        for item in mm.group(2).split(','):
            fid, _, fname = item.partition('=')
            ids[fid[:16]] = fname
            names_[fname] = names_.get(fname, 0) + 1
    if passes:
        print(f'  abandoned passes with references: {passes} ({passes / mins:.1f}/min), '
              f'references an unfixed build leaks: {refs} ({refs / mins:.1f}/min), '
              f'distinct executables pinned forever: {len(ids)} ({len(ids) / mins:.2f}/min)')
        top = sorted(names_.items(), key=lambda x: -x[1])[:12]
        print('  most leaked file names: ' + ', '.join(f'{n} x{c}' for n, c in top))
        for other in names:
            if other == name or not allkeys[other]:
                continue
            only = allkeys[other] - allkeys[name]
            hit = only & set(ids)
            print(f'  {other} exe_id keys not in {name}: {len(only)}; of those released by '
                  f'{name} (leaked in {other}): {len(hit)}')
