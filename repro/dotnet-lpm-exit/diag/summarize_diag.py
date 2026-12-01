import re,sys,collections
failed={}; dl=[]; nospace=0; bias=0; first=last=None; dels=0
for line in open(sys.argv[1],errors='replace'):
    ts=line[:24]
    m=re.search(r'Failed to update pid_page_to_mapping_info \(pid: (\d+).*?\): (.*?)\t',line)
    if m:
        failed.setdefault(m.group(1),ts)
        if 'no space left' in m.group(2): nospace+=1
        if 'bias' in m.group(2): bias+=1
        continue
    if 'Failed to delete mappings for PID' in line:
        dels+=1; first=first or ts; last=ts
    m=re.search(r'DIAG delete-missing pid=(\d+) caller=(\w+) file=(\S+) .*?missing=(\d+)/(\d+) .*?last=\[(.*?)\] exe="([^"]*)"',line)
    if m: dl.append(m.groups()+(ts,))
print("diagnostic profiler (main 36fadc88 + diag/diag.patch), all CPUs, 19 Hz, started 2026-12-01T18:15:01Z, stopped 18:50:35Z")
print(f"'Failed to delete mappings ... key does not exist': {dels} (first {first}, last {last})")
print(f"'Failed to update pid_page_to_mapping_info': no space left on device {nospace}, unsupported bias {bias} (the bias ones are this investigation's insertfail e2e)")
print(f"DIAG lines: {len(dl)}; PID had a failed insert earlier in the log: {sum(1 for d in dl if d[0] in failed)}; did not: {sum(1 for d in dl if d[0] not in failed)}")
print("by caller:",dict(collections.Counter(d[1] for d in dl)))
def cls(last):
    if 'never-seen' in last and 'ndel' not in last: return 'missing keys never inserted (no insert seen by the diag tracker)'
    if 'ndel' in last and 'never-seen' not in last: return 'missing keys last removed by an earlier native delete of the same PID (older mapping at that address; the new mapping insert failed)'
    return 'both of the above'
print("by last writer of the missing keys:")
for k,v in collections.Counter(cls(d[5]) for d in dl).most_common(): print(f"  {v:5d} {k}")
print("missing keys last deleted by an interpreter (idel):", sum(1 for d in dl if 'idel' in d[5]))
c=collections.Counter(d[6].split('/')[-1] for d in dl)
print("by executable (top 15):")
for k,v in c.most_common(15): print(f"  {v:5d} {k}")
print(f"  ... {len(c)} executables in total")
