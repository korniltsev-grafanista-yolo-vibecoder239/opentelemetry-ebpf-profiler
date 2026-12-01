"""Print the host FileID (key of exe_id_to_*_stack_deltas) of each file.

Same as libpf.FileIDFromExecutableReader truncated by host.FileIDFromLibpf:
the first 8 bytes of sha256(head 4 KiB + tail 4 KiB + big-endian length),
read as a big-endian u64. The BPF map key is that u64 in little-endian.
"""
import hashlib
import os
import struct
import sys

for p in sys.argv[1:]:
    d = open(p, 'rb').read()
    h = hashlib.sha256()
    h.update(d[:4096])
    h.update(d[-min(len(d), 4096):])
    h.update(struct.pack('>Q', len(d)))
    hi = struct.unpack('>Q', h.digest()[:8])[0]
    print(os.path.basename(p), '%016x' % hi, struct.pack('<Q', hi).hex())
