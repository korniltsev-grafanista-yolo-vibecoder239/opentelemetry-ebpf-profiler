# Phase B: burn about 50% CPU in b_leaf for argv[1] (or $B_SECONDS) seconds.
import os, sys, time

def b_leaf(d):
    e = time.monotonic() + d
    while time.monotonic() < e:
        sum(i * i for i in range(200))

end = time.monotonic() + float(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("B_SECONDS", "20"))
while time.monotonic() < end:
    b_leaf(0.01)
    time.sleep(0.01)
