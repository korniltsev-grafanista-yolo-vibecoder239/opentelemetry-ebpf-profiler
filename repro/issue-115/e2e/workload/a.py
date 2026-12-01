# Phase A: burn about 50% CPU in a_leaf for A_SECONDS, then exec argv[1] on b.py
# (or $NEXT_ARGV).
import os, sys, time

def a_leaf(d):
    e = time.monotonic() + d
    while time.monotonic() < e:
        sum(i * i for i in range(200))

end = time.monotonic() + float(os.environ.get("A_SECONDS", "4"))
while time.monotonic() < end:
    a_leaf(0.01)
    time.sleep(0.01)
nxt = sys.argv[1]
print(f"EXEC {os.getpid()} {time.time_ns()}", file=sys.stderr, flush=True)
# NEXT_ARGV overrides the exec'd command line, e.g. to exec perl on b.pl.
argv = os.environ.get("NEXT_ARGV", "").split() or [
    nxt, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "b.py")]
os.execv(argv[0], argv)
