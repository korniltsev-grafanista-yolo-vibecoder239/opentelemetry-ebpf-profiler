# Burns CPU in a Python function for argv[1] seconds.
import sys
import time


def issue117_burn(seconds):
    end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < end:
        n += sum(i * i for i in range(200))
    return n


issue117_burn(float(sys.argv[1]))
