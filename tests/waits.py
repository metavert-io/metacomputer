"""Waiting, for the suites without a VM: for a sign that a program is up (a file it writes, its first output), never for
a fixed time and then hoping. A busy Mac can take many seconds to start one, so the limit is long: it's reached only
when something is wrong."""
import os
import time


def until(cond, seconds=60):
    """Whether cond() came true within seconds. A file that isn't there yet, or is half written, is not yet."""
    end = time.monotonic() + seconds
    while True:
        try:
            if cond():
                return True
        except (OSError, ValueError, IndexError):
            pass
        if time.monotonic() > end:
            return False
        time.sleep(0.02)


def written(path, seconds=60):
    """Whether path has something in it, within seconds."""
    return until(lambda: os.path.getsize(path) > 0, seconds)
