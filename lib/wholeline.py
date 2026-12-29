"""Adding lines to a file that keeps records: a line is added whole, or not at all.

A disk that's filling up takes the first part of a write and refuses the rest. Left there, that part would be the start
of whatever line is added next, and both records would be lost. Shared by events.py (its log, its backlogs),
actionlog.py and learn_store.py. Stdlib only.
"""
import os


def append(fd, data):
    """Add data (bytes: whole lines) to the file open to append as fd. If it doesn't all fit, what the disk took of it is
    taken back, unless somebody else has added to the file since, and the OSError goes to the caller."""
    size, left = os.fstat(fd).st_size, memoryview(data)
    try:
        while left:
            left = left[os.write(fd, left):]
    except OSError:
        took = len(data) - len(left)
        if took and os.fstat(fd).st_size == size + took:
            os.ftruncate(fd, size)
        raise
