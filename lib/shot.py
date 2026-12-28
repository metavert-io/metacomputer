#!/usr/bin/env python3
"""One screenshot of the computer's desktop (`metacomputer shot`): a whole picture in its place, or nothing changed.

  shot.py OUT [--max-bytes N] [--timeout S] [--min-free-gb G] [--caller PID] -- CMD...

CMD (the SSH command that takes the picture in the VM) writes a PNG to its standard output. The VM decides what comes, how
much of it and when, so:
- it goes into a private file (0600) in the folder of OUT, at most N bytes within S seconds in all, and only while that
  leaves this Mac its reserve (--min-free-gb: IMPORT_MIN_FREE_GB, beside what other copies have claimed);
- it's kept only if it's one whole PNG: every chunk there and as its checksum says, from the header to the end mark, and
  nothing after it;
- once it's here the hub is asked again (lib/capture_gate.py) whether a secret a site made is held, or was shown at any
  time while the picture was taken: bin/metacomputer's look came before.
Then it takes its place by one rename. Whatever goes wrong before that, and whatever ends this program, a file that was at
OUT is as it was and nothing of the new one is left (after a kill nothing can catch, a private file, which the next
screenshot into that folder removes).

OUT is a path the person chose. A link there is followed, as writing to it does: the file it points at gets the picture,
and the link stays. A folder, what isn't a file (a pipe, a device) and a file you may not write to are refused before
anything is asked of the VM. A file that was there keeps its rights; a new one gets those of any file you make.

Exit status: 0; 2 the command line; 3 no room; 4 refused (a secret a site made); 5 nothing came, or not a whole picture;
6 too much, or too slow; 7 interrupted; 1 anything else.
"""
import contextlib
import os
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture_gate  # noqa: E402
import recording  # noqa: E402  (what stops it, the free space and the claims on it: as a recording's copy)
import strictargs  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"
PRIVATE = re.compile(r"\.metacomputer-shot-(?P<pid>[1-9][0-9]{0,9})-[0-9a-f]{8}")


class Failed(Exception):
    """(exit status, what to say)"""


def whole_png(f, size):
    """Whether the file F (SIZE bytes) is one whole PNG: its mark, then chunks that are all there and match their
    checksums, a header first, a picture's data, an end last and nothing after it."""
    f.seek(0)
    if f.read(8) != PNG:
        return False
    at, data = 8, False
    while True:
        head = f.read(8)
        if len(head) != 8:
            return False
        n, kind = struct.unpack(">I4s", head)
        first, at = at == 8, at + 12 + n
        if at > size or first != (kind == b"IHDR"):
            return False
        crc, body, left = zlib.crc32(kind), b"", n
        while left:
            body = f.read(min(left, 1 << 20))
            if not body:
                return False
            crc, left = zlib.crc32(body, crc), left - len(body)
        if f.read(4) != struct.pack(">I", crc) or first and (n != 13 or 0 in struct.unpack(">II", body[:8])):
            return False
        data = data or kind == b"IDAT"
        if kind == b"IEND":
            return data and at == size and not n


def place(out):
    """The file OUT names, links followed, and its rights (None when it isn't there yet); Failed when no picture can go
    there."""
    real = os.path.realpath(out)
    try:
        st = os.stat(real)
    except FileNotFoundError:
        if not os.path.isdir(os.path.dirname(real)):
            raise Failed(1, f"can't write {out}: the folder it's in isn't there")
        return real, None
    except OSError as e:
        raise Failed(1, f"can't write {out}: {e.strerror}")
    if stat.S_ISDIR(st.st_mode):
        raise Failed(1, f"{out} is a folder: name a file in it")
    if not stat.S_ISREG(st.st_mode):
        raise Failed(1, f"{out} isn't a file (a pipe or a device): name a file")
    if not os.access(real, os.W_OK):
        raise Failed(1, f"{out} is there and you can't write to it")
    return real, stat.S_IMODE(st.st_mode)


def clear(folder):
    """The private files in FOLDER of screenshots whose program was killed go."""
    old = []
    with contextlib.suppress(OSError):
        for n in os.listdir(folder):
            m = PRIVATE.fullmatch(n)
            if m and recording.watch_end(int(m["pid"])) is None:
                old.append(n)
    if old:
        import safedelete
        with contextlib.suppress(OSError, safedelete.Refused):      # (they stay yours alone where nothing may be deleted)
            safedelete.remove_records(folder, old, PRIVATE)


def take(cmd, f, a, stop):
    """What CMD writes, into the file F: how many bytes; Failed when it's too much, too slow or there's no room."""
    claim = recording.chunk_claim(f.name, "shot")
    proc = None
    try:
        if not claim.take(a.max_bytes, int(max(0.0, a.min_free_gb) * recording.GIB),
                          lambda: recording.free_bytes(f.fileno()))[0]:
            raise Failed(3, f"no room for a screenshot above the {a.min_free_gb:g} GiB this Mac keeps free "
                            "(IMPORT_MIN_FREE_GB), beside what other copies have claimed")
        until, size = time.monotonic() + a.timeout, 0
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = until - time.monotonic()
                if stop.now():
                    raise Failed(recording.INTERRUPTED, "interrupted")
                if left <= 0:
                    raise Failed(6, f"the picture didn't come within {a.timeout:g} seconds")
                if not sel.select(min(left, 0.5)):
                    continue
                b = os.read(proc.stdout.fileno(), 1 << 20)
                if not b:
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=5)
                    return size
                size += len(b)
                if size > a.max_bytes:
                    raise Failed(6, f"the VM sent more than {a.max_bytes >> 20} MiB for one picture")
                f.write(b)
    finally:
        if proc is not None:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            proc.stdout.close()
        claim.release()


def shoot(cmd, a, stop, real, rights):
    """CMD's picture as the file REAL, which has RIGHTS (None: it isn't there yet); Failed when it isn't to be."""
    mask = os.umask(0o077)
    os.umask(mask)
    private = os.path.join(os.path.dirname(real), f".metacomputer-shot-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        with open(private, "x+b", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, 0o600)) as f:
            began = time.time()
            size = take(cmd, f, a, stop)
            f.flush()
            if not size:
                raise Failed(5, "")
            if not whole_png(f, size):
                raise Failed(5, "what the VM sent isn't a whole picture (PNG)")
        if capture_gate.check("metacomputer shot", since=began):
            raise Failed(4, "")
        with contextlib.suppress(OSError):       # (a drive without them)
            os.chmod(private, 0o666 & ~mask if rights is None else rights)
        recording.settle(private)
        if stop.now():
            raise Failed(recording.INTERRUPTED, "interrupted")
        os.replace(private, real)
    except OSError as e:
        raise Failed(1, f"can't save {a.out}: {e.strerror}")
    finally:
        with contextlib.suppress(OSError):
            os.unlink(private)


def main():
    p = strictargs.Parser(prog="shot.py", description=__doc__.split("\n")[0])
    p.add_argument("out")
    p.add_argument("--max-bytes", type=int, default=128 << 20)
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--min-free-gb", type=float, default=10.0)
    p.add_argument("--caller", type=int, default=0)
    argv, cmd = sys.argv[1:], []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
    if not cmd:
        print("shot.py: no command after --", file=sys.stderr)
        return 2
    rc = 0
    with recording.Interrupts(a.caller) as stop:
        try:
            real, rights = place(a.out)
            clear(os.path.dirname(real))
            shoot(cmd, a, stop, real, rights)
        except Failed as e:
            rc, said = e.args
            if said:
                print(f"metacomputer: {said}", file=sys.stderr)
    return stop.leave(rc)


if __name__ == "__main__":
    sys.exit(main())
