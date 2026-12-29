"""Where a computer's connection broker listens (providers/*/broker.py, the process that holds its credential), and what
each end checks before anything is said through the socket.

The sockets are in a folder of their own in this account's temporary folder, which no other account can enter: never in
the shared /tmp, where another account could make the folder first and answer in the broker's place. Each end also asks
the kernel whose program the other one is, and goes on only when it's this account's. A provider's tunnel.py, which the
vault runs from a copy of its own, makes the same checks itself. Standard library only."""
import hashlib
import json
import os
import select
import socket
import stat
import struct
import sys
import time

_CS_DARWIN_USER_TEMP_DIR = 65537
SHARED = "/tmp"          # where the brokers of earlier versions listen
LOOK_S = 5


def private(d, make=False):
    """Whether d is a real folder of this account's that no other account can enter; with make, made first (0700) when
    it isn't there."""
    try:
        if make:
            os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077


def runtime_dir():
    """This account's temporary folder: the one macOS gives each account (/var/folders/.../T), else $XDG_RUNTIME_DIR, else
    one in ~/.cache."""
    try:
        own = os.confstr(_CS_DARWIN_USER_TEMP_DIR)
    except (ValueError, OSError, TypeError):
        own = None
    for d in (own, os.environ.get("XDG_RUNTIME_DIR")):
        if d and private(os.path.realpath(d)):
            return os.path.realpath(d)
    return os.path.join(os.path.expanduser("~"), ".cache", "metacomputer")


def _name(lab, vm):      # a hash: a Unix socket's whole path has room for 103 bytes on macOS
    return hashlib.sha256(f"{os.path.realpath(lab)}:{vm}".encode()).hexdigest()[:16] + ".sock"


def paths(kind, lab, vm):
    """(folder, socket) of the broker of computer `vm` in checkout `lab`: the same for every program that asks. `kind`:
    the provider's brokers, which share a folder."""
    d = os.path.join(runtime_dir(), f"mcomp-{kind}")
    return d, os.path.join(d, _name(lab, vm))


def earlier(kind, lab, vm):
    """The socket of a broker that an earlier version started, in the shared /tmp, or None. Only one in a folder that no
    other account can enter counts (anything else there may be somebody else's), and only while something listens there: a
    broker that was killed leaves its socket behind."""
    d = os.path.join(SHARED, f"mcomp-{os.getuid()}-{kind}")
    sock = os.path.join(d, _name(lab, vm))
    try:
        if not private(d) or not stat.S_ISSOCK(os.lstat(sock).st_mode):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(1)
            c.connect(sock)
        return sock
    except OSError:
        return None


def in_use(kind, lab, vm):
    """The socket that a connection to the computer goes to. A computer that has been running since before an update has
    the earlier version's broker until its next start, which replaces it."""
    sock = paths(kind, lab, vm)[1]
    return sock if os.path.lexists(sock) else earlier(kind, lab, vm) or sock


def peer_uid(conn):
    """The uid of the process at the other end of a Unix socket, or None when it can't be told (which refuses it)."""
    try:
        if sys.platform == "darwin":
            raw = conn.getsockopt(0, 0x001, 76)          # SOL_LOCAL, LOCAL_PEERCRED: struct xucred
            version, uid = struct.unpack_from("II", raw, 0)
            return uid if version == 0 else None         # (another version may have something else there)
        raw = conn.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), 12)
        return struct.unpack("iII", raw)[1]
    except (OSError, struct.error):
        return None


def received(conn, size):
    """The next bytes of a connection, b"" once the other end has stopped sending: recv(), called only when there's something
    to take, and looked for again every LOOK_S. macOS now and then doesn't wake a recv() that's waiting on a Unix socket
    when the other end stops sending, and the connection then stayed open."""
    try:
        while not select.select([conn], [], [], LOOK_S)[0]:
            pass
    except ValueError:          # closed at this end meanwhile
        return b""
    return conn.recv(size)


def ask(sock_path, req, timeout=5.0):
    """One request to a broker: its answer (a dict), or None when nothing answers, or nothing that's shown to be this
    account's own (then nothing was sent)."""
    try:
        if not private(os.path.dirname(sock_path)):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(timeout)
            c.connect(sock_path)
            if peer_uid(c) != os.getuid():
                return None
            c.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 65536:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
        return json.loads(buf.decode()) if buf.strip() else None
    except (OSError, ValueError):
        return None


def end(sock_path):
    """The broker at this socket asked to end: True once nothing answers there."""
    if ask(sock_path, {"op": "quit"}, timeout=3) is not None:
        for _ in range(30):
            if ask(sock_path, {"op": "ping"}, timeout=1) is None:
                return True
            time.sleep(0.2)
    return False
