#!/usr/bin/env python3
"""ssh's ProxyCommand for a computer on Vercel Sandbox (the `vercel` transport), and its identity check: it asks the
computer's broker (providers/vercel/broker.py), the one process that holds the Vercel token, over the broker's
private socket. This program never gets a credential; it carries bytes.

    tunnel.py relay --sock PATH --sandbox NAME    one SSH connection: standard input to the sandbox's sshd, its
                                                  answers to standard output (run by lib/proxywrap.py, or the vault)
    tunnel.py check --sock PATH --sandbox NAME    the sandbox's identity as Vercel has it now, as JSON {"id": ...}
                                                  (lib/proxywrap.py --check compares it with the computer's record)

Standard library only, and Python 3.9 (macOS's /usr/bin/python3 runs it when the vault stages its own copy): no import
from the checkout. A broker that isn't running is said plainly (metacomputer --vm NAME start starts one)."""
import json
import os
import re
import selectors
import socket
import stat
import struct
import sys

USAGE = "usage: tunnel.py relay|check --sock PATH --sandbox NAME"
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SOCK = re.compile(r"/[A-Za-z0-9._/-]{1,200}\.sock")


def peer_uid(c):
    """The uid of the program at the other end of the socket, or None when it can't be told."""
    try:
        if sys.platform == "darwin":
            version, uid = struct.unpack_from("II", c.getsockopt(0, 0x001, 76), 0)      # LOCAL_PEERCRED: struct xucred
            return uid if version == 0 else None
        return struct.unpack("iII", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    except (OSError, struct.error):
        return None


def connect(sock_path):
    """(a connection to the broker, "", "") or (None, why there's none, "" when nothing answers, and what to do about it).
    Checked before anything is sent, as lib/brokersock.py does: the socket's folder is one that only this account can enter,
    and the program that answers is this account's. Another account's could answer in the broker's place otherwise."""
    d = os.path.dirname(sock_path)
    try:
        st = os.lstat(d)
    except OSError:
        return None, "", ""
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        own = stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()     # (other computers' brokers listen in it too)
        return None, (f"{d}, the folder of the Vercel connection broker's socket, isn't one that only your account can "
                      "enter"), f"Run `chmod 700 {d}`" if own else "Remove it"
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    except OSError:
        pass
    c.settimeout(60)
    try:
        c.connect(sock_path)
    except OSError:
        c.close()
        return None, "", ""
    if peer_uid(c) != os.getuid():
        c.close()
        return None, f"the program that answers at {sock_path} isn't shown to be your account's", "Remove that socket"
    return c, "", ""


def request(c, req):
    c.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        d = c.recv(1)                 # byte by byte: nothing past the answer's line is taken from the socket
        if not d:
            break
        buf += d
        if len(buf) > 65536:
            break
    try:
        return json.loads(buf.decode())
    except ValueError:
        return None


def pump(c):
    """Standard input to the socket and the socket to standard output until both ends have closed."""
    sel = selectors.DefaultSelector()
    c.setblocking(False)
    sel.register(0, selectors.EVENT_READ, "in")
    sel.register(c, selectors.EVENT_READ, "sock")
    in_open, sock_open = True, True
    while sock_open:
        for key, _ in sel.select():
            if key.data == "in":
                d = os.read(0, 65536)
                if not d:
                    in_open = False
                    sel.unregister(0)
                    try:
                        c.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                else:
                    c.setblocking(True)
                    c.sendall(d)
                    c.setblocking(False)
            else:
                try:
                    d = c.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    d = b""
                if not d:
                    sock_open = False
                    break
                view = memoryview(d)
                while view:
                    n = os.write(1, view)
                    view = view[n:]
    return 0


def main(argv):
    if len(argv) != 5 or argv[0] not in ("relay", "check") or argv[1] != "--sock" or argv[3] != "--sandbox" \
            or not SOCK.fullmatch(argv[2]) or not NAME.fullmatch(argv[4]):
        print(USAGE, file=sys.stderr)
        return 2
    op, sock_path, sandbox = argv[0], argv[2], argv[4]
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: tunnel.py: taken " + json.dumps({"flags": [], "values": ["--sock", "--sandbox"], "words": 1,
                                                            "max_words": 1}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    c, why, step = connect(sock_path)
    if why:
        print(f"metacomputer: {why}: no connection was made. {step}, then `metacomputer --vm NAME start`", file=sys.stderr)
        return 1
    if c is None:
        print(f"metacomputer: the Vercel connection broker for the sandbox {sandbox} isn't running (it holds the token; "
              "`metacomputer --vm NAME start` starts it): no connection was made", file=sys.stderr)
        return 1
    ans = request(c, {"op": op, "sandbox": sandbox})
    if op == "check":
        c.close()
        if not isinstance(ans, dict) or "id" not in ans:
            print("metacomputer: the broker didn't answer", file=sys.stderr)
            return 1
        print(json.dumps({"id": ans["id"], "state": ans.get("state")}))
        return 0
    if not isinstance(ans, dict) or not ans.get("ok"):
        why = (ans or {}).get("why") if isinstance(ans, dict) else None
        print(f"metacomputer: {str(why or 'the broker refused the connection')[:300]}", file=sys.stderr)
        c.close()
        return 1
    try:
        return pump(c)
    except (BrokenPipeError, ConnectionResetError):
        return 0
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
