"""The private socket between a computer's connection broker (providers/*/broker.py) and the programs that ask it
(lib/brokersock.py, and the provider's tunnel.py): what's checked before anything is said through it, and the broker of an
earlier version, which listens in the shared /tmp. Each provider with a broker runs the same checks:

    who_answers(check, bk, tunnel, word)
    earlier_version(check, remote, bk, hooks, broker_paths, s, st, serve, start)
    input_ended(check, b)

bk: its broker module; tunnel: its tunnel.py; word: tunnel.py's option for the computer's name there ("--sandbox"); s, st: the
settings and the record of a computer; serve(cfg): its broker with a stand-in of its service, cfg over the settings that
start_broker would give it; start(): its start_broker for the computer; b: such a broker, its computer running."""
import contextlib
import importlib.util
import io
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Listener:
    """A program that listens where a broker would, answers as one that's this computer's, and keeps what it's sent."""
    def __init__(self, path):
        self.got = b""
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                try:
                    c.settimeout(5)
                    d = c.recv(4096)
                    self.got += d
                    if d:
                        c.sendall(b'{"ok": true, "id": "box-1", "iid": "box-1", "state": "running"}\n')
                except OSError:
                    pass


def short_folder():
    """A folder of this run's own under /tmp: a Unix socket's path has room for about 100 bytes."""
    return tempfile.mkdtemp(prefix="mcb", dir="/tmp")


def who_answers(check, bk, tunnel, word):
    print("\nwhose program answers at the broker's socket")
    base = short_folder()
    d = os.path.join(base, "d")
    os.mkdir(d, 0o700)
    at = Listener(os.path.join(d, "b.sock"))
    spec = importlib.util.spec_from_file_location("tunnel_" + word.strip("-"), tunnel)
    program = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(program)
    asks = sys.modules[bk.ask.__module__]         # where the broker's own `ask` is

    def said(folder, run=None):
        """[(exit status, what it said)] of tunnel.py's check and relay for the socket in `folder`, ask()'s answer, and
        what reached the program that listens there."""
        at.got, out = b"", []
        sock = os.path.join(folder, "b.sock")
        for op in ("check", "relay"):
            argv = [op, "--sock", sock, word, "box"]
            if run is None:
                r = subprocess.run([sys.executable, tunnel, *argv], input=b"", capture_output=True, timeout=30)
                out.append((r.returncode, r.stderr.decode()))
            else:
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    out.append((run(argv), err.getvalue()))
        return out, bk.ask(sock, {"op": "ping"}), at.got

    def refused(got, words, step):
        """Nothing sent, and why, naming the place, with what to do about that and nothing wider."""
        out, ans, sent = got
        return ans is None and sent == b"" and all(rc == 1 and words in err and f": no connection was made. {step}, then "
                                                   "`metacomputer --vm NAME start`" in err for rc, err in out)
    try:
        out, ans, sent = said(d)
        check("a program of this account's in a folder only this account can enter: asked (tunnel.py check and relay, the "
              "Mac's own commands)", [rc for rc, _ in out] == [0, 0] and ans and ans["ok"] and sent.count(b'"op"') == 3,
              (out, ans, sent))
        os.chmod(d, 0o755)
        got = said(d)
        check("...a folder that others can enter: nothing is sent, no connection is made, and it's to be closed to them, never "
              "removed: every other computer's broker listens in it too", refused(got, d, f"Run `chmod 700 {d}`"), got)
        os.chmod(d, 0o700)
        os.symlink(d, os.path.join(base, "link"))
        got = said(os.path.join(base, "link"))
        check("...a link in the folder's place: the same, and it's to be removed", refused(got, os.path.join(base, "link"),
                                                                                       "Remove it"), got)
        # Another account's program can't be started here: the kernel's word about it is a stand-in's.
        kept = asks.peer_uid
        for uid, who in ((os.getuid() + 1, "another account's program"), (None, "a program whose account can't be told")):
            asks.peer_uid = program.peer_uid = lambda conn, uid=uid: uid
            try:
                got = said(d, program.main)
            finally:
                asks.peer_uid = kept
            check(f"...{who} answers there: nothing is sent to it, no connection is made, and only that socket is to be removed",
                  refused(got, f"the program that answers at {d}/b.sock isn't shown to be your account's", "Remove that socket"), got)
    finally:
        at.srv.close()
        shutil.rmtree(base, ignore_errors=True)


def earlier_version(check, remote, bk, hooks, broker_paths, s, st, serve, start):
    print("\na computer that's running since before the brokers' sockets were moved")
    import brokersock
    from cloud import transport
    vm, base = s["VM_NAME"], short_folder()
    own, shared = os.path.join(base, "own"), os.path.join(base, "tmp")
    os.mkdir(own, 0o700)
    os.mkdir(shared, 0o755)
    kept = brokersock.runtime_dir, brokersock.SHARED, hooks.BROKER_FACTORY
    brokersock.runtime_dir, brokersock.SHARED = (lambda: own), shared
    up = []

    def broker(cfg):
        b = serve(cfg)
        t = threading.Thread(target=b.serve, daemon=True)
        t.start()
        for _ in range(100):
            if bk.ask(cfg["sock"], {"op": "ping"}):
                break
            time.sleep(0.05)
        up.append((b, t))
        return b

    def ended(n):
        up[n][1].join(5)
        return not up[n][1].is_alive()

    def at():
        """Where a connection to the computer goes now, and what the vault would be bound to (or why it isn't)."""
        ep = transport.endpoint(s)
        try:
            bound = hooks.tunnel(remote, args, ep)[0][3]
        except remote.Refused as e:
            bound = str(e)
        return ep["proxy"][3], bound
    hooks.BROKER_FACTORY = lambda argv, cfg, log: broker(cfg)
    args = type("A", (), {"run_dir": s["RUN_DIR"], "vm": vm})()
    remote.write_state(s["RUN_DIR"], st)
    try:
        folder, today = broker_paths(remote.LAB, vm)
        old = os.path.join(shared, f"mcomp-{os.getuid()}-{os.path.basename(folder).split('-', 1)[1]}", os.path.basename(today))
        cfg = dict(vm=vm, iid=st["instance"], op=st["op"], sock=old)
        broker(cfg)
        sock, bound = at()
        check("its connections go on, through the broker it has", sock == old
              and hooks.probe(remote, args, transport.endpoint(s)) == "reachable", sock)
        check("...the vault isn't bound to that one: refused, with the command that starts today's",
              f"metacomputer --vm {vm} start" in bound, bound)
        got = start()
        check("...start ends it and starts today's, in this account's own folder", got == "started" and ended(0)
              and not os.path.exists(old) and os.path.dirname(folder) == own
              and oct(os.stat(folder).st_mode & 0o777) == "0o700" and os.path.exists(today), (got, os.path.exists(old)))
        check("...from then on connections go there, and the vault is bound to it", at() == (today, today), at())
        check("...start again: kept, with its connections", start() == "running" and len(up) == 2, len(up))
        broker(cfg)
        check("...one more of the earlier version's started since: connections stay with today's", at()[0] == today, at())
        check("...and vm delete ends both", hooks.stop_broker(remote, s) and ended(1) and ended(2)
              and not os.path.exists(old) and not os.path.exists(today))
        # A broker that was killed leaves its socket there, and nobody listens at it.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gone:
            gone.bind(old)
        left = at()
        os.unlink(old)
        check("...a socket that's left there with nobody listening doesn't count: a stopped computer's vault is bound to today's",
              left == (today, today), left)
        # The folder in /tmp made first by somebody else (as good as one: others can enter it), its program listening.
        os.chmod(os.path.dirname(old), 0o755)
        there = Listener(old)
        try:
            sock, bound = at()
            got = start()
            check("a folder of that name in /tmp that isn't this account's alone: nothing there is asked or sent anything, "
                  "and it doesn't hold up a start", sock == today and got == "started" and at() == (today, today)
                  and hooks.stop_broker(remote, s) and there.got == b"", (sock, got, there.got))
        finally:
            there.srv.close()
    finally:
        for b, _t in up:
            b.stopping.set()
        brokersock.runtime_dir, brokersock.SHARED, hooks.BROKER_FACTORY = kept
        shutil.rmtree(base, ignore_errors=True)


class NotWoken:
    """A connection on which a recv() that's waiting when the other end stops sending is never woken: macOS's isn't, now and
    then."""
    def __init__(self, conn):
        self.conn, self.asked, self.over = conn, threading.Event(), threading.Event()

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def fileno(self):
        self.asked.set()
        return self.conn.fileno()

    def recv(self, n):
        if not select.select([self.conn], [], [], 0)[0]:
            self.asked.set()
            select.select([self.conn], [], [])
            if not self.conn.recv(1, socket.MSG_PEEK):
                self.over.wait()
        return self.conn.recv(n)


def input_ended(check, b):
    print("\na connection whose input has ended")
    here, there = socket.socketpair()
    conn = NotWoken(there)
    t = threading.Thread(target=b.relay, args=(conn,), daemon=True)
    t.start()
    try:
        here.settimeout(10)
        said = here.recv(4096)
        asked = conn.asked.wait(10)          # the broker waits for its input from here on
        here.shutdown(socket.SHUT_WR)
        t.join(10)
        check("the broker closes it, also when macOS doesn't wake a recv() that was waiting for more", b'"ok": true' in said
              and asked and not t.is_alive() and not b.relays, (said, asked, t.is_alive(), b.relays))
    finally:
        conn.over.set()
        t.join(10)
        here.close()
        there.close()
