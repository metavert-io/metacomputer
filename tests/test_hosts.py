#!/usr/bin/env python3
"""No-VM checks for Mac hosts you control (docs/hosts.md; lib/hostkit): the host agent's grammar (every operation and
every kind of word it refuses), what it does with a request (each controller's VMs its own, the host owner's never
seen, everything logged), its relay (only to the VM's own gateway), the controller's side (host add, its key line, the
pin on first contact, list, status, remove), a hosted computer's settings, transport and vault binding words, and the
same requests through a real sshd: a user-level one this suite starts on 127.0.0.1 (its own config, host key and key
list; no root, nothing of this Mac's sshd or ~/.ssh), with the key line's `restrict` and forced command.

The host's own metacomputer is a stand-in here (it records what the agent asks and makes the files a build would); the
agent, the controller's commands and sshd are the real ones. Nothing here builds or starts a VM.

Run: python3 tests/test_hosts.py"""
import contextlib
import glob
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
from hostkit import words as W  # noqa: E402

PY = shutil.which("python3") or sys.executable
FAILS = []
COUNT = [0]


def check(name, cond, detail=""):
    COUNT[0] += 1
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[:600]})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def stop_pid(pid):
    """SIGTERM a stand-in (a gateway, say); one that's already gone is fine."""
    try:
        os.kill(pid, 15)
    except ProcessLookupError:
        pass


def running(td, secs=10):
    """The processes that name TD, which is what these checks start, once they had SECS seconds to end."""
    end = time.time() + secs
    while True:
        left = subprocess.run(["/usr/bin/pgrep", "-f", td], capture_output=True, text=True).stdout.split()
        if not left or time.time() > end:
            return [int(p) for p in left]
        time.sleep(0.1)


# --- the grammar ------------------------------------------------------------------------------------------------------
GOOD = {
    "mchost/1 hello": ("hello", {}), "mchost/1 list": ("list", {}),
    "mchost/1 status a1": ("status", {"vm": "a1"}), "mchost/1 id a1": ("id", {"vm": "a1"}),
    "mchost/1 create web1 ubuntu": ("create", {"vm": "web1", "os": "ubuntu"}),
    "mchost/1 create m1 macos from=m0": ("create", {"vm": "m1", "os": "macos", "from": "m0"}),
    "mchost/1 start w": ("start", {"vm": "w"}), "mchost/1 stop w": ("stop", {"vm": "w"}),
    "mchost/1 stop w force": ("stop", {"vm": "w", "force": True}), "mchost/1 delete w": ("delete", {"vm": "w"}),
    "mchost/1 checkpoint w list": ("checkpoint", {"vm": "w", "action": "list"}),
    "mchost/1 checkpoint w save before-1": ("checkpoint", {"vm": "w", "action": "save", "label": "before-1"}),
    "mchost/1 checkpoint w restore b": ("checkpoint", {"vm": "w", "action": "restore", "label": "b"}),
    "mchost/1 checkpoint w delete b": ("checkpoint", {"vm": "w", "action": "delete", "label": "b"}),
    "mchost/1 ssh abcdefghijklmnopq": ("ssh", {"vm": "abcdefghijklmnopq"}), "mchost/1 view w": ("view", {"vm": "w"}),
    "mchost/1 approved m1": ("approved", {"vm": "m1"}),
}
BAD = {
    None: "no request", "": "no request", "hello": "protocol", "mchost/2 hello": "protocol", "mchost/1": "operation",
    "mchost/1 shell": "operation", "mchost/1 exec ls": "operation", "mchost/1 scp x": "operation",
    "mchost/1 status": "missing", "mchost/1 status a1 b": "too many", "mchost/1 hello x": "too many",
    "mchost/1 status A1": "lowercase", "mchost/1  list": "single spaces", "mchost/1 list ": "single spaces",
    " mchost/1 list": "single spaces", "mchost/1 status ../x": "lowercase", "mchost/1 status /etc": "name",
    "mchost/1 status a;id": "lowercase", "mchost/1 status $(id)": "lowercase", "mchost/1 status `id`": "lowercase",
    "mchost/1 status a|b": "lowercase", "mchost/1 status a&b": "lowercase", "mchost/1 status a>b": "lowercase",
    "mchost/1 status 'a'": "lowercase", 'mchost/1 status "a"': "lowercase", "mchost/1 status a\\b": "lowercase",
    "mchost/1 status a\nb": "lowercase", "mchost/1 status a\tb": "lowercase", "mchost/1 status a\x00b": "lowercase",
    "mchost/1 status é": "lowercase", "mchost/1 status *": "lowercase", "mchost/1 status ~": "lowercase",
    "mchost/1 " + "a" * 200: "characters at most", "mchost/1 status -x": "name", "mchost/1 status --help": "name",
    "mchost/1 status a-": "name", "mchost/1 status -": "name", "mchost/1 status x-baseline": "name",
    "mchost/1 status x-baseline-prev": "name", "mchost/1 status x-prev": "name", "mchost/1 status a-ckpt-b": "name",
    "mchost/1 status abcdefghijklmnopqr": "name", "mchost/1 status a.b": "lowercase", "mchost/1 status a_b": "lowercase",
    "mchost/1 create w": "missing", "mchost/1 create w windows": "operating system", "mchost/1 create w ubuntu x": "from=",
    "mchost/1 create w ubuntu from=x": "approved once", "mchost/1 create w macos from=": "from=",
    "mchost/1 create w macos from=w": "copy of itself", "mchost/1 create w macos to=x": "from=",
    "mchost/1 create w ubuntu --yes": "from=", "mchost/1 create w macos from=x y": "too many",
    "mchost/1 stop w now": "isn't force", "mchost/1 stop w --force": "isn't force", "mchost/1 stop w force x": "too many",
    "mchost/1 checkpoint w": "missing", "mchost/1 checkpoint w save": "missing", "mchost/1 checkpoint w drop b": "isn't list",
    "mchost/1 checkpoint w list b": "takes no label", "mchost/1 checkpoint w save B": "lowercase",
    "mchost/1 checkpoint w save " + "b" * 41: "checkpoint's name", "mchost/1 checkpoint w save b c": "too many",
    "mchost/1 ssh": "missing", "mchost/1 ssh a b": "too many", "mchost/1 view w x": "too many",
    "mchost/1 approved": "missing", "mchost/1 approved m1 now": "too many", "mchost/1 approved M1": "lowercase",
}


def grammar():
    for line, want in GOOD.items():
        try:
            got = W.parse(line)
        except W.Refused as e:
            got = e
        check(f"the agent takes {line!r}", got == want, got)
    for line, why in BAD.items():
        try:
            W.parse(line)
            check(f"the agent refuses {line!r}", False, "taken")
        except W.Refused as e:
            check(f"the agent refuses {str(line)[:60]!r} ({why})", why in str(e), e)
    check("every operation is in the grammar, and nothing else is", set(W.OPERATIONS) == {
        "hello", "list", "status", "id", "create", "start", "stop", "delete", "checkpoint", "approved", "ssh", "view"})
    check("the operating systems a host makes are the registered guests", tuple(W.OSES) == ("ubuntu", "macos"), W.OSES)
    try:
        W.command("status", "a b")
        check("command() refuses what parse() refuses", False)
    except W.Refused:
        check("command() refuses what parse() refuses", True)
    check("command() makes the request parse() takes", W.command("checkpoint", "w", "save", "x") ==
          "mchost/1 checkpoint w save x")
    k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
    line = W.key_line("/opt/homebrew/bin/python3", "/Users/you/metacomputer", "abc123", k)
    want = ('command="/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \\"SSH_ORIGINAL_COMMAND=${SSH_ORIGINAL_COMMAND-}\\" '
            '\\"SSH_CONNECTION=${SSH_CONNECTION-}\\" \\"MCOMP_ENV_PROBE=${MCOMP_ENV_PROBE-}\\" /opt/homebrew/bin/python3 -I -E -B '
            f'/Users/you/metacomputer/lib/hostkit/agent.py --controller abc123",restrict {k} metacomputer-controller-abc123')
    check("the key line: env -i first (the request, its peer and host add's probe, nothing else), then the host's Python "
          "isolated (-I -E -B) and the agent by its absolute path, with this controller's id; restrict; the key",
          line == want, line)
    check("...and no bash, no ~, nothing of the account's PATH: the agent is never bin/metacomputer",
          "metacomputer host-agent" not in line and "~" not in line and "bash" not in line)
    for py, co in (("python3", "/x"), ("/x/y/python3;id", "/x"), ("/x y/python3", "/x"), ("/x/$(id)/python3", "/x"),
                   ('/x/"/python3', "/x"), ("/x/python", "/x"), ("~/python3", "/x"), ("/x/../python3", "/x"),
                   ("/usr/bin/python3", "~/metacomputer"), ("/usr/bin/python3", "metacomputer"),
                   ("/usr/bin/python3", "/Users/a b/mc"), ("/usr/bin/python3", "/Users/a/../b"),
                   ("/usr/bin/python3", "/Users/a/$HOME"), ("/usr/bin/python3", "/Users/a/mc\n"),
                   ("/usr/bin/python3", "/Users/a/.hidden"), ("/usr/bin/python3 -c x", "/x")):
        try:
            W.key_line(py, co, "abc123", k)
            check(f"the key line refuses the Python {py!r} or the checkout {co!r}", False)
        except W.Refused:
            check(f"the key line refuses the Python {py!r} or the checkout {co!r}", True)
    for cid in ("ABC123", "1bc123", "abc12", "abc1234", "abc-12"):
        try:
            W.key_line("/opt/homebrew/bin/python3", "/Users/you/metacomputer", cid, k)
            check(f"the key line refuses the controller id {cid!r}", False)
        except W.Refused:
            check(f"the key line refuses the controller id {cid!r}", True)
    keys = {r: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + c * 43 for r, c in zip(W.ROLES, "ABCDE")}
    check("create's keys document: one key per role, and the live view's password",
          W.keys_document({"keys": keys, "view_password": "Abcd2345"}) == (keys, "Abcd2345"))
    for bad, why in (({"keys": keys, "x": 1}, "nothing else"), ({"keys": dict(keys, extra=k)}, "no other"),
                     ({"keys": {r: keys[r] for r in W.ROLES[1:]}}, "no other"),
                     ({"keys": dict(keys, ops=keys["ops"] + " c")}, "isn't an ed25519"),
                     ({"keys": dict(keys, ops="ssh-rsa AAAA")}, "isn't an ed25519"),
                     ({"keys": dict(keys, mcp=keys["ops"])}, "of its own"),
                     ({"keys": keys, "view_password": "a b"}, "password"), ({"keys": keys, "view_password": 5}, "password"),
                     ({"keys": keys, "admin_password": "short-1"}, "setup admin's password"),
                     ({"keys": keys, "admin_password": "has space-in-it-01"}, "setup admin's password"),
                     ({"keys": keys, "admin_password": 12}, "setup admin's password"),
                     ([keys], "nothing else")):
        try:
            W.keys_document(bad)
            check(f"create's keys document refused: {why}", False)
        except W.Refused as e:
            check(f"create's keys document refused: {why}", why in str(e), e)
    doc = {"keys": keys, "view_password": "Abcd2345", "admin_password": "acorn-amber-anchor-arch-07"}
    check("create's keys document may carry the setup admin's password (a guest whose build takes one), given back "
          "apart, never in a message", W.keys_document(doc) == (keys, "Abcd2345")
          and W.admin_password(doc) == "acorn-amber-anchor-arch-07" and W.admin_password({"keys": keys}) is None)
    try:
        W.admin_password({"keys": keys, "admin_password": "acorn amber anchor arch 07"})
    except W.Refused as e:
        check("...a bad one is refused without being repeated", "acorn" not in str(e), e)


# --- a checkout copy for the host, with its own metacomputer stand-in -----------------------------------------------
STUB = r'''#!/bin/bash
# The host's own metacomputer, stood in for (tests/test_hosts.py): what the agent asks is recorded and does what a
# build, a start or a delete would leave (files, the runner's list, a gateway stand-in).
LAB="$(cd "$(dirname "$0")/.." && pwd)"
printf '%s\n' "$*" >> "$LAB/stub-calls.log"
exec "@PY@" "$LAB/stub.py" "$@"
'''
STUB_PY = r'''import json, os, subprocess, sys
LAB = os.path.dirname(os.path.abspath(__file__))
HOME = os.environ["HOME"]
st_path = os.path.join(LAB, "runner.json")
def load(): return json.load(open(st_path))
def save(d): json.dump(d, open(st_path, "w"))
a = sys.argv[1:]
held = {}
for fd in (7, 8):
    try: held[fd] = os.fstat(fd).st_ino
    except OSError: pass
open(os.path.join(LAB, "stub-fds.log"), "a").write(json.dumps({"call": " ".join(a), "held": held}) + "\n")
if os.path.exists(os.path.join(LAB, "stub-wait")) and open(os.path.join(LAB, "stub-wait")).read().strip() in " ".join(a):
    import time; time.sleep(5)
if os.path.exists(os.path.join(LAB, "stub-loud")) and open(os.path.join(LAB, "stub-loud")).read().strip() in " ".join(a):
    line = ("the stand-in says a lot " * 4 + "\n") * 1000
    for _ in range(40): sys.stdout.write(line)
    sys.stdout.flush()
if os.path.exists(os.path.join(LAB, "stub-fail")) and open(os.path.join(LAB, "stub-fail")).read().strip() in " ".join(a):
    print("the stand-in fails as told"); sys.exit(3)
def vmfile(n): return os.path.join(LAB, "config", "vms", n + ".env")
def ports():
    # (SSH port, live view port) free on this Mac now: the system's (bind port 0, read it back), never a fixed number,
    # which a real VM's gateway or another run may hold.
    import socket
    used = set()
    for f in os.listdir(os.path.join(LAB, "config", "vms")):
        for ln in open(os.path.join(LAB, "config", "vms", f)):
            if ln.startswith(("SSH_PORT=", "VNC_PORT=")): used.add(int(ln.split("=")[1]))
    got = []
    while len(got) < 2:
        with socket.socket() as t:
            t.bind(("127.0.0.1", 0)); q = t.getsockname()[1]
        if q not in used and q not in got: got.append(q)
    return got
if a[:2] == ["vm", "create"]:
    n = a[2]; os.makedirs(os.path.join(LAB, "config", "vms"), exist_ok=True)
    if os.path.exists(vmfile(n)): print("exists"); sys.exit(1)
    p, vp = ports(); g = a[a.index("--os") + 1] if "--os" in a else "ubuntu"
    hv = os.environ.get("MCOMP_HOSTED_VM", "").split(" ")
    open(vmfile(n), "w").write(f"VM_NAME={n}\nSSH_PORT={p}\nVNC_PORT={vp}\n" + (f"GUEST={g}\n" if g != "ubuntu" else "")
                               + (f"# Kept for a controlling Mac (lib/hostkit/agent.py): controller {hv[0]}, VM id {hv[1]} "
                                  f"(.hosted/{hv[0]}/vms.json).\nSSH_AUTH=key\nVNC_PASSWORD_STORE=file\n" if len(hv) == 2 else ""))
    print(f"metacomputer: new VM {n}")
    if "--from" in a or "--no-build" not in a:
        a = ["--vm", n, "build"]
    else:
        sys.exit(0)
if a[:1] == ["--vm"] and a[2:3] == ["build"]:
    n = a[1]; d = os.path.join(HOME, ".ssh", "metacomputer-" + n); os.makedirs(d, exist_ok=True)
    if not os.path.exists(os.path.join(d, "controller.pub")): print("no controller.pub"); sys.exit(5)
    port = [ln.split("=")[1].strip() for ln in open(vmfile(n)) if ln.startswith("SSH_PORT=")][0]
    hk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "H" * 43
    open(os.path.join(d, "known_hosts"), "w").write(f"[127.0.0.1]:{port} {hk}\n")
    rd = os.path.join(LAB, ".run-vms", n); os.makedirs(rd, exist_ok=True)
    g = "macos" if "GUEST=macos" in open(vmfile(n)).read() else "ubuntu"
    json.dump({"os": g, "os_version": "27.2.1" if g == "macos" else "24.04", "os_build": "26B131" if g == "macos" else None,
               "os_reported": g == "macos", "arch": "arm64"}, open(os.path.join(rd, "vm-build.json"), "w"))
    mac = "02:00:00:%02x:%02x:%02x" % tuple(os.urandom(3))
    vd = os.path.join(os.path.dirname(LAB), "lume", n); os.makedirs(vd, exist_ok=True)
    open(os.path.join(vd, "disk.img"), "w").write("x"); json.dump({"macAddress": mac}, open(os.path.join(vd, "config.json"), "w"))
    save(load() + [{"name": n, "status": "stopped", "os": "macOS" if g == "macos" else "linux", "macAddress": mac}])
    print(f"built {n}"); sys.exit(0)
if a[:1] == ["--vm"] and a[2:3] == ["stop"] and os.path.exists(os.path.join(LAB, "stub-stays")):
    print("stopped"); sys.exit(0)       # says so, and the VM runs on (its state is what's read after)
if a[:1] == ["--vm"] and a[2:3] in (["start"], ["stop"]):
    n = a[1]; d = load()
    for v in d:
        if v["name"] == n: v["status"] = "running" if a[2] == "start" else "stopped"
    save(d)
    if a[2] == "start":
        port = int([ln.split("=")[1] for ln in open(vmfile(n)) if ln.startswith("SSH_PORT=")][0])
        rd = os.path.join(LAB, ".run-vms", n)
        gw = subprocess.Popen([sys.executable, os.path.join(LAB, "echo.py"), str(port), "-config", os.path.join(rd, "gw.json")],
                              start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open(os.path.join(rd, "netgw.pid"), "w").write(str(gw.pid))
        import time, socket
        for _ in range(50):
            if gw.poll() is not None: break
            try: socket.create_connection(("127.0.0.1", port), timeout=0.2).close(); break
            except OSError: time.sleep(0.1)
        if gw.poll() is not None:       # (what answered, if anything, isn't the stand-in's gateway: its port was taken)
            print(f"the stand-in gateway didn't start on 127.0.0.1:{port}"); sys.exit(4)
        if "GUEST=macos" in open(vmfile(n)).read():
            # Its runner, serving its loopback live view on VNC_PORT (the command line vm_start gives a run of it).
            vport = int([ln.split("=")[1] for ln in open(vmfile(n)) if ln.startswith("VNC_PORT=")][0])
            how = ["--vnc", "disabled"] if os.path.exists(os.path.join(LAB, "stub-old-runner")) else \
                ["--vnc", "loopback", "--vnc-port", str(vport), "--vnc-password-file", "/x/vnc-pass"]
            rn = subprocess.Popen([sys.executable, os.path.join(LAB, "echo.py"), str(vport), "run", n, "--display", "none",
                                   *how], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            open(os.path.join(rd, "lume.pid"), "w").write(str(rn.pid))
            for _ in range(50):
                try: socket.create_connection(("127.0.0.1", vport), timeout=0.2).close(); break
                except OSError: time.sleep(0.1)
    print(a[2] + "ed"); sys.exit(0)
if a[:2] == ["vm", "delete"]:
    n = a[2]; os.remove(vmfile(n)); save([v for v in load() if v["name"] != n]); print("deleted"); sys.exit(0)
if a[:1] == ["--vm"] and a[2:4] == ["macos", "baseline"]:
    print("macos baseline of " + a[1]); sys.exit(0)
if a[:1] == ["--vm"] and a[2:3] in (["checkpoint"], ["restore"]):
    if a[3:4] == ["--delete"]:
        save([v for v in load() if v["name"] != a[1] + "-ckpt-" + a[4]])
    print("checkpoint " + " ".join(a[3:])); sys.exit(0)
print("the stand-in doesn't know " + " ".join(a)); sys.exit(9)
'''
ECHO = r'''import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(4)
def serve(c):
    with c:
        c.sendall(b"SSH-2.0-gateway-stand-in\r\n")
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d.upper())
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
'''
RUNNER = '''#!/usr/bin/env python3
# the runner, stood in for: its list in co/runner.json, its VMs' folders in lume/ (as the real vm create and delete
# ask it: ls, get, config get, delete)
import json, os, shutil, sys
D = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
st = os.path.join(D, "co", "runner.json")
rows = json.load(open(st))
a = sys.argv[1:]
if a[:1] == ["ls"]:
    print(json.dumps(rows)); sys.exit(0)
if a[:1] == ["config"]:
    print("Configured VM storage locations:\\n  - home: %s (default)\\n" % os.path.join(D, "lume")); sys.exit(0)
if a[:1] == ["get"]:
    r = [dict(x, locationName="home") for x in rows if x["name"] == a[1]]
    print(json.dumps(r)); sys.exit(0 if r else 1)
if a[:1] == ["delete"]:
    json.dump([x for x in rows if x["name"] != a[1]], open(st, "w"))
    shutil.rmtree(os.path.join(D, "lume", a[1]), ignore_errors=True); sys.exit(0)
sys.exit(1)
'''
REAL = r'''#!/bin/bash
# The host's own metacomputer for vm create and vm delete (the real one, its locks in this checkout); the rest stood
# in for (stub.py), each call recorded.
LAB="$(cd "$(dirname "$0")/.." && pwd)"
printf '%s\n' "$*" >> "$LAB/stub-calls.log"
case "${1:-} ${2:-}" in "vm create"|"vm delete") export MCOMP_LOCK_DIR="${MCOMP_LOCK_DIR:-$LAB/locks}"; exec "$LAB/bin/metacomputer.real" "$@" ;; esac
exec "@PY@" "$LAB/stub.py" "$@"
'''


class Host:
    """A checkout copy for the host (its own HOME), whose metacomputer is the stand-in above."""

    def __init__(self, td, tag, real=False):
        self.root = os.path.join(td, tag)
        self.co = os.path.join(self.root, "co")
        self.home = os.path.join(self.root, "home")
        for d in ("bin", "scripts", "lib", "providers", "coding-agents", "sinks", "guests", "browsers"):
            shutil.copytree(os.path.join(LAB, d), os.path.join(self.co, d), ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(os.path.join(self.co, "config", "vms"))
        os.makedirs(os.path.join(self.co, "logs"))
        shutil.copy(os.path.join(LAB, "config", "defaults.env"), os.path.join(self.co, "config"))
        os.makedirs(os.path.join(self.home, ".ssh"), mode=0o700)
        if real:
            os.rename(os.path.join(self.co, "bin", "metacomputer"), os.path.join(self.co, "bin", "metacomputer.real"))
        else:
            os.remove(os.path.join(self.co, "bin", "metacomputer"))
        write(os.path.join(self.co, "bin", "metacomputer"), (REAL if real else STUB).replace("@PY@", PY), 0o755)
        os.makedirs(os.path.join(self.root, "lume"))
        write(os.path.join(self.co, "stub.py"), STUB_PY)
        write(os.path.join(self.co, "echo.py"), ECHO)
        write(os.path.join(self.co, "runner.json"), "[]")
        write(os.path.join(self.home, ".local", "bin", "mcomp-vm"), RUNNER, 0o755)
        write(os.path.join(self.co, "config", "local.env"), f'LUME="{self.home}/.local/bin/mcomp-vm"\n')
        self.gws = []

    def argv(self, controller, *extra):
        """The program the key line runs after its env -i (words.agent_argv): this suite's Python, isolated, and the
        agent in the host's checkout."""
        return [*W.agent_argv(PY, self.co, controller), *extra]

    def env(self, extra=None):
        """What the key line's env -i leaves the agent (and HOME and MCOMP_LOCK_DIR: the test line sets the host's own,
        as a test's line may): exactly these, nothing else."""
        e = {"PATH": W.LINE_PATH, "HOME": self.home, "MCOMP_LOCK_DIR": os.path.join(self.co, "locks"),
             "SSH_ORIGINAL_COMMAND": "", "SSH_CONNECTION": "", "MCOMP_ENV_PROBE": ""}
        e.update(extra or {})
        return e

    def ask(self, controller, line, stdin=b"", peer="192.0.2.7 50000 192.0.2.1 22", timeout=60, extra_env=None):
        """The agent, as sshd runs it: its forced command, with the request in SSH_ORIGINAL_COMMAND."""
        env = self.env({"SSH_CONNECTION": peer, "SSH_ORIGINAL_COMMAND": line or "", **(extra_env or {})})
        r = subprocess.run(self.argv(controller), input=stdin, capture_output=True, env=env, timeout=timeout)
        out = r.stdout.decode(errors="replace").strip()
        try:
            ans = json.loads(out.splitlines()[-1]) if out else None
        except ValueError:
            ans = None
        return r.returncode, ans, r.stderr.decode(errors="replace")

    def log(self):
        try:
            return [json.loads(ln) for ln in open(os.path.join(self.co, "logs", "host-agent.log"))]
        except FileNotFoundError:
            return []

    def calls(self):
        try:
            return open(os.path.join(self.co, "stub-calls.log")).read().splitlines()
        except FileNotFoundError:
            return []

    def close(self):
        for f in os.listdir(os.path.join(self.co, ".run-vms")) if os.path.isdir(os.path.join(self.co, ".run-vms")) else []:
            for pf in ("netgw.pid", "lume.pid"):
                p = os.path.join(self.co, ".run-vms", f, pf)
                if os.path.exists(p):
                    try:
                        stop_pid(int(open(p).read()))
                    except (OSError, ValueError):
                        pass


def keys_doc(seed, pw="Abcd2345", admin=None):
    """A create's stdin: a key per role, the live view's password (none: pw=None) and the setup admin's (admin)."""
    doc = {"keys": {r: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + c * 43 for r, c in zip(W.ROLES, seed)}}
    if admin is not None:
        doc["admin_password"] = admin
    return json.dumps(dict(doc, **({"view_password": pw} if pw is not None else {}))).encode()


def agent_requests(td):
    h = Host(td, "agent")
    try:
        _agent_requests(h)
    finally:
        h.close()


def _agent_requests(h):
    rc, ans, err = h.ask("ctrla1", "mchost/1 hello")
    check("hello: the protocol, this controller's id, the host's facts and the 2-VM limit", rc == 0 and ans and
          ans["protocol"] == "mchost/1" and ans["controller"] == "ctrla1" and ans["vms"] == 0 and
          any(x["os"] == "macos" and x["max"] == 2 for x in ans["limits"]), (rc, ans, err))
    check("...and its features: what it takes beyond mchost/1 as it began (a macOS VM's live view and setup admin's "
          "password, approved), which a controller checks before it asks for them", rc == 0 and ans
          and ans.get("features") == ["runner_vnc", "admin_password", "approved"], ans)
    rc, ans, err = h.ask("ctrla1", None)
    check("no request (ssh with no command, or sftp): refused, exit 2", rc == 2 and "no request" in err, (rc, err))
    n = len(h.log())
    r = subprocess.run(h.argv("ctrla1"), capture_output=True,
                       env=h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 hello", "MCOMP_PARSE_ONLY": "1"}))
    check("under MCOMP_PARSE_ONLY the agent takes its command line and ends there (exit 99), nothing done or logged",
          r.returncode == 99 and len(h.log()) == n and not r.stdout.strip().startswith(b"{"), r)
    rc, ans, err = h.ask("ctrla1", "mchost/1 status a;id")
    check("a request that isn't one: refused (exit 2), nothing run", rc == 2 and not h.calls(), (rc, err, h.calls()))
    agent_py = h.argv("ctrla1")[4]
    for argv in ([], ["--controller"], ["--controller", "A"], ["--controller", "ctrla1", "x"], ["--vm", "x"]):
        r = subprocess.run([PY, "-I", "-E", "-B", agent_py, *argv], capture_output=True,
                           env=h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 hello"}))
        check(f"the agent's own command line must be --controller ID: {' '.join(argv) or '(none)'} refused",
              r.returncode == 2 and b"usage" in r.stderr, r)
    check("bin/metacomputer has no host-agent: no line runs the agent through bash (BASH_ENV) any more",
          "host-agent" not in open(os.path.join(LAB, "bin", "metacomputer")).read())
    # The environment: only what the line's env -i gives (and what macOS's Python adds for itself), else nothing done.
    n = len(h.log())
    for extra, why in (({"BASH_ENV": "/dev/stdin"}, "BASH_ENV"), ({"USER": "x", "SHELL": "/bin/zsh", "MAIL": "/x"},
                                                                 "sshd's own variables (a line without env -i)"),
                       ({"PYTHONSTARTUP": "/tmp/x"}, "a PYTHON variable"), ({"ZDOTDIR": "/tmp"}, "a shell's variable"),
                       ({"PATH": "/tmp:/usr/bin"}, "another PATH"), ({"LC_CTYPE": "en_US.ISO8859-1"}, "another LC_CTYPE")):
        rc, ans, err = h.ask("ctrla1", "mchost/1 hello", extra_env=extra)
        check(f"the agent refuses to run with an environment its line doesn't give it: {why}",
              rc == 1 and ans is None and ("its key line doesn't give it" in err or "isn't its key line's" in err
                                           or "LC_CTYPE" in err), (rc, err))
    check("...each refusal logged, and nothing run", len(h.log()) == n + 6 and not h.calls(), h.log()[-1:])
    # create, with the controller's keys
    rc, ans, err = h.ask("ctrla1", "mchost/1 create web ubuntu", keys_doc("ABCDE"))
    check("create: made through this Mac's own vm create and build, its id and host key answered", rc == 0 and ans and
          W.VM_ID.fullmatch(ans["id"]) and ans["host_key"].startswith("ssh-ed25519 ") and ans["host_vm"] == "ctrla1-web"
          and ans["os"] == "ubuntu", (rc, ans, err))
    vid = (ans or {}).get("id")
    check("...as `vm create ctrla1-web --os ubuntu --no-build --yes`, then `--vm ctrla1-web build` (argument lists)",
          h.calls()[:2] == ["vm create ctrla1-web --os ubuntu --no-build --yes", "--vm ctrla1-web build"], h.calls())
    cp = os.path.join(h.home, ".ssh", "metacomputer-ctrla1-web", "controller.pub")
    check("...the controller's public keys in the VM's folder (a line per role, 0600), for the build's key lists",
          open(cp).read().splitlines()[0].startswith("ops ssh-ed25519 ") and oct(os.stat(cp).st_mode & 0o777) == "0o600")
    vp = os.path.join(h.home, ".ssh", "metacomputer-ctrla1-web", "vnc-pass")
    check("...its live view's password from the controller (0600), and VNC_PASSWORD_STORE=file in its settings",
          open(vp).read() == "Abcd2345" and oct(os.stat(vp).st_mode & 0o777) == "0o600"
          and "VNC_PASSWORD_STORE=file" in open(os.path.join(h.co, "config", "vms", "ctrla1-web.env")).read())
    reg = json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))
    check("...listed in this controller's own folder (.hosted/ID/vms.json, 0700), ready",
          reg["vms"]["web"]["state"] == "ready" and reg["vms"]["web"]["id"] == vid
          and oct(os.stat(os.path.join(h.co, ".hosted", "ctrla1")).st_mode & 0o777) == "0o700", reg)
    rc, ans, err = h.ask("ctrla1", "mchost/1 create web ubuntu", keys_doc("ABCDE"))
    check("create again under the same name: refused", rc == 1 and "already" in err, (rc, err))
    for doc, why in ((b"{", "isn't JSON"), (b"x" * 20000, "at most"), (keys_doc("AACDE"), "of its own"),
                     (json.dumps({"keys": {}}).encode(), "one key for each")):
        rc, ans, err = h.ask("ctrla1", "mchost/1 create w2 ubuntu", doc)
        check(f"create with stdin that isn't the keys document: refused ({why}), nothing made", rc == 1 and why in err
              and not os.path.exists(os.path.join(h.co, "config", "vms", "ctrla1-w2.env")), (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create w3 ubuntu", keys_doc("FGHIJ", pw=None))
    reg = json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"]
    check("create of a VM with a live view and no password for it: refused before anything is written (no keys "
          "folder, no entry in the list, nothing run)", rc == 1 and "password" in err and "w3" not in reg
          and not os.path.lexists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w3"))
          and not any("ctrla1-w3" in c for c in h.calls()), (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create w3 ubuntu", keys_doc("FGHIJ", admin="acorn-amber-anchor-arch-07"))
    check("...and an Ubuntu VM given a setup admin's password (its build takes none): refused the same way",
          rc == 1 and "admin_password" in err and not os.path.lexists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w3")),
          (rc, err))
    os.makedirs(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w4"))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create w4 ubuntu", keys_doc("FGHIJ"))
    check("create of a name this host has keys for already (a keys folder its list doesn't name): refused, nothing "
          "written", rc == 1 and "has keys for ctrla1-w4 already" in err
          and os.listdir(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w4")) == []
          and "w4" not in json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"], (rc, err))
    os.rmdir(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w4"))
    json.dump(json.load(open(os.path.join(h.co, "runner.json"))) + [{"name": "ctrla1-w5", "status": "stopped", "os": "linux"}],
              open(os.path.join(h.co, "runner.json"), "w"))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create w5 ubuntu", keys_doc("FGHIJ"))
    check("create of a name this host's runner has already: refused, nothing written", rc == 1 and "runner has a VM named "
          "ctrla1-w5" in err and not os.path.lexists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-w5")), (rc, err))
    json.dump([v for v in json.load(open(os.path.join(h.co, "runner.json"))) if v["name"] != "ctrla1-w5"],
              open(os.path.join(h.co, "runner.json"), "w"))
    # One change at a time to a VM: its lock (.hosted/ID/NAME.lock), shared by create, delete, start, stop and
    # checkpoints, refuses another meanwhile (a create holds it from its first check to its list's last change).
    import fcntl
    lk = os.open(os.path.join(h.co, ".hosted", "ctrla1", "web.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(lk, fcntl.LOCK_EX)
    try:
        n = len(h.calls())
        for line in ("mchost/1 delete web", "mchost/1 start web", "mchost/1 stop web", "mchost/1 checkpoint web save x",
                     "mchost/1 create web ubuntu"):
            rc, ans, err = h.ask("ctrla1", line, keys_doc("FGHIJ") if "create" in line else b"")
            check(f"while web is being made or changed (its lock held): {line.split(' ', 1)[1]!r} refused, nothing run",
                  rc == 1 and "being made, deleted or changed on this host now" in err and len(h.calls()) == n, (rc, err))
        rc, ans, err = h.ask("ctrla1", "mchost/1 status web")
        check("...but its status and list still answer", rc == 0 and ans["state"] == "stopped", (rc, err))
    finally:
        os.close(lk)
    # another controller, and the host owner's own VMs
    write(os.path.join(h.co, "config", "vms", "own.env"), "VM_NAME=own\nSSH_PORT=2390\nVNC_PORT=6090\n")
    write(os.path.join(h.co, "config", "vms", "ctrlb2-web.env"), "VM_NAME=ctrlb2-web\nSSH_PORT=2391\nVNC_PORT=6091\n")
    json.dump(json.load(open(os.path.join(h.co, "runner.json"))) + [{"name": "own", "status": "running", "os": "macOS"},
                                                                     {"name": "ctrlb2-web", "status": "running", "os": "linux"}],
              open(os.path.join(h.co, "runner.json"), "w"))
    rc, ans, err = h.ask("ctrlb2", "mchost/1 list")
    check("another controller's list: none of the first one's VMs, none of the host owner's (whatever their names)",
          rc == 0 and ans["vms"] == [], (rc, ans, err))
    check("...but the 2-macOS-VM limit counts every VM on the host (the host owner's running macOS VM)",
          [x["running"] for x in ans["limits"] if x["os"] == "macos"] == [1], ans)
    for line in ("mchost/1 status web", "mchost/1 start web", "mchost/1 stop web", "mchost/1 delete web",
                 "mchost/1 ssh web", "mchost/1 id web", "mchost/1 checkpoint web list", "mchost/1 view web"):
        n = len(h.calls())
        rc, ans, err = h.ask("ctrlb2", line)
        check(f"another controller's {line.split(' ', 1)[1]!r}: no VM of its own by that name, nothing done",
              rc == 1 and "no VM web of this controller's" in err and len(h.calls()) == n, (rc, err))
    rc, ans, err = h.ask("ctrlb2", "mchost/1 create web ubuntu", keys_doc("KLMNO"))
    check("another controller's VM of a name the host already has settings for (ctrlb2-web, made there by hand): refused",
          rc == 1 and "the host's owner decides" in err, (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 status own")
    check("the host owner's VM, asked for by its name: no VM of this controller's", rc == 1 and "no VM own" in err, err)
    # the list, status, id
    rc, ans, err = h.ask("ctrla1", "mchost/1 list")
    check("list: this controller's VM, with its OS from its build's record", rc == 0 and [v["name"] for v in ans["vms"]] ==
          ["web"] and ans["vms"][0]["os"] == "ubuntu" and ans["vms"][0]["os_version"] == "24.04"
          and ans["vms"][0]["state"] == "stopped", ans)
    rc, ans, err = h.ask("ctrla1", "mchost/1 id web")
    check("id: the host's id for it (the vault asks it before every connection)", rc == 0 and ans == {"id": vid}, ans)
    rc, ans, err = h.ask("ctrla1", "mchost/1 status web")
    check("status: its state, id, host key and the digest of the keys it was made with", rc == 0 and ans["id"] == vid
          and ans["host_key"].startswith("ssh-ed25519") and re.fullmatch("[0-9a-f]{64}", ans["keys"] or ""), ans)
    # the relay: only to the VM's own gateway, only while it runs
    rc, ans, err = h.ask("ctrla1", "mchost/1 ssh web", b"hello")
    check("ssh relay of a stopped VM: refused", rc == 1 and "isn't running" in err, (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 start web")
    check("start: this Mac's own `--vm ctrla1-web start`", rc == 0 and ans == {"state": "running"}
          and h.calls()[-1] == "--vm ctrla1-web start", (rc, ans, h.calls()[-1:]))
    env = h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 ssh web", "SSH_CONNECTION": "192.0.2.7 1 192.0.2.1 22"})
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("ssh relay: the agent's stdin to the VM's gateway, and back (the gateway's answer, byte for byte)",
          r.returncode == 0 and r.stdout == b"SSH-2.0-gateway-stand-in\r\nPING", r)
    gwpid = int(open(os.path.join(h.co, ".run-vms", "ctrla1-web", "netgw.pid")).read())
    write(os.path.join(h.co, ".run-vms", "ctrla1-web", "netgw.pid"), str(os.getpid()))
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("ssh relay when the pid on record isn't that VM's gateway (another process of the host's): refused, nothing relayed",
          r.returncode == 1 and r.stdout == b"" and b"isn't ctrla1-web's gateway" in r.stderr, r)
    other = subprocess.Popen([PY, os.path.join(h.co, "echo.py"), str(free_port()), "-config",
                              os.path.join(h.co, ".run-vms", "ctrla1-web", "gw.json")], start_new_session=True)
    try:
        time.sleep(0.5)
        write(os.path.join(h.co, ".run-vms", "ctrla1-web", "netgw.pid"), str(other.pid))
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env,
                           timeout=30)
        check("ssh relay when that VM's gateway isn't the one listening on its port: refused, nothing relayed",
              r.returncode == 1 and r.stdout == b"" and b"isn't ctrla1-web's gateway" in r.stderr, r)
    finally:
        other.kill()
    write(os.path.join(h.co, ".run-vms", "ctrla1-web", "netgw.pid"), str(gwpid))
    # The host's owner holding the VM: their approval sitting, or a handoff (lib/owners.py), refuses every relay.
    lstart = " ".join(subprocess.run(["/bin/ps", "-o", "lstart=", "-p", str(os.getpid())], capture_output=True,
                                     text=True).stdout.split())
    sit = os.path.join(h.co, ".run-vms", "ctrla1-web", "owners", "sitting")
    write(sit, json.dumps({"pid": os.getpid(), "start": lstart, "what": "macos approve"}))
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("ssh relay while the host's owner is approving that VM (their sitting): refused, nothing relayed",
          r.returncode == 1 and r.stdout == b"" and b"approving" in r.stderr, r)
    os.remove(sit)
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("...and relayed again once it's over", r.returncode == 0 and r.stdout.endswith(b"PING"), r)
    # A sitting or a handoff that starts while a relay runs closes it (looked at again every few seconds), and none
    # opens while it lasts. (A handoff record that can't be read counts as one: it fails closed.)
    hand = os.path.join(h.co, ".run-vms", "ctrla1-web", "owners", "handoff.state")
    for kind, path, text in (("their approval sitting", sit, json.dumps({"pid": os.getpid(), "start": lstart,
                                                                          "what": "macos approve"})),
                             ("a handoff", hand, "not a record")):
        p = subprocess.Popen(h.argv("ctrla1"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=env)
        banner = p.stdout.read(len(b"SSH-2.0-gateway-stand-in\r\n"))
        try:
            p.stdin.write(b"ping")
            p.stdin.flush()
        except BrokenPipeError:
            pass
        got = p.stdout.read(4)
        write(path, text)
        t0 = time.time()
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        took, err = time.time() - t0, p.stderr.read()
        try:
            p.stdin.close()
        except BrokenPipeError:
            pass
        check(f"a relay that runs when the host's owner takes its VM ({kind}): closed within seconds (exit 1), "
              "saying why", banner.startswith(b"SSH-2.0-") and got == b"PING" and p.returncode == 1 and took < 8
              and b"the relay was closed" in err, (p.returncode, round(took, 1), err))
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
        check("...and no relay opens while it lasts", r.returncode == 1 and r.stdout == b"", r)
        os.remove(path)
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("...and relays again once it's over", r.returncode == 0 and r.stdout.endswith(b"PING"), r)
    # Between the gateway check and the connection, another program can take the port: here one that listens on it
    # beside the gateway (SO_REUSEPORT), which macOS hands every new connection. The gateway still listens there, so
    # every check before the connection passes; the one after it (who accepted it) refuses, before a byte moves.
    port = int([ln.split("=")[1] for ln in open(os.path.join(h.co, "config", "vms", "ctrla1-web.env"))
                if ln.startswith("SSH_PORT=")][0])
    rd = os.path.join(h.co, ".run-vms", "ctrla1-web")
    stop_pid(int(open(os.path.join(rd, "netgw.pid")).read()))
    twin = os.path.join(h.root, "twin.py")
    write(twin, "import socket, sys\nport, word = int(sys.argv[1]), sys.argv[2].encode()\ns = socket.socket()\n"
          "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)\n"
          "s.bind(('127.0.0.1', port)); s.listen(4)\nwhile True:\n    c, _ = s.accept(); c.recv(64); c.sendall(word + b'\\r\\n')\n"
          "    c.close()\n")

    def listening(pid):
        return str(pid) in subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), f"-iTCP@127.0.0.1:{port}",
                                           "-sTCP:LISTEN", "-t"], capture_output=True, text=True).stdout.split()
    for _ in range(50):
        if not subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN", "-t"],
                              capture_output=True, text=True).stdout.strip():
            break
        time.sleep(0.1)
    gw = subprocess.Popen([PY, twin, str(port), "GATEWAY", "-config", os.path.join(rd, "gw.json")], start_new_session=True)
    imp = None
    try:
        for _ in range(50):
            if listening(gw.pid):
                break
            time.sleep(0.1)
        write(os.path.join(rd, "netgw.pid"), str(gw.pid))
        imp = subprocess.Popen([PY, twin, str(port), "IMPOSTOR"], start_new_session=True)
        for _ in range(50):
            if listening(imp.pid):
                break
            time.sleep(0.1)
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
        check("a relay whose connection another program took (it listens on the gateway's port beside it): refused "
              "once connected, before a byte is relayed", r.returncode == 1 and r.stdout == b""
              and b"isn't ctrla1-web's gateway (another program has its port now)" in r.stderr, r)
        imp.kill()
        imp.wait()
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
        check("...and relayed once the gateway is the one that accepts it again", r.returncode == 0
              and r.stdout == b"GATEWAY\r\n", r)
    finally:
        if imp is not None and imp.poll() is None:
            imp.kill()
        gw.kill()
        gw.wait()
    backpressure(h, env, port, rd, listening, sit, lstart)
    late_hold(h, env, port, rd, listening, sit, lstart)
    eg = subprocess.Popen([PY, os.path.join(h.co, "echo.py"), str(port), "-config", os.path.join(rd, "gw.json")],
                          start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    write(os.path.join(rd, "netgw.pid"), str(eg.pid))
    for _ in range(50):
        if listening(eg.pid):
            break
        time.sleep(0.1)
    rc, ans, err = h.ask("ctrla1", "mchost/1 view web", b"")
    check("view relay: the same, to the VM's live view port (an Ubuntu VM's VNC through its gateway)",
          rc == 1 and "isn't ctrla1-web's gateway" in err, (rc, err))      # the stand-in gateway serves the SSH port only
    # checkpoints, stop, delete
    rc, ans, err = h.ask("ctrla1", "mchost/1 checkpoint web save before")
    check("checkpoint save: this Mac's own `--vm ctrla1-web checkpoint before`", rc == 0 and h.calls()[-1] ==
          "--vm ctrla1-web checkpoint before", h.calls()[-1:])
    rc, ans, err = h.ask("ctrla1", "mchost/1 checkpoint web restore before")
    check("checkpoint restore: `--vm ctrla1-web restore before --yes`", rc == 0 and h.calls()[-1] ==
          "--vm ctrla1-web restore before --yes", h.calls()[-1:])
    rc, ans, err = h.ask("ctrla1", "mchost/1 checkpoint web delete before")
    check("checkpoint delete: `--vm ctrla1-web checkpoint --delete before --yes`", rc == 0 and h.calls()[-1] ==
          "--vm ctrla1-web checkpoint --delete before --yes", h.calls()[-1:])
    # A step that says a lot while the controller reads none of it: the agent never blocks on the controller (what it
    # isn't taking is dropped past 256 KB), so the step ends, and this Mac's lock on the VM with it.
    write(os.path.join(h.co, "stub-loud"), "checkpoint loud")
    p = subprocess.Popen(h.argv("ctrla1"), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 checkpoint web save loud",
                                    "SSH_CONNECTION": "192.0.2.7 1 192.0.2.1 22"}))
    try:
        rc = p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        rc = None
    free = None
    if rc is not None:
        import fcntl
        lk = os.open(os.path.join(h.co, "locks", "vm-ctrla1-web.lock"), os.O_WRONLY)
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            free = True
        except BlockingIOError:
            free = False
        finally:
            os.close(lk)
    else:
        p.kill()
        p.wait()
    os.remove(os.path.join(h.co, "stub-loud"))
    check("a step that prints ~3.8 MB while the controller reads none of its output: the request still ends (exit 0), "
          "and this Mac's lock on the VM is free again", rc == 0 and free is True, (rc, free))
    for f in (p.stdout, p.stderr):
        f.close()
    loud = os.path.join(h.root, "loud-forever")
    write(loud, f"#!{PY}\nimport sys\nwhile True:\n    sys.stdout.write('x' * 4096 + '\\n')\n    sys.stdout.flush()\n", 0o755)
    try:
        r = subprocess.run([PY, "-I", "-c", "import json, os, sys, time; sys.path.insert(0, sys.argv[1]); "
                            "from hostkit import agent; agent.CLI = sys.argv[2]; rd, wr = os.pipe(); os.dup2(wr, 2); "
                            "t0 = time.time(); rc, tail = agent.run_cli(['x'], 1.0); "
                            "print(json.dumps([rc, round(time.time() - t0, 1), tail[-1]]))", os.path.join(h.co, "lib"),
                            loud], capture_output=True, text=True, timeout=30, env=h.env())
        got = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 and r.stdout.strip() else None
    except subprocess.TimeoutExpired as e:
        r, got = e, None
    check("...and its deadline holds with the controller reading nothing: a step that prints without end is stopped "
          "once its time is up (124, said)", got and got[0] == 124 and got[1] < 6 and "took longer" in got[2], (got, r))
    # A step past its deadline whose wrapper exits on SIGTERM at once while a worker of its ignores SIGTERM: the whole
    # group is killed all the same, and nothing of the step holds this Mac's lock (descriptor 7) after.
    wrapper = os.path.join(h.root, "wrapper-step")
    write(wrapper, "#!/bin/bash\n( trap '' TERM; while true; do sleep 0.2; done ) &\ntrap 'exit 0' TERM\n"
          "while true; do sleep 0.2; done\n", 0o755)
    lockf = os.path.join(h.root, "step.lock")
    r = subprocess.run([PY, "-I", "-c", "import fcntl, json, os, sys, time; sys.path.insert(0, sys.argv[1]); "
                        "from hostkit import agent; agent.CLI = sys.argv[2]; fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT, 0o600); "
                        "fcntl.flock(fd, fcntl.LOCK_EX); os.dup2(fd, 7); os.close(fd); agent.HELD.append(7); "
                        "t0 = time.time(); rc, tail = agent.run_cli(['x'], 1.0); took = round(time.time() - t0, 1); "
                        "agent.HELD.remove(7); os.close(7); fd = os.open(sys.argv[3], os.O_WRONLY); "
                        "free = True\ntry: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError: free = False\n"
                        "print(json.dumps([rc, took, free, tail[-1]]))", os.path.join(h.co, "lib"), wrapper, lockf],
                       capture_output=True, text=True, timeout=60, env=h.env())
    got = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 and r.stdout.strip() else None
    check("a step past its deadline whose wrapper exits on SIGTERM while its worker ignores it: the whole group "
          "killed, and the lock it was given free after (124)", got and got[0] == 124 and got[2] is True
          and "hasn't ended" not in got[3], (got, r.stderr[-300:]))
    subprocess.run(["/usr/bin/pkill", "-9", "-f", wrapper], capture_output=True)
    rc, ans, err = h.ask("ctrla1", "mchost/1 stop web force")
    check("stop force: `--vm ctrla1-web stop --force`", rc == 0 and h.calls()[-1] == "--vm ctrla1-web stop --force",
          h.calls()[-1:])
    write(os.path.join(h.co, "stub-fail"), "ctrla1-web start")
    rc, ans, err = h.ask("ctrla1", "mchost/1 start web")
    check("a step this Mac's metacomputer refuses (the 2-VM limit, a handoff): refused, with its words, exit 1",
          rc == 1 and "the stand-in fails as told" in err, (rc, err))
    os.remove(os.path.join(h.co, "stub-fail"))
    rc, ans, err = h.ask("ctrla1", "mchost/1 delete web")
    check("delete: this Mac's own `vm delete ctrla1-web --confirm ctrla1-web --delete-vault`, its list entry and keys "
          "gone", rc == 0 and h.calls()[-1] == "vm delete ctrla1-web --confirm ctrla1-web --delete-vault"
          and "web" not in json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"]
          and not os.path.exists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-web")), (rc, ans, err, h.calls()[-1:]))
    rc, ans, err = h.ask("ctrla1", "mchost/1 id web")
    check("a deleted VM's id: none (a VM made again under the name has another)", rc == 1, (rc, err))
    # A VM with checkpoints: the agent deletes them first (this Mac's vm delete refuses a VM that has any), all of them
    # or the VM isn't deleted.
    rc, ans, err = h.ask("ctrla1", "mchost/1 create ck ubuntu", keys_doc("VWXYZ"))
    json.dump(json.load(open(os.path.join(h.co, "runner.json"))) + [
        {"name": f"ctrla1-ck-ckpt-{x}", "status": "stopped", "os": "linux"} for x in ("before", "x")],
        open(os.path.join(h.co, "runner.json"), "w"))
    write(os.path.join(h.co, "stub-fail"), "checkpoint --delete x")
    n = len(h.calls())
    rc, ans, err = h.ask("ctrla1", "mchost/1 delete ck")
    check("delete of a VM with checkpoints, one of which won't go: refused, saying which, and the VM not deleted (still "
          "in the list)", rc == 1 and "checkpoint x wasn't deleted" in err and "the VM wasn't deleted" in err
          and not any(c.startswith("vm delete ctrla1-ck") for c in h.calls()[n:])
          and "ck" in json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"], (rc, err, h.calls()[n:]))
    os.remove(os.path.join(h.co, "stub-fail"))
    n = len(h.calls())
    rc, ans, err = h.ask("ctrla1", "mchost/1 delete ck")
    check("...and once they go: each checkpoint left by this Mac's own checkpoint --delete (before went on the first "
          "try), then its vm delete", rc == 0 and h.calls()[n:] == ["--vm ctrla1-ck checkpoint --delete x --yes",
                                                                    "vm delete ctrla1-ck --confirm ctrla1-ck --delete-vault"],
          (rc, err, h.calls()[n:]))
    json.dump([v for v in json.load(open(os.path.join(h.co, "runner.json"))) if not v["name"].startswith("ctrla1-ck")],
              open(os.path.join(h.co, "runner.json"), "w"))
    # The VM by its name here must still be the one made for this controller: its settings' line with its id, and its
    # build's host key. Otherwise it's taken off the list, and nothing is done to it.
    reg_of = lambda: json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"]  # noqa: E731
    for tag, seed, why, change in (
            ("id1", "GHIJK", "its settings aren't the ones made for this controller",
             lambda vid: write(os.path.join(h.co, "config", "vms", "ctrla1-id1.env"), open(os.path.join(
                 h.co, "config", "vms", "ctrla1-id1.env")).read().replace(f"VM id {vid}", "VM id " + "0" * 32))),
            ("id2", "LMNOP", "its host key isn't the one its build pinned",
             lambda vid: write(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-id2", "known_hosts"),
                               "[127.0.0.1]:1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "J" * 43 + "\n")),
            ("id3", "QRSTU", "its settings are gone",
             lambda vid: os.remove(os.path.join(h.co, "config", "vms", "ctrla1-id3.env")))):
        rc, ans, err = h.ask("ctrla1", f"mchost/1 create {tag} ubuntu", keys_doc(seed))
        change((ans or {}).get("id", "?"))
        n = len(h.calls())
        rc, ans, err = h.ask("ctrla1", f"mchost/1 start {tag}")
        check(f"a VM that isn't the one made for this controller any more ({why}): refused, nothing run, taken off its "
              "list (nothing done to the VM)", rc == 1 and f"there's no VM {tag} of this controller's on this host any "
              "more" in err and why in err and len(h.calls()) == n and tag not in reg_of(), (rc, err))
        rc, ans, err = h.ask("ctrla1", f"mchost/1 delete {tag}")
        check(f"...and then it's no VM of the controller's ({tag}: delete finds none)", rc == 1 and f"there's no VM {tag}"
              in err and len(h.calls()) == n, (rc, err))
    check("...each one logged as forgotten", sum(1 for e in h.log() if e.get("op") == "forget") == 3)
    # A look that can't be taken says nothing about whose the VM is: refused, nothing run, its entry kept (and listed,
    # its state unknown), and no word of "no such VM", which the controller's own vm delete takes for deleted.
    rc, ans, err = h.ask("ctrla1", "mchost/1 create id4 ubuntu", keys_doc("klmno"))
    vid = (ans or {}).get("id")
    pinned = os.path.join(h.home, ".ssh", "metacomputer-ctrla1-id4", "known_hosts")
    sets = os.path.join(h.co, "config", "vms", "ctrla1-id4.env")
    for what, path, spoil in (("pinned host key can't be read", pinned, lambda p: os.chmod(p, 0)),
                              ("pinned host key is missing", pinned, os.remove),
                              ("pinned host key's file is empty (a build is writing it, say)", pinned, lambda p: write(p, "")),
                              ("settings can't be read", sets, lambda p: os.chmod(p, 0))):
        was = open(path).read()
        spoil(path)
        n = len(h.calls())
        got = [h.ask("ctrla1", f"mchost/1 {op} id4") for op in ("status", "start", "delete")]
        rc, ans, err = h.ask("ctrla1", "mchost/1 list")
        listed = [v.get("state") for v in (ans or {}).get("vms") or [] if v.get("name") == "id4"]
        if os.path.exists(path):
            os.chmod(path, 0o600)
        write(path, was)
        check(f"a VM whose {what}: refused, saying so, nothing run, and still its controller's (listed, its state "
              "unknown)", all(r == 1 and "couldn't read ctrla1-id4's" in e and "there's no VM" not in e
                                    for r, _, e in got) and len(h.calls()) == n
              and (reg_of().get("id4") or {}).get("id") == vid and listed == ["unknown"], (got, listed, h.calls()[n:]))
    rc, ans, err = h.ask("ctrla1", "mchost/1 start id4")
    rc2, ans2, err2 = h.ask("ctrla1", "mchost/1 delete id4")
    check("...and once they can be read again, it starts and is deleted as before", vid and rc == 0 and rc2 == 0
          and "id4" not in reg_of(), (rc, err, rc2, err2))
    for tag in ("id1", "id2", "id3"):
        for p in (os.path.join(h.co, "config", "vms", f"ctrla1-{tag}.env"),):
            if os.path.exists(p):
                os.remove(p)
        shutil.rmtree(os.path.join(h.home, ".ssh", f"metacomputer-ctrla1-{tag}"), ignore_errors=True)
    json.dump([v for v in json.load(open(os.path.join(h.co, "runner.json"))) if not v["name"].startswith("ctrla1-id")],
              open(os.path.join(h.co, "runner.json"), "w"))
    # a create the host's build fails
    write(os.path.join(h.co, "stub-fail"), "ctrla1-bad build")
    rc, ans, err = h.ask("ctrla1", "mchost/1 create bad ubuntu", keys_doc("PQRST"))
    check("a create whose build fails: refused, listed as failed, and delete removes what it left",
          rc == 1 and "failed" in err and json.load(open(os.path.join(h.co, ".hosted", "ctrla1", "vms.json")))["vms"]["bad"]
          ["state"] == "failed", (rc, err))
    os.remove(os.path.join(h.co, "stub-fail"))
    rc, ans, err = h.ask("ctrla1", "mchost/1 start bad")
    check("...a failed one isn't started or relayed to", rc == 1 and "isn't ready" in err, err)
    rc, ans, err = h.ask("ctrla1", "mchost/1 delete bad")
    check("...and is deleted", rc == 0 and not os.path.exists(os.path.join(h.co, "config", "vms", "ctrla1-bad.env")), err)
    # a copy of a macOS VM: only of this controller's own, ready one
    rc, ans, err = h.ask("ctrla1", "mchost/1 create m0 macos", keys_doc("UVWXY", pw=None))
    check("a macOS VM: made as the host makes one, with its owner's step there (approve on the host's screen)",
          rc == 0 and ans["os"] == "macos" and ans.get("owner_step") == "metacomputer --vm ctrla1-m0 macos approve"
          and not os.path.exists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-m0", "vnc-pass")), (rc, ans, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create m1 macos from=m0", keys_doc("abcde", pw=None))
    check("a copy of it (from=m0): this Mac's `vm create ctrla1-m1 --os macos --from ctrla1-m0 --yes`, no owner's step",
          rc == 0 and h.calls()[-1] == "vm create ctrla1-m1 --os macos --from ctrla1-m0 --yes" and "owner_step" not in ans,
          (rc, ans, h.calls()[-2:]))
    rc, ans, err = h.ask("ctrlb2", "mchost/1 create m2 macos from=m0", keys_doc("fghij", pw=None))
    check("another controller's copy of it: refused (not its own)", rc == 1 and "from=m0" in err, (rc, err))
    # Every step a request runs is given this Mac's own lock on its VM, held by the request (descriptor 7), and a copy
    # its source's too (8): this Mac's commands take them as held already.
    fds = [json.loads(ln) for ln in open(os.path.join(h.co, "stub-fds.log"))]
    ino = lambda n: os.stat(os.path.join(h.co, "locks", f"vm-{n}.lock")).st_ino  # noqa: E731
    copy = [x["held"] for x in fds if x["call"] == "vm create ctrla1-m1 --os macos --from ctrla1-m0 --yes"]
    check("...the copy's step was given this Mac's lock on the copy (7) and on its source (8), both held by the agent",
          copy == [{"7": ino("ctrla1-m1"), "8": ino("ctrla1-m0")}], (copy, fds[-3:]))
    starts = [x["held"] for x in fds if x["call"] == "--vm ctrla1-web start"]
    check("...and a start its VM's (7) only", starts and all(x == {"7": ino("ctrla1-web")} for x in starts), starts)
    # the log
    log = h.log()
    check("every request is logged on the host, refused ones too (controller, peer, op, words, rc)",
          len(log) >= 40 and all(set(e) >= {"t", "controller", "from", "op", "rc"} or e.get("phase") == "start" for e in log)
          and any(e["op"] is None and e["rc"] == 2 and "a;id" in e.get("request", "") for e in log)
          and all(e["from"] == "192.0.2.7" for e in log if e.get("controller") == "ctrla1"), log[-3:])
    st = os.stat(os.path.join(h.co, "logs", "host-agent.log"))
    check("...the log 0600", oct(st.st_mode & 0o777) == "0o600")
    check("...and no key, password or stdin in it", "Abcd2345" not in open(os.path.join(h.co, "logs", "host-agent.log")).read()
          and "AAAAC3Nza" not in open(os.path.join(h.co, "logs", "host-agent.log")).read())


PEER = r'''import socket, sys, time
# A gateway stand-in that doesn't play along: "deaf" never reads what it's sent; "flood" sends without end.
port, mode = int(sys.argv[1]), sys.argv[2]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(4)
c, _ = s.accept()
if mode == "deaf":
    c.sendall(b"SSH-2.0-deaf\\r\\n"); time.sleep(120)
else:
    chunk = b"x" * 65536
    while True:
        c.sendall(chunk)
'''


def backpressure(h, env, port, rd, listening, sit, lstart):
    """A relay whose other side stops taking what it's sent (the VM's, or the controller's) still looks at the host
    owner's hold every 2 s, and closes on it, dropping what it holds."""
    import threading
    peer = os.path.join(h.root, "peer.py")
    write(peer, PEER)
    for mode, who in (("deaf", "the VM's side stops reading while the controller floods it"),
                      ("flood", "the controller stops reading while the VM's side floods it")):
        for _ in range(50):
            if not subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN", "-t"],
                                  capture_output=True, text=True).stdout.strip():
                break
            time.sleep(0.1)
        g = subprocess.Popen([PY, peer, str(port), mode, "-config", os.path.join(rd, "gw.json")], start_new_session=True)
        try:
            for _ in range(50):
                if listening(g.pid):
                    break
                time.sleep(0.1)
            write(os.path.join(rd, "netgw.pid"), str(g.pid))
            p = subprocess.Popen(h.argv("ctrla1"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=env, bufsize=0)
            stop = threading.Event()

            def feed():
                try:
                    while not stop.is_set():
                        p.stdin.write(b"y" * 65536)
                        p.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass
            if mode == "deaf":
                threading.Thread(target=feed, daemon=True).start()
                banner = p.stdout.read(len(b"SSH-2.0-deaf\r\n"))
            else:
                banner = b"(not read)"
            time.sleep(3)                                     # long enough for every buffer on the way to fill
            stuck = p.poll() is None
            write(sit, json.dumps({"pid": os.getpid(), "start": lstart, "what": "macos approve"}))
            t0 = time.time()
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            took = time.time() - t0
            stop.set()
            err = p.stderr.read().decode(errors="replace")
            for f in (p.stdin, p.stdout, p.stderr):
                try:
                    f.close()
                except OSError:
                    pass
            m = re.search(r"; (\d+) it held dropped\)", err)
            check(f"a relay where {who}: still running, and closed within seconds once the host's owner takes the VM "
                  "(exit 1), what it held dropped: exactly its cap, 262144 bytes (it reads no more than fits)",
                  stuck and p.returncode == 1 and took < 12 and "the relay was closed" in err and m
                  and int(m.group(1)) == 262144, (mode, stuck, p.returncode, round(took, 1), err[-300:], banner))
            os.remove(sit)
        finally:
            g.kill()
            g.wait()


LATE = r'''import os, select, socket, sys
# A gateway stand-in the host's owner takes the VM behind just when a relay has connected to it (its sitting's record is
# put in place then): only after that it accepts, says its banner, and keeps what it's sent.
port, sitting, got = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(4)
select.select([s], [], [])
os.rename(sitting + ".next", sitting)
c, _ = s.accept(); c.sendall(b"SSH-2.0-late\r\n")
try:
    sent = c.recv(64)
except ConnectionResetError:                # (closed with the banner still unread)
    sent = b""
with open(got + ".new", "wb") as f:
    f.write(sent)
os.rename(got + ".new", got)
'''


def late_hold(h, env, port, rd, listening, sit, lstart):
    """The host's owner taking the VM once a relay has passed the checks before its connection: nothing is relayed."""
    late, got = os.path.join(h.root, "late.py"), os.path.join(h.root, "late.got")
    write(late, LATE)
    write(sit + ".next", json.dumps({"pid": os.getpid(), "start": lstart, "what": "macos approve"}))
    g = subprocess.Popen([PY, late, str(port), sit, got, "-config", os.path.join(rd, "gw.json")], start_new_session=True)
    try:
        for _ in range(50):
            if listening(g.pid):
                break
            time.sleep(0.1)
        write(os.path.join(rd, "netgw.pid"), str(g.pid))
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
        for _ in range(50):
            if os.path.exists(got):
                break
            time.sleep(0.1)
        sent = open(got, "rb").read() if os.path.exists(got) else None
        check("a relay whose VM the host's owner takes while it's connecting: refused, and not a byte of either side is "
              "relayed", r.returncode == 1 and b"approving" in r.stderr and r.stdout == b"" and sent == b"", (r, sent))
    finally:
        g.kill()
        g.wait()
        for f in (sit, sit + ".next"):
            if os.path.exists(f):
                os.remove(f)


def macos_live_view(td):
    h = Host(td, "macview")
    try:
        _macos_live_view(h)
    finally:
        h.close()


def _macos_live_view(h):
    """A macOS VM on a host (runner_vnc: its live view is its runner's, on the host's 127.0.0.1 only): its passwords
    at create, the view relay to its runner (with the gateway's checks, caps and the owner's hold), and approved."""
    rc, ans, err = h.ask("ctrla1", "mchost/1 create mac1 macos", keys_doc("ABCDE", admin="acorn-amber-anchor-arch-07"))
    check("create of a macOS VM with the live view's password and the setup admin's: made", rc == 0 and ans
          and ans["os"] == "macos" and ans.get("owner_step") == "metacomputer --vm ctrla1-mac1 macos approve", (rc, ans, err))
    d = os.path.join(h.home, ".ssh", "metacomputer-ctrla1-mac1")
    vp, ap = os.path.join(d, "vnc-pass"), os.path.join(d, "admin-password")
    check("...the live view's password (its runner serves the view with it) and the setup admin's (its build takes it "
          "as it is) in its folder, each 0600, before its build ran",
          open(vp).read() == "Abcd2345" and open(ap).read() == "acorn-amber-anchor-arch-07"
          and oct(os.stat(vp).st_mode & 0o777) == "0o600" and oct(os.stat(ap).st_mode & 0o777) == "0o600")
    rc, ans, err = h.ask("ctrla1", "mchost/1 create mac2 macos", keys_doc("FGHIJ", pw=None))
    check("...a macOS VM without them (an older controller): made all the same (its own start makes a password for the "
          "host's owner)", rc == 0 and not os.path.exists(os.path.join(h.home, ".ssh", "metacomputer-ctrla1-mac2", "vnc-pass")),
          (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create mac3 macos from=mac1", keys_doc("KLMNO", admin="acorn-amber-anchor-arch-07"))
    check("a copy given a setup admin's password (it has its source's): refused, nothing made", rc == 1
          and "its source's setup admin" in err and not os.path.exists(os.path.join(h.co, "config", "vms", "ctrla1-mac3.env")),
          (rc, err))
    log_text = open(os.path.join(h.co, "logs", "host-agent.log")).read()
    check("neither password is ever in the agent's log", "Abcd2345" not in log_text and "acorn-amber" not in log_text)

    rc, ans, err = h.ask("ctrla1", "mchost/1 view mac1")
    check("view relay of a stopped macOS VM: refused", rc == 1 and "isn't running" in err, (rc, err))
    rc, ans, err = h.ask("ctrla1", "mchost/1 start mac1")
    check("start of the macOS VM (its runner, stood in for, serves its live view)", rc == 0, (rc, err))
    rd = os.path.join(h.co, ".run-vms", "ctrla1-mac1")
    vport = int([ln.split("=")[1] for ln in open(os.path.join(h.co, "config", "vms", "ctrla1-mac1.env"))
                 if ln.startswith("VNC_PORT=")][0])
    env = h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 view mac1", "SSH_CONNECTION": "192.0.2.7 1 192.0.2.1 22"})
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("view relay of a macOS VM: the agent's stdin to its runner's live view on the host's 127.0.0.1:VNC_PORT, and "
          "back, byte for byte (before this, refused: its live view was its window on the host's screen)",
          r.returncode == 0 and r.stdout == b"SSH-2.0-gateway-stand-in\r\nPING", r)
    check("...logged with its bytes, as an Ubuntu VM's view", h.log()[-1].get("op") == "view" and h.log()[-1]["rc"] == 0
          and h.log()[-1]["bytes"] == {"up": 4, "down": 30}, h.log()[-1])
    runner = int(open(os.path.join(rd, "lume.pid")).read())
    write(os.path.join(rd, "lume.pid"), str(int(open(os.path.join(rd, "netgw.pid")).read())))
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("view relay when the run process on record isn't that VM's runner (here its gateway): refused, nothing relayed",
          r.returncode == 1 and r.stdout == b"" and b"runs without its live view" in r.stderr, r)
    other = subprocess.Popen([PY, os.path.join(h.co, "echo.py"), str(free_port()), "run", "ctrla1-mac1", "--vnc",
                              "loopback", "--vnc-port", str(vport)], start_new_session=True)
    try:
        time.sleep(0.5)
        write(os.path.join(rd, "lume.pid"), str(other.pid))
        r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
        check("view relay when the process on record says it's that VM's runner but isn't the one listening on its port: "
              "refused, nothing relayed", r.returncode == 1 and r.stdout == b"" and b"isn't ctrla1-mac1's runner" in r.stderr, r)
    finally:
        other.kill()
        other.wait()
    write(os.path.join(rd, "lume.pid"), str(runner))
    lstart = " ".join(subprocess.run(["/bin/ps", "-o", "lstart=", "-p", str(os.getpid())], capture_output=True,
                                     text=True).stdout.split())
    sit = os.path.join(rd, "owners", "sitting")
    write(sit, json.dumps({"pid": os.getpid(), "start": lstart, "what": "macos approve"}))
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("view relay while the host's owner is approving that VM there (their sitting): refused, nothing relayed",
          r.returncode == 1 and r.stdout == b"" and b"approving" in r.stderr, r)
    os.remove(sit)
    p = subprocess.Popen(h.argv("ctrla1"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    banner = p.stdout.read(len(b"SSH-2.0-gateway-stand-in\r\n"))
    write(sit, json.dumps({"pid": os.getpid(), "start": lstart, "what": "macos approve"}))
    t0 = time.time()
    try:
        p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    took, perr = time.time() - t0, p.stderr.read()
    for f in (p.stdin, p.stdout, p.stderr):
        try:
            f.close()
        except OSError:
            pass
    check("a view relay that runs when the host's owner takes the VM: closed within seconds, saying why (the same relay "
          "as SSH's: its 2 s look, its 256 KB caps)", banner.startswith(b"SSH-2.0-") and p.returncode == 1 and took < 8
          and b"the relay was closed" in perr, (p.returncode, round(took, 1), perr))
    os.remove(sit)
    # A runner that serves no live view (an older one, or its port taken when it started): nothing to relay.
    rc, ans, err = h.ask("ctrla1", "mchost/1 stop mac1")
    h.close()                                                  # (its gateway and its runner end with it, as a real stop's do)
    running(os.path.join(h.co, "echo.py"))
    write(os.path.join(h.co, "stub-old-runner"), "")
    rc, ans, err = h.ask("ctrla1", "mchost/1 start mac1")
    r = subprocess.run(h.argv("ctrla1"), input=b"ping", capture_output=True, env=env, timeout=30)
    check("view relay of a VM whose runner runs it without its live view (--vnc disabled: an older runner): refused, "
          "saying so", r.returncode == 1 and r.stdout == b"" and b"runs without its live view" in r.stderr
          and b"0.7.2-mcomp.4" in r.stderr, r)
    os.remove(os.path.join(h.co, "stub-old-runner"))
    # approved: the host's own `macos baseline` (which checks the approvals itself), under the host's lock on the VM
    n = len(h.calls())
    rc, ans, err = h.ask("ctrla1", "mchost/1 approved mac1")
    fds = [json.loads(ln) for ln in open(os.path.join(h.co, "stub-fds.log"))][-1]
    check("approved: this Mac's own `--vm ctrla1-mac1 macos baseline` (it checks the three approvals itself and only "
          "then takes the baseline), run under the host's lock on the VM (descriptor 7)",
          rc == 0 and ans and ans.get("approved") is True and h.calls()[n:] == ["--vm ctrla1-mac1 macos baseline"]
          and "7" in fds["held"], (rc, ans, err, h.calls()[n:], fds))
    write(os.path.join(h.co, "stub-fail"), "macos baseline")
    rc, ans, err = h.ask("ctrla1", "mchost/1 approved mac1")
    check("...when the host's own check refuses (an approval isn't on): refused, saying so", rc == 1
          and "baseline wasn't taken on this host" in err, (rc, err))
    os.remove(os.path.join(h.co, "stub-fail"))
    rc, ans, err = h.ask("ctrla1", "mchost/1 create ub1 ubuntu", keys_doc("PQRST"))
    n = len(h.calls())
    rc, ans, err = h.ask("ctrla1", "mchost/1 approved ub1")
    check("approved of an Ubuntu VM (no approval of its own): refused, nothing run", rc == 1
          and "no approval of its own" in err and len(h.calls()) == n, (rc, err))
    rc, ans, err = h.ask("ctrlb2", "mchost/1 approved mac1")
    check("another controller's approved of it: no VM of its own by that name", rc == 1 and "no VM mac1" in err, (rc, err))


def rfb_type_checks():
    """lib/rfb.py type: the setup admin's password typed through a live view as key events, against a stand-in VNC
    server here (VNC authentication with the live-view password, then only KeyEvents read)."""
    import threading
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import rfb
    got = {"keys": [], "auth": None, "connected": False}

    def server(sock, password, mode="ok"):
        sock.settimeout(10)
        try:
            c, _ = sock.accept()
        except OSError:
            return
        got["connected"] = True
        with c:
            if mode == "notrfb":
                c.sendall(b"SSH-2.0-not-vnc\r\n")
                time.sleep(1)
                return
            c.sendall(b"RFB 003.008\n")
            c.recv(12)
            if mode == "trickle":           # VNC authentication offered, then its challenge a byte a second
                c.sendall(b"\x01\x02")
                c.recv(1)
                for _ in range(30):
                    time.sleep(1)
                    try:
                        c.sendall(b"\x01")
                    except OSError:
                        return
                return
            if mode == "none":              # security type None only: a server that wants no password
                c.sendall(b"\x01\x01")
                if c.recv(1) == b"\x01":
                    c.sendall(struct.pack(">I", 0))
                    c.recv(1)
                    c.sendall(struct.pack(">HH", 1920, 1080) + bytes(16) + struct.pack(">I", 4) + b"fake")
                    buf = b""
                    c.settimeout(3)
                    try:
                        while True:
                            d = c.recv(4096)
                            if not d:
                                break
                            buf += d
                    except OSError:
                        pass
                    got["keys"] = [buf[i:i + 8] for i in range(0, len(buf), 8)]
                return
            c.sendall(b"\x01\x02")
            c.recv(1)
            challenge = os.urandom(16)
            c.sendall(challenge)
            resp = b""
            while len(resp) < 16:
                resp += c.recv(16 - len(resp))
            ok = resp == rfb.vnc_response(password, challenge)
            got["auth"] = ok
            c.sendall(struct.pack(">I", 0 if ok else 1))
            if not ok:
                return
            c.recv(1)
            if mode == "bigname":           # a ServerInit whose name is 4 GB long
                c.sendall(struct.pack(">HH", 1920, 1080) + bytes(16) + struct.pack(">I", 0xFFFFFFFF) + b"x" * 1024)
                time.sleep(2)
                return
            c.sendall(struct.pack(">HH", 1920, 1080) + b"\x20\x18\x00\x01\x00\xff\x00\xff\x00\xff\x10\x08\x00\x00\x00\x00"
                      + struct.pack(">I", 4) + b"mac1")
            buf = b""
            while True:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
            while len(buf) >= 8 and buf[0] == 4:
                down, sym = buf[1], struct.unpack(">I", buf[4:8])[0]
                got["keys"].append((sym, down))
                buf = buf[8:]
            got["rest"] = len(buf)

    def serve(password="Ab3dEf7h", mode="ok"):
        got.update(keys=[], auth=None, rest=None, connected=False)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        t = threading.Thread(target=server, args=(sock, password, mode), daemon=True)
        t.start()
        return sock, t

    sock, t = serve()
    try:
        n = rfb.type_text(sock.getsockname()[1], "Ab3dEf7h", "acorn-amber-07")
    except Exception as e:  # noqa: BLE001
        n = repr(e)
    t.join(5)
    sock.close()
    want = [(ord(ch), d) for ch in "acorn-amber-07" for d in (1, 0)]
    check("rfb.py's type_text: VNC authentication with the live-view password, then the text as key events (each key "
          "down, then up), nothing else sent", n == 14 and got["auth"] is True and got["keys"] == want
          and got["rest"] == 0, (n, got))
    sock, t = serve()
    try:
        rfb.type_text(sock.getsockname()[1], "wrong-one", "acorn-amber-07")
        refused = False
    except rfb.VNCError:
        refused = True
    t.join(5)
    sock.close()
    check("...a password the live view refuses: VNCError, no key sent", refused and got["auth"] is False
          and got["keys"] == [], got)
    for text in ("Capital-01", "has space", "dot.dot", "", "a" * 65, "tab\tx"):
        sock, t = serve()
        try:
            rfb.type_text(sock.getsockname()[1], "Ab3dEf7h", text)
            ok = False
        except ValueError as e:
            ok = text.strip() == "" or text not in str(e)
        sock.close()
        t.join(11)
        check(f"...a text it doesn't type ({text[:12]!r}: lowercase letters, digits and dashes only): refused before "
              "anything is connected, the text never repeated", ok and not got["connected"], got)
    # With a password, only VNC authentication: a server offering none (one that took the port, say) gets nothing.
    sock, t = serve(mode="none")
    try:
        rfb.type_text(sock.getsockname()[1], "Ab3dEf7h", "acorn-amber-07")
        said = "typed"
    except Exception as e:  # noqa: BLE001 (before the fixes, other errors too)
        said = str(e)
    t.join(8)
    sock.close()
    check("...a server that offers no VNC authentication (security type None only): refused, no key sent (before: it "
          "typed the password into it)", "doesn't offer VNC authentication" in said and got["keys"] == [], (said, got))
    # A desktop name 4 GB long: refused at once, nothing more read.
    sock, t = serve(mode="bigname")
    t0 = time.time()
    try:
        rfb.type_text(sock.getsockname()[1], "Ab3dEf7h", "acorn-amber-07")
        said = "typed"
    except Exception as e:  # noqa: BLE001 (before the fixes, other errors too)
        said = str(e)
    took = time.time() - t0
    t.join(5)
    sock.close()
    check("...a ServerInit whose desktop name is 4 GB long: refused at once (4 KB at most), no key sent",
          "desktop name" in said and took < 3 and got["keys"] == [], (said, round(took, 1)))
    # A server that trickles its challenge a byte a second: the handshake has its time in all, not per read.
    sock, t = serve(mode="trickle")
    t0 = time.time()
    v = rfb.LiveView(sock.getsockname()[1], "Ab3dEf7h", timeout=2.0)
    try:
        with v:
            said = "connected"
    except Exception as e:  # noqa: BLE001 (before the fixes, other errors too)
        said = str(e)
    took = time.time() - t0
    sock.close()
    check("...a server that trickles its challenge a byte a second: given up after its time in all (2 s here), the "
          "socket closed (before: it waited as long as bytes came)", "took more than 2 s" in said and took < 5
          and v.sock is None, (said, round(took, 1), v.sock))
    sock, t = serve(mode="notrfb")
    v = rfb.LiveView(sock.getsockname()[1], "Ab3dEf7h")
    try:
        with v:
            said = "connected"
    except Exception as e:  # noqa: BLE001 (before the fixes, other errors too)
        said = str(e)
    t.join(5)
    sock.close()
    check("...a connection that fails its handshake (not a VNC server) inside `with`: its socket closed, not left "
          "open", said == "not a VNC server" and v.sock is None, (said, v.sock))
    # The command: the user's own step at their own terminal; this suite's run isn't one (nothing is read or connected).
    sock, t = serve()
    r_fd, w_fd = os.pipe()
    os.write(w_fd, b"Ab3dEf7h\nacorn-amber-07\n")
    os.close(w_fd)
    r = subprocess.run([PY, os.path.join(LAB, "lib", "rfb.py"), "type", "--vm", "hm2", "--input-fd", "3"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
                       pass_fds=(r_fd,), preexec_fn=lambda: os.dup2(r_fd, 3))
    os.close(r_fd)
    sock.close()
    t.join(11)
    check("rfb.py type without the user's own terminal: refused (exit 3), nothing connected, neither password nor the "
          "text in what it says", r.returncode == 3 and "own terminal" in r.stderr and not got["connected"]
          and "Ab3dEf7h" not in r.stdout + r.stderr and "acorn" not in r.stdout + r.stderr, (r.returncode, r.stderr))
    r = subprocess.run([PY, os.path.join(LAB, "lib", "rfb.py"), "type", "--port", "5999", "--input-fd", "3"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    check("...and it has no --port any more (a port here is what another program could take): a usage error",
          r.returncode == 2, (r.returncode, r.stderr[-200:]))
    src = open(os.path.join(LAB, "guests", "macos", "cli.sh")).read()
    want = "3< <(printf '%s\\n' \"$(vnc_password_get | head -n 1)\" \"$(gs_macos_admin_password | head -n 1)\")"
    check("...and macos approve hands it the passwords on descriptor 3, each on its own line, its stdin the person's "
          "terminal (never an argument)", '"$LAB_ROOT/lib/rfb.py" type --vm "$VM_NAME" --input-fd 3' in src
          and want in src, want)

# --- the controller's side -----------------------------------------------------------------------------------------
class Controller:
    """A checkout copy for the controlling Mac (its own HOME): the real metacomputer."""

    def __init__(self, td, tag, home):
        self.co = os.path.join(td, tag)
        self.home = home
        for d in ("bin", "scripts", "lib", "providers", "coding-agents", "sinks", "guests", "browsers"):
            shutil.copytree(os.path.join(LAB, d), os.path.join(self.co, d), ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(os.path.join(self.co, "config", "vms"))
        os.makedirs(os.path.join(self.co, "logs"))
        shutil.copy(os.path.join(LAB, "config", "defaults.env"), os.path.join(self.co, "config"))
        runner = os.path.join(td, tag + "-runner")
        os.makedirs(os.path.join(td, tag + "-lume"))
        write(runner, "#!/bin/sh\n# the controller's runner, stood in for: no VMs, one storage location\n"
              f'case "$1" in ls) echo "[]" ;; config) printf "Configured VM storage locations:\\n  - home: {td}/{tag}-lume '
              '(default)\\n\\n" ;; *) exit 1 ;; esac\n', 0o755)
        write(os.path.join(self.co, "config", "local.env"), "VM_NAME=ctlmain\nBASELINE_NAME=ctlmain-baseline\n"
              f'SSH_PORT=2297\nVNC_PORT=5997\nSSH_DIR="{home}/.ssh/metacomputer-ctlmain"\nLUME={runner}\n')
        self.mc = os.path.join(self.co, "bin", "metacomputer")

    path_prefix = ""        # a folder of stand-ins first on PATH (security(1), for a hosted macOS VM's build)

    def env(self):
        return {"HOME": self.home, "PATH": (self.path_prefix + ":" if self.path_prefix else "")
                + os.environ.get("PATH", "/usr/bin:/bin"), "USER": os.environ.get("USER", ""),
                "MCOMP_SESSIONS_DIR": os.path.join(self.home, "sessions"), "LANG": "en_US.UTF-8",
                "MCOMP_LOCK_DIR": os.path.join(self.home, "locks")}

    def run(self, *args, stdin=None, timeout=120):
        r = subprocess.run([self.mc, *args], input=stdin, capture_output=True, env=self.env(), timeout=timeout,
                           cwd=self.co)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")

    def at_terminal(self, *args, stdin=b"", timeout=120):
        """`metacomputer host ARGS...` as the person runs it at their own terminal: lib/hostkit/hosts.py with
        owners.at_user_terminal stood in for (this suite runs under an agent, and no command of an agent's passes it)."""
        r = subprocess.run([PY, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import owners; "
                            "owners.at_user_terminal = lambda fds=(0,): True; from hostkit import hosts; "
                            "sys.exit(hosts.main(sys.argv[2:]))", os.path.join(self.co, "lib"), *args],
                           input=stdin, capture_output=True, env=self.env(), timeout=timeout, cwd=self.co)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


def sshd_probe(td, tag="sshd", accept_env="LANG LC_*", extra=(), argv=()):
    """A user-level sshd on 127.0.0.1 for this suite only, as permissive as macOS's own defaults (or more: AcceptEnv,
    EXTRA lines); None when this Mac won't run one that way (then the stand-in transport above is what's checked)."""
    d = os.path.join(td, tag)
    os.makedirs(d, mode=0o700)
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, "hostkey")], check=True)
    port = free_port()
    write(os.path.join(d, "authorized_keys"), "", 0o600)
    write(os.path.join(d, "sshd_config"), "\n".join([
        "ListenAddress 127.0.0.1", f"Port {port}", f"HostKey {d}/hostkey", f"AuthorizedKeysFile {d}/authorized_keys",
        f"PidFile {d}/sshd.pid", "UsePAM no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
        "StrictModes no", f"AllowUsers {os.environ.get('USER') or subprocess.run(['id', '-un'], capture_output=True, text=True).stdout.strip()}",
        "AllowTcpForwarding yes", "AllowStreamLocalForwarding yes", "AllowAgentForwarding yes", "PermitTTY yes",
        "PermitTunnel yes", "X11Forwarding yes", "Subsystem sftp /usr/libexec/sftp-server", f"AcceptEnv {accept_env}",
        "LogLevel VERBOSE", *extra, ""]))
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", os.path.join(d, "sshd_config"),
                          *(argv(d) if callable(argv) else argv)],
                         stdout=open(os.path.join(d, "sshd.log"), "w"), stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return {"dir": d, "port": port, "proc": p}
        except OSError:
            if p.poll() is not None:
                return None
            time.sleep(0.1)
    p.kill()
    return None


def controller_and_sshd(td):
    host = Host(td, "h2")
    sd = sshd_probe(td)
    check("a user-level sshd runs on this Mac (127.0.0.1, its own config, host key and key list; no root)", sd is not None)
    if sd is None:
        host.close()
        return
    try:
        _controller_and_sshd(td, host, sd)
    finally:
        stop_sshd(sd)
        host.close()


def _controller_and_sshd(td, host, sd):
    c = Controller(td, "ctl", host.home)
    user = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    fp = re.search(r"SHA256:\S+", subprocess.run(["/usr/bin/ssh-keygen", "-lf", os.path.join(sd["dir"], "hostkey.pub")],
                                                capture_output=True, text=True).stdout).group()
    target = f"{user}@127.0.0.1"
    for bad, why in ((["host", "add", "Bad", "--ssh", target], "isn't a host's name"),
                     (["host", "add", "local", "--ssh", target], "a place's name"),
                     (["host", "add", "cloud", "--ssh", target], "a place's name"),
                     (["host", "add", "ctlmain", "--ssh", target], "a computer's name"),
                     (["host", "add", "h1", "--ssh", "127.0.0.1"], "ACCOUNT@ADDRESS"),
                     (["host", "add", "h1", "--ssh", "a;b@127.0.0.1"], "ACCOUNT@ADDRESS"),
                     (["host", "add", "h1", "--ssh", f"{user}@-oProxyCommand=x"], "IP address or a DNS name"),
                     (["host", "add", "h1", "--ssh", f"{user}@fe80::1%en0"], "scoped address"),
                     (["host", "add", "h1", "--ssh", f"{user}@fe80::1%25en0"], "scoped address"),
                     (["host", "add", "h1", "--ssh", f"{user}@fe80::1"], "link-local"),
                     (["host", "add", "h1", "--ssh", f"{user}@169.254.10.1"], "link-local"),
                     (["host", "add", "h1", "--ssh", f"{user}@ff02::1"], "multicast"),
                     (["host", "add", "h1", "--ssh", target, "--port", "x"], "port"),
                     (["host", "add", "h1", "--ssh", target, "--checkout", "/x y"], "--checkout"),
                     (["host", "add", "h1", "--ssh", target, "--checkout", "~/metacomputer"], "--checkout"),
                     (["host", "add", "h1", "--ssh", target, "--python", "python3"], "--python"),
                     (["host", "add", "h1", "--ssh", target, "--python", "/x/python3 -c"], "--python"),
                     (["host", "add", "h1", "--ssh", target, "--fingerprint", "MD5:x"], "--fingerprint")):
        rc, out, err = c.run(*bad)
        check(f"host add refuses: {' '.join(bad[2:])[:60]} ({why})", rc != 0 and why in (out + err)
              and not os.path.exists(os.path.join(c.co, "config", "hosts", "h1.env")), (rc, out, err))
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY, stdin=b"")
    check("host add without --fingerprint, not at your own terminal: the line printed, nothing pinned (exit 1)",
          rc == 1 and "restrict ssh-ed25519" in out and "yours to do, at your own terminal" in err
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "known_hosts")), (rc, out, err))
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY, "--fingerprint", fp)
    check("host add with the host's own --fingerprint, not at your own terminal (an agent could have read it from the "
          "same unauthenticated keyscan): refused, the host's key not even read, nothing pinned", rc == 1
          and "yours to do, at your own terminal" in err and "--fingerprint too" in err and "read now from" not in out
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "known_hosts")), (rc, out, err))
    rc, out, err = c.at_terminal("add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                                 "--python", PY, stdin=b"no\n")
    check("at your own terminal, without --fingerprint: it shows the key and asks; anything but yes pins nothing",
          rc == 1 and "Type yes to pin it" in out and "not pinned" in err
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "known_hosts")), (rc, out, err))
    rc, out, err = c.at_terminal("add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                                 "--python", PY, "--fingerprint", "SHA256:" + "A" * 43)
    check("at your own terminal, a --fingerprint that isn't the host's: refused, nothing pinned", rc == 1
          and "isn't the fingerprint" in err
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "known_hosts")), err)
    rc, out, err = c.at_terminal("add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                                 "--python", PY, "--fingerprint", fp)
    check("at your own terminal, with the host's own fingerprint: pinned as mchost-h1; not working yet (exit 3) until "
          "the line is added",
          rc == 3 and "Pinned as mchost-h1" in out and "doesn't take this Mac's key yet" in out, (rc, out, err))
    line = [ln for ln in out.splitlines() if ln.startswith("command=")][0]
    cid = re.search(r"--controller ([a-z0-9]{6})", line).group(1)
    check("the line: env -i, the host's Python isolated, the agent in the host's checkout (--checkout, --python), "
          "restrict, this Mac's ed25519 key", re.fullmatch(
              r'command="/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin (\\"[A-Z_]+=\$\{[A-Z_]+-\}\\" ){3}'
              + re.escape(f"{PY} -I -E -B {host.co}/lib/hostkit/agent.py --controller ") + r'[a-z][a-z0-9]{5}"'
              r",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43} metacomputer-controller-[a-z0-9]{6}", line), line)
    hostfile = os.path.join(c.co, "config", "hosts", "h1.env")
    check("the host's settings: config/hosts/h1.env, 0600; its key and pinned host key in ~/.ssh/metacomputer@hosts/h1 (0700)",
          oct(os.stat(hostfile).st_mode & 0o777) == "0o600"
          and oct(os.stat(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1")).st_mode & 0o777) == "0o700"
          and open(os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "known_hosts")).read().startswith("mchost-h1 ssh-ed25519 "))
    # The host's owner adds the line (here: HOME set to the host's own for the stand-in, after env -i; the agent and
    # sshd are real, and so is the account's login shell, which reads the line).
    test_line = line.replace(f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1)
    write(os.path.join(sd["dir"], "authorized_keys"), test_line + "\n", 0o600)
    rc, out, err = c.run("host", "status", "h1")
    check("host status: the agent answers through sshd (the forced command)", rc == 0 and f"controller id {cid}" in out
          and "0 of 2 macOS VMs running" in out, (rc, out, err))
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY)
    check("host add again: goes on from where it is (the same key and id, the pin kept), and now works", rc == 0
          and f"controller id {cid}" in out and "pinned already" in out and "The host's agent answers" in out, (rc, out, err))
    check("...and says to restart Remote Login after changing sshd's settings", "restart Remote Login after changing "
          "sshd's settings" in out, out[-600:])
    rc, out, err = c.run("host", "add", "h1", "--ssh", f"{user}@127.0.0.2", "--port", str(sd["port"]))
    check("host add of the same name to another address: refused (remove it first)", rc == 1 and "remove h1 first" in err, err)
    rc, out, err = c.run("host", "list", "--json")
    lst = json.loads(out) if rc == 0 else {}
    check("host list --json: the host, its id and pinned fingerprint", rc == 0 and lst["hosts"][0]["name"] == "h1"
          and lst["hosts"][0]["controller"] == cid and lst["hosts"][0]["pinned"] == fp, (rc, out, err))
    # A line whose command isn't the agent (here: echo): host status says REMOVE THE LINE NOW, first.
    write(os.path.join(sd["dir"], "authorized_keys"),
          'command="/bin/echo hi",restrict ' + test_line.split('",restrict ', 1)[1] + "\n", 0o600)
    keyf = os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1", "controller")
    rc, out, err = c.run("host", "status", "h1")
    check("host status when what answers this Mac's key isn't the agent: REMOVE THE LINE NOW, first, and why",
          rc == 1 and "problem    REMOVE THE LINE NOW from" in out and f"metacomputer-controller-{cid}" in out
          and "isn't the host agent the line names" in out, (rc, out, err))
    check("...and this Mac's key for it deleted (the line can't be used from here), saying host add makes a new one",
          not os.path.exists(keyf) and not os.path.exists(keyf + ".pub") and "key for h1 was deleted" in out
          and "makes a new key and line" in out and os.path.exists(hostfile), (out[-600:],))
    rc, out, err = c.run("host", "status", "h1")
    check("...and then host status says it has no key for it", rc == 1 and "no key for it" in out, out[-300:])
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY)
    newline = [ln for ln in out.splitlines() if ln.startswith("command=")]
    check("host add again: a new key and line, the same controller id (the pin kept)", rc == 3 and newline
          and f"--controller {cid}" in newline[0] and newline[0] != line and os.path.exists(keyf), (rc, out[-400:], err))
    line = newline[0] if newline else line
    test_line = line.replace(f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1)
    write(os.path.join(sd["dir"], "authorized_keys"), test_line + "\n", 0o600)
    rc, out, err = c.run("host", "status", "h1", "--json")
    st = json.loads(out) if out.strip().startswith("{") else {}
    check("the agent asks the sshd that runs it (here the test's: its listener's -f) for its settings: none in the way",
          rc == 0 and any(x["level"] == "note" and os.path.join(sd["dir"], "sshd_config") in x["what"]
                          and "sshd -T" in x["what"] for x in st.get("agent", {}).get("checks", []))
          and not [x for x in st["agent"]["checks"] if x["level"] == "stop"], (rc, out[-500:]))
    # What comes back when the host is only out of order, through sshd and the account's real login shell: the line's
    # checkout isn't there (moved, or being updated), and an agent that can't list its VMs. The key stays.
    write(os.path.join(sd["dir"], "authorized_keys"),
          test_line.replace(f"{host.co}/lib/hostkit/agent.py", f"{host.co}/moved/lib/hostkit/agent.py") + "\n", 0o600)
    rc, out, err = c.run("host", "status", "h1")
    check("host status when the line's checkout isn't there: not working, said so with what the host said, and this Mac's "
          "key for it stays", rc == 1 and "can't open file" in out and "key for it stays" in out and "REMOVE" not in out
          and os.path.exists(keyf), (rc, out[-700:]))
    write(os.path.join(sd["dir"], "authorized_keys"), test_line + "\n", 0o600)
    write(os.path.join(host.co, "runner.json"), "not a list")
    rc, out, err = c.run("host", "status", "h1")
    rc2, out2, err2 = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                            "--python", PY)
    check("...when its agent answers that it couldn't list the host's VMs: the same, from host status and host add (exit 3)",
          rc == 1 and "couldn't list this host's VMs" in out and "key for it stays" in out and rc2 == 3
          and "couldn't list this host's VMs" in out2 and "REMOVE" not in out + out2 + err2 and os.path.exists(keyf)
          and os.path.exists(hostfile), (rc, out[-700:], rc2, out2[-700:]))
    write(os.path.join(host.co, "runner.json"), "[]")
    rc, out, err = c.run("host", "doctor", "--json")
    doc = json.loads(out) if out.strip().startswith("{") else {}
    check("host doctor says to restart Remote Login after changing sshd's settings (sshd -T reads the files as they "
          "are now)", any("restart Remote Login after changing sshd's settings" in x["what"] for x in doc.get("checks", [])),
          doc.get("checks"))
    check("host doctor --json (run on a host): its checks, its login shell and its checkout",
          rc in (0, 1) and isinstance(doc.get("checks"), list) and doc.get("checkout") == os.path.realpath(c.co)
          and doc.get("shell"), (rc, out, err))
    # what the key can do through sshd, raw: only the agent's requests
    k = os.path.join(host.home, ".ssh", "metacomputer@hosts", "h1")
    raw = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", f"{k}/controller",
           "-o", f"UserKnownHostsFile={k}/known_hosts", "-o", "HostKeyAlias=mchost-h1", "-o", "StrictHostKeyChecking=yes",
           "-p", str(sd["port"]), target]

    def rawrun(extra, inp=b"", t=15):
        try:
            r = subprocess.run(raw + extra, input=inp, capture_output=True, timeout=t)
            return r.returncode, (r.stdout + r.stderr).decode(errors="replace")
        except subprocess.TimeoutExpired:
            return "timeout", ""
    for extra, why, want in ((["id"], "a shell command", "protocol"), ([], "no command (a login shell)", "no request"),
                             (["mchost/1 hello; id"], "a request with a shell's words", "lowercase"),
                             (["-s", "sftp"], "sftp", ""),
                             (["-W", "127.0.0.1:22"], "-W (a TCP connection through the host)", "prohibited"),
                             (["-tt", "mchost/1 hello"], "a terminal", "PTY allocation request failed"),
                             (["-N", "-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:0:127.0.0.1:22"], "-R (a remote forward)",
                              "remote port forwarding failed")):
        rc, out = rawrun(extra)
        check(f"the key through sshd: {why} refused", rc not in (0, "timeout") and want in out, (rc, out[-300:]))
    check("...and the agent logged the sftp request it refused (sshd ran it as the forced command)",
          any(e.get("op") is None and "sftp" in e.get("request", "") for e in host.log()), host.log()[-3:])
    lp = free_port()
    p = subprocess.Popen(raw + ["-N", "-L", f"127.0.0.1:{lp}:127.0.0.1:22"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        got = None
        for _ in range(50):
            try:
                s = socket.create_connection(("127.0.0.1", lp), timeout=2)
                s.settimeout(3)
                got = s.recv(64)
                s.close()
                break
            except OSError:
                time.sleep(0.1)
        check("the key through sshd: -L (a local forward to the host) carries nothing", got == b"", got)
    finally:
        p.terminate()
        p.communicate(timeout=10)
    # a hosted computer here: its settings, transport and vault words
    # (its ports this run's own: vm create's first free pair from 2300 is the same for every run at once, and its live
    # view relay listens on the VNC one here)
    hv_ports = [free_port()]
    while len(hv_ports) < 2:
        hv_ports += [q for q in [free_port()] if q not in hv_ports]
    rc, out, err = c.run("vm", "create", "hv", "--on", "h1", "--no-build", "--ssh-port", str(hv_ports[0]),
                         "--vnc-port", str(hv_ports[1]))
    vf = os.path.join(c.co, "config", "vms", "hv.env")
    text = open(vf).read() if os.path.exists(vf) else ""
    check("vm create NAME --on HOST: a hosted computer's settings (PLACE, PROVIDER=mac-host, TRANSPORT=host, SSH_HOST)",
          rc == 0 and all(x in text for x in ("PLACE=h1\n", "PROVIDER=mac-host\n", "TRANSPORT=host\n", "SSH_HOST=h1\n",
                                              "VNC_PASSWORD_STORE=file\n")), (rc, out, err, text))
    # REMOVE THE LINE NOW with a computer on the host: this Mac's key is deleted all the same (its computers wait for a
    # new key and line); its settings stay, so they're the controller's computers again after host add. Here the line has
    # no command at all: the key gets the account's login shell, which takes the request for a program.
    write(os.path.join(sd["dir"], "authorized_keys"), "restrict " + test_line.split('",restrict ', 1)[1] + "\n", 0o600)
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY)
    check("host add that finds the line unsafe while this checkout has a computer there: REMOVE THE LINE NOW, and this "
          "Mac's key deleted all the same, saying the computer can't be reached until host add runs again",
          rc == 1 and err.startswith("metacomputer: REMOVE THE LINE NOW") and not os.path.exists(keyf)
          and "computers there (hv) can't be reached until the host is safe again" in err and os.path.exists(hostfile),
          (rc, err[-500:]))
    rc, out, err = c.run("host", "add", "h1", "--ssh", target, "--port", str(sd["port"]), "--checkout", host.co,
                         "--python", PY)
    newline = [ln for ln in out.splitlines() if ln.startswith("command=")]
    line = newline[0] if newline else line
    test_line = line.replace(f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1)
    write(os.path.join(sd["dir"], "authorized_keys"), test_line + "\n", 0o600)
    rc, out, err = c.run("host", "status", "h1")
    check("...and with the new line its owner adds, the host works again (the same controller id)", rc == 0
          and f"controller id {cid}" in out, (rc, out[-300:]))
    rc, out, err = c.run("vm", "create", "hm", "--on", "h1", "--os", "macos", "--no-build")
    mf = os.path.join(c.co, "config", "vms", "hm.env")
    text = open(mf).read() if os.path.exists(mf) else ""
    check("vm create NAME --on HOST --os macos: the guest's own create check and lines (GUEST, ADMIN_USER=lume, its "
          "disk and setup lines) with the hosted ones, its approval said to be the host owner's",
          rc == 0 and all(x in text for x in ("GUEST=macos\n", "ADMIN_USER=lume\n", "VM_DISK_BYTES=", "MACOS_SETUP_HELP=",
                                              "PLACE=h1\n", "PROVIDER=mac-host\n", "TRANSPORT=host\n"))
          and "you approve Cua Driver once, from this Mac through its live view" in err, (rc, err, text))
    os.remove(mf)
    for bad, why in ((["vm", "create", "hv2", "--on", "h1", "--egress", "off"], "its network is the host's gateway"),
                     (["vm", "create", "hv2", "--on", "h1", "--size", "x"], "aren't for a VM on a Mac host"),
                     (["vm", "create", "abcdefghijklmnopqr", "--on", "h1"], "up to 17 characters"),
                     (["vm", "create", "hv2", "--on", "h1", "--os", "macos", "--setup-help", "none"], "aren't for a VM on a Mac host"),
                     (["vm", "create", "hv2", "--on", "h1", "--os", "macos", "--from", "nothere"], "--from"),
                     (["vm", "create", "h1", "--on", "local"], "place's name"),
                     (["vm", "create", "hv2", "--on", "h1", "--from", "hv"], "--from is for a guest whose VMs are made as copies"),
                     (["vm", "create", "hv2", "--on", "h1", "--os", "ubuntu", "--from", "hv", "--yes"], "Ubuntu VMs are built")):
        rc, out, err = c.run(*bad)
        check(f"vm create refuses: {' '.join(bad[2:])} ({why}), nothing written", rc != 0 and why in err
              and not os.path.exists(os.path.join(c.co, "config", "vms", "hv2.env")), (rc, err))
    rc, out, err = c.run("list", "--json")
    rows = {v["name"]: v for v in json.loads(out).get("vms", [])} if rc == 0 else {}
    check("list: the hosted computer, where = the host h1", rc == 0 and rows.get("hv", {}).get("where") == "the host h1"
          and rows["hv"]["place"] == "h1", (rc, out[:400], err))
    check("...not set up while its host key isn't pinned here", rows.get("hv", {}).get("state") == "not set up", rows.get("hv"))
    rc, out, err = c.run("list", "--on", "h1", "--json")
    check("list --on HOST: only the computers there", rc == 0 and [v["name"] for v in json.loads(out)["vms"]] == ["hv"], out)
    rc, out, err = c.run("list", "--on", "cloud", "--json")
    check("...and a host isn't part of cloud", rc == 0 and [v["name"] for v in json.loads(out)["vms"]] == [], out)
    env = {"HOME": host.home, "PATH": os.environ.get("PATH", ""), "MCOMP_VM": "hv"}
    tgt = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "target", "--vm", "hv", "--user", "cua",
                          "--transport", "host", "--host", "h1", "--port", "22", "--run-dir",
                          os.path.join(c.co, ".run-vms", "hv")], capture_output=True, env=env)
    words = tgt.stdout.decode().split("\0")
    pc = [w for w in words if w.startswith("ProxyCommand=")]
    check("its transport: ssh to the host as ProxyCommand (this Mac's key, the pinned host key, the request `ssh hv`), "
          "the VM's own key pinned as mcomp-hv", tgt.returncode == 0 and "HostKeyAlias=mcomp-hv" in words and pc
          and "/usr/bin/ssh -F/dev/null" in pc[0] and "-oHostKeyAlias=mchost-h1" in pc[0] and pc[0].endswith(
              "mchost/1 ssh hv") and "proxywrap.py" in pc[0], (tgt, words))
    os.makedirs(os.path.join(c.co, ".run-vms", "hv"), exist_ok=True)
    write(os.path.join(c.co, ".run-vms", "hv", "remote.json"), json.dumps({"provider": "mac-host", "instance": "a" * 32}))
    tun = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "tunnel", "--vm", "hv", "--transport", "host",
                          "--host", "h1", "--port", "22", "--run-dir", os.path.join(c.co, ".run-vms", "hv")],
                         capture_output=True, env=env)
    tl = tun.stdout.decode().splitlines()
    targs = [x[len("--tunnel-arg="):] for x in tl if x.startswith("--tunnel-arg=")]
    cargs = [x[len("--tunnel-check-arg="):] for x in tl if x.startswith("--tunnel-check-arg=")]
    vw = re.compile(r"[A-Za-z0-9._:/@=+_-]{1,200}")     # vault/Store.swift validTunnelArg
    check("the vault's binding: lib/hostkit/vault-tunnel pinned (the system's ssh at its own path: macOS kills a copy "
          "of it run from the vault's folder), at most 16 words each the vault takes, the host's id for the VM, checked "
          "with `id hv` through the same host", tun.returncode == 0
          and tl[:2] == ["--tunnel", os.path.join(c.co, "lib", "hostkit", "vault-tunnel")]
          and len(targs) <= 16 and len(cargs) <= 16 and all(vw.fullmatch(x) for x in targs + cargs)
          and "--tunnel-id" in tl and tl[tl.index("--tunnel-id") + 1] == "a" * 32 and targs[-3:] == ["mchost/1", "ssh", "hv"]
          and cargs[-3:] == ["mchost/1", "id", "hv"] and targs[:-3] == cargs[:-3], (tun, tl))
    rc, out, err = c.run("--vm", "hv", "_runinfo")
    try:
        info = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        info = {}
    check("...the same program is what an update compares with the last install's (lib/update.py)", rc == 0
          and info.get("elsewhere") is True and os.path.realpath(info.get("tunnel") or "") == os.path.realpath(tl[1]),
          (rc, out[-400:], err[-300:]))
    vt = os.path.join(c.co, "lib", "hostkit", "vault-tunnel")
    for i, bad in ((3, "-oIdentityFile=/x/y"), (12, "-oProxyCommand=sh"), (15, "x;id"), (15, "x y"), (14, "rm"),
                   (13, "mchost/2"), (0, "-G")):
        words = list(targs)
        words[i] = bad
        r = subprocess.run([vt, *words], capture_output=True, timeout=30)
        check(f"the vault's tunnel program refuses a word that isn't its binding's shape ({bad!r}), nothing run",
              r.returncode == 2 and b"usage" in r.stderr, r)
    r = subprocess.run([vt, *targs, "-v"], capture_output=True, timeout=30)
    check("...and a word too many (exit 2)", r.returncode == 2, r)
    r = subprocess.run([vt, *targs], capture_output=True, timeout=30, env={"MCOMP_PARSE_ONLY": "1", "PATH": "/usr/bin:/bin"})
    check("...under MCOMP_PARSE_ONLY it takes its binding's words and ends there (exit 99)", r.returncode == 99, r)
    write(os.path.join(c.co, ".run-vms", "hv", "remote.json"), json.dumps({"provider": "mac-host"}))
    tun = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "tunnel", "--vm", "hv", "--transport", "host",
                          "--host", "h1", "--port", "22", "--run-dir", os.path.join(c.co, ".run-vms", "hv")],
                         capture_output=True, env=env)
    check("...and nothing to bind for one with no id from its host on record", tun.returncode == 1 and not tun.stdout, tun)
    # The vault's check, run as the vault runs it: a VM made again under the name, or on another host, has another id.
    rc, ans, err = host.ask(cid, "mchost/1 create hv ubuntu", keys_doc("ABCDE"))
    first = (ans or {}).get("id")
    staged = os.path.join(td, "staged-tunnel")
    shutil.copy(os.path.join(c.co, "lib", "hostkit", "vault-tunnel"), staged)
    os.chmod(staged, 0o500)
    chk = subprocess.run([staged, *cargs], capture_output=True, timeout=30)
    check("the vault's check through sshd, run as the vault runs it (a copy of its tunnel program, in another folder): "
          "the host's id for the VM now", chk.returncode == 0 and
          json.loads(chk.stdout.decode().strip()).get("id") == first, chk)
    host.ask(cid, "mchost/1 delete hv")
    host.ask(cid, "mchost/1 create hv ubuntu", keys_doc("ABCDE"))
    chk = subprocess.run([staged, *cargs], capture_output=True, timeout=30)
    again = json.loads(chk.stdout.decode().strip() or "{}").get("id")
    check("...made again under the same name: another id (the vault refuses the binding)", chk.returncode == 0 and again
          and again != first, (first, again))
    chk = subprocess.run([staged, *[x.replace("mchost-h1", "mchost-h9") for x in cargs]], capture_output=True,
                         timeout=30)
    check("...and the same words naming another host's key: no answer (the host's pinned key is the one checked)",
          chk.returncode != 0 and not chk.stdout, chk)
    # status and lifecycle of the hosted computer through sshd (this Mac's remote.py, as bin/metacomputer runs it)
    write(os.path.join(c.co, ".run-vms", "hv", "remote.json"), json.dumps({"provider": "mac-host", "instance": again}))
    rp = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "state", "--vm", "hv"], capture_output=True, env=env,
                        cwd=c.co, timeout=60)
    check("remote.py state for a hosted computer: the agent's status, through sshd", rp.stdout.decode().strip() == "stopped", rp)
    write(os.path.join(host.home, ".ssh", "metacomputer-hv", "known_hosts"), f"mcomp-hv {(ans or {}).get('host_key', '')}\n")
    rc, out, err = c.run("list", "--json")
    rows = {v["name"]: v for v in json.loads(out).get("vms", [])} if rc == 0 else {}
    check("list: a hosted computer's state from its host's agent, within a few seconds (stopped there)",
          rows.get("hv", {}).get("state") == "stopped", rows.get("hv"))
    # Its live view twice within its 20 s: the second uses the relay the first opened (its own: pid file, command
    # line, socket); stop closes it.
    host.ask(cid, "mchost/1 start hv")
    rc1, out1, err1 = c.run("--vm", "hv", "view", "--tunnel")
    rp = os.path.join(c.co, ".run-vms", "hv", "view-relay.pid")
    pid = int(open(rp).read()) if os.path.exists(rp) else 0
    vnc = int([ln.split("=")[1] for ln in open(vf) if ln.startswith("VNC_PORT=")][0])
    rc2, out2, err2 = c.run("--vm", "hv", "view", "--tunnel")
    lsn = subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP@127.0.0.1:{vnc}", "-sTCP:LISTEN", "-t"], capture_output=True,
                         text=True).stdout.split()
    check("view --tunnel twice within its 20 s: the second uses the relay the first opened (one listener, the same "
          "process)", rc1 == 0 and rc2 == 0 and "the one open already" in (out2 + err2) and pid and lsn == [str(pid)]
          and int(open(rp).read()) == pid, (rc1, out1[-300:], err1[-300:], rc2, out2[-300:], err2[-300:], lsn, pid))
    write(os.path.join(host.co, "stub-stays"), "")
    rc, out, err = c.run("--vm", "hv", "stop")
    check("a hosted computer still running after its stop: stop fails and says so, never \"stopped\"",
          rc != 0 and "still running" in err and "stopped" not in out, (rc, out[-300:], err[-400:]))
    os.remove(os.path.join(host.co, "stub-stays"))
    rc, out, err = c.run("--vm", "hv", "stop")
    time.sleep(0.5)
    try:
        os.kill(pid, 0) if pid > 0 else None       # (no relay pid on record: nothing to look for; 0 is this group)
        alive = pid > 0
    except (ProcessLookupError, ValueError, OSError):
        alive = False
    check("...and stop closes it (the relay ends, its pid file goes)", rc == 0 and not alive and not os.path.exists(rp),
          (rc, out[-300:], err[-300:], alive))
    hosted_macos(td, c, host, cid)
    rp = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "egress", "--vm", "hv", "--set", "off"],
                        capture_output=True, env=env, cwd=c.co, timeout=60)
    check("remote.py egress --set for a hosted computer: refused (the host's gateway, set there)", rp.returncode == 1
          and b"gateway" in rp.stderr, rp)
    for sub in (["exec", "--vm", "hv", "--", "id"], ["allow", "--vm", "hv", "example.com"],
                ["resolvers", "--vm", "hv", "--pinned"], ["create", "--vm", "hv"]):
        rp = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), *sub], capture_output=True, env=env, cwd=c.co,
                            timeout=60)
        check(f"remote.py {sub[0]} for a hosted computer: refused", rp.returncode == 1, rp)
    rc, out, err = c.run("--vm", "hv", "net", "egress", "off")
    check("net egress for a hosted computer: refused, its network is the host's gateway", rc != 0 and "gateway, set there" in err,
          (rc, out, err))
    rc, out, err = c.run("--vm", "hv", "reset", "--yes")
    check("reset for a hosted computer: refused (its baseline is the host's own); checkpoints said instead", rc != 0
          and "checkpoint NAME" in err, (rc, err))
    rc, out, err = c.run("host", "remove", "h1")
    check("host remove while this checkout has computers on it: refused, nothing removed", rc == 1 and "hv" in err
          and os.path.exists(hostfile), err)
    # vm delete of a hosted computer: the host first; only then this Mac's side (its identity, tokens, vault binding,
    # settings). A host that refuses leaves everything here as it was.
    menv = dict(env, PATH=os.environ.get("PATH", ""), MCOMP_LOCK_DIR=os.path.join(host.home, "locks"))
    r = subprocess.run([PY, os.path.join(c.co, "lib", "remote.py"), "identity", "--vm", "hv", "--write"],
                       capture_output=True, env=menv, cwd=c.co, timeout=60)
    check("(its identity here, as its build makes it)", r.returncode == 0, r)
    ident = os.path.join(host.home, ".ssh", "metacomputer-hv", "computer-id")
    rj = os.path.join(c.co, ".run-vms", "hv", "remote.json")
    write(os.path.join(host.co, "stub-fail"), f"vm delete {cid}-hv")
    rc, out, err = c.run("vm", "delete", "hv", "--confirm", "hv")
    check("vm delete of a hosted computer whose host refuses: refused, and nothing here changed (its identity, its "
          "record with the host's id, its settings)", rc != 0 and "nothing here was changed" in err
          and os.path.exists(ident) and os.path.exists(vf) and json.load(open(rj)).get("instance") == again
          and "hv" in json.load(open(os.path.join(host.co, ".hosted", cid, "vms.json")))["vms"],
          (rc, os.path.exists(ident), os.path.exists(vf), json.load(open(rj)), err[-500:]))
    os.remove(os.path.join(host.co, "stub-fail"))
    rc, out, err = c.run("vm", "delete", "hv", "--confirm", "hv")
    check("...and once the host deletes it (asked first): its identity and settings here go, the host's list has it "
          "no more", rc == 0 and not os.path.exists(ident) and not os.path.exists(vf)
          and "hv" not in json.load(open(os.path.join(host.co, ".hosted", cid, "vms.json")))["vms"]
          and out.find("first") >= 0, (rc, out[-600:], err[-600:]))
    forget_checks(td, c, host, sd, cid)
    rc, out, err = c.run("host", "remove", "h1")
    check("host remove: its settings and this Mac's key for it gone; how to remove the line on the host said",
          rc == 0 and not os.path.exists(hostfile) and not os.path.exists(k) and f"metacomputer-controller-{cid}" in out
          and f"{cid}-NAME" in out, (rc, out, err))
    rc, out, err = c.run("host", "status", "h1")
    check("...then it's no host here any more", rc == 1 and "no host called h1" in err, err)


def hosted_macos(td, c, host, cid):
    """A macOS VM on the host, from the controller: made with this Mac's live-view and setup-admin passwords, its live
    view (its runner's, on the host) relayed here through sshd and the agent, its approvals from here (not refused as
    the host owner's any more), its baseline taken by the host (`approved`)."""
    fb = os.path.join(td, "fakebin-security")
    write(os.path.join(fb, "security"), "#!/bin/sh\n# security(1), stood in for: no keychain here (the password stays "
          "in its 0600 file)\nexit 1\n", 0o755)
    c.path_prefix = fb
    ports = [free_port()]
    while len(ports) < 2:
        ports += [q for q in [free_port()] if q not in ports]
    rc, out, err = c.run("vm", "create", "hm2", "--on", "h1", "--os", "macos", "--approve", "later", "--yes",
                         "--ssh-port", str(ports[0]), "--vnc-port", str(ports[1]), timeout=300)
    here = os.path.join(c.home, ".ssh", "metacomputer-hm2")
    there = os.path.join(host.home, ".ssh", f"metacomputer-{cid}-hm2")
    check("vm create --on HOST --os macos (--approve later): made on the host, ending with the approvals from here, "
          "through its live view (before this: the host owner's, on the host's screen)", rc == 0
          and "macos approve" in err and "from this Mac through its live view" in err
          and "host's own screen (not here" not in err, (rc, out[-300:], err[-800:]))

    def mode(p):
        return oct(os.stat(p).st_mode & 0o777) if os.path.exists(p) else None
    check("...its live view's password and its setup admin's, made here (0600; the Keychain stood in for, refusing: "
          "the admin's stays in its file), and the host's build given the same ones (0600 there)",
          mode(os.path.join(here, "vnc-pass")) == "0o600" and mode(os.path.join(here, "admin-password")) == "0o600"
          and open(os.path.join(here, "vnc-pass")).read() == open(os.path.join(there, "vnc-pass")).read()
          and open(os.path.join(here, "admin-password")).read().strip() == open(os.path.join(there, "admin-password")).read()
          and re.fullmatch(r"[a-z]+(?:-[a-z]+){3}-[0-9]{2}", open(os.path.join(here, "admin-password")).read().strip()),
          (mode(os.path.join(here, "vnc-pass")), mode(os.path.join(here, "admin-password")),
           os.path.exists(os.path.join(there, "admin-password"))))
    check("...neither in the host agent's log", not any(open(os.path.join(here, f)).read().strip() in
                                                        open(os.path.join(host.co, "logs", "host-agent.log")).read()
                                                        for f in ("vnc-pass", "admin-password")))
    host.ask(cid, "mchost/1 start hm2")
    rc, out, err = c.run("--vm", "hm2", "view", "--tunnel")
    got = b""
    if rc == 0:
        try:
            with socket.create_connection(("127.0.0.1", ports[1]), timeout=10) as s:
                s.settimeout(10)
                while len(got) < 26:
                    chunk = s.recv(64)
                    if not chunk:
                        break
                    got += chunk
        except OSError as e:
            got = repr(e).encode()
    check("view --tunnel for a macOS VM on the host: this Mac's 127.0.0.1:VNC_PORT, carried through sshd and the agent "
          "to the VM's runner's live view there (the stand-in runner's greeting, byte for byte; before this: refused, "
          "its window was on the host's screen)", rc == 0 and got == b"SSH-2.0-gateway-stand-in\r\n",
          (rc, out[-300:], err[-300:], got))
    rc, out, err = c.run("--vm", "hm2", "view", "--print")
    check("view --print for it: through the host's agent, to the VM's own runner, on the host's 127.0.0.1 only",
          rc == 0 and "relays it to the VM's own runner on the host" in out and "view --open" in out, (rc, out[-400:]))
    # macos approve's typing (lib/rfb.py type --vm): its own connection to the host's agent, never this Mac's
    # 127.0.0.1:VNC_PORT. Here the view relay above is gone and another program holds that port, speaking VNC with no
    # password: it gets nothing; the typing reaches the VM's own runner on the host (its stand-in, which isn't VNC).
    for lp in subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP:{ports[1]}", "-sTCP:LISTEN", "-t"], capture_output=True,
                             text=True).stdout.split():
        if "view-relay" in subprocess.run(["/bin/ps", "-o", "command=", "-p", lp], capture_output=True, text=True).stdout:
            stop_pid(int(lp))
    taker = socket.socket()
    taker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for _ in range(50):
        try:
            taker.bind(("127.0.0.1", ports[1]))
            break
        except OSError:
            time.sleep(0.1)
    taker.listen(4)
    taker.settimeout(0.2)
    taken = []

    def fake_view():
        end = time.time() + 30
        while time.time() < end:
            try:
                conn, _ = taker.accept()
            except OSError:
                continue
            taken.append(conn)
            conn.sendall(b"RFB 003.008\n\x01\x01")
    import threading
    th = threading.Thread(target=fake_view, daemon=True)
    th.start()
    fd_file = os.path.join(td, "type-fd3")
    write(fd_file, open(os.path.join(here, "vnc-pass")).read().strip() + "\n"
          + open(os.path.join(here, "admin-password")).read().strip() + "\n", 0o600)
    r = subprocess.run([PY, "-I", "-B", "-c", "import os, sys; os.dup2(os.open(sys.argv[2], os.O_RDONLY), 3); "
                        "sys.path.insert(0, sys.argv[1]); import owners; owners.at_user_terminal = lambda fds=(0,): True; "
                        "import rfb; sys.exit(rfb.main(sys.argv[3:]))",
                        os.path.join(c.co, "lib"), fd_file, "type", "--vm", "hm2", "--input-fd", "3"],
                       capture_output=True, text=True, env=c.env(), cwd=c.co, timeout=60, stdin=subprocess.DEVNULL)
    time.sleep(0.5)
    taker.close()
    check("macos approve's typing for it: through a connection of its own to the host's agent (it reached the VM's "
          "runner stand-in there, not a VNC server, so nothing was typed), never this Mac's VNC_PORT, which another "
          "program held meanwhile and got no connection (before: typed into whatever held that port)",
          r.returncode == 1 and "through its host's agent: not a VNC server" in r.stderr and not taken,
          (r.returncode, r.stderr[-400:], len(taken)))
    # Another session holds it here: macos baseline asks nothing of the host (its own check can't see this Mac's
    # sessions), before anything changes.
    holder = subprocess.Popen(["/bin/sleep", "120"])
    run_dir = os.path.join(c.co, ".run-vms", "hm2")
    subprocess.run([PY, "-c", "import sys, time; sys.path.insert(0, sys.argv[1]); import owners; "
                    "owners.write_claim(int(sys.argv[2]), None, '/a/project', 'sh', time.time(), kind='lease', "
                    "extra={'client_pid': int(sys.argv[2])})", os.path.join(c.co, "lib"), str(holder.pid)],
                   env=dict(c.env(), MCOMP_RUN_DIR=run_dir), check=True)
    n = len(host.calls())
    rc, out, err = c.run("--vm", "hm2", "macos", "baseline")
    holder.kill()
    holder.wait()
    for f in glob.glob(os.path.join(run_dir, "owners", "*.json")):
        if json.load(open(f)).get("kind") == "lease":
            os.remove(f)
    check("macos baseline of it while another session here holds it (not at the user's terminal): refused before the "
          "host is asked (before: the host restarted it)", rc == 1 and "another session" in err
          and not any("macos baseline" in x for x in host.calls()[n:]), (rc, err[-300:], host.calls()[n:]))
    # An older host: its hello names no features, so this Mac asks for an update instead of sending what it'd refuse.
    words_py = os.path.join(host.co, "lib", "hostkit", "words.py")
    kept = open(words_py).read()
    write(words_py, kept.replace('FEATURES = ("runner_vnc", "admin_password", "approved")', "FEATURES = ()"))
    try:
        n = len(host.calls())
        rc, out, err = c.run("--vm", "hm2", "macos", "baseline")
        check("an older host (its agent's hello names no features): macos baseline says to update it first, nothing "
              "asked of it (before: the agent's own refusal of an unknown operation)", rc != 0
              and "runs an older metacomputer" in err and "update it first" in err
              and not any("macos baseline" in x for x in host.calls()[n:]), (rc, err[-300:]))
        q = [free_port(), free_port()]
        rc, out, err = c.run("vm", "create", "hm3", "--on", "h1", "--os", "macos", "--approve", "later", "--yes",
                             "--ssh-port", str(q[0]), "--vnc-port", str(q[1]), timeout=300)
        check("...and vm create --os macos there: the same, before anything is made on it (before: the agent refused "
              "the create's new fields, in its own words)", rc != 0 and "runs an older metacomputer" in err
              and not os.path.exists(os.path.join(host.co, "config", "vms", f"{cid}-hm3.env")), (rc, err[-400:]))
        c.run("vm", "delete", "hm3", "--confirm", "hm3", timeout=120)
    finally:
        write(words_py, kept)
    host.ask(cid, "mchost/1 stop hm2")
    rc, out, err = c.run("--vm", "hm2", "macos", "approve")
    check("macos approve of it from here (not at a terminal, the VM off on its host): its own approval's words, never "
          "\"the host's owner's to run\"", rc != 0 and "hm2 is off" in err and "host's owner's to run" not in err,
          (rc, err[-300:]))
    n = len(host.calls())
    rc, out, err = c.run("--vm", "hm2", "macos", "baseline")
    check("macos baseline of it from here: the host's agent `approved hm2`, which runs the host's own `macos baseline` "
          "(it checks the approvals itself)", rc == 0 and f"--vm {cid}-hm2 macos baseline" in host.calls()[n:]
          and "baseline is taken on the host h1" in err, (rc, err[-400:], host.calls()[n:]))
    rc, out, err = c.run("--vm", "hm2", "macos", "_clone-from", "x")
    check("...but a guest's internal command for it: the host's own, refused here", rc != 0 and "the host's own" in err,
          (rc, err[-300:]))
    rc, out, err = c.run("vm", "delete", "hm2", "--confirm", "hm2", timeout=180)
    check("vm delete of it: deleted on the host, then here", rc == 0 and not os.path.exists(
        os.path.join(c.co, "config", "vms", "hm2.env")), (rc, err[-400:]))
    c.path_prefix = ""


def in_pty(argv, env, cwd, timeout=120):
    """ARGV with a pseudo-terminal as its stdin, stdout and stderr: (exit status, what it showed)."""
    import select as _select
    m, sl = os.openpty()
    p = subprocess.Popen(argv, stdin=sl, stdout=sl, stderr=sl, env=env, cwd=cwd, start_new_session=True)
    os.close(sl)
    out, deadline = b"", time.time() + timeout
    while time.time() < deadline:
        r, _, _ = _select.select([m], [], [], 1.0)
        if r:
            try:
                d = os.read(m, 65536)
            except OSError:
                break
            if not d:
                break
            out += d
        elif p.poll() is not None:
            break
    if p.poll() is None:
        p.kill()
    p.wait()
    os.close(m)
    return p.returncode, out.decode(errors="replace")


def forget_checks(td, c, host, sd, cid):
    """vm delete --forget: a hosted computer whose host doesn't answer, let go of here only, by the person at their own
    terminal; refused while the host answers."""
    rc, out, err = c.run("vm", "create", "hz", "--on", "h1", "--no-build")
    hostfile = os.path.join(c.co, "config", "hosts", "h1.env")
    good = open(hostfile).read()
    write(hostfile, good.replace(f"HOST_PORT={sd['port']}\n", f"HOST_PORT={free_port()}\n"), 0o600)   # a host gone
    zf = os.path.join(c.co, "config", "vms", "hz.env")
    try:
        rc, out, err = c.run("vm", "delete", "hz", "--confirm", "hz")
        check("vm delete of a computer on a host that doesn't answer: refused, nothing here changed", rc != 0
              and "nothing here was changed" in err and os.path.exists(zf), (rc, err[-400:]))
        rc, out, err = c.run("vm", "delete", "hz", "--confirm", "hz", "--forget")
        check("vm delete --forget from an agent or a script: refused (it's the person's, at their own terminal)",
              rc != 0 and "--forget lets go of it here" in err and "in your own terminal" in err and os.path.exists(zf),
              (rc, err[-400:]))
        # The person at their own terminal: a pseudo-terminal, and owners.at_user_terminal stood in for in a copy of
        # this checkout (this suite runs under an agent).
        c2 = Controller(td, "ctl-forget", host.home)
        os.makedirs(os.path.join(c2.co, "config", "hosts"), mode=0o700)
        h2file = os.path.join(c2.co, "config", "hosts", "h1.env")
        write(h2file, good, 0o600)
        shutil.copy(zf, os.path.join(c2.co, "config", "vms", "hz.env"))
        op = os.path.join(c2.co, "lib", "owners.py")
        src = open(op).read()
        write(op, src.replace('\nif __name__ == "__main__":', '\ndef at_user_terminal(fds=(0,)):  # (tests/test_hosts.py)\n'
                              '    return True\n\n\nif __name__ == "__main__":', 1))
        z2 = os.path.join(c2.co, "config", "vms", "hz.env")
        rc, shown = in_pty([c2.mc, "vm", "delete", "hz", "--confirm", "hz", "--forget"], c2.env(), c2.co)
        check("vm delete --forget at your own terminal, its host answering: refused (the host deletes it: without "
              "--forget)", rc != 0 and "answers, so it deletes hz itself" in shown and os.path.exists(z2), (rc, shown[-500:]))
        write(h2file, open(hostfile).read(), 0o600)                     # the host gone again, for this checkout too
        rc, shown = in_pty([c2.mc, "vm", "delete", "hz", "--confirm", "hz", "--forget"], c2.env(), c2.co)
        check("vm delete --forget at your own terminal, its host not answering: its settings here go, and it says what may "
              "be left on the host and how its owner removes it", rc == 0 and not os.path.exists(z2)
              and "Forgotten here only (--forget)" in shown and f"{cid}-hz" in shown
              and f"metacomputer vm delete {cid}-hz" in shown and "checkpoint --delete" in shown, (rc, shown[-800:]))
        write(h2file, good, 0o600)
        rc, out, err = c2.run("host", "list", "--json")
        rows = json.loads(out)["hosts"] if rc == 0 else []
        check("...and with no computer left on it there, that checkout's host remove isn't held back by it",
              rc == 0 and rows and rows[0]["computers"] == [], (rc, out, err))
    finally:
        write(hostfile, good, 0o600)
        if os.path.exists(zf):
            os.remove(zf)


def selective_env(td):
    """An sshd that takes only BASH_ENV and SHLVL from a client: the probe variable isn't among them, so the probe can't
    see it. The agent reads that sshd's own settings (its listener's -f), and host add refuses the host."""
    host = Host(td, "h6")
    sd = sshd_probe(td, "sshd-sel", accept_env="BASH_ENV SHLVL")
    check("a user-level sshd taking BASH_ENV and SHLVL only from a client (AcceptEnv BASH_ENV SHLVL)", sd is not None)
    if sd is None:
        host.close()
        return
    try:
        _selective_env(td, host, sd)
    finally:
        stop_sshd(sd)
        host.close()


def _selective_env(td, host, sd):
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    kd = os.path.join(td, "selkey")
    os.makedirs(kd, mode=0o700)
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(kd, "k")], check=True)
    key = " ".join(open(os.path.join(kd, "k.pub")).read().split()[:2])
    marker, evil = os.path.join(td, "sel-ran"), os.path.join(td, "sel-evil")
    write(evil, f"#!/bin/sh\necho ran > {marker}\n", 0o755)
    # What bash, as an account's login shell, does with it: BASH_ENV's value is expanded ($(...) runs) before the line's
    # command. (This account's login shell is zsh; a forced command run by /bin/bash stands in for a bash one.)
    write(os.path.join(sd["dir"], "authorized_keys"), f'command="/bin/bash -c true",restrict {key}\n', 0o600)
    r = subprocess.run(["/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i",
                        os.path.join(kd, "k"), "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={kd}/known_hosts",
                        "-o", f"SetEnv=BASH_ENV=$({evil}) SHLVL=1", "-p", str(sd["port"]), f"{user}@127.0.0.1", "x"],
                       capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    check("reproduced: through an sshd taking only BASH_ENV and SHLVL, BASH_ENV=$(command) runs in bash before the "
          "command it was given, with no file of the attacker's", os.path.exists(marker), r)
    c = Controller(td, "ctl-sel", host.home)
    fp = re.search(r"SHA256:\S+", subprocess.run(["/usr/bin/ssh-keygen", "-lf", os.path.join(sd["dir"], "hostkey.pub")],
                                                capture_output=True, text=True).stdout).group()
    args = ("add", "hs", "--ssh", f"{user}@127.0.0.1", "--port", str(sd["port"]), "--checkout", host.co, "--python", PY,
            "--fingerprint", fp)
    rc, out, err = c.at_terminal(*args)
    hl = [ln for ln in out.splitlines() if ln.startswith("command=")]
    write(os.path.join(sd["dir"], "authorized_keys"), (hl[0] if hl else "").replace(
        f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1) + "\n", 0o600)
    rc, out, err = c.run("host", *args[:-2])
    check("host add through that sshd: REMOVE THE LINE NOW, first, from what that sshd says of its own settings "
          "(sshd -T: AcceptEnv BASH_ENV SHLVL), though the probe didn't get through (exit 1)", rc == 1
          and err.startswith("metacomputer: REMOVE THE LINE NOW") and "sshd takes BASH_ENV SHLVL" in err, (rc, err[-700:]))
    check("...and the host isn't saved", not os.path.exists(os.path.join(c.co, "config", "hosts", "hs.env"))
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "hs")), err[-300:])


def listener_settings(td):
    """A listener whose own command line changes its settings (the audit's -f safe -f unsafe: sshd takes the last; an
    -o): the agent asks sshd -T with that same command line's settings, and host add refuses the host."""
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    def second_file(d):
        # the same settings but AcceptEnv, in a second -f (which sshd takes instead of the first)
        write(os.path.join(d, "unsafe.conf"), open(os.path.join(d, "sshd_config")).read()
              .replace("AcceptEnv LANG LC_*", "AcceptEnv BASH_ENV SHLVL"))
        return ["-f", os.path.join(d, "unsafe.conf")]
    for tag, argv, why in (("sshd-ff", second_file, "-f its settings -f others (the last wins)"),
                           ("sshd-oo", ("-o", "AcceptEnv=BASH_ENV"), "-f its settings -o AcceptEnv=BASH_ENV")):
        host = Host(td, "h7" + tag[-2:])
        sd = sshd_probe(td, tag, argv=argv)
        check(f"a user-level sshd started with {why}", sd is not None)
        if sd is None:
            host.close()
            continue
        try:
            c = Controller(td, "ctl-" + tag, host.home)
            fp = re.search(r"SHA256:\S+", subprocess.run(["/usr/bin/ssh-keygen", "-lf", os.path.join(sd["dir"], "hostkey.pub")],
                                                        capture_output=True, text=True).stdout).group()
            args = ("add", "hl", "--ssh", f"{user}@127.0.0.1", "--port", str(sd["port"]), "--checkout", host.co,
                    "--python", PY, "--fingerprint", fp)
            rc, out, err = c.at_terminal(*args)
            hl = [ln for ln in out.splitlines() if ln.startswith("command=")]
            write(os.path.join(sd["dir"], "authorized_keys"), (hl[0] if hl else "").replace(
                f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1)
                + "\n", 0o600)
            rc, out, err = c.run("host", *args[:-2])
            check(f"host add through it: REMOVE THE LINE NOW, from sshd -T with the listener's own settings "
                  f"arguments ({why}), nothing saved", rc == 1 and err.startswith("metacomputer: REMOVE THE LINE NOW")
                  and "sshd takes BASH_ENV" in err and not os.path.exists(os.path.join(c.co, "config", "hosts", "hl.env")),
                  (rc, out[-300:], err[-500:]))
        finally:
            stop_sshd(sd)
            host.close()


def stop_sshd(sd):
    sd["proc"].terminate()
    try:
        sd["proc"].wait(timeout=10)
    except subprocess.TimeoutExpired:
        sd["proc"].kill()


def env_through_sshd(td):
    """An sshd that takes every variable a client sends (AcceptEnv *): what reaches the line's command, and what can't."""
    host = Host(td, "h3")
    sd = sshd_probe(td, "sshd-env", accept_env="*")
    check("a second user-level sshd, taking every variable a client sends (AcceptEnv *)", sd is not None)
    if sd is None:
        host.close()
        return
    try:
        _env_through_sshd(td, host, sd)
    finally:
        stop_sshd(sd)
        host.close()


def _env_through_sshd(td, host, sd):
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    shell = os.path.basename(pwd.getpwuid(os.getuid()).pw_shell or "")
    kd = os.path.join(td, "envkey")
    os.makedirs(kd, mode=0o700)
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(kd, "k")], check=True)
    key = " ".join(open(os.path.join(kd, "k.pub")).read().split()[:2])
    marker = os.path.join(td, "bash-env-ran")
    evil = os.path.join(td, "bash-env.sh")
    write(evil, f"echo ran > {marker}\n")
    ssh = ["/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", os.path.join(kd, "k"),
           "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={kd}/known_hosts", "-o", f"SetEnv=BASH_ENV={evil}",
           "-p", str(sd["port"]), f"{user}@127.0.0.1", "mchost/1 hello"]
    # Before: a forced command that's a bash program (as bin/metacomputer host-agent was) runs BASH_ENV first.
    old = os.path.join(td, "old-agent")
    write(old, "#!/bin/bash\necho '{}'\n", 0o755)
    write(os.path.join(sd["dir"], "authorized_keys"), f'command="{old} host-agent --controller abc123",restrict {key}\n', 0o600)
    r = subprocess.run(ssh, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    check("reproduced: with AcceptEnv *, BASH_ENV from the connecting Mac runs before a forced command that's a bash "
          "program (the old line's bin/metacomputer host-agent)", os.path.exists(marker), (r, shell))
    if os.path.exists(marker):
        os.remove(marker)
    # Now: the line's env -i and an isolated Python. (HOME after env -i: the stand-in host's, as in the line above.)
    line = W.key_line(PY, host.co, "abc123", key).replace(f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1)
    write(os.path.join(sd["dir"], "authorized_keys"), line + "\n", 0o600)
    r = subprocess.run(ssh, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    ans = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.returncode == 0 and r.stdout.strip() else {}
    if shell == "bash":
        check("(this account's login shell is bash, which reads BASH_ENV itself before any line: the line can't help "
              "there, and host add refuses an sshd that takes this Mac's variables)", True)
    else:
        check(f"...and inert with the line: the same BASH_ENV, sent through the same sshd, runs nothing ({shell} as the "
              "account's login shell, then env -i, then python3 -I -E), and the agent answers its hello",
              not os.path.exists(marker) and ans.get("protocol") == "mchost/1" and ans.get("controller") == "abc123",
              (r, shell))
    log = host.log()
    check("...the agent saw none of it: its hello logged with no refusal for its environment",
          log and log[-1].get("op") == "hello" and log[-1].get("rc") == 0, log[-1:])
    if shell == "zsh":
        # What the line can't help with: the login shell reads the line, and runs before it. zsh reads ZDOTDIR's
        # .zshenv: so an sshd that takes this Mac's variables is refused by host add (below).
        zd = os.path.join(td, "zdot")
        zmark = os.path.join(td, "zdotdir-ran")
        write(os.path.join(zd, ".zshenv"), f"echo ran > {zmark}\n")
        r = subprocess.run([x if not x.startswith("SetEnv=BASH_ENV") else f"SetEnv=ZDOTDIR={zd}" for x in ssh],
                           capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        check("(and what no line can help with: with AcceptEnv *, ZDOTDIR reaches zsh, the login shell, which runs "
              "before the line's command: so host add refuses such an sshd)", os.path.exists(zmark), r)
    c = Controller(td, "ctl-env", host.home)
    fp = re.search(r"SHA256:\S+", subprocess.run(["/usr/bin/ssh-keygen", "-lf", os.path.join(sd["dir"], "hostkey.pub")],
                                                capture_output=True, text=True).stdout).group()
    args = ("host", "add", "he", "--ssh", f"{user}@127.0.0.1", "--port", str(sd["port"]), "--checkout", host.co,
            "--python", PY, "--fingerprint", fp)
    rc, out, err = c.at_terminal(*args[1:])
    hl = [ln for ln in out.splitlines() if ln.startswith("command=")]
    write(os.path.join(sd["dir"], "authorized_keys"), (hl[0] if hl else "").replace(
        f"PATH={W.LINE_PATH} ", f"PATH={W.LINE_PATH} HOME={host.home} MCOMP_LOCK_DIR={host.co}/locks ", 1) + "\n", 0o600)
    rc, out, err = c.run(*args)
    check("host add through an sshd that takes this Mac's variables (its probe got through): REMOVE THE LINE NOW, "
          "first, saying AcceptEnv and the login shell (exit 1)", rc == 1 and err.startswith("metacomputer: REMOVE THE LINE NOW")
          and "AcceptEnv" in err and "login shell" in err, (rc, out, err))
    check("...and the host isn't saved", not os.path.exists(os.path.join(c.co, "config", "hosts", "he.env"))
          and not os.path.exists(os.path.join(host.home, ".ssh", "metacomputer@hosts", "he")), err)


def hosted_settings(td):
    """A VM kept for a controller, made by the host's real vm create (and deleted by its real vm delete): none of the
    host's own settings copied into it, and the host's default computer, even one that doesn't resolve, in the way of
    neither."""
    h = Host(td, "h5", real=True)
    try:
        _hosted_settings(h)
    finally:
        h.close()


def _hosted_settings(h):
    write(os.path.join(h.co, "config", "local.env"), "SSH_AUTH=cert\nDRIVER_MODE=bounded\nSHARE_CLIPBOARD=on\n"
          "SHARE_AUDIO=on\nVM_CPU=6\n")
    write(os.path.join(h.co, "config", "default-vm"), "gone\n")
    own = {"HOME": h.home, "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8",
           "MCOMP_LOCK_DIR": os.path.join(h.co, "locks"), "USER": os.environ.get("USER", "")}
    mc = os.path.join(h.co, "bin", "metacomputer.real")
    r = subprocess.run([mc, "vm", "create", "own1", "--no-build", "--yes"], capture_output=True, env=own, timeout=120)
    check("(the host's own vm create, as its owner runs it, with config/default-vm naming a VM that's gone: refused)",
          r.returncode == 1 and b"config/default-vm makes gone your default computer" in r.stderr, r)
    r = subprocess.run([mc, "vm", "create", "own1", "--no-build", "--yes"], capture_output=True, timeout=120,
                       env=dict(own, MCOMP_NO_DEFAULT_VM="1"))
    text = open(os.path.join(h.co, "config", "vms", "own1.env")).read() if r.returncode == 0 else ""
    check("(...and its own VMs get the host's choices copied: SSH_AUTH=cert, DRIVER_MODE=bounded, the clipboard and "
          "audio shared, VM_CPU)", all(x in text for x in ("SSH_AUTH='cert'", "DRIVER_MODE='bounded'",
                                                           "SHARE_CLIPBOARD='on'", "SHARE_AUDIO='on'", "VM_CPU='6'")), (r, text))
    rc, ans, err = h.ask("ctrla5", "mchost/1 create web ubuntu", keys_doc("ABCDE"))
    vf = os.path.join(h.co, "config", "vms", "ctrla5-web.env")
    text = open(vf).read() if os.path.exists(vf) else ""
    check("the agent's create, with the host's default computer gone: made all the same (MCOMP_NO_DEFAULT_VM), by "
          "the host's own vm create", rc == 0 and ans and "vm create ctrla5-web --os ubuntu --no-build --yes" in h.calls(),
          (rc, err[-400:]))
    vid = (ans or {}).get("id", "?")
    check("...its settings say whose it is and its id (the agent checks that line before every request)",
          f"# Kept for a controlling Mac (lib/hostkit/agent.py): controller ctrla5, VM id {vid} (.hosted/ctrla5/vms.json)."
          in text, text)
    check("...and none of the host's own choices: keys only (SSH_AUTH=key), no clipboard, audio or Rosetta shared, no "
          "DRIVER_MODE or VM_CPU of the host's, the live view's password in the agent's file",
          all(f"\n{x}\n" in text for x in ("SSH_AUTH=key", "SHARE_CLIPBOARD=off", "SHARE_AUDIO=off", "SHARE_ROSETTA=off",
                                            "VNC_PASSWORD_STORE=file"))
          and not any(x in text for x in ("cert", "bounded", "VM_CPU", "SHARE_CLIPBOARD='on'", "SHARE_AUDIO='on'")), text)
    r = subprocess.run([PY, "-I", "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); import labconfig; "
                        "print(json.dumps(labconfig.load({'HOME': sys.argv[2], 'MCOMP_VM': 'ctrla5-web'})))",
                        os.path.join(h.co, "lib"), h.home], capture_output=True, text=True, timeout=60,
                       env={"HOME": h.home, "MCOMP_NO_DEFAULT_VM": "1", "PATH": "/usr/bin:/bin"})
    got = json.loads(r.stdout) if r.returncode == 0 else {}
    check("...as its settings read: SSH_AUTH key, DRIVER_MODE standard (the default), sharing off",
          (got.get("SSH_AUTH"), got.get("DRIVER_MODE"), got.get("SHARE_CLIPBOARD"), got.get("SHARE_AUDIO")) ==
          ("key", "standard", "off", "off"), {k: got.get(k) for k in ("SSH_AUTH", "DRIVER_MODE", "SHARE_CLIPBOARD")})
    rc, ans, err = h.ask("ctrla5", "mchost/1 delete web")
    check("the agent's delete, with the host's default computer gone: the host's own vm delete, done",
          rc == 0 and not os.path.exists(vf) and "vm delete ctrla5-web --confirm ctrla5-web --delete-vault" in h.calls(),
          (rc, err[-400:]))
    # The host's owner deletes one of them with their own vm delete: its entry and keys go with it, as when the agent
    # deletes it.
    rc, ans, err = h.ask("ctrla5", "mchost/1 create web2 ubuntu", keys_doc("FGHIJ"))
    kd = os.path.join(h.home, ".ssh", "metacomputer-ctrla5-web2")
    had = os.path.exists(os.path.join(kd, "controller.pub"))
    r = subprocess.run([mc, "vm", "delete", "ctrla5-web2", "--confirm", "ctrla5-web2"], capture_output=True,
                       timeout=120, env=dict(own, MCOMP_NO_DEFAULT_VM="1"))
    reg = json.load(open(os.path.join(h.co, ".hosted", "ctrla5", "vms.json")))["vms"]
    check("the host owner's own vm delete of a VM kept for a controller: its entry in that controller's list and its "
          "keys folder (the controller's public keys) go with it, and its plan says so", r.returncode == 0 and had
          and "web2" not in reg and not os.path.exists(kd) and b"its entry in that Mac's list here (.hosted/ctrla5/vms.json)"
          in r.stdout and b"its keys and its entry in the controlling Mac's list" in r.stdout, (r, reg))
    rc, ans, err = h.ask("ctrla5", "mchost/1 id web2")
    check("...so the controller's next request for it finds none", rc == 1 and "there's no VM web2" in err, (rc, err))
    r = subprocess.run([mc, "vm", "delete", "own1", "--confirm", "own1"], capture_output=True, timeout=120,
                       env=dict(own, MCOMP_NO_DEFAULT_VM="1"))
    check("(...while a VM of the host's own still keeps its SSH keys, as before)", r.returncode == 0
          and b"SSH keys" in r.stdout.split(b"It keeps:")[-1], r)
    # The agent holds this Mac's own lock on the VM (the one its vm delete, build, start and checkpoints take) from its
    # check to its last step: the owner's commands can't delete or replace the VM in between, and the agent's own steps
    # (given it) don't wait on it.
    rc, ans, err = h.ask("ctrla5", "mchost/1 create web3 ubuntu", keys_doc("FGHIJ"))
    json.dump(json.load(open(os.path.join(h.co, "runner.json"))) + [{"name": "ctrla5-web3-ckpt-a", "status": "stopped",
                                                                     "os": "linux"}], open(os.path.join(h.co, "runner.json"), "w"))
    write(os.path.join(h.co, "stub-wait"), "ctrla5-web3 checkpoint --delete a")
    env3 = h.env({"SSH_ORIGINAL_COMMAND": "mchost/1 delete web3", "SSH_CONNECTION": "192.0.2.7 1 192.0.2.1 22"})
    p = subprocess.Popen(h.argv("ctrla5"), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env3)
    time.sleep(2)
    r1 = subprocess.run([mc, "vm", "delete", "ctrla5-web3", "--confirm", "ctrla5-web3"], capture_output=True, timeout=120,
                        env=dict(own, MCOMP_NO_DEFAULT_VM="1", MCOMP_LOCK_WAIT="1"))
    out, err3 = p.communicate(timeout=120)
    os.remove(os.path.join(h.co, "stub-wait"))
    check("the host owner's own vm delete while the agent's delete is between its steps: refused (this Mac's lock on "
          "it is the agent's, it says so)", r1.returncode != 0 and b"another build or change of the VM ctrla5-web3" in r1.stderr
          and b"lib/hostkit/agent.py for the controller ctrla5: delete web3" in r1.stderr, r1)
    check("...and the agent's own steps, given the lock, go ahead: its checkpoint, then this Mac's real vm delete",
          p.returncode == 0 and not os.path.exists(os.path.join(h.co, "config", "vms", "ctrla5-web3.env"))
          and "ctrla5-web3" not in open(os.path.join(h.co, "runner.json")).read(), (p.returncode, err3[-400:]))
    rc, ans, err = h.ask("ctrla5", "mchost/1 create web4 ubuntu", keys_doc("KLMNO"))
    lk = os.open(os.path.join(h.co, "locks", "vm-ctrla5-web4.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    import fcntl
    fcntl.flock(lk, fcntl.LOCK_EX)
    write(os.path.join(h.co, "locks", "vm-ctrla5-web4.owner"), "pid=1\nsince=00:00:00\nwhat=metacomputer --vm ctrla5-web4 build\n")
    try:
        n = len(h.calls())
        t0 = time.time()
        rc, ans, err = h.ask("ctrla5", "mchost/1 start web4")
        check("while the host's own metacomputer holds a VM's lock (a build of its owner's): the agent's start waits, "
              "then is refused, naming it, nothing run", rc == 1 and "this host's own metacomputer is changing ctrla5-web4"
              in err and "build" in err and len(h.calls()) == n and time.time() - t0 >= 9, (rc, err, round(time.time() - t0)))
    finally:
        os.close(lk)
    h.ask("ctrla5", "mchost/1 delete web4")
    # A copy (macos _clone-from SRC) holds its source's lock from before it reads the source until its own keys are in
    # place: one that can't have it (the source being deleted or replaced) copies nothing.
    import fcntl
    r = subprocess.run([mc, "vm", "create", "cdst", "--os", "macos", "--no-build", "--yes"], capture_output=True,
                       timeout=120, env=dict(own, MCOMP_NO_DEFAULT_VM="1"))
    lk = os.open(os.path.join(h.co, "locks", "vm-csrc.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(lk, fcntl.LOCK_EX)
    try:
        r = subprocess.run([mc, "--vm", "cdst", "macos", "_clone-from", "csrc"], capture_output=True, timeout=120,
                           env=dict(own, MCOMP_NO_DEFAULT_VM="1", MCOMP_LOCK_WAIT="1"))
        check("a copy whose source is being changed (its lock held): refused before anything is copied", r.returncode != 0
              and b"--from csrc: it's being built, deleted or changed" in r.stderr
              and "cdst" not in open(os.path.join(h.co, "runner.json")).read(), r)
    finally:
        os.close(lk)
    r = subprocess.run([mc, "--vm", "cdst", "macos", "_clone-from", "csrc"], capture_output=True, timeout=120,
                       env=dict(own, MCOMP_NO_DEFAULT_VM="1", MCOMP_LOCK_WAIT="1"))
    check("...and once it isn't, it goes on (here to the source's settings, which this host has none of)", r.returncode != 0
          and b"--from csrc: this checkout has no settings for it" in r.stderr, r)
    os.remove(os.path.join(h.co, "config", "vms", "cdst.env"))
    r = subprocess.run(["/usr/bin/env", "-i", f"MCOMP_HOSTED_VM=ctrla5 {'a' * 32}", *[f"{k}={v}" for k, v in own.items()],
                        "MCOMP_NO_DEFAULT_VM=1", mc, "vm", "create", "ctrlb6-x", "--no-build", "--yes"],
                       capture_output=True, timeout=120)
    check("vm create refuses a VM kept for a controller that isn't named for it (ID-NAME)", r.returncode == 1
          and b"is named ctrla5-NAME" in r.stderr and not os.path.exists(os.path.join(h.co, "config", "vms", "ctrlb6-x.env")), r)


def ask_deadlines(td):
    """hosts.run_request's one deadline, streamed or not, with stdin or not: past it, ssh is stopped and the request
    refused in words; an ssh that leaves before it takes its stdin isn't an error of its own (an ssh stood in for)."""
    import io
    from hostkit import hosts
    home = os.path.join(td, "askhome")
    write(os.path.join(home, ".ssh", "metacomputer@hosts", "t1", "known_hosts"),
          "mchost-t1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "H" * 43 + "\n")
    write(os.path.join(home, ".ssh", "metacomputer@hosts", "t1", "controller"), "(a stand-in key)\n", 0o600)
    h = {"name": "t1", "HOST_SSH": "u@192.0.2.1", "account": "u", "address": "192.0.2.1", "port": 22,
         "HOST_CONTROLLER": "abc123"}
    pidf = os.path.join(td, "fake-ssh.pid")
    hang, quick = os.path.join(td, "ssh-hangs"), os.path.join(td, "ssh-leaves")
    write(hang, f"#!/bin/sh\necho $$ > {pidf}\necho 'debug1: still trying' >&2\nexec sleep 60\n", 0o755)
    write(quick, "#!/bin/sh\nprintf 'metacomputer host: refused by the stand-in \\033[31mred\\n' >&2\nexit 1\n", 0o755)
    old_home, old_ssh = os.environ.get("HOME"), hosts.SSH
    os.environ["HOME"] = home
    try:
        hosts.SSH = hang
        for mode, kw in (("not streamed", {}), ("streamed", {"stream": io.BytesIO()}),
                         ("streamed, with 300 KB of stdin it never reads", {"stream": io.BytesIO(), "stdin": b"x" * 300000}),
                         ("not streamed, with 300 KB of stdin it never reads", {"stdin": b"x" * 300000})):
            t0 = time.time()
            try:
                hosts.run_request(h, "hello", timeout=2, **kw)
                got = "answered"
            except hosts.TimedOut as e:
                got = str(e)
            took = time.time() - t0
            pid = int(open(pidf).read())
            try:
                os.kill(pid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
            check(f"a host that doesn't answer ({mode}): refused once its time is up, in words, and its ssh stopped",
                  took < 6 and "didn't answer hello within 2 s: its ssh was stopped" in got and not alive,
                  (round(took, 1), got, alive))
        hosts.SSH = quick
        for mode, kw in (("not streamed", {}), ("streamed", {"stream": io.BytesIO()})):
            buf = kw.get("stream")
            rc, out, err = hosts.run_request(h, "create", "w", "ubuntu", stdin=b"x" * 300000, timeout=10, **kw)
            check(f"an ssh that leaves before it takes its stdin ({mode}): its exit status and words, no error of its own",
                  rc == 1 and hosts.why(rc, err, "t1").startswith("refused by the stand-in"), (rc, err))
            if buf is not None:
                check("...and what it said streamed as it came, escaped (no terminal control reaches this Mac's)",
                      b"refused by the stand-in" in buf.getvalue() and b"\x1b" not in buf.getvalue(), buf.getvalue())
    finally:
        hosts.SSH = old_ssh
        if old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old_home


def doctor_checks(td):
    """lib/hostkit/doctor.py on settings files of its own, as the installed sshd reads them (its own configuration dump,
    sshd -T, run as this account): what it says stands in the line's way (stop: host add refuses), and what may. The
    audit's five configurations that a hand-written parser took first."""
    import pwd
    from hostkit import doctor
    me = pwd.getpwuid(os.getuid()).pw_name
    d = os.path.join(td, "doctor")
    os.makedirs(d)
    safe, unsafe = os.path.join(d, "safe.conf"), os.path.join(d, "unsafe.conf")
    write(safe, "AcceptEnv LANG LC_*\nUsePAM yes\n")
    write(unsafe, "AcceptEnv BASH_ENV SHLVL\n")
    closed = os.path.join(d, "closed")
    write(os.path.join(closed, "x.conf"), "AcceptEnv BASH_ENV SHLVL\n")
    write(os.path.join(d, "sites", "open", "a.conf"), "PermitTTY yes\n")
    write(os.path.join(d, "sites", "shut", "b.conf"), "AcceptEnv BASH_ENV SHLVL\n")
    write(os.path.join(d, "ferm\u00e9", "x.conf"), "AcceptEnv BASH_ENV SHLVL\n")

    def levels(text=None, args=None, program="/usr/sbin/sshd"):
        if text is not None:
            write(os.path.join(d, "c.conf"), text)
        found = doctor.sshd_findings(program, args if args is not None else ["-f", os.path.join(d, "c.conf")],
                                     user=me, conn="192.0.2.7 50000 127.0.0.1 22")
        return [f["level"] for f in found if f["level"] != "note"], found
    cases = (
        ("Include /etc/ssh/sshd_config.d/*\nUsePAM yes\nAcceptEnv LANG LC_*\nSubsystem sftp /usr/libexec/sftp-server\n",
         None, [], "macOS's own"),
        ('"AcceptEnv" BASH_ENV SHLVL\n', None, ["stop"], "the audit's quoted keyword (\"AcceptEnv\" BASH_ENV SHLVL)"),
        (f'Match User "{me}"\n  AcceptEnv BASH_ENV SHLVL\n', None, ["stop"], "the audit's quoted Match user"),
        (f"Match User *,!{me[:-1]}[{me[-1]}]\n  AcceptEnv BASH_ENV SHLVL\n", None, ["stop"],
         "the audit's brackets (literal to sshd: the block applies)"),
        (None, ["-f", safe, "-f", unsafe], ["stop"], "the audit's listener: -f safe -f unsafe (sshd takes the last)"),
        (None, ["-f", safe, "-o", "AcceptEnv=BASH_ENV SHLVL"], ["stop"], "the audit's listener: -f safe -o AcceptEnv=..."),
        ("# " + "x" * 1000 + "\n" + ("# " + "y" * 1000 + "\n") * 1100 + "AcceptEnv BASH_ENV SHLVL\n", None, ["stop"],
         "the audit's AcceptEnv after more than 1 MiB of comments"),
        (f"Include {closed}/*.conf\n", None, ["stop"], "the audit's Include of a folder this account can't list"),
        (f'Include "{unsafe}"\n', None, ["stop"], "a quoted Include"),
        (f"Include {d}/sites/*/*.conf\n", None, ["stop"],
         "re-check 4's: an Include with a wildcard folder (one readable, one root's: sshd says no 'no match')"),
        (f"Include {d}/sites/open/*.conf\n", None, [], "the readable folder by name (a wildcard in the file's name only)"),
        ("AcceptEnv LANG LANGUAGE\n", None, ["stop"], "AcceptEnv LANGUAGE (not macOS's own)"),
        ("AcceptEnv LC_ALL\n", None, [], "AcceptEnv within LANG LC_*"),
        ("PermitUserEnvironment yes\n", None, ["stop"], "PermitUserEnvironment yes"),
        ("ForceCommand /bin/echo x\n", None, ["stop"], "ForceCommand"), ("ChrootDirectory /var/empty\n", None, ["stop"], "ChrootDirectory"),
        ("Match User nobodyhere\n  AcceptEnv *\n  ForceCommand /x\n", None, [], "a Match block for another user"),
        ("Match Address 10.0.0.0/8\n  AcceptEnv BASH_ENV\n", None, ["stop"],
         "a Match block by address, not this connection's (it could hold for another)"),
        ("Match Address 192.0.2.0/24\n  ForceCommand /x\n", None, ["stop", "stop"],
         "a Match block that holds for this one (its ForceCommand, and the block itself)"),
        ("AcceptEnv BASH_ENV SHLVL\nMatch Address 192.0.2.*\n  AcceptEnv LANG LC_*\n", None, ["stop"],
         "re-check 4's: an unsafe global AcceptEnv a matching Match Address block hides from this connection"),
        ("ForceCommand /bin/echo x\nMatch Address 192.0.2.*\n  ForceCommand none\n", None, ["stop"],
         "re-check 4's: a global ForceCommand a matching block sets to none for this connection"),
        ("Match User * # login accounts\n  PermitTTY yes\n", None, [], "re-check 5's Match User * with an inline comment"),
        ("Match Group staff # Address 10.0.0.0/8\n  PermitTTY yes\n", None, [],
         "a comment that reads like a criterion (sshd ignores it)"),
        ('Match User "a#b",* #x\n  PermitTTY yes\n', None, [], "a # inside quotes isn't a comment"),
        ("Match User * Address 10.0.0.0/8 # by address\n  PermitTTY yes\n", None, ["stop"],
         "an Address criterion before a comment: refused"),
        ("AcceptEnv BASH_ENV SHLVL\nMatch User '*, #x' Address 192.0.2.0/24\n  AcceptEnv LANG LC_*\n", None, ["stop"],
         "a # inside single quotes isn't a comment: the Address after it is a criterion"),
        ('AcceptEnv BASH_ENV SHLVL\nMatch User *,\\" Address 192.0.2.0/24\n  AcceptEnv LANG LC_*\n', None, ["stop"],
         "a quote after a backslash opens nothing: the Address after it is a criterion"),
        ("Match Group 'Domain Users'\n  PermitTTY yes\n", None, [], "a group's name with a space, in single quotes"),
        ('Match Group "CORP\\Domain Users"\n  PermitTTY yes\n', None, [], "a backslash in a name (a directory's group)"),
        (f"Match User={me} Group=staff\n  PermitTTY yes\n", None, [], "criteria written with = (User=NAME)"),
        ("Match User=* Address=10.0.0.0/8\n  PermitTTY yes\n", None, ["stop"], "an Address criterion written with ="),
        (f"Include {d}/ferm\u00e9/*.conf\n", None, ["stop"],
         "an Include of a folder this account can't list, with a letter in its name that sshd writes in numbers"),
        ("UseDNS yes\n", None, ["stop"], "UseDNS yes (sshd may match the controller by its resolved name)"),
        ("UseDNS yes\nAcceptEnv BASH_ENV SHLVL\nMatch Host 192.0.2.*\n  AcceptEnv LANG LC_*\n", None, ["stop", "stop"],
         "re-check 4's: UseDNS yes with a Match Host block (both refused)"),
        ("UseDNS no\n", None, [], "UseDNS no"),
        ("Match Group staff\n  AcceptEnv LANG\nMatch User *\n  PermitTTY yes\n", None, [],
         "User and Group blocks only (evaluated exactly for this account)"),
        ("AuthorizedKeysCommand /usr/bin/true\nAuthorizedKeysCommandUser nobody\n", None, ["check"], "AuthorizedKeysCommand"),
        ("AuthorizedKeysFile /etc/keys/%u\n", None, ["check"], "AuthorizedKeysFile elsewhere"),
        (None, ["-f", os.path.join(d, "missing.conf")], ["stop"], "a settings file that isn't there (sshd -T fails)"))
    shut = (closed, os.path.join(d, "sites", "shut"), os.path.join(d, "ferm\u00e9"))
    for folder in shut:
        os.chmod(folder, 0)
    try:
        for text, args, want, why in cases:
            got, found = levels(text, args)
            check(f"host doctor, by sshd -T: {why} -> {want or 'nothing'}", got == want, found)
    finally:
        for folder in shut:
            os.chmod(folder, 0o700)
    # Every Match line sshd read is read here too, or it's a stop. sshd says them in its debug lines: a long one is cut
    # there, before 10.0 they came with no line's number, and before 9.9 sshd split them by other rules. The older one
    # here is the installed sshd with its words changed to theirs; the newer one says them as no version does yet.
    hides = "AcceptEnv BASH_ENV SHLVL\nMatch User %s Address 192.0.2.0/24\n  AcceptEnv LANG LC_*\n"
    got, found = levels(hides % ("*," + ",".join(f"u{i:03d}" for i in range(300))))
    check("host doctor: a Match line too long for sshd's debug lines (they're cut) -> ['stop']", got == ["stop"], found)
    say = "#!/bin/sh\n/usr/sbin/sshd \"$@\" 2>\"$0.err\"\nr=$?\n/usr/bin/sed -E '%s' \"$0.err\" >&2\nexit $r\n"
    older, newer = os.path.join(d, "older-sshd"), os.path.join(d, "newer-sshd")
    write(older, say % "/^debug3: checking (syntax|match) for /s/ on line [0-9]+(.?)$/\\1/", 0o755)
    write(newer, say % "s/^debug3: checking (syntax|match) for /debug3: reading \\1 of /", 0o755)
    for text, want, why in ((hides % "*", ["stop"], "a Match block by address that hides what other connections get"),
                            ("Match User * # login accounts\n  PermitTTY yes\n", [], "a Match block by user"),
                            ('Match Group "Domain Users" # all\n  PermitTTY yes\n', [], "a name in double quotes"),
                            ('Match Group "Domain Users",staff\n  PermitTTY yes\n', ["stop"], "more text right after one"),
                            ("Match Group 'Domain Users'\n  PermitTTY yes\n", ["stop"], "a name in single quotes")):
        got, found = levels(text, program=older)
        check(f"host doctor, an sshd that gives a Match line no number: {why} -> {want or 'nothing'}", got == want, found)
    got, found = levels("Match User *\n  PermitTTY yes\n", program=newer)
    check("host doctor, an sshd that says its Match lines in words this check doesn't know -> ['stop'] (it can't say "
          "there are none)", got == ["stop"] and found[0].get("unsure"), found)
    # A Match line's words: sshd says which name it held a User criterion against, and that's the word this check reads.
    names = ("*", "'*'", "'a b',*", '"a b",*', "a\\ b,*", "a\\\\,*", 'a\\",*', "a\\',*", '"a\\"b",*', "'a\\'b',*", '"a\\ b",*',
             "a\\b,*", "CORP\\x,*", "'a\"b',*", '"a\'b",*', "a'b c'd,*", "'b #a',*", 'a#b,*', "\u00e9,*", "'',*")
    write(os.path.join(d, "words.conf"), "".join(f"Match User {n} # {i}\n  PermitTTY yes\n" for i, n in enumerate(names)))
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, "hk")], check=True)
    r = subprocess.run(["/usr/sbin/sshd", "-T", "-ddd", "-f", os.path.join(d, "words.conf"), "-h", os.path.join(d, "hk"), "-C",
                        f"user={me},host=192.0.2.7,addr=192.0.2.7"], capture_output=True, text=True)
    held = re.findall(rf"^debug1: user {me} matched 'User (.*)' at line \d+$", r.stderr, re.M)
    # (sshd's debug lines write a backslash twice, and a byte that isn't printable ASCII in octal)
    held = [os.fsdecode(re.sub(rb"\\(\\|[0-7]{3})", lambda m: b"\\" if m[1] == b"\\" else bytes([int(m[1], 8)]), h.encode()))
            for h in held]
    read = [doctor._words(f"User {n} # {i}") for i, n in enumerate(names)]
    check(f"a Match line's words, read as this Mac's sshd reads them: {len(names)} ways to write a name",
          read == [["User", h] for h in held] and len(held) == len(names), [(a, b) for a, b in zip(read, held) if a[1:] != [b]] or r.stderr[-300:])
    got = [f["level"] for f in doctor.sshd_findings("/nonexistent/sshd", [], user=me)]
    check("...and an sshd -T that can't run is a stop (never a guess)", got == ["stop"], got)
    for title, ok in (("/usr/sbin/sshd -D -e -f /a -f /b -oAcceptEnv=X -p 2222", ("/usr/sbin/sshd", ["-f", "/a", "-f", "/b", "-o", "AcceptEnv=X"])),
                      ("/usr/sbin/sshd -D -f /safe -o AcceptEnv=BASH_ENV SHLVL", None),
                      ("/usr/sbin/sshd -D -f /safe -o AcceptEnv BASH_ENV", None),
                      ("/usr/sbin/sshd -D -Z", None), ("sshd -D", None), ("/usr/sbin/sshd -f", None),
                      ("/usr/sbin/sshd -D -e -f sshd_config", None)):
        try:
            got = doctor.listener_args(title.split())
        except doctor.Unknown as e:
            got = None
        check(f"the listener's command line, as its title shows it: {title!r} -> "
              + (f"its -f and -o, in order" if ok else "can't be read exactly: a stop"), got == ok, got)
    # Which sshd, without a listener among the parents: an sshd whose own command line is there (an `sshd -i -f ...` a
    # launchd job started) is taken as it is; else Remote Login's own job, only when it's launchd's only sshd job.
    uid = os.getuid()
    std = ("\tprogram = /usr/libexec/sshd-keygen-wrapper\n\targuments = {\n\t\tsshd-keygen-wrapper\n\t}\n")
    custom = ("\tprogram = /usr/sbin/sshd\n\targuments = {\n\t\t/usr/sbin/sshd\n\t\t-i\n\t\t-f\n"
              "\t\t/etc/ssh/custom.conf\n\t}\n")
    other = "\tprogram = /usr/libexec/somethingd\n\targuments = {\n\t\tsomethingd\n\t}\n"

    def fake_launchd(jobs, broken=(), gui=(112, "", "Bad request.\nCould not find domain for user gui: 501\n"),
                     user=(0, "user = {\n\tservices = {\n\t}\n}\n", ""), gone=None):
        def run(*args):
            if args == ("print", "system"):              # (its pid, its last exit status or why it's kept, its label)
                cols = ("       0      -", "   80866   (pe)", "     188    -15")
                return 0, "system = {\n\tservices = {\n" + "".join(f"\t\t{cols[i % 3]} \t{k}\n" for i, k in enumerate(jobs)) \
                    + "\t}\n}\n", ""
            if args == ("print", f"gui/{uid}"):
                return gui
            if args == ("print", f"user/{uid}"):
                return user
            label = args[1].split("/", 1)[1]
            if label in (gone or {}) or label not in jobs:
                # launchctl's own answer, exit 113: no such job, or one listed, then gone when printed
                return 113, "", f'Bad request.\nCould not find service "{(gone or {}).get(label, label)}" in domain for system\n'
            return (1, "", "") if label in broken else (0, jobs[label], "")
        return run
    real_launchctl, real_parent = doctor.launchctl, doctor._parent
    try:
        for jobs, broken, ok, why in (({"com.openssh.sshd": std, "com.apple.x": other}, (), True, "Remote Login's own, alone"),
                                      ({"com.openssh.sshd": std, "com.example.sshd": custom}, (), False,
                                       "Remote Login's and a custom sshd -i -f job (which served this connection?)"),
                                      ({"com.example.sshd": custom}, (), False, "a custom sshd job only"),
                                      ({"com.openssh.sshd": std, "com.apple.x": other, "Custom sshd": custom}, (), False,
                                       "a custom sshd job whose label has a space in it"),
                                      ({"com.openssh.sshd": std, " other": custom}, (), False, "one whose label starts with one"),
                                      ({"com.openssh.sshd": std, "my\nserver": custom}, (), False,
                                       "one whose label takes two lines of launchctl's list"),
                                      ({"com.openssh.sshd": std, "My Helper": other}, (), True,
                                       "Remote Login's own, beside another program's job with a space in its label"),
                                      ({"com.openssh.sshd": std, "com.apple.y": other}, ("com.apple.y",), False,
                                       "a job launchctl can't print")):
            doctor.launchctl = fake_launchd(jobs, broken)
            try:
                got = doctor.remote_login()[1]
            except doctor.Unknown:
                got = None
            check(f"no listener among the parents: {why} -> " + ("Remote Login's (no settings arguments)" if ok else "a stop"),
                  (got == []) if ok else got is None, got)
        # A job listed, then gone when printed (Spotlight's mdworker.shared.* come and go): launchctl's own "Could not
        # find service" for that very job counts as no job; that answer naming another job, or any other failure, is a stop.
        mdw = "com.apple.mdworker.shared.1B000000-0500-0000-0000-000000000000"
        for gone, ok, why in (({mdw: mdw}, True, "a job gone between the listing and its print (launchctl: Could not find "
                                                 "service, that job): no job there"),
                              ({mdw: "com.apple.other"}, False, "a job whose print fails with another job's \"not found\""),
                              ({"com.openssh.sshd": "com.openssh.sshd"}, False,
                               "Remote Login's own job gone when printed (then no job says what serves it)")):
            doctor.launchctl = fake_launchd({"com.openssh.sshd": std, mdw: other}, gone=gone)
            try:
                got = doctor.remote_login()[1]
            except doctor.Unknown:
                got = None
            check(f"no listener among the parents: {why} -> " + ("Remote Login's (no settings arguments)" if ok else "a stop"),
                  (got == []) if ok else got is None, got)
        # Only launchctl's own "no such domain" counts as a domain with no jobs; any other failure is a stop.
        for gui, user, ok, why in (((112, "", "Bad request.\nCould not find domain for user gui: 501\n"), None, True,
                                    "no GUI session (launchctl: Could not find domain): no jobs there"),
                                   ((1, "", "Could not print domain: 1: Operation not permitted\n"), None, False,
                                    "the GUI domain can't be listed (Operation not permitted)"),
                                   ((1, "", "TimeoutExpired"), None, False, "the GUI domain's listing timed out"),
                                   (None, (1, "", "Could not print domain: 1: Operation not permitted\n"), False,
                                    "the account's own domain can't be listed"),
                                   (None, (112, "", "Bad request.\nCould not find domain for user: 501\n"), True,
                                    "the account's own domain isn't there")):
            kw = {k: v for k, v in (("gui", gui), ("user", user)) if v is not None}
            doctor.launchctl = fake_launchd({"com.openssh.sshd": std}, **kw)
            try:
                got = doctor.remote_login()[1]
            except doctor.Unknown:
                got = None
            check(f"launchd's domains: {why} -> " + ("taken" if ok else "a stop (it can't say no sshd runs there)"),
                  (got == []) if ok else got is None, got)
        doctor.launchctl = fake_launchd({"com.openssh.sshd": std})
        for chain, want, why in (
                ({1001: (1002, "sshd-session: me@notty"), 1002: (1003, "/usr/sbin/sshd -i -f /etc/ssh/custom.conf"),
                  1003: (1, "/sbin/launchd")}, ["-f", "/etc/ssh/custom.conf"], "an sshd -i -f ... among them: its arguments"),
                ({1001: (1002, "sshd-session: me@notty"), 1002: (1003, "/usr/sbin/sshd -i -f custom.conf"),
                  1003: (1, "/sbin/launchd")}, None, "...a relative -f: a stop, never Remote Login's instead"),
                ({1001: (1002, "sshd-session: me@notty"), 1002: (1, "sshd-session: me [priv]")}, [],
                 "titled sshd-session processes up to launchd: Remote Login's own"),
                ({1001: (1002, "-zsh"), 1002: (1, "/sbin/launchd")}, None, "no sshd among them at all: a stop")):
            doctor._parent = lambda pid, c=chain: c.get(pid)
            real_getppid = os.getppid
            os.getppid = lambda: 1001
            try:
                got = doctor.serving_sshd()[1]
            except doctor.Unknown:
                got = None
            finally:
                os.getppid = real_getppid
            check(f"which sshd serves the line: {why}", got == want, got)
    finally:
        doctor.launchctl, doctor._parent = real_launchctl, real_parent
    found = doctor.findings(under_sshd=False)
    check("host doctor here (no sshd above it): Remote Login's own sshd, its settings by sshd -T",
          any("Remote Login's own sshd" in f["what"] for f in found), found)
    for sh, want in (("/bin/zsh", ["note"]), ("/bin/bash", ["note"]), ("/bin/sh", ["note"]),
                     ("/opt/homebrew/bin/fish", ["stop"]), ("/usr/local/bin/bash", ["stop"]), ("/opt/homebrew/bin/zsh", ["stop"]),
                     ("/usr/bin/false", ["stop"]), ("", ["stop"])):
        check(f"host doctor on the login shell {sh or '(none)'}: {want[0]}",
              [f["level"] for f in doctor.shell_findings(sh)] == want, doctor.shell_findings(sh))
    check("...saying what each one reads before the line (bash: BASH_ENV, SHELLOPTS; zsh: ZDOTDIR, HOME)",
          "BASH_ENV" in doctor.shell_findings("/bin/bash")[0]["what"] and "SHELLOPTS" in doctor.shell_findings("/bin/bash")[0]["what"]
          and "ZDOTDIR" in doctor.shell_findings("/bin/zsh")[0]["what"])
    # check_agent: an answer with no checks at all isn't taken (what every other answer means: agent_answers).
    from hostkit import hosts
    real = hosts.run_request
    hello = {"protocol": W.PROTOCOL, "controller": "abc123", "checks": []}
    hosts.run_request = lambda *a, **k: (0, json.dumps(hello).encode(), "")
    try:
        v = hosts.check_agent({"name": "t", "HOST_CONTROLLER": "abc123", "HOST_SSH": "u@192.0.2.1", "port": 22})
    finally:
        hosts.run_request = real
    check("an agent's hello with no checks at all (checks=[]): not taken as set up, and no proof against the line either",
          v["verdict"] == "again" and "without its own check" in v["why"], v)


# ssh's own lines at LogLevel=VERBOSE (host add's and host status's hello): the key got in; how it ended.
GOT_IN = 'Authenticated to 192.0.2.9 ([192.0.2.9]:22) using "publickey".\n'
SSH_END = "Transferred: sent 2100, received 2500 bytes, in 0.2 seconds\nBytes per second: sent 10500.0, received 12500.0\n"
AGENT_PY = "/Users/u/metacomputer/lib/hostkit/agent.py"


def a_hello(cid="abc123", checks=(("note", "nothing in the way"),), **kw):
    """The line a host's agent answers a hello with."""
    d = {"protocol": W.PROTOCOL, "controller": cid, "host": {"system": "26.1", "arch": "arm64"}, "limits": [], "vms": 0,
         "features": [], "shell": "zsh", "env_from_client": False,
         "checks": checks and [dict({"level": c[0], "what": c[1]}, **(c[2] if len(c) > 2 else {})) for c in checks]}
    d.update(kw)
    return json.dumps({k: v for k, v in d.items() if v is not None}, sort_keys=True) + "\n"


UNSURE = "launchd's gui/501 jobs can't be listed (launchctl print gui/501: TimeoutExpired): the host isn't taken"
# What can come back, and what each means (docs/hosts.md, "What comes back, and what it means"): why it came, what ssh
# showed on stderr, what came on stdout, ssh's exit (None: it never ended), the verdict, and words its reason has.
ANSWERS = (
    ("the key isn't taken yet", "u@192.0.2.9: Permission denied (publickey).\n", "", 255, "pending", "doesn't take this Mac's key"),
    ("the host can't be reached", "ssh: connect to host 192.0.2.9 port 22: Connection refused\n", "", 255, "pending", "couldn't reach"),
    ("no answer in time, before the key got in", "", "", None, "pending", "didn't answer in time"),
    ("the agent's hello, nothing in the line's way", GOT_IN + SSH_END, a_hello(), 0, "ok", ""),
    ("the agent's hello after what the login shell printed", GOT_IN + SSH_END, "welcome\n" + a_hello(), 0, "ok", ""),
    # proof: the line isn't safe there
    ("the host's own check found what gets in before the line", GOT_IN + SSH_END,
     a_hello(checks=(("stop", "sshd takes BASH_ENV from the connecting computer (AcceptEnv)"),)), 0, "remove", "BASH_ENV"),
    ("...said before the connection dropped", GOT_IN + "Connection to 192.0.2.9 closed by remote host.\n",
     a_hello(checks=(("stop", "forcecommand /x: sshd runs that instead"),)), 255, "remove", "forcecommand"),
    ("this Mac's variables get through the host's sshd", GOT_IN + SSH_END, a_hello(env_from_client=True), 0, "remove", "AcceptEnv"),
    # proof: something else answered
    ("another program answered (exit 0)", GOT_IN + SSH_END, "hi\n", 0, "remove", "isn't the host agent the line names"),
    ("something that says nothing answered (exit 0)", GOT_IN + SSH_END, "", 0, "remove", "isn't the host agent the line names"),
    ("the agent of another line (another controller's id)", GOT_IN + SSH_END, a_hello(cid="zzz999"), 0, "remove",
     "isn't the host agent the line names"),
    ("the key got a shell, which took the request for a program (zsh)", GOT_IN + "zsh:1: no such file or directory: mchost/1\n"
     + SSH_END, "", 127, "remove", "no such file or directory: mchost/1"),
    ("...(bash)", GOT_IN + "bash: line 1: mchost/1: No such file or directory\n" + SSH_END, "", 127, "remove", "mchost/1"),
    ("...a shell for one other thing", GOT_IN + "fatal: unrecognized command 'mchost/1 hello'\n" + SSH_END, "", 128, "remove",
     "unrecognized command"),
    ("...after a screenful of its own", GOT_IN + "a line of the login shell's\n" * 60 + "zsh:1: no such file or directory: "
     "mchost/1\n" + SSH_END, "", 127, "remove", "mchost/1"),
    ("sshd let the key do another thing only", GOT_IN + SSH_END, "This service allows sftp connections only.\n", 1, "remove",
     "sftp connections only"),
    # no proof either way: the key stays, and it's asked again
    ("the connection dropped once the key was in", GOT_IN + "Connection to 192.0.2.9 closed by remote host.\n", "", 255, "again",
     "closed by remote host"),
    ("...halfway through the agent's answer", GOT_IN + "client_loop: send disconnect: Broken pipe\n", a_hello()[:-20], 255,
     "again", "ended before"),
    ("...right after the agent's answer", GOT_IN + "client_loop: send disconnect: Broken pipe\n", a_hello(), 255, "again",
     "ended before"),
    ("...after 60 lines of the login shell's", GOT_IN + "a line of the login shell's\n" * 60, "", 255, "again", "key got in"),
    ("no answer in time, with the key in", GOT_IN, "", None, "again", "didn't answer in"),
    ("...after 60 lines of the login shell's", GOT_IN + "a line of the login shell's\n" * 60, "", None, "again",
     "didn't answer in"),
    ("the agent can't list its VMs", GOT_IN + "metacomputer host: couldn't list this host's VMs\n" + SSH_END, "", 1, "again",
     "couldn't list this host's VMs"),
    ("the agent has no runner", GOT_IN + "metacomputer host: this host has no VM runner (mcomp-vm): ./install.sh on the host "
     "installs it\n" + SSH_END, "", 1, "again", "no VM runner"),
    ("the agent failed", GOT_IN + "metacomputer host: hello failed on this host (OSError); its log: logs/host-agent.log\n"
     + SSH_END, "", 1, "again", "hello failed on this host"),
    ("the agent's Python is too old", GOT_IN + "metacomputer host: this host's agent needs Python 3.9 or later (its key line's "
     "python3)\n" + SSH_END, "", 1, "again", "needs Python 3.9"),
    ("the agent wasn't started by the line it knows", GOT_IN + "metacomputer host: it was started with variables its key line "
     "doesn't give it (SHLVL)\n" + SSH_END, "", 1, "again", "variables its key line doesn't give it"),
    ("the line's Python isn't there", GOT_IN + "env: /opt/homebrew/bin/python3: No such file or directory\n" + SSH_END, "", 127,
     "again", "No such file or directory"),
    ("...with words of the login shell's", GOT_IN + "env: /opt/homebrew/bin/python3: No such file or directory\n" + SSH_END,
     "welcome\n", 127, "again", "No such file or directory"),
    ("the line's checkout isn't there", GOT_IN + f"python3: can't open file '{AGENT_PY}': [Errno 2] No such file or directory\n"
     + SSH_END, "", 2, "again", "can't open file"),
    ("the agent's own code doesn't load (an update under way)", GOT_IN + "Traceback (most recent call last):\n  File "
     f"\"{AGENT_PY}\", line 60, in <module>\nImportError: cannot import name 'words'\n" + SSH_END, "", 1, "again", "ImportError"),
    ("the agent was killed", GOT_IN + SSH_END, "welcome\n", 137, "again", "exit 137"),
    ("it failed and said nothing", GOT_IN + SSH_END, "", 1, "again", "exit 1"),
    ("words after the agent's answer", GOT_IN + SSH_END, a_hello() + "bye\n", 0, "again", "after its agent's answer"),
    ("the agent of another version", GOT_IN + SSH_END, a_hello(protocol="mchost/2"), 0, "again", "mchost/2"),
    # the agent answered, but its own check of the line couldn't be made: not taken as safe, and no proof it isn't
    ("the host's own check couldn't be made", GOT_IN + SSH_END, a_hello(checks=(("stop", UNSURE, {"unsure": True}),)), 0, "again",
     "couldn't tell"),
    ("...as an older host's agent says it", GOT_IN + SSH_END, a_hello(checks=(("stop", UNSURE),)), 0, "again", "couldn't tell"),
    ("...with something else it did find", GOT_IN + SSH_END,
     a_hello(checks=(("stop", UNSURE, {"unsure": True}), ("stop", "this account's login shell is /x/fish"))), 0, "remove", "/x/fish"),
    ("no checks in its answer", GOT_IN + SSH_END, a_hello(checks=()), 0, "again", "without its own check"),
    ("...not even the word", GOT_IN + SSH_END, a_hello(checks=None), 0, "again", "without its own check"),
)


@contextlib.contextmanager
def hosts_apart(td, tag):
    """lib/hostkit/hosts.py on a checkout, home and records of this test's own (in this process): (the module, its
    folder, a run of one of its commands: (exit status, stdout, stderr))."""
    from hostkit import hosts
    root = os.path.join(td, tag)
    write(os.path.join(root, "config", "defaults.env"), "VM_NAME=metacomputer\n")
    keep = hosts.LAB, hosts.HOSTS_DIR, hosts.RECORDS_DIR, hosts.SSH, hosts.check_agent, hosts.run_request
    old_home = os.environ.get("HOME")
    hosts.LAB, hosts.HOSTS_DIR = root, os.path.join(root, "config", "hosts")
    hosts.RECORDS_DIR = os.path.join(root, ".run-hosts")
    os.environ["HOME"] = os.path.join(root, "home")

    def run(*args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = hosts.main(list(args))
        return rc, out.getvalue(), err.getvalue()
    try:
        yield hosts, root, run
    finally:
        hosts.LAB, hosts.HOSTS_DIR, hosts.RECORDS_DIR, hosts.SSH, hosts.check_agent, hosts.run_request = keep
        if old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old_home


def a_host(hosts, name, **more):
    """Host NAME as host add leaves it, pinned and with this Mac's key for it: its settings (MORE among them) and the
    arguments that name the same host to host add."""
    kd = hosts.key_dir(name)
    os.makedirs(kd, mode=0o700, exist_ok=True)
    if not os.path.exists(os.path.join(kd, "known_hosts")):
        hosts.make_key(os.path.join(kd, "hostkey"), "a host's own key")
        write(os.path.join(kd, "known_hosts"), f"mchost-{name} {hosts.public_key(os.path.join(kd, 'hostkey.pub'))}\n", 0o600)
        for f in ("hostkey", "hostkey.pub"):
            os.remove(os.path.join(kd, f))
    hosts.make_key(os.path.join(kd, "controller"), "metacomputer-controller-abc123")
    hosts.write_host(name, dict({"HOST_SSH": "u@192.0.2.9", "HOST_PORT": "22", "HOST_CONTROLLER": "abc123",
                                 "HOST_PYTHON": W.DEFAULT_PYTHON, "HOST_CHECKOUT": "/Users/u/metacomputer"}, **more))
    return ["add", name, "--ssh", "u@192.0.2.9"]


def agent_answers(td):
    """What answers this Mac's key on a host, and what it means here: every row of ANSWERS through run_request (an ssh
    stood in for, which shows and says what the row has). This Mac's key goes only on proof that the line isn't safe
    there, or that something else answered; anything it can't tell leaves the key, and says to try again."""
    with hosts_apart(td, "answers") as (hosts, root, run):
        add = a_host(hosts, "h9")
        hostfile, keyf = hosts.host_file("h9"), os.path.join(hosts.key_dir("h9"), "controller")
        fake = hosts.SSH = os.path.join(root, "ssh")
        real = hosts.run_request
        hosts.run_request = lambda h, op, *w, timeout=120, **kw: real(h, op, *w, timeout=min(timeout, 1.5), **kw)
        for why, err, out, rc, verdict, words in ANSWERS:
            write(os.path.join(root, "err"), err)
            write(os.path.join(root, "out"), out)
            write(fake, f"#!/bin/sh\ncat {root}/err >&2\ncat {root}/out\n"
                  + (f"exit {rc}\n" if rc is not None else "exec sleep 30\n"), 0o755)
            v = hosts.check_agent(hosts.read_host("h9"))
            check(f"what answers a host's key: {why}: {verdict}", v["verdict"] == verdict and words in v["why"], v)
            got, shown, _e = run("status", "h9", "--json")
            st = json.loads(shown)
            gone = not os.path.exists(keyf)
            check(f"...host status: this Mac's key {'deleted, REMOVE THE LINE NOW' if verdict == 'remove' else 'kept'}"
                  + (", and to try again" if verdict == "again" else ""),
                  gone == (verdict == "remove") == bool(st.get("key_deleted")) == ("REMOVE THE LINE NOW" in st.get("problem", ""))
                  and got == (0 if verdict == "ok" else 1) and os.path.exists(hostfile)
                  and (verdict != "again" or "this Mac's key for it stays" in st["problem"]
                       and "metacomputer host status h9" in st["problem"]), (got, st, gone))
            a_host(hosts, "h9")                         # (its key again, where the row's answer cost it)
            got, shown, said = run(*add)
            gone = not os.path.exists(keyf)
            check("...host add: " + {"ok": "works", "pending": "not working yet, the key kept", "again": "not working yet, the "
                                     "key kept", "remove": "REMOVE THE LINE NOW, nothing kept"}[verdict],
                  got == {"ok": 0, "remove": 1}.get(verdict, 3) and gone == (verdict == "remove")
                  and os.path.exists(hostfile) == (verdict != "remove") and said.startswith("metacomputer: REMOVE THE LINE NOW")
                  == (verdict == "remove") and ("Not working yet" in shown) == (verdict in ("pending", "again")),
                  (got, shown[-400:], said[-400:], gone))
            a_host(hosts, "h9")


def provider_made(td):
    """A host a provider made for this Mac (its settings' HOST_PROVIDER): host add run again on it keeps every setting it
    had, so it stays that provider's to end and to bill, and it's never just forgotten here."""
    from cloud import manifests, registry
    from hostkit import computer
    prov = next(p for p in registry.PROVIDERS if manifests.cli(p)["mac_host_os"])
    label = manifests.manifest(prov)["label"]
    ok = {"verdict": "ok", "answer": json.loads(a_hello()), "why": ""}
    bad = {"verdict": "remove", "answer": None, "why": "something else answered"}
    no_hooks = type("R", (), {"hooks_for": staticmethod(lambda p, need=None: None)})
    with hosts_apart(td, "made") as (hosts, root, run):
        # (its own way to be there, for host_billing's settings of a computer on it)
        billing = lambda name: computer.host_billing(no_hooks, {"SSH_HOST": name, "VM_NAME": "w1"})      # noqa: E731
        add = a_host(hosts, "made-1", HOST_PROVIDER=prov)
        f, keyf = hosts.host_file("made-1"), os.path.join(hosts.key_dir("made-1"), "controller")
        before = open(f).read()
        hosts.check_agent = lambda h: ok
        rc, out, err = run(*add)
        check("host add again on a host a provider made: every setting it had is kept, HOST_PROVIDER among them",
              rc == 0 and open(f).read() == before and f"HOST_PROVIDER={prov}\n" in before, (rc, err, open(f).read()))
        rc, out, err = run("made-by", "made-1")
        check("...so it's still that provider's: made-by says so, host remove hands it on, and its computers' billing says "
              "it's billed", out.strip() == prov and run("remove", "made-1")[0] == 1 and os.path.exists(f)
              and label in str(billing("made-1")), (out, err, billing("made-1")))
        # What an earlier version left: the five settings alone, its HOST_PROVIDER dropped by a host add run again.
        write(f, before.replace(f"HOST_PROVIDER={prov}\n", ""), 0o600)
        write(os.path.join(root, ".run-hosts", "made-1", "remote.json"),
              json.dumps({"provider": prov, "controller": "abc123", "state": "ready"}), 0o600)
        rc, out, err = run("made-by", "made-1")
        rm = run("remove", "made-1")
        check("a host whose settings lost HOST_PROVIDER that way: its record still says who made it (made-by, host remove, "
              "host list, its computers' billing)", out.strip() == prov and rm[0] == 1 and f"made by {label}" in rm[2]
              and os.path.exists(f) and json.loads(run("list", "--json")[1])["hosts"][0]["made_by"] == prov
              and label in str(billing("made-1")), (out, rm, billing("made-1")))
        rc, out, err = run(*add)
        check("...and host add writes it back", rc == 0 and open(f).read() == before, open(f).read())
        # Your own host under the name of one a provider made before: its record isn't this host's.
        a_host(hosts, "made-1")
        write(f, open(f).read().replace("abc123", "own789"), 0o600)
        rc, out, err = run("made-by", "made-1")
        check("another host under that name (its own controller id) isn't the provider's", rc == 0 and out == ""
              and billing("made-1") is None, (rc, out, err))
        os.remove(f)
        a_host(hosts, "made-1", HOST_PROVIDER=prov)
        # Unsafe, with no computer of this checkout's on it: its key goes, the host stays (it bills until it's ended).
        hosts.check_agent = lambda h: bad
        rc, out, err = run(*add)
        check("host add that finds a provider's host's line unsafe: REMOVE THE LINE NOW first and the key deleted, but the "
              "host isn't forgotten: its settings stay, and it says who bills it and what ends it", rc == 1
              and err.startswith("metacomputer: REMOVE THE LINE NOW") and not os.path.exists(keyf) and os.path.exists(f)
              and open(f).read() == before and label in err and "metacomputer host remove made-1" in err, (rc, err[-700:]))
        a_host(hosts, "made-1", HOST_PROVIDER=prov)
        rc, out, err = run("status", "made-1", "--json")
        st = json.loads(out)
        check("...host status says the same", st.get("key_deleted") is True and label in st["problem"]
              and "metacomputer host remove made-1" in st["problem"] and open(f).read() == before, st)
        rc, out, err = run("status", "made-1", "--json")
        st = json.loads(out)
        check("...and, asked again without its key, still says what ends it (nobody can add a new line there)", rc == 1
              and "no key for it" in st["problem"] and "metacomputer host remove made-1" in st["problem"]
              and "new key and line" not in st["problem"], st)

        def asked(name):
            try:
                return f"answered: {hosts.run_request(hosts.read_host(name), 'list')}"
            except hosts.Refused as e:
                return str(e)
        why = asked("made-1")
        check("...and so does any request to it, a computer's there (a start, a build)", "no key for the host" in why
              and label in why and "metacomputer host remove made-1" in why and "new key and line" not in why, why)
        hosts.drop_key(a_host(hosts, "h7")[1])
        why = asked("h7")
        check("...while for your own host without its key it's host add again, with every setting it has",
              "no key for the host" in why and "metacomputer host add h7 --ssh" in why and "--checkout" in why
              and "new key and line" in why, why)
        # A computer's settings that can't be read are no reason to say nothing, nor to forget the host.
        add = a_host(hosts, "h8")
        write(os.path.join(root, "config", "vms", "x.env"), "VM_NAME=x\nPLACE=$(which host)\n")
        rc, out, err = run(*add)
        check("host add that finds a line unsafe while a computer's settings here can't be read: REMOVE THE LINE NOW and the "
              "key deleted all the same, and the host's settings stay (a computer may be on it)", rc == 1
              and err.startswith("metacomputer: REMOVE THE LINE NOW") and "couldn't be read" in err
              and not os.path.exists(os.path.join(hosts.key_dir("h8"), "controller")) and os.path.exists(hosts.host_file("h8")),
              (rc, err[-700:]))


def pre_empted(td):
    """An sshd whose ForceCommand runs instead of the line's command: host add says REMOVE THE LINE NOW, and keeps
    nothing."""
    host = Host(td, "h4")
    sd = sshd_probe(td, "sshd-fc", extra=("ForceCommand /bin/echo pre-empted",))
    check("a third user-level sshd, with a ForceCommand (it runs instead of every key's command)", sd is not None)
    if sd is None:
        host.close()
        return
    try:
        c = Controller(td, "ctl-fc", host.home)
        user = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        fp = re.search(r"SHA256:\S+", subprocess.run(["/usr/bin/ssh-keygen", "-lf", os.path.join(sd["dir"], "hostkey.pub")],
                                                    capture_output=True, text=True).stdout).group()
        args = ("host", "add", "hf", "--ssh", f"{user}@127.0.0.1", "--port", str(sd["port"]), "--checkout", host.co,
                "--python", PY, "--fingerprint", fp)
        rc, out, err = c.at_terminal(*args[1:])
        line = [ln for ln in out.splitlines() if ln.startswith("command=")]
        check("host add there, before the line is added: not working yet (exit 3), its settings kept for the next run",
              rc == 3 and line and os.path.exists(os.path.join(c.co, "config", "hosts", "hf.env")), (rc, out, err))
        write(os.path.join(sd["dir"], "authorized_keys"), line[0] + "\n", 0o600)
        rc, out, err = c.run(*args)
        kd = os.path.join(host.home, ".ssh", "metacomputer@hosts", "hf")
        check("host add once the line is there, and sshd's ForceCommand answers instead of the agent: REMOVE THE LINE "
              "NOW, first and plainly, with why (exit 1)", rc == 1 and err.startswith("metacomputer: REMOVE THE LINE NOW from ")
              and "metacomputer-controller-" in err and "isn't the host agent the line names" in err
              and "pre-empted" in err and "ForceCommand" in err
              and "restart Remote Login after changing sshd's settings" in err, (rc, err))
        check("...and the host isn't saved: its settings and this Mac's key for it are gone (the line is useless now)",
              not os.path.exists(os.path.join(c.co, "config", "hosts", "hf.env")) and not os.path.exists(kd)
              and "the host wasn't saved" in err, (os.listdir(os.path.join(c.co, "config", "hosts")), err))
    finally:
        stop_sshd(sd)
        host.close()


def main():
    grammar()
    td = tempfile.mkdtemp(prefix="mcho-", dir="/tmp")      # short: Unix socket paths on macOS
    try:
        doctor_checks(td)
        agent_answers(td)
        provider_made(td)
        ask_deadlines(td)
        agent_requests(td)
        macos_live_view(td)
        rfb_type_checks()
        hosted_settings(td)
        controller_and_sshd(td)
        env_through_sshd(td)
        selective_env(td)
        listener_settings(td)
        pre_empted(td)
        left = running(td)
        check("nothing that these checks started still runs", left == [], left)
    finally:
        for p in running(td, 0):
            stop_pid(p)
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{COUNT[0]} checks; {'all passed' if not FAILS else str(len(FAILS)) + ' failed: ' + ', '.join(FAILS)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
