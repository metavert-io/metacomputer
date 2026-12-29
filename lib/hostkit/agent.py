#!/usr/bin/env python3
"""lib/hostkit/agent.py --controller ID: the one command a controlling Mac's key may run on this Mac (docs/hosts.md).
sshd runs it as that key's forced command, its authorized_keys line (lib/hostkit/words.py key_line):

    command="/usr/bin/env -i PATH=... \"SSH_ORIGINAL_COMMAND=${SSH_ORIGINAL_COMMAND-}\" ... PYTHON -I -E -B
             CHECKOUT/lib/hostkit/agent.py --controller ID",restrict KEY

so it starts with a clean environment (env -i: only the request, where it came from and host add's probe; nothing
else of sshd's or the connecting Mac's), in an isolated Python (-I -E -B), never through bash. It refuses to run with
any other variable (a line that isn't that one). Nothing else that key can do: no shell, no terminal, no forwarding
of any kind.

It reads SSH_ORIGINAL_COMMAND and does only what lib/hostkit/words.py lists (the protocol mchost/1): VMs it keeps for
that controller (list, status, create, start, stop, delete, checkpoints, the baseline of an approved one), and a relay of
one of them's SSH or live view on its own stdin and stdout. Every word is checked against its pattern before anything runs (names, an operating
system, a checkpoint's name; no paths, no options, no shell); an operation that isn't listed is refused. What it does,
it does with this Mac's own metacomputer (bin/metacomputer, as argument lists: never a shell), so everything a person
here gets (the VM's lock, the handoff gate, the 2-VM limit, the gateway) holds for the controller's VMs too.

Each controller's VMs are its own: named ID-NAME here (config/vms/ID-NAME.env, made by this Mac's `vm create`), and
listed in its own folder, .hosted/ID/vms.json (0700), which is the only thing the agent acts on: a VM of this Mac's
owner, or another controller's, is never seen, started, relayed to or deleted through it, whatever its name. The
2-macOS-VM limit counts every VM here (the host owner's too): this Mac's `start` refuses past it.

Every request is logged here (logs/host-agent.log, 0600, a JSON line each: when, which controller, from where, what,
how it ended), refused ones too. Exit status: 0 done, 1 refused or failed (one line on stderr says why), 2 a request
that isn't one."""
import errno
import fcntl
import hashlib
import json
import os
import platform
import pwd
import select
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.dirname(HERE)
LAB = os.path.dirname(LIB)
sys.path.insert(0, LIB)
from hostkit import words as W  # noqa: E402

CLI = os.path.join(LAB, "bin", "metacomputer")
HOSTED = os.path.join(LAB, ".hosted")
LOG = os.path.join(LAB, "logs", "host-agent.log")
CREATE_TIMEOUT_S = 3 * 3600          # a macOS VM's first build downloads Apple's restore image
STEP_TIMEOUT_S = 1800                # start, stop, delete, a checkpoint
FORWARD_CAP = 4 << 20                # bytes of this Mac's own output passed on to the controller per request
RELAY_CHUNK = 65536


class Refused(Exception):
    """A request this agent won't or can't do, in words for the controller and the log."""


class Disowned(Refused):
    """The VM by this name isn't the one made for the controller any more: it was taken off its list (verified)."""


# --- the log ----------------------------------------------------------------------------------------------------------
def log(entry):
    """One JSON line in logs/host-agent.log (0600; its folder made 0700 when it's missing), never through a link. A log
    that can't be written doesn't stop the request: it's said on stderr."""
    try:
        d = os.path.dirname(LOG)
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise OSError(errno.EPERM, "the log's folder isn't this account's own")
        fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                raise OSError(errno.EPERM, "the log isn't this account's own")
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)
    except OSError as e:
        tell(2, f"metacomputer host: couldn't write the agent's log ({e.strerror or e})\n", wait=1.0)


def peer():
    """The controller's address, as sshd says it (SSH_CONNECTION's first word), checked to look like one."""
    w = (os.environ.get("SSH_CONNECTION") or "").split(" ")[0]
    return w if w and len(w) <= 45 and all(c in "0123456789abcdefABCDEF.:" for c in w) else None


# --- this controller's folder and its list of VMs ------------------------------------------------------------------
def own_dir(path):
    """A folder of this account's own (made 0700 when it's missing), never a link; Refused otherwise."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Refused(f"{path} isn't a folder of this account's own")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(path, 0o700)
    return path


def controller_dir(controller):
    own_dir(HOSTED)
    return own_dir(os.path.join(HOSTED, controller))


def read_registry(controller):
    p = os.path.join(controller_dir(controller), "vms.json")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd) as f:
        data = f.read(1 << 20)
    try:
        d = json.loads(data)
    except ValueError:
        raise Refused(f"{p} isn't the list this agent writes: look at it on the host") from None
    vms = d.get("vms") if isinstance(d, dict) else None
    if not isinstance(vms, dict):
        raise Refused(f"{p} isn't the list this agent writes")
    return {k: v for k, v in vms.items() if W.vm_name_ok(k) and isinstance(v, dict)
            and v.get("vm") == W.host_vm(controller, k) and W.VM_ID.fullmatch(str(v.get("id") or ""))}


class registry_lock:
    """This controller's list, changed by one request at a time (an flock on .hosted/ID/.lock)."""

    def __init__(self, controller):
        self.path = os.path.join(controller_dir(controller), ".lock")

    def __enter__(self):
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


class vm_lock:
    """One change at a time to one of this controller's VMs: an flock on .hosted/ID/NAME.lock, held by a create from
    its first check to its list's last change, and by a delete, start, stop or checkpoint throughout. Another one
    meanwhile is refused, never kept waiting (a build takes hours)."""

    def __init__(self, controller, name):
        if not W.vm_name_ok(name):
            raise Refused("not a VM's name")
        self.path, self.name = os.path.join(controller_dir(controller), f"{name}.lock"), name

    def __enter__(self):
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.fd)
            raise Refused(f"{self.name} is being made, deleted or changed on this host now (another request): try "
                          "again when that's done") from None
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


HELD = []                      # the descriptors of this Mac's own VM locks this request holds (host_lock): 7, then 8


def cli_lock_dir():
    """The folder this Mac's own metacomputer keeps its locks in (scripts/lib.sh mc_lock_dir): MCOMP_LOCK_DIR when the
    key line sets it (a test's line does; env -i lets nothing else set it), else the per-user temporary folder's
    metacomputer-locks. Made 0700 when it's missing; never a link or another account's."""
    d = os.environ.get("MCOMP_LOCK_DIR") or ""
    if not d:
        try:
            t = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=10,
                               env=child_env(), stdin=subprocess.DEVNULL).stdout.strip().rstrip("/")
        except (OSError, subprocess.SubprocessError):
            t = ""
        d = os.path.join(t or f"/tmp/mcomp-{os.getuid()}", "metacomputer-locks")
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Refused("this Mac's lock folder isn't this account's own: nothing was done")
    return d


class host_lock:
    """This Mac's own lock for its VM HNAME (scripts/lib.sh lock_hold: an flock on LOCKDIR/vm-HNAME.lock, the one its
    build, start, vm delete, restore and checkpoints take), held by this request on descriptor FD (7; a copy's source
    8, after it, the order guests/macos/cli.sh takes them in) from before the VM is verified until the request's last
    step ends, and given to every step it runs on the same descriptor, which lib.sh's lock_fd_held takes as held
    already. So none of this Mac's own commands can delete, rebuild or replace the VM between the check and a step,
    and no step waits on the request (no deadlock: nothing the request runs takes a lock it holds in another way).
    Waited for 10 s (MCOMP_LOCK_WAIT's default), else Refused, naming who holds it."""

    def __init__(self, hname, fd, what):
        if not (0 < len(hname) <= 24 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in hname)):
            raise Refused("not a VM's name on this host")
        self.hname, self.fd, self.what = hname, fd, what

    def __enter__(self):
        try:
            os.fstat(self.fd)
            raise Refused(f"descriptor {self.fd} is in use in this agent: nothing was done")
        except OSError:
            pass
        d = cli_lock_dir()
        path = os.path.join(d, f"vm-{self.hname}.lock")
        f = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(f)
                    try:
                        with open(os.path.join(d, f"vm-{self.hname}.owner")) as o:
                            who = W.shown(" ".join(ln.strip() for ln in o.read(400).splitlines()), 120)
                    except OSError:
                        who = "?"
                    raise Refused(f"this host's own metacomputer is changing {self.hname} now ({who}): nothing was "
                                  "done; try again when that's over") from None
                time.sleep(0.2)
        os.dup2(f, self.fd)                       # inheritable, as lib.sh's exec N>> is
        os.close(f)
        HELD.append(self.fd)
        try:
            private_file(d, f"vm-{self.hname}.owner",
                         f"pid={os.getpid()}\nsince={time.strftime('%H:%M:%S')}\nwhat={self.what}\n")
        except OSError:
            pass
        return self

    def __exit__(self, *exc):
        HELD.remove(self.fd)
        os.close(self.fd)


def write_registry(controller, vms):
    d = controller_dir(controller)
    tmp = os.path.join(d, f".vms.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"controller": controller, "vms": vms}, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(d, "vms.json"))


def change_registry(controller, fn):
    with registry_lock(controller):
        vms = read_registry(controller)
        out = fn(vms)
        write_registry(controller, vms)
        return out


def entry(controller, name, ready=True):
    """This controller's VM `name`, from its list (never another's, never the host owner's), and still the VM made
    for it (verified): Refused when it has none, when the VM by that name here isn't that one any more, or (ready)
    when it isn't made yet."""
    e = read_registry(controller).get(name)
    if e is None:
        raise Refused(f"there's no VM {name} of this controller's on this host")
    verified(controller, name, e)
    if ready and e.get("state") != "ready":
        raise Refused(f"{name} isn't ready on this host ({W.shown(e.get('state') or '?', 20)}): its create didn't "
                      "finish; delete it and create it again")
    return e


def marker(controller, vid):
    """The line this Mac's vm create writes in the settings of a VM kept for CONTROLLER, with the id this agent gave
    it (scripts/vm-commands.sh, MCOMP_HOSTED_VM): whose it is, as this Mac's own commands read it too."""
    return (f"# Kept for a controlling Mac (lib/hostkit/agent.py): controller {controller}, VM id {vid} "
            f"(.hosted/{controller}/vms.json).")


def verified(controller, name, e):
    """E (this controller's list entry for NAME), when the VM by its name here is still the one this agent made for
    it: its settings carry the line vm create wrote with its id, and (once made) its pinned host key is the one its
    build pinned, recorded at create. Anything else (the VM deleted here and another made under the name, its
    settings replaced, it rebuilt) isn't the controller's any more: its entry is dropped, nothing is done to the VM,
    and Disowned. Settings or a key that can't be read say nothing about whose the VM is: Refused, its entry kept (a
    controller that's told there's no such VM forgets it, and nothing would delete it here)."""
    hname = e["vm"]
    why = None
    try:
        fd = os.open(os.path.join(LAB, "config", "vms", hname + ".env"), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as f:
            lines = f.read(1 << 20).splitlines()
    except FileNotFoundError:
        lines = None
    except OSError:
        raise Refused(f"couldn't read {hname}'s settings on this host: nothing was done") from None
    if lines is None:
        if e.get("state") == "ready":
            why = "its settings are gone: it was deleted on this host"
    elif marker(controller, e["id"]) not in lines:
        why = "its settings aren't the ones made for this controller (made again, or replaced, on this host)"
    if why is None and e.get("state") == "ready" and e.get("host_key"):
        try:
            hk = host_key(hname)
        except Refused as x:
            raise Refused(f"{x}: nothing was done") from None
        if hk != e["host_key"]:
            why = "its host key isn't the one its build pinned (rebuilt, or replaced, on this host)"
    if why is None:
        return e
    change_registry(controller, lambda vms: vms.pop(name, None) if vms.get(name, {}).get("id") == e["id"] else None)
    log({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "controller": controller, "from": peer(),
         "op": "forget", "words": {"vm": name}, "rc": 0, "why": why})
    raise Disowned(f"there's no VM {name} of this controller's on this host any more: the VM named {hname} here isn't "
                   f"the one made for it ({why}), so it was taken off this controller's list; nothing was done to it")


# --- this Mac's own metacomputer ---------------------------------------------------------------------------------------
def home():
    """The account's home: its password entry's, unless the key line itself sets HOME (its env -i clears sshd's and
    the connecting Mac's variables, so only the host's owner can: a test's line does), to a folder of this account's."""
    h = os.environ.get("HOME") or ""
    if h.startswith("/") and os.path.isdir(h) and os.stat(h).st_uid == os.getuid():
        return h
    return pwd.getpwuid(os.getuid()).pw_dir


def child_env():
    """The environment this Mac's metacomputer runs in for a request: the account's own home and names, a fixed PATH,
    no default computer (MCOMP_NO_DEFAULT_VM: every command names its VM, and this Mac's own default, even one that
    doesn't resolve, never decides or blocks one of the controller's), nothing else (nothing sshd passed on, nothing
    the controller asked for)."""
    pw = pwd.getpwuid(os.getuid())
    env = {"HOME": home(), "USER": pw.pw_name, "LOGNAME": pw.pw_name, "SHELL": pw.pw_shell or "/bin/sh",
           "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8",
           "MCOMP_NO_DEFAULT_VM": "1"}
    t = os.environ.get("TMPDIR") or ""
    if t.startswith("/") and all(c.isalnum() or c in "/._-" for c in t):
        env["TMPDIR"] = t
    ld = os.environ.get("MCOMP_LOCK_DIR") or ""
    if ld.startswith("/") and all(c.isalnum() or c in "/._-" for c in ld):
        env["MCOMP_LOCK_DIR"] = ld          # (the line's: its steps lock where this agent does)
    return env


OUT_PENDING = 256 << 10           # bytes of a step's output held for a controller that isn't taking them, at most


def run_cli(args, timeout, forward=True, stdin=None, extra=None):
    """bin/metacomputer ARGS (an argument list, never a shell), in a session of its own, its output passed on to the
    controller's stderr as it comes (at most FORWARD_CAP bytes; the controller shows it escaped) and its last lines kept
    for the log. Nothing here blocks on the controller: its stderr is written only as it takes it (non-blocking), what
    it isn't taking is held up to OUT_PENDING bytes and the rest dropped, so the step's own output is always read and
    the step never waits on the controller, nor does anything it holds (this Mac's VM lock: host_lock). One deadline,
    TIMEOUT seconds, for all of it: past it, the step is stopped (SIGTERM, then SIGKILL), and 124 returned (the caller
    refuses, in words, and lets go of its locks). A controller that went away doesn't stop a step: what it does is
    finished, and its list updated. Returns (exit status, the last lines)."""
    p = subprocess.Popen([CLI, *args], stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(child_env(), **(extra or {})),
                         cwd=LAB, start_new_session=True, pass_fds=tuple(HELD))
    if stdin is not None:
        try:
            p.stdin.write(stdin)
            p.stdin.close()
        except OSError:
            pass
    deadline = time.monotonic() + timeout
    sent, tail, gone, buf, pending, out_open = 0, [], not forward, b"", bytearray(), True
    was = None
    if not gone:
        try:
            was = os.get_blocking(2)
            os.set_blocking(2, False)
        except OSError:
            gone = True
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                gone_all = stop_group(p)
                return 124, tail + ["(stopped: it took longer than the agent allows)" if gone_all else
                                    "(stopped: it took longer than the agent allows, but part of it hasn't ended: "
                                    "this Mac's lock on the VM stays held until it does)"]
            if not out_open and p.poll() is not None:
                break
            r, w, _ = select.select([p.stdout] if out_open else [], [2] if pending and not gone else [], [],
                                    min(left, 1.0 if out_open else 0.2))
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    out_open = False
                else:
                    buf += chunk
                    *lines, buf = buf.split(b"\n")
                    for ln in lines:
                        tail = (tail + [W.shown(ln.decode("utf-8", "replace"), 200)])[-12:]
                    if not gone:
                        room = max(0, min(FORWARD_CAP - sent, OUT_PENDING - len(pending)))
                        pending += chunk[:room]               # the rest isn't held: the controller isn't taking it
                        sent += min(len(chunk), room)
            if w and pending:
                try:
                    del pending[:os.write(2, pending[:65536])]
                except BlockingIOError:
                    pass
                except OSError:
                    gone = True          # the controller went away: the step goes on, its result is kept here
                    pending.clear()
        if pending and not gone:
            try:
                os.write(2, pending)                          # what it takes now; the rest is dropped
            except OSError:
                pass
        if buf:
            tail = (tail + [W.shown(buf.decode("utf-8", "replace"), 200)])[-12:]
        return p.wait(), tail
    finally:
        if was is not None:
            try:
                os.set_blocking(2, was)
            except OSError:
                pass


def stop_group(p, grace=3.0):
    """A step past its deadline: SIGTERM its whole process group (it runs in a session of its own: start_new_session),
    GRACE seconds for it to end, then SIGKILL the whole group, whatever its first process did (a wrapper that exits at
    once can leave a worker that ignores SIGTERM, holding this Mac's lock on the VM: descriptors 7 and 8). Then wait
    until no process of the group is left (up to 10 s): True when none is, so nothing of the step holds the lock."""
    def alive():
        p.poll()                                   # (its first process, reaped once it has ended)
        try:
            os.killpg(p.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except OSError:
            return True
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 10.0)):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        end = time.monotonic() + wait
        while time.monotonic() < end and alive():
            time.sleep(0.1)
        if sig == signal.SIGKILL:
            return not alive()
    return False


def tell(fd, text, wait=5.0):
    """TEXT to the controller on FD (1, its answer; 2, its words), as far as it takes it within WAIT seconds: a
    controller that isn't reading never keeps this process (nothing is held by then, but it shouldn't linger)."""
    data, end = text.encode("utf-8", "replace"), time.monotonic() + wait
    try:
        was = os.get_blocking(fd)
        os.set_blocking(fd, False)
    except OSError:
        return
    try:
        while data and time.monotonic() < end:
            try:
                data = data[os.write(fd, data):]
            except BlockingIOError:
                select.select([], [fd], [], max(0.0, end - time.monotonic()))
            except OSError:
                return
    finally:
        try:
            os.set_blocking(fd, was)
        except OSError:
            pass


def settings(hname):
    """The settings of this Mac's VM `hname` (config/vms/HNAME.env, as every helper reads them)."""
    import labconfig
    if not os.path.isfile(os.path.join(LAB, "config", "vms", hname + ".env")):
        raise Refused(f"this host has no settings for {hname} (config/vms/{hname}.env): delete it and create it again")
    env = dict(child_env(), MCOMP_VM=hname)
    s = labconfig.load(env)
    if s.get("VM_NAME") != hname:
        raise Refused(f"config/vms/{hname}.env names another VM")
    return s


def main_settings():
    """This Mac's own settings (config/local.env, else the defaults), as its metacomputer reads them with no VM named."""
    import labconfig
    return labconfig.load(dict(child_env(), MCOMP_NO_DEFAULT_VM="1"))


def lume_path(s=None):
    """The VM runner (a VM's settings' LUME, else this Mac's own), as an absolute path to a program; None when none."""
    hm = home()
    v = (s if s is not None else main_settings()).get("LUME") or "$HOME/.local/bin/mcomp-vm"
    for h in ("${HOME}", "$HOME"):
        v = v.replace(h, hm, 1) if v.startswith(h) else v
    if v.startswith("~/"):
        v = os.path.join(hm, v[2:])
    if not v.startswith("/") or not os.access(v, os.X_OK):
        former = os.path.join(hm, ".local", "bin", "lume-secure")
        return former if os.access(former, os.X_OK) else None
    return v


def lume_list(s=None):
    """The runner's VMs here ({name: {status, os}}), every one of them (the host owner's too): Refused when it can't
    be listed."""
    lb = lume_path(s)
    if lb is None:
        raise Refused("this host has no VM runner (mcomp-vm): ./install.sh on the host installs it")
    try:
        out = subprocess.run([lb, "ls", "--format", "json"], capture_output=True, timeout=60, env=child_env(),
                             stdin=subprocess.DEVNULL)
        rows = json.loads(out.stdout.decode("utf-8", "replace") or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        raise Refused("couldn't list this host's VMs") from None
    if out.returncode != 0 or not isinstance(rows, list):
        raise Refused("couldn't list this host's VMs")
    return {str(r.get("name")): {"status": str(r.get("status") or ""), "os": str(r.get("os") or "")}
            for r in rows if isinstance(r, dict) and r.get("name")}


def limits(vms):
    """[{os, label, max, running}] for each guest that has a limit of VMs running at once on a Mac (its manifest's
    max_running): every VM here of that system counts, whoever's."""
    from guestkit import manifests, registry
    out = []
    for g in registry.GUESTS:
        m = manifests.manifest(g)
        if m.get("max_running"):
            n = sum(1 for v in vms.values() if v["status"] == "running" and v["os"].lower() == str(m["lume_os"]).lower())
            out.append({"os": g, "label": m["label"], "max": int(m["max_running"]), "running": n})
    return out


def os_facts(hname, guest):
    """What the VM runs (lib/guestkit/about.py, from its build's record here)."""
    from guestkit import about
    info = about.of(guest, os.path.join(LAB, ".run-vms", hname), "local")
    return {k: info[k] for k in ("os", "os_label", "os_version", "os_build", "arch")}


def state_of(e, vms):
    if e.get("state") != "ready":
        return e.get("state") or "unknown"
    v = vms.get(e["vm"])
    if v is None:
        return "absent"
    return v["status"] if v["status"] in ("running", "stopped", "starting", "stopping") else "unknown"


def row(name, e, vms):
    out = {"name": name, "id": e["id"], "state": state_of(e, vms), "host_vm": e["vm"]}
    try:
        out.update(os_facts(e["vm"], e["os"]))
    except (KeyError, ValueError, OSError):
        out.update(os=e.get("os"))
    return out


def host_key(hname):
    """The VM's host key as this Mac pinned it at its build (its known_hosts line), "ssh-ed25519 AAAA...". Refused when
    the file can't be read or has none in it."""
    p = os.path.join(home(), ".ssh", f"metacomputer-{hname}", "known_hosts")
    try:
        with open(p) as f:
            for ln in f:
                parts = ln.split()
                if len(parts) >= 3 and W.KEY.fullmatch(f"{parts[1]} {parts[2]}"):
                    return f"{parts[1]} {parts[2]}"
    except OSError:
        pass
    raise Refused(f"couldn't read {hname}'s pinned host key on this host (~/.ssh/metacomputer-{hname}/known_hosts)")


def keys_digest(keys):
    return hashlib.sha256(json.dumps(keys, sort_keys=True).encode()).hexdigest()


def private_file(folder, name, text):
    """FOLDER/NAME holds TEXT, 0600, replaced whole (never through a link)."""
    tmp = os.path.join(folder, f".{name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(folder, name))


# --- the operations -------------------------------------------------------------------------------------------------
def op_hello(controller, w):
    """This host and this controller, as the agent sees them; and what could stand in its line's way here
    (lib/hostkit/doctor.py: the effective settings of the sshd that serves it, from sshd -T, and the login shell), and
    whether host add's probe variable got through sshd (env_from_client: then BASH_ENV and the like would too, into
    the login shell before the line)."""
    from hostkit import doctor
    vms = lume_list()
    return {"protocol": W.PROTOCOL, "features": list(W.FEATURES), "controller": controller, "host": host_facts(),
            "limits": limits(vms),
            "vms": len(read_registry(controller)), "env_from_client": bool(os.environ.get(W.ENV_PROBE)),
            "shell": doctor.shell_name(),
            "checks": [dict({"level": f["level"], "what": W.shown(f["what"], 400)},
                            **({"unsure": True} if f.get("unsure") else {})) for f in doctor.findings()][:20]}


def host_facts():
    out = {"arch": platform.machine() or None, "system": None}
    try:
        v = subprocess.run(["/usr/bin/sw_vers", "-productVersion"], capture_output=True, timeout=10, text=True,
                           env=child_env()).stdout.strip()
        out["system"] = v if v and len(v) <= 20 and all(c.isdigit() or c == "." for c in v) else None
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def op_list(controller, w):
    vms, out = lume_list(), []
    for n, e in sorted(read_registry(controller).items()):
        try:
            verified(controller, n, e)
        except Disowned:
            continue
        except Refused:                 # couldn't be told: still the controller's
            out.append(dict(row(n, e, vms), state="unknown"))
            continue
        out.append(row(n, e, vms))
    return {"vms": out, "limits": limits(vms)}


def op_status(controller, w):
    e = entry(controller, w["vm"], ready=False)
    vms = lume_list()
    out = row(w["vm"], e, vms)
    out["limits"] = limits(vms)
    if e.get("state") == "ready":
        try:
            out["host_key"] = host_key(e["vm"])
        except Refused:
            pass
        out["keys"] = e.get("keys")
    return out


def op_id(controller, w):
    return {"id": entry(controller, w["vm"])["id"]}


def read_stdin_doc():
    data = b""
    while len(data) <= W.MAX_STDIN:
        chunk = os.read(0, 65536)
        if not chunk:
            break
        data += chunk
    if len(data) > W.MAX_STDIN:
        raise Refused(f"create's stdin is {W.MAX_STDIN} bytes at most")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("create's stdin isn't JSON") from None


def op_create(controller, w):
    """A new VM for this controller (module docstring). Everything is checked before anything is written (its keys,
    its live view's password, its name free everywhere here: this controller's list, this Mac's settings, its runner,
    its keys folder), all under the VM's own lock (vm_lock, shared with delete) from the first check to the list's last
    change; once its entry is in the list, a step that fails leaves it "failed", for delete to clean up."""
    from guestkit import manifests, registry
    name, guest, src = w["vm"], w["os"], w.get("from")
    doc = read_stdin_doc()
    keys, password = W.keys_document(doc)
    admin = W.admin_password(doc)
    hname = W.host_vm(controller, name)
    # A live view in the guest needs the controller's password for it; one the runner serves here takes it when the
    # controller gives one (one that doesn't, an older one, leaves the VM's own start to make one, for this Mac only).
    vnc = manifests.has(guest, "guest_vnc")
    runner_vnc = manifests.has(guest, "runner_vnc")
    if vnc and not password:
        raise Refused(f"create: a {manifests.label(guest)} VM's live view needs its password (view_password)")
    if not vnc and not runner_vnc and password is not None:
        raise Refused(f"create: a {manifests.label(guest)} VM has no live view to relay: no view_password")
    if admin is not None and not manifests.has(guest, "admin_password"):
        raise Refused(f"create: a {manifests.label(guest)} VM's build takes no setup admin's password (admin_password)")
    if admin is not None and src is not None:
        raise Refused(f"create: a copy (from={src}) has its source's setup admin and password: no admin_password")
    if src is not None and not registry.has(guest, "cli.sh"):
        raise Refused(f"from={src}: a {manifests.label(guest)} VM isn't made as a copy (its guest has no copies of an "
                      "approved VM)")
    import contextlib
    with contextlib.ExitStack() as locks:
        locks.enter_context(vm_lock(controller, name))
        locks.enter_context(host_lock(hname, 7, f"lib/hostkit/agent.py for the controller {controller}: create {name}"))
        if src is not None:
            locks.enter_context(host_lock(W.host_vm(controller, src), 8, f"lib/hostkit/agent.py for the controller "
                                          f"{controller}: create {name} from {src}"))
        reg = read_registry(controller)
        if name in reg:
            raise Refused(f"this controller has a VM {name} on this host already "
                          f"({W.shown(reg[name].get('state'), 20)}): delete it first")
        if os.path.exists(os.path.join(LAB, "config", "vms", hname + ".env")):
            raise Refused(f"this host has settings for {hname} already, which this controller's list doesn't name: the "
                          "host's owner decides what they are")
        if src is not None:
            se = reg.get(src)
            if se is None or se.get("state") != "ready" or se.get("os") != guest:
                raise Refused(f"from={src}: no {manifests.label(guest)} VM {src} of this controller's is ready on this "
                              "host")
            verified(controller, src, se)
        here = lume_list()
        if hname in here or f"{hname}-baseline" in here:
            raise Refused(f"this host's runner has a VM named {hname} already, which this controller's list doesn't "
                          "name: the host's owner decides what it is")
        ssh_dir = os.path.join(home(), ".ssh", f"metacomputer-{hname}")
        if os.path.lexists(ssh_dir):
            raise Refused(f"this host has keys for {hname} already (~/.ssh/metacomputer-{hname}), which this "
                          "controller's list doesn't name: the host's owner removes them")
        vid = uuid.uuid4().hex

        def add(vms):
            if name in vms:
                raise Refused(f"this controller has a VM {name} on this host already")
            vms[name] = {"vm": hname, "id": vid, "os": guest, "state": "creating", "keys": keys_digest(keys),
                         "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        change_registry(controller, add)          # the first write: from here on, delete cleans up what's left
        try:
            own_dir(os.path.join(home(), ".ssh"))
            own_dir(ssh_dir)
            private_file(ssh_dir, "controller.pub", "".join(f"{r} {keys[r]}\n" for r in W.ROLES))
            if password is not None:
                private_file(ssh_dir, "vnc-pass", password)
            if admin is not None:
                # The build's setup admin's password (the guest's admin_password: its build takes this file as it is,
                # then keeps it in this Mac's login Keychain), the one the controller has: its approvals can be typed
                # from there.
                private_file(ssh_dir, "admin-password", admin)
            # This Mac's vm create writes its settings as a VM kept for this controller (MCOMP_HOSTED_VM): whose it is
            # and its id, keys only, nothing of this Mac's shared, none of this Mac's own choices but its runner
            # (scripts/vm-commands.sh).
            hosted = {"MCOMP_HOSTED_VM": f"{controller} {vid}"}
            if src is not None:
                # A copy of an approved one: made now or not at all (this Mac's vm create, its guest's own way).
                rc, tail = run_cli(["vm", "create", hname, "--os", guest, "--from", W.host_vm(controller, src), "--yes"],
                                   CREATE_TIMEOUT_S, extra=hosted)
            else:
                # Its settings first, then the build.
                rc, tail = run_cli(["vm", "create", hname, "--os", guest, "--no-build", "--yes"], STEP_TIMEOUT_S,
                                   extra=hosted)
                if rc == 0:
                    rc, tail = run_cli(["--vm", hname, "build"], CREATE_TIMEOUT_S)
            if rc != 0:
                raise Refused(f"making {name} on this host failed (exit {rc}): {' | '.join(tail[-3:])}. "
                              f"mchost/1 delete {name} removes what it left")
            hk = host_key(hname)
        except BaseException:
            change_registry(controller, lambda vms: vms[name].update(state="failed")
                            if vms.get(name, {}).get("id") == vid else None)
            raise
        change_registry(controller, lambda vms: vms[name].update(state="ready", host_key=hk))
    out = {"id": vid, "host_vm": hname, "host_key": hk, **os_facts(hname, guest)}
    if registry.has(guest, "cli.sh") and src is None:
        # A guest whose owner approves its driver once (its own approval command): on this Mac's screen, by its owner.
        out["owner_step"] = f"metacomputer --vm {hname} {guest} approve"
    return out


def held(controller, w, op):
    """This controller's lock on its VM (vm_lock), then this Mac's own lock on it (host_lock), for a request that
    changes it: the VM is verified, and every step run, under both."""
    import contextlib
    stack = contextlib.ExitStack()
    stack.enter_context(vm_lock(controller, w["vm"]))
    stack.enter_context(host_lock(W.host_vm(controller, w["vm"]), 7,
                                  f"lib/hostkit/agent.py for the controller {controller}: {op} {w['vm']}"))
    return stack


def op_start(controller, w):
    with held(controller, w, "start"):
        return _start(controller, w)


def _start(controller, w):
    e = entry(controller, w["vm"])
    rc, tail = run_cli(["--vm", e["vm"], "start"], STEP_TIMEOUT_S)
    if rc != 0:
        raise Refused(f"{w['vm']} didn't start on this host (exit {rc}): {' | '.join(tail[-3:])}")
    return {"state": state_of(e, lume_list())}


def op_stop(controller, w):
    with held(controller, w, "stop"):
        return _stop(controller, w)


def _stop(controller, w):
    e = entry(controller, w["vm"])
    rc, tail = run_cli(["--vm", e["vm"], "stop", *(["--force"] if w.get("force") else [])], STEP_TIMEOUT_S)
    if rc != 0:
        raise Refused(f"{w['vm']} didn't stop on this host (exit {rc}): {' | '.join(tail[-3:])}")
    return {"state": state_of(e, lume_list())}


def op_delete(controller, w):
    with held(controller, w, "delete"):
        return _delete(controller, w)


def _delete(controller, w):
    e = entry(controller, w["vm"], ready=False)
    hname = e["vm"]
    if os.path.exists(os.path.join(LAB, "config", "vms", hname + ".env")):
        # Stopped first, the usual way (this Mac's own stop: a handoff of its owner's holds it), so its delete needs no
        # --force (which would also pass over this Mac's own reasons not to: a session on it, its owner's default).
        here = lume_list(settings(hname))
        if here.get(hname, {}).get("status") == "running":
            rc, tail = run_cli(["--vm", hname, "stop"], STEP_TIMEOUT_S)
            if rc != 0:
                raise Refused(f"{w['vm']} couldn't be stopped on this host to delete it (exit {rc}): {' | '.join(tail[-3:])}")
        # Its checkpoints, each by this Mac's own checkpoint --delete (vm delete refuses a VM that has any): all of
        # them, or the VM isn't deleted (what's left is said; the controller's side stays as it is).
        pre = hname + "-ckpt-"
        for label in sorted(n[len(pre):] for n in here if n.startswith(pre)):
            if not W.CHECKPOINT.fullmatch(label):
                raise Refused(f"{w['vm']} has a checkpoint this agent can't name ({W.shown(label, 40)}): the host's owner "
                              "deletes it; nothing was deleted")
            rc, tail = run_cli(["--vm", hname, "checkpoint", "--delete", label, "--yes"], STEP_TIMEOUT_S)
            if rc != 0:
                raise Refused(f"{w['vm']}'s checkpoint {label} wasn't deleted on this host (exit {rc}): "
                              f"{' | '.join(tail[-3:])}; the VM wasn't deleted")
        rc, tail = run_cli(["vm", "delete", hname, "--confirm", hname, "--delete-vault"], STEP_TIMEOUT_S)
        if rc != 0:
            raise Refused(f"{w['vm']} wasn't deleted on this host (exit {rc}): {' | '.join(tail[-3:])}")
    elif hname in lume_list():
        raise Refused(f"this host's runner has {hname} but no settings for it: the host's owner deletes it")
    gone = ["its VM, baseline and checkpoints", "its settings"]
    if forget_vm(controller, hname, e["id"]):
        gone.append("its keys on the host")
    return {"deleted": True, "gone": gone}


def forget_vm(controller, hname, vid):
    """What's left of controller CONTROLLER's VM HNAME (id VID) once it's deleted here, by this agent or by this Mac's
    own vm delete (lib/hostkit/hosted.py): its entry in the controller's list (only that VM's: that name and that id)
    and its keys folder (this Mac's own keys for it and the controller's public ones), which nothing uses any more.
    True when the keys folder was removed."""
    name = hname[len(controller) + 1:] if hname.startswith(controller + "-") else None
    if name is None or not W.vm_name_ok(name) or not W.VM_ID.fullmatch(vid):
        raise Refused(f"{W.shown(hname, 30)} isn't a VM of the controller {W.shown(controller, 10)}'s")
    change_registry(controller, lambda vms: vms.pop(name, None)
                    if vms.get(name, {}).get("vm") == hname and vms.get(name, {}).get("id") == vid else None)
    d = os.path.join(home(), ".ssh", f"metacomputer-{hname}")
    if os.path.isdir(d) and not os.path.islink(d):
        r = subprocess.run([os.path.join(LAB, "scripts", "safe-rmtree.sh"), d], capture_output=True, timeout=60,
                           env=child_env(), stdin=subprocess.DEVNULL)
        return r.returncode == 0
    return False


def op_checkpoint(controller, w):
    if w["action"] == "list":
        return _checkpoint(controller, w)
    with held(controller, w, f"checkpoint {w['action']}"):
        return _checkpoint(controller, w)


def _checkpoint(controller, w):
    e = entry(controller, w["vm"])
    hname, action = e["vm"], w["action"]
    if action == "list":
        pre = hname + "-ckpt-"
        return {"checkpoints": sorted(n[len(pre):] for n in lume_list(settings(hname)) if n.startswith(pre))}
    args = {"save": ["checkpoint", w["label"]], "restore": ["restore", w["label"], "--yes"],
            "delete": ["checkpoint", "--delete", w["label"], "--yes"]}[action]
    rc, tail = run_cli(["--vm", hname, *args], STEP_TIMEOUT_S)
    if rc != 0:
        raise Refused(f"checkpoint {action} {w['label']} of {w['vm']} failed on this host (exit {rc}): "
                      f"{' | '.join(tail[-3:])}")
    return {"done": action, "label": w["label"]}


# --- the relay -------------------------------------------------------------------------------------------------------
def owner_hold(hname):
    """Why the host's owner holds VM HNAME now (their approval sitting at this Mac's terminal, or a handoff here), or
    None: nothing of the controller's reaches it meanwhile, as nothing of an agent's here does (lib/owners.py). A check
    that can't be made counts as a hold."""
    import owners
    owners.OWNERS_DIR = os.path.join(LAB, ".run-vms", hname, "owners")
    try:
        sitting, handoff = owners.open_sitting(), owners.open_handoff()
    except Exception:  # noqa: BLE001  (a check that can't be made never lets a relay through)
        return f"it can't be told whether this host's owner has {hname} now"
    if sitting:
        return f"this host's owner is approving {hname} at the host's own terminal"
    if handoff:
        return f"this host's owner has {hname} now (a handoff on the host)"
    return None


def gateway_port(hname, key):
    """The port on this Mac's 127.0.0.1 where the VM's own gateway forwards its SSH (SSH_PORT) or live view (VNC_PORT):
    only while the VM runs, its gateway is that VM's (its pid file and command line), and that gateway process is the
    one listening there. Never another program's port: a relay reaches the VM, nothing of this Mac's."""
    s = settings(hname)
    why = owner_hold(hname)
    if why:
        raise Refused(f"{why}: nothing reaches it until that's over; try again then")
    port = str(s.get(key) or "")
    if not port.isdigit() or not 1024 <= int(port) <= 65535:
        raise Refused(f"{hname}'s settings give no {key}")
    if lume_list(s).get(hname, {}).get("status") != "running":
        raise Refused(f"{hname} isn't running on this host (mchost/1 start NAME)")
    run_dir = os.path.join(LAB, ".run-vms", hname)
    try:
        with open(os.path.join(run_dir, "netgw.pid")) as f:
            pid = int((f.readline().strip() or "0")[:10])
    except (OSError, ValueError):
        raise Refused(f"{hname}'s gateway isn't running on this host") from None
    try:
        cmd = subprocess.run(["/bin/ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True,
                             timeout=10, env=child_env()).stdout
        who = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), f"-iTCP@127.0.0.1:{port}",
                              "-sTCP:LISTEN", "-t"], capture_output=True, text=True, timeout=10, env=child_env()).stdout
    except (OSError, subprocess.SubprocessError):
        raise Refused(f"couldn't tell whether {hname}'s gateway is the one listening") from None
    if f" -config {run_dir}/gw.json" not in cmd or str(pid) not in who.split():
        raise Refused(f"what listens on 127.0.0.1:{port} isn't {hname}'s gateway: nothing was relayed")
    return int(port), pid


def accepted_by(pid, port, local_port, wait=10.0):
    """True when process PID holds the other end of this process's connection 127.0.0.1:LOCAL_PORT -> 127.0.0.1:PORT
    (lsof: its established socket 127.0.0.1:PORT->127.0.0.1:LOCAL_PORT): the gateway checked a moment ago accepted it
    itself, not a program that took its port since. Looked at for up to WAIT seconds (until it has accepted; lsof can
    be slow on a busy Mac)."""
    want = f"n127.0.0.1:{port}->127.0.0.1:{local_port}"
    deadline = time.time() + wait
    while True:
        try:
            out = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:ESTABLISHED", "-Fn"],
                                 capture_output=True, text=True, timeout=10, env=child_env()).stdout
        except (OSError, subprocess.SubprocessError):
            return False
        if want in out.splitlines():
            return True
        if time.time() >= deadline:
            return False
        time.sleep(0.1)


HOLD_CHECK_S = 2.0                    # how often a relay looks again whether the host's owner holds its VM
RELAY_BUFFER = 256 << 10              # bytes a relay holds for a side that isn't taking them, at most, each way


def relay(where, hname):
    """This process's stdin to 127.0.0.1:PORT and back to its stdout (WHERE: (PORT, the gateway's pid), from
    gateway_port), once the gateway is checked to be the process that accepted the connection (accepted_by: nothing is
    sent or relayed before), until both sides are done, or until the host's owner holds VM HNAME: then it's closed at
    once, what it holds for either side dropped (never delivered), and Refused.

    Nothing in it blocks: every descriptor is non-blocking and one select (at most HOLD_CHECK_S long) drives both
    directions, so the owner's hold (owner_hold) is looked at before the first byte and every HOLD_CHECK_S, whatever
    either side does (one that stops reading, one that floods). What a side isn't taking is held up to RELAY_BUFFER
    bytes; past that, the relay stops reading from the other side until it's taken."""
    port, pid = where
    c = socket.create_connection(("127.0.0.1", port), timeout=10)
    if not accepted_by(pid, port, c.getsockname()[1]):
        c.close()
        raise Refused(f"what took this relay's connection on 127.0.0.1:{port} isn't {hname}'s gateway (another "
                      "program has its port now): nothing was relayed")
    c.setblocking(False)
    blocking = {fd: os.get_blocking(fd) for fd in (0, 1)}
    for fd in (0, 1):
        os.set_blocking(fd, False)
    to_vm, to_ctl = bytearray(), bytearray()       # read from one side, not yet taken by the other
    up = down = 0
    in_open, vm_open, shut_wr = True, True, False
    looked = float("-inf")       # so it looks before the first byte: the checks so far may have taken a while
    try:
        while True:
            now = time.monotonic()
            if now - looked >= HOLD_CHECK_S:
                looked = now
                why = owner_hold(hname)
                if why:
                    raise Refused(f"{why}: the relay was closed (after {up} bytes up, {down} down; "
                                  f"{len(to_vm) + len(to_ctl)} it held dropped), and nothing reaches it until that's over")
            if not in_open and not to_vm and not shut_wr:
                try:
                    c.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                shut_wr = True
            if not vm_open and not to_ctl:
                break                                # the VM's side is done, and all it said is taken
            rl = ([0] if in_open and len(to_vm) < RELAY_BUFFER else []) + \
                 ([c] if vm_open and len(to_ctl) < RELAY_BUFFER else [])
            wl = ([c] if to_vm else []) + ([1] if to_ctl else [])
            r, w, _ = select.select(rl, wl, [], max(0.0, HOLD_CHECK_S - (time.monotonic() - looked)))
            if 0 in r:
                try:
                    data = os.read(0, min(RELAY_CHUNK, RELAY_BUFFER - len(to_vm)))   # never past the cap
                except BlockingIOError:
                    data = None
                if data == b"":
                    in_open = False
                elif data:
                    to_vm += data
                    up += len(data)
            if c in r:
                try:
                    data = c.recv(min(RELAY_CHUNK, RELAY_BUFFER - len(to_ctl)))
                except BlockingIOError:
                    data = None
                if data == b"":
                    vm_open = False
                elif data:
                    to_ctl += data
                    down += len(data)
            if c in w and to_vm:
                try:
                    n = c.send(to_vm[:RELAY_CHUNK])
                    del to_vm[:n]
                except BlockingIOError:
                    pass
            if 1 in w and to_ctl:
                try:
                    n = os.write(1, to_ctl[:RELAY_CHUNK])
                    del to_ctl[:n]
                except BlockingIOError:
                    pass
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        to_vm.clear()
        to_ctl.clear()
        c.close()
        for fd, b in blocking.items():
            try:
                os.set_blocking(fd, b)
            except OSError:
                pass
    return {"up": up, "down": down}


def runner_port(hname):
    """The port on this Mac's 127.0.0.1 where the VM's own runner serves its live view (a guest whose live view the
    runner serves, runner_vnc: mcomp-vm's `run --vnc loopback`): only while the VM runs, the run process is that VM's
    (its pid file, RUN_DIR/lume.pid, and its command line: `run HNAME`, `--vnc loopback`, `--vnc-port VNC_PORT`), and
    that process is the one listening there. As gateway_port: never another program's port, never while the host's
    owner holds the VM."""
    s = settings(hname)
    why = owner_hold(hname)
    if why:
        raise Refused(f"{why}: nothing reaches it until that's over; try again then")
    port = str(s.get("VNC_PORT") or "")
    if not port.isdigit() or not 1024 <= int(port) <= 65535:
        raise Refused(f"{hname}'s settings give no VNC_PORT")
    if lume_list(s).get(hname, {}).get("status") != "running":
        raise Refused(f"{hname} isn't running on this host (mchost/1 start NAME)")
    try:
        with open(os.path.join(LAB, ".run-vms", hname, "lume.pid")) as f:
            pid = int((f.readline().strip() or "0")[:10])
    except (OSError, ValueError):
        raise Refused(f"{hname}'s run process isn't known on this host") from None
    try:
        cmd = subprocess.run(["/bin/ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True,
                             timeout=10, env=child_env()).stdout
        who = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), f"-iTCP@127.0.0.1:{port}",
                              "-sTCP:LISTEN", "-t"], capture_output=True, text=True, timeout=10, env=child_env()).stdout
    except (OSError, subprocess.SubprocessError):
        raise Refused(f"couldn't tell whether {hname}'s runner is the one listening") from None
    line = f" {cmd.strip()} "
    if f" run {hname} " not in line or " --vnc loopback " not in line or f" --vnc-port {port} " not in line:
        raise Refused(f"{hname} runs without its live view on this host (its runner needs mcomp-vm 0.7.2-mcomp.4 or "
                      "later, and its port free when it started): nothing was relayed")
    if str(pid) not in who.split():
        raise Refused(f"what listens on 127.0.0.1:{port} isn't {hname}'s runner: nothing was relayed")
    return int(port), pid


def op_ssh(controller, w):
    hname = entry(controller, w["vm"])["vm"]
    return relay(gateway_port(hname, "SSH_PORT"), hname)


def op_view(controller, w):
    """The VM's live view: its gateway's forward to the guest's VNC (guest_vnc), or its runner's loopback live view
    (runner_vnc). The same relay either way: the same checks, the same caps, closed when the host's owner takes it."""
    from guestkit import manifests
    e = entry(controller, w["vm"])
    if manifests.has(e["os"], "guest_vnc"):
        return relay(gateway_port(e["vm"], "VNC_PORT"), e["vm"])
    if manifests.has(e["os"], "runner_vnc"):
        return relay(runner_port(e["vm"]), e["vm"])
    raise Refused(f"{w['vm']} has no live view to relay ({manifests.label(e['os'])})")


def op_approved(controller, w):
    """After the controller's owner approved a VM through its live view: this Mac's own `--vm ID-NAME GUEST baseline`
    (a guest with its own approval command), which checks the approvals itself (Cua Driver's own check, over this
    Mac's own SSH to the VM) and only when they're all on takes the VM's baseline and keeps it as approved (so a copy,
    create from=NAME, and a reset here keep them). Nothing of the controller's is taken for it: what it says decides
    nothing."""
    from guestkit import registry
    with held(controller, w, "approved"):
        e = entry(controller, w["vm"])
        if not registry.has(e["os"], "cli.sh"):
            raise Refused(f"{w['vm']}'s guest has no approval of its own")
        rc, tail = run_cli(["--vm", e["vm"], e["os"], "baseline"], STEP_TIMEOUT_S)
        if rc != 0:
            raise Refused(f"{w['vm']}'s baseline wasn't taken on this host (exit {rc}): {' | '.join(tail[-3:])}")
        return {"approved": True, "state": state_of(e, lume_list())}


OPS = {"hello": op_hello, "list": op_list, "status": op_status, "id": op_id, "create": op_create,
       "start": op_start, "stop": op_stop, "delete": op_delete, "checkpoint": op_checkpoint,
       "approved": op_approved, "ssh": op_ssh, "view": op_view}
RELAYS = ("ssh", "view")


USAGE = ("usage: lib/hostkit/agent.py --controller ID   (the forced command of a controlling Mac's key in "
         "authorized_keys, started by it with env -i; what it does comes from SSH_ORIGINAL_COMMAND: docs/hosts.md)")
PROG = "lib/hostkit/agent.py"
# The variables it may start with: its key line's (words.LINE_ENV and PATH; HOME and MCOMP_LOCK_DIR when the host's
# owner put them in the line, as a test's does: env -i lets nothing else set them), and what macOS's Python sets for itself under env -i (CoreFoundation's text encoding; PEP 538's LC_CTYPE;
# the Command Line Tools' python3 their SDK's folders). Anything else means it wasn't started by that line.
ENV_OK = {"PATH", "HOME", "MCOMP_LOCK_DIR", *W.LINE_ENV, "__CF_USER_TEXT_ENCODING", "LC_CTYPE", "SDKROOT", "CPATH",
          "LIBRARY_PATH", "MANPATH"}


def env_problem(env=None):
    """Why this process's environment isn't the one its key line gives it, or None."""
    env = os.environ if env is None else env
    extra = sorted(k for k in env if k not in ENV_OK)
    if extra:
        return ("it was started with variables its key line doesn't give it (" + ", ".join(W.shown(k, 30) for k in extra[:8])
                + (", ..." if len(extra) > 8 else "") + "): it runs only from the line `metacomputer host add` prints "
                "(/usr/bin/env -i ... python3 -I -E -B .../lib/hostkit/agent.py), so it does nothing. That account's "
                "authorized_keys line for this controller is another one: its owner replaces it with the printed line")
    if env.get("PATH", W.LINE_PATH) != W.LINE_PATH:
        return f"its PATH isn't its key line's ({W.LINE_PATH}): it does nothing"
    if env.get("LC_CTYPE", "C.UTF-8") not in ("C.UTF-8", "C.utf8", "UTF-8"):
        return "its LC_CTYPE isn't the one Python sets for itself: it does nothing"
    return None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if sys.version_info < (3, 9):
        print("metacomputer host: this host's agent needs Python 3.9 or later (its key line's python3)", file=sys.stderr)
        return 1
    import strictargs
    # (strictargs: -h/--help, an option it doesn't have, a word too many; MCOMP_PARSE_ONLY ends the run here, exit 99)
    a = strictargs.expect(argv, ["--controller ID"], prog=PROG, usage=USAGE, defer=True)
    controller = a.opts.get("--controller") or ""
    if not W.CONTROLLER_ID.fullmatch(controller):
        print(USAGE, file=sys.stderr)
        return 2
    strictargs.parsed(PROG, a.info)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)      # a controller that goes away doesn't cut a build in half
    raw = os.environ.get("SSH_ORIGINAL_COMMAND")
    t0 = time.time()
    base = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "controller": controller, "from": peer()}
    bad = env_problem()
    if bad:
        log(dict(base, op=None, request=W.shown(raw or "", 120), rc=1, why=bad))
        tell(2, f"metacomputer host: {bad}\n")
        return 1
    # No default computer here either (lib/labconfig.py reads this Mac's at import): every request names its VM, and
    # this Mac's own default, even one that doesn't resolve, never decides or blocks one of the controller's.
    os.environ["MCOMP_NO_DEFAULT_VM"] = "1"
    try:
        op, w = W.parse(raw)
    except W.Refused as e:
        log(dict(base, op=None, request=W.shown(raw or "", 120), rc=2, why=str(e)))
        tell(2, f"metacomputer host: {e}\n")
        return 2
    rec = dict(base, op=op, words={k: v for k, v in w.items()})
    if op in RELAYS or op == "create":
        log(dict(rec, phase="start"))
    try:
        out = OPS[op](controller, w)
    except (Refused, W.Refused) as e:
        log(dict(rec, rc=1, why=W.shown(str(e), 300), s=round(time.time() - t0, 1)))
        tell(2, f"metacomputer host: {e}\n")
        return 1
    except Exception as e:  # noqa: BLE001  (said in one line, and logged: never a traceback to the controller)
        log(dict(rec, rc=1, why=f"{type(e).__name__}: {W.shown(e, 200)}", s=round(time.time() - t0, 1)))
        tell(2, f"metacomputer host: {op} failed on this host ({type(e).__name__}); its log: logs/host-agent.log\n")
        return 1
    log(dict(rec, rc=0, s=round(time.time() - t0, 1), **({"bytes": out} if op in RELAYS else {})))
    if op not in RELAYS:
        tell(1, json.dumps(out, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
