#!/usr/bin/env python3
"""A refused `metacomputer build` changes nothing (scripts/build-vm.sh), and `build --replace` asks, saves and only then
deletes. No VM: a fake Lume reports that the VM exists, in a temporary SSH folder laid out as after a finished build
(the host key's private half deleted, known_hosts pinning the VM's key).

    python3 tests/test_build_refusals.py

Each refusal (the VM exists without --replace; a bad EXTRA_PACKAGES or VIRTUAL_AUDIO,
with or without --replace) must leave the host key, every other key and known_hosts
exactly as they were, so SSH to the existing VM keeps working.

`build --replace` (replace_checks) runs in a copy of the checkout whose downloads and tools are stand-ins, with a runner
that keeps its VMs in a file and never makes one (so each build ends right after the deletes) and a stand-in for the VM
over SSH. It must name the VM and say what's lost, ask (or take --yes, and refuse without a terminal), and before it
deletes anything finish a running recording, copy the VM's recordings whole and see both VMs stopped. When it can't, the
VM, its keys, known_hosts and its features file are as they were. Only from the VM of a build that didn't finish is what
can't be copied given up.

The build's last steps (last_steps) run in the same kind of copy, with a VM that is made, set up and ready at once. One
that doesn't stop gets no baseline, but what this Mac keeps of a VM that's built is there (what it can do, which version
built it, no private host key), and `metacomputer baseline` finishes the build. A build that fails before its VM is
finalized claims none of that.
"""
import hashlib
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "tests"))
import userterm  # noqa: E402
from test_multi_vm import Box, PY, vm, write  # noqa: E402

BUILD = os.path.join(LAB, "scripts", "build-vm.sh")
FAILS = []

# The VM over SSH. Only what `build --replace` needs of it is answered: the copy of its recordings and their listing run on
# this Mac with HOME at FAKE_HOME, and its power-off stops it, as the guest's own does; anything else is refused, and
# everything is with FAKE_SSH=down (a VM that doesn't answer). With FAKE_GUEST (its guest-status) it's the VM a build is
# making: whatever the build asks of it works, without running, but for the check that it's finalized with FAKE_FINALIZE=no.
# Each is logged beside the runner's calls, in order.
VM_SSH = r'''#!/usr/bin/env python3
import json, os, sys, time
cmd, state = sys.argv[-1], os.environ["FAKE_STATE"]
what = ("poweroff" if "metacomputer-admin poweroff" in cmd
        else "recorder-stop" if sys.argv[-2:] == ["/opt/metacomputer/bin/desktop-record", "stop"]
        else "list" if "-printf" in cmd else "copy" if cmd.startswith("if cd ~/metacomputer-runs") else "other")
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(f"ssh {what}\n")
if os.environ.get("FAKE_SSH") == "down":
    sys.exit(255)
if what == "poweroff" and not os.environ.get("FAKE_STAYS"):
    d = json.load(open(state))
    for v in d:
        if not v["name"].endswith("-baseline"):
            v["status"] = "stopped"
    json.dump(d, open(state + ".new", "w"))
    os.replace(state + ".new", state)
if what in ("copy", "list"):
    os.execve("/bin/bash", ["bash", "-c", cmd], dict(os.environ, HOME=os.environ["FAKE_HOME"], COPYFILE_DISABLE="1"))
if os.environ.get("FAKE_GUEST"):
    if "boot_id" in cmd:
        print(time.time_ns())                            # it has restarted since the last time it was asked
    elif cmd.endswith("/guest-status"):
        print(os.environ["FAKE_GUEST"])
    sys.exit(1 if "/finalized" in cmd and os.environ.get("FAKE_FINALIZE") == "no" else 0)
sys.exit(0 if what == "poweroff" else 255)
'''


# What a build does to a real VM on this Mac, replaced in the copy of the checkout: its disk, its seed, its start.
GUEST_STEPS = r'''
gs_ubuntu_lume_disk() { :; }
gs_ubuntu_lume_seed() { echo "a seed disk" > "$RUN_DIR/seed.iso"; }
gs_ubuntu_lume_progress() { echo DONE; }
gs_ubuntu_lume_done() { echo done >> "$RUN_DIR/lume-done"; }
'''
VM_STEPS = r'''
netgw_start() { :; }; netgw_stop() { :; }
vm_start() {
  "$PY" -c 'import json, os, sys
p = os.environ["FAKE_STATE"]; d = json.load(open(p))
json.dump([dict(v, status="running") if v["name"] == sys.argv[1] else v for v in d], open(p, "w"))' "$1"
}
'''


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def snapshot(d):
    return {n: hashlib.sha256(open(os.path.join(d, n), "rb").read()).hexdigest() for n in sorted(os.listdir(d))}


def main():
    td = tempfile.mkdtemp(prefix="mcomp-build-")
    try:
        run(td)
        replace_checks(td)
        last_steps(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


def at_terminal(argv, env, answers=(), timeout=240):
    """ARGV at the user's own terminal (its input, output and errors), no agent session above it (tests/userterm.py). Each
    (WORDS, REPLY) of ANSWERS is typed once those words show. (exit status, what it printed)."""
    m, s = pty.openpty()
    p = userterm.spawn(argv, env=env, stdin=s, stdout=s, stderr=s)
    os.close(s)
    out, left, end = b"", list(answers), time.time() + timeout
    try:
        while time.time() < end:
            ready = select.select([m], [], [], 0.1)[0]
            if ready:
                try:
                    chunk = os.read(m, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            if left and left[0][0].encode() in out:
                os.write(m, left.pop(0)[1].encode() + b"\n")
            elif not ready and p.poll() is not None:
                break
        return p.wait(max(1.0, end - time.time())), out.decode(errors="replace").replace("\r\n", "\n")
    finally:
        os.close(m)


class Old:
    """A checkout copy with a finished VM for `build --replace` to replace: its keys and known_hosts (the host key's private
    half gone, as after a build), its features file, its baseline, and a recording inside it."""

    def __init__(self, td, tag, name="mainvm", main=True):
        self.b = b = Box(td, tag)
        self.name, self.main = name, main
        room = "IMPORT_MIN_FREE_GB=0\n"
        if main:
            b.settings("config/local.env", f"VM_NAME={name}\nBASELINE_NAME={name}-baseline\n{room}")
        else:
            b.settings(f"config/vms/{name}.env", f"SSH_PORT=2401\nVNC_PORT=6101\n{room}")
        for f in ("build-tools.sh", "fetch-artifacts.sh"):
            write(os.path.join(b.co, "scripts", f), '#!/bin/bash\neval "${STUB_WORK:-}"\n', 0o755)
        own = os.path.join(b.root, "stand-ins")
        write(os.path.join(own, "ssh"), VM_SSH.replace("/usr/bin/env python3", PY), 0o755)
        write(os.path.join(own, "sleep"), "#!/bin/sh\nexit 0\n", 0o755)      # what waits for a VM to stop looks again at once
        inside = os.path.join(b.root, "vm-home")
        self.recorded = "a recording" * 300
        write(os.path.join(inside, "metacomputer-runs", "demo", "recording.mp4"), self.recorded)
        self.extra = {"PATH": own + ":" + b.env()["PATH"], "FAKE_HOME": inside, "FAKE_NO_CREATE": "1",
                      "MCOMP_STOP_DEADLINE": "2", "MCOMP_SYNC_IDLE": "20"}
        self.ssh = os.path.join(b.home, ".ssh", "metacomputer" if main else f"metacomputer-{name}")
        self.run_dir = os.path.join(b.co, ".run" if main else f".run-vms/{name}")
        os.makedirs(self.ssh, mode=0o700)
        os.makedirs(self.run_dir)
        for k in ("admin", "ops", "mcp", "fill", "proxy", "hostkey"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", os.path.join(self.ssh, k)], check=True)
        os.remove(os.path.join(self.ssh, "hostkey"))
        write(os.path.join(self.ssh, "known_hosts"), f"[127.0.0.1]:{2277 if main else 2401} "
              + " ".join(open(os.path.join(self.ssh, "hostkey.pub")).read().split()[:2]) + "\n")
        write(os.path.join(self.ssh, "guest-features"), "storage=1\nbuild=earlier\n")
        self.files = {n: open(os.path.join(self.ssh, n), "rb").read() for n in os.listdir(self.ssh)}
        self.keys = snapshot(self.ssh)
        self.marker = os.path.join(self.run_dir, f"build-unfinished-{name}")
        self.recording = os.path.join(self.run_dir, "manual-recording")
        self.copy = os.path.join(b.co, "recordings", "guest-runs", "demo", "recording.mp4")
        self.watcher = None
        self.set()

    def set(self, running=True, vms=("", "-baseline"), unfinished=False):
        """All as it was: the VM (running, or not) and its baseline, or only those of VMS; the marker of a build that didn't
        finish only when UNFINISHED; nothing copied yet."""
        for n in set(os.listdir(self.ssh)) - set(self.files):
            os.remove(os.path.join(self.ssh, n))
        for n, was in self.files.items():
            with open(os.path.join(self.ssh, n), "wb") as f:
                f.write(was)
        for v in vms:
            os.makedirs(os.path.join(self.b.storage, self.name + v), exist_ok=True)
        self.b.set_vms([vm(self.name + v, "running" if running and not v else "stopped") for v in vms])
        for p in (self.marker, self.recording):
            if os.path.exists(p):
                os.remove(p)
        if unfinished:
            write(self.marker, f"started=20261201-120000\nvm={self.name}\n")
        shutil.rmtree(os.path.join(self.b.co, "recordings"), ignore_errors=True)

    def used_by(self, bridge, ago=0):
        """The claim of another session that acts in the VM now, or did AGO seconds ago, held by the process BRIDGE: its path."""
        path, now = os.path.join(self.run_dir, "owners", f"{bridge.pid}.json"), time.time() - ago
        write(path, json.dumps({"bridge_pid": bridge.pid, "claude_pid": 999999, "cwd": "/another/project", "started": now,
                                "last_call": now, "last_tool": "click"}))
        return path

    def handed_over(self, by=None):
        """The user has the VM: an open handoff (as lib/handoff.py writes one), for which the session BY waits, if any: its path."""
        path, now = os.path.join(self.run_dir, "owners", "handoff.state"), time.time()
        write(path, json.dumps({"v": 1, "id": "h-0123456789ab", "status": "open", "why": "login", "say": "sign in", "opened": now,
                                "deadline": now + 1800, "timeout_s": 1800, "cwd": "/its/project", "claude_pid": by}), 0o600)
        return path

    def watch(self):
        """A stand-in for the VM's event watcher, under the name and the pid file the command looks for."""
        self.watcher = subprocess.Popen([PY, "-c", "import time; time.sleep(600)", "events.py watch"], start_new_session=True)
        write(os.path.join(self.run_dir, "events-watcher.pid"), str(self.watcher.pid))

    def cmd(self, *args):
        return [self.b.mc, *(() if self.main else ("--vm", self.name)), *args]

    def env(self, **extra):
        return self.b.env(**{**self.extra, **extra})

    def build(self, *args, **extra):
        """`metacomputer build ARGS` with no terminal: its exit status, what it said, and what was asked of the runner and the
        VM, in order (without the listings)."""
        r = subprocess.run(self.cmd("build", *args), env=self.env(**extra), capture_output=True, text=True, timeout=300,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr, self.asked()

    def asked(self):
        """The first words of each: "ssh copy", "stop mainvm", "delete mainvm-baseline", "create mainvm"."""
        return [" ".join(ln.split()[:2]) for ln in open(self.b.log).read().splitlines()
                if ln.split()[0] in ("ssh", "stop", "delete", "create")]

    def untouched(self, *vms):
        """The VM and its baseline there (or only VMS), its keys, known_hosts and features file as they were, and no marker of
        a build under way."""
        return (sorted(self.b.vms()) == sorted(vms or (self.name, self.name + "-baseline"))
                and snapshot(self.ssh) == self.keys and not os.path.exists(self.marker))

    def close(self):
        if self.watcher is not None:
            if self.watcher.poll() is None:
                self.watcher.kill()
            self.watcher.wait()
        self.b.close()


def in_order(asked, *steps):
    """Each of STEPS is in ASKED, each after the one before."""
    at = [asked.index(s) if s in asked else -1 for s in steps]
    return -1 not in at and at == sorted(at)


def bare(out):
    """Commands OUT tells the user to type that name no computer, where they'd reach the main (or the default) one."""
    return re.findall(r"metacomputer (?:build|reset|baseline|start|stop|status|recordings|record)\b[^,;)]*", out)


def replace_checks(td):
    gone = ("delete mainvm", "delete mainvm-baseline", "create mainvm")
    old = Old(td, "replace")
    try:
        print("\nbuild --replace: what it asks")
        rc, out, asked = old.build("--replace")
        check("with no terminal and no --yes it's refused, naming the VM and its baseline and saying that everything in them "
              "is lost", rc != 0 and "'mainvm'" in out and "'mainvm-baseline'" in out and "is lost" in out
              and "--yes" in out, (rc, out[-700:]))
        check("...with nothing stopped, copied or deleted, and its keys as they were", asked == [] and old.untouched(),
              (asked, old.b.vms()))
        rc, out = at_terminal(old.cmd("build", "--replace"), old.env(), [("[y/N]", "n")])
        check("at the user's terminal it asks; anything but y leaves everything as it was", rc != 0 and "'mainvm'" in out
              and "nothing was deleted" in out and old.asked() == [] and old.untouched(), (rc, out[-700:], old.asked()))
        rc, out = at_terminal(old.cmd("build", "--replace"), old.env(), [("[y/N]", "y")])
        check("...and y goes ahead", "[y/N]" in out and in_order(old.asked(), "ssh copy", *gone), (rc, out[-700:], old.asked()))
        for flag in ("--yes", "--discard-unsynced"):
            rc, out, asked = old.build(flag)
            check(f"{flag} without --replace is a usage error", rc == 2 and "nothing was run" in out, (rc, out[-300:]))
        old.set(running=False)
        rc, out, asked = old.build("--replace")
        check("a stopped VM: the question says that recordings still in it aren't copied, and how to keep them", rc != 0
              and "is stopped" in out and "metacomputer recordings --sync" in out and asked == [] and old.untouched(),
              (rc, out[-700:], asked))
        for state in (False, True):
            old.set(running=state, vms=("",), unfinished=True)
            rc, out, asked = old.build("--replace")
            check(f"a build that didn't finish, its VM {'running' if state else 'stopped'}: the question says so, names no baseline, "
                  "and says that recordings in it that can't be copied are lost, not that they're copied first", rc != 0
                  and "'mainvm'" in out and "didn't finish" in out and "'mainvm-baseline'" not in out and "can't be copied" in out
                  and "copied here first" not in out and "recordings --sync" not in out and asked == [], (rc, out[-700:], asked))
        old.set(vms=("-baseline",))
        rc, out, asked = old.build("--replace")
        check("only its baseline there: the question names that alone, and `reset`, which makes the VM again from it", rc != 0
              and "Delete the baseline 'mainvm-baseline'" in out and "metacomputer reset" in out and asked == []
              and old.untouched("mainvm-baseline"), (rc, out[-700:], asked))
        for marked in (False, True):
            old.set(vms=(), unfinished=marked)
            rc, out, asked = old.build("--replace")
            check("nothing there" + (", only the mark of a build that didn't finish" if marked else "") + ": nothing to ask, nothing "
                  "said of recordings, and the build goes ahead", "is lost" not in out and "recordings" not in out
                  and asked == ["create mainvm"], (rc, out[-700:], asked))

        print("\nbuild --replace while another session uses the VM")
        old.set()
        other = subprocess.Popen(["sleep", "600"])          # the other session's bridge
        try:
            claim = old.used_by(other)
            rc, out, asked = old.build("--replace", "--yes")
            check("refused, even with --yes, with nothing stopped or deleted: it says what to do", rc != 0 and asked == []
                  and old.untouched() and "another session is using mainvm" in out and "/another/project" in out
                  and "metacomputer who" in out and "build --replace --override" in out, (rc, asked, out[-700:]))
            rc, out = at_terminal(old.cmd("build", "--replace"), old.env(), [("[y/N]", "y")])
            check("...before it asks anything", rc != 0 and "[y/N]" not in out and old.asked() == [] and old.untouched(),
                  (rc, old.asked(), out[-700:]))
            os.replace(claim, claim + ".later")
            rc, out, asked = old.build("--replace", "--yes", STUB_WORK=f"[ ! -e '{claim}.later' ] || mv '{claim}.later' '{claim}'")
            check("...and one that takes the VM while the downloads run is seen too", rc != 0 and asked == [] and old.untouched()
                  and "another session is using mainvm" in out, (rc, asked, out[-700:]))
            old.set()
            old.used_by(other)
            rc, out, asked = old.build("--replace", "--yes", "--override")
            check("--override goes ahead, and saves what's in the VM as always", in_order(asked, "ssh copy", "ssh poweroff", *gone),
                  (rc, asked, out[-700:]))
            # During a handoff only the user's own build gets this far: past the handoff, not past a session at work.
            for who, by, ago, its in (("another session at work", None, 0, "/another/project"),
                                      ("the session that waits for them, which hasn't acted for 20 minutes", other.pid, 1200, "/its/project")):
                old.set()
                handoff, claim = old.handed_over(by), old.used_by(other, ago)
                rc, out = at_terminal(old.cmd("build", "--replace", "--yes"), old.env())
                check(f"at the user's own terminal while they have the VM (a handoff), with {who}: refused all the same, with its name",
                      rc != 0 and old.asked() == [] and old.untouched() and its in out and "another session is using mainvm" in out
                      and "build --replace --override" in out and "the user has the computer" not in out, (rc, old.asked(), out[-700:]))
            old.handed_over()
            rc, out = at_terminal(old.cmd("build", "--replace", "--yes"), old.env())
            check("...one that isn't at work any more, nor waits for them, doesn't stop it", in_order(old.asked(), "ssh copy", *gone)
                  and "the user has the computer" not in out, (rc, old.asked(), out[-700:]))
            old.set()
            old.used_by(other)
            rc, out = at_terminal(old.cmd("build", "--replace", "--yes", "--override"), old.env())
            check("...and --override goes ahead then too", in_order(old.asked(), "ssh copy", *gone), (rc, old.asked(), out[-700:]))
            os.remove(handoff)
            os.remove(claim)
        finally:
            other.kill()
            other.wait()
        rc, out, asked = old.build("--override")
        check("--override without --replace is a usage error", rc == 2 and "nothing was run" in out, (rc, out[-300:]))

        print("\nbuild --replace: what it saves, and what it does first")
        old.set()
        old.watch()
        rc, out, asked = old.build("--replace", "--yes")
        check("--yes: the VM's recordings are copied, it's shut down from inside, and only then it and its baseline are "
              "deleted and the new one is made", in_order(asked, "ssh copy", "ssh list", "ssh poweroff", *gone)
              and "stop mainvm" not in asked, (rc, asked, out[-700:]))
        check("...its recording is on this Mac, whole", os.path.exists(old.copy) and open(old.copy).read() == old.recorded,
              os.path.exists(old.copy))
        check("...and its event watcher is ended (start brings it back)", old.watcher.poll() is not None)
        check("...the new VM's host key is made and pinned only then, and a build that doesn't finish is marked",
              os.path.exists(os.path.join(old.ssh, "hostkey")) and snapshot(old.ssh) != old.keys
              and os.path.exists(old.marker) and not os.path.exists(os.path.join(old.ssh, "guest-features")))
        old.set()
        write(old.recording, f"name=demo\nmode=guest\ndir={old.b.root}\nstarted={time.time():.2f}\nfps=20\nquality=standard\n")
        rc, out, asked = old.build("--replace", "--yes")
        check("a desktop recording that runs is finished first", in_order(asked, "ssh recorder-stop", "ssh copy", "ssh poweroff",
                                                                         *gone), (rc, asked, out[-700:]))
        got, into = {}, os.path.join(old.b.root, "videos")

        def waits(part=""):
            """A desktop recording made in the VM that isn't finished, and what's here of it: PART of its video."""
            shutil.rmtree(into, ignore_errors=True)
            write(old.recording, f"format=2\nid=0a1b2c3d\nname=demo\nmode=guest\ndir={into}\nstarted={time.time():.2f}\nfps=20\n"
                                 "quality=standard\n")
            for what, text in (("unfinished", ""), ("copying", part)):
                write(os.path.join(into, f".demo.0a1b2c3d.{what}.mp4"), text)
        for part in ("", "half a video"):
            old.set()
            waits(part)
            rc, out, asked = old.build("--replace", "--yes", "--discard-unsynced", FAKE_SSH="down")
            got[part] = (in_order(asked, "stop mainvm", *gone), out.count("the VM doesn't have it any more"),
                         open(old.recording).read().split("\n") if os.path.exists(old.recording) else None, sorted(os.listdir(into)),
                         out[-900:])
        none, some = got[""], got["half a video"]
        check("...one that can't be goes with the VM when nothing of it is on this Mac, and is finished later with what is", none[:4]
              == (True, 1, None, []) and some[:2] == (True, 1) and "gone=1" in (some[2] or []) and len(some[3]) == 2, got)
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_SSH="down")
        check("a VM whose recordings can't be copied: refused, neither stopped nor deleted, everything as it was", rc != 0
              and not {"ssh poweroff", "stop mainvm", *gone} & set(asked) and old.untouched(), (rc, asked, old.b.vms()))
        check("...saying what to run to go on without them", "nothing was deleted" in out
              and "build --replace again with --discard-unsynced" in out, out[-700:])
        rc, out, asked = old.build("--replace", "--yes", "--discard-unsynced", FAKE_SSH="down")
        check("...and --discard-unsynced goes on", in_order(asked, "stop mainvm", *gone), (rc, asked, out[-700:]))
        for reply, goes in (("no", False), ("discard", True)):
            old.set()
            rc, out = at_terminal(old.cmd("build", "--replace"), old.env(FAKE_SSH="down"),
                                  [("[y/N]", "y"), ("Type 'discard'", reply)])
            asked = old.asked()
            check(f"...as does typing 'discard' at the terminal, where it asks (typed: {reply})", "Type 'discard'" in out
                  and (in_order(asked, "stop mainvm", *gone) if goes else "delete mainvm" not in asked and old.untouched()),
                  (rc, asked, out[-700:]))

        print("\nbuild --replace of a VM whose build didn't finish")
        unfinished = {"vms": ("",), "unfinished": True}
        old.set(**unfinished)
        rc, out, asked = old.build("--replace", "--yes", FAKE_SSH="down")
        check("what can't be copied from it doesn't stop it: the copy is tried, what's missing is said, and it's deleted and built "
              "again", in_order(asked, "ssh copy", "stop mainvm", "delete mainvm", "create mainvm")
              and "weren't copied in full" in out and "didn't finish" in out, (rc, asked, out[-900:]))
        old.set(**unfinished)
        rc, out = at_terminal(old.cmd("build", "--replace"), old.env(FAKE_SSH="down"),
                              [("[y/N]", "y"), ("Type 'discard'", "no")])
        check("...nor asks a second question at the terminal", "Type 'discard'" not in out
              and in_order(old.asked(), "ssh copy", "stop mainvm", "delete mainvm", "create mainvm"), (rc, out[-900:], old.asked()))
        old.set(**unfinished)
        rc, out, asked = old.build("--replace", "--yes")
        check("...and what can be copied is", in_order(asked, "ssh copy", "ssh poweroff", "delete mainvm") and "weren't copied" not in out
              and os.path.exists(old.copy) and open(old.copy).read() == old.recorded, (rc, asked, out[-700:]))
        old.set(unfinished=True)
        marked = open(old.marker).read()
        rc, out, asked = old.build("--replace", "--yes", FAKE_SSH="down")
        check("a finished VM behind such a marker (its baseline is there: a --replace that got no further than the old VM, then a "
              "reset) is like any other: refused, nothing stopped or deleted", rc != 0 and "nothing was deleted" in out
              and not {"ssh poweroff", "stop mainvm", *gone} & set(asked) and open(old.marker).read() == marked
              and snapshot(old.ssh) == old.keys, (rc, asked, out[-700:]))

        print("\nbuild --replace: when something goes wrong first")
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_STAYS="1")
        check("a VM that doesn't stop: refused, nothing deleted, and it's reached as before (its keys, known_hosts and "
              "features file as they were, no build marked)", rc != 0 and "still running" in out
              and "delete mainvm" not in asked and old.untouched(), (rc, asked, out[-700:]))
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_NO_DELETE="mainvm")
        check("a VM the runner doesn't delete: the same", rc != 0 and "wasn't deleted" in out
              and "delete mainvm-baseline" not in asked and "create mainvm" not in asked and old.untouched(),
              (rc, asked, out[-700:], old.b.vms(), os.path.exists(old.marker)))
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_NO_DELETE="mainvm-baseline")
        check("a baseline it doesn't delete, once the VM is gone: said so, with the command that makes the VM again from it, "
              "whose keys are still the ones here", rc != 0 and "metacomputer reset" in out and "create mainvm" not in asked
              and old.b.vms() == ["mainvm-baseline"] and snapshot(old.ssh) == old.keys and os.path.exists(old.marker),
              (rc, asked, out[-700:], old.b.vms()))
        old.set()
        waits()
        rc, out, asked = old.build("--replace", "--yes", "--discard-unsynced", FAKE_SSH="down", FAKE_NO_DELETE="mainvm-baseline")
        check("...and a recording that only that VM had isn't waited for any more", rc != 0 and old.b.vms() == ["mainvm-baseline"]
              and "the VM doesn't have it any more" in out and not os.path.exists(old.recording) and os.listdir(into) == [],
              (rc, out[-900:], os.path.exists(old.recording), os.listdir(into)))
        old.set(vms=("",))
        appears = (f"{PY} -c 'import json, os; p = os.environ[\"FAKE_STATE\"]; d = json.load(open(p)); "
                   "d += [{\"name\": \"mainvm-baseline\", \"status\": \"stopped\"}] * (len(d) == 1); json.dump(d, open(p, \"w\"))'")
        rc, out, asked = old.build("--replace", "--yes", STUB_WORK=appears)
        check("a baseline that something else makes while the downloads run wasn't asked about: nothing is stopped or deleted",
              rc != 0 and "appeared" in out and asked == [] and old.untouched(), (rc, asked, out[-700:], old.b.vms()))
    finally:
        old.close()

    print("\na VM of config/vms/: every command it's told to type names it")
    old = Old(td, "second", name="second", main=False)
    try:
        rc, out, asked = old.build()
        check("build, with the VM there: refused, naming both ways on", rc != 0 and "metacomputer --vm second reset" in out
              and "metacomputer --vm second build --replace" in out and not bare(out), (rc, out[-500:]))
        other = subprocess.Popen(["sleep", "600"])
        claim = old.used_by(other)
        rc, out, asked = old.build("--replace", "--yes")
        check("--replace while another session uses it", rc != 0 and "metacomputer --vm second who" in out
              and "metacomputer --vm second build --replace --override" in out and not bare(out), (rc, out[-500:]))
        other.kill()
        other.wait()
        os.remove(claim)
        old.set(running=False)
        rc, out, asked = old.build("--replace")
        check("--replace with the VM stopped: the question", rc != 0 and "'second'" in out
              and "metacomputer --vm second recordings --sync" in out and not bare(out), (rc, out[-700:]))
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_SSH="down")
        check("its recordings can't be copied", rc != 0 and "metacomputer --vm second recordings --sync" in out
              and "metacomputer --vm second build --replace again with --discard-unsynced" in out and not bare(out)
              and old.untouched(), (rc, bare(out), out[-700:]))
        old.set()
        rc, out, asked = old.build("--replace", "--yes", FAKE_NO_DELETE="second-baseline")
        check("its baseline isn't deleted", rc != 0 and "metacomputer --vm second reset" in out and not bare(out),
              (rc, bare(out), out[-700:]))
    finally:
        old.close()


def last_steps(td):
    print("\nthe build's last steps")
    old = Old(td, "last", name="second", main=False)
    b = old.b
    with open(os.path.join(b.co, "guests", "ubuntu", "build.sh"), "a") as f:
        f.write(GUEST_STEPS)
    with open(os.path.join(b.co, "scripts", "lib.sh"), "a") as f:
        f.write(VM_STEPS)
    for args in (("init", "-q"), ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty",
                                  "-m", "a version")):
        subprocess.run(["git", "-C", b.co, *args], check=True, capture_output=True)      # which version built a VM is its commit
    checks = json.load(open(os.path.join(LAB, "guests", "ubuntu", "manifest.json")))["health"]["build"]
    guest = {"FAKE_NO_CREATE": None, "FAKE_GUEST": json.dumps({"ready": True, **{k: True for k in checks}})}
    seed, kept = os.path.join(old.run_dir, "seed.iso"), ("vm-build.json", "lume-done")

    def new_build(earlier=False, **extra):
        """A build of the VM where there is none: of an earlier one only its keys are there (and, with EARLIER, the record of
        the version that built it)."""
        old.set(vms=())
        shutil.rmtree(b.storage)
        os.makedirs(b.storage)
        for n in (*kept, "seed.iso"):
            if os.path.exists(os.path.join(old.run_dir, n)):
                os.remove(os.path.join(old.run_dir, n))
        if earlier:
            write(os.path.join(old.run_dir, "vm-build.json"), '{"version": "v0.1.0"}')
        return old.build(**guest, **extra)

    def told():
        """What this Mac has of a VM that's built: which are true of (what it can do, the version that built it, its guest's own
        last step, no private host key left here)."""
        features = os.path.join(old.ssh, "guest-features")
        return (os.path.exists(features) and "storage=1\n" in open(features).read(),
                *(os.path.exists(os.path.join(old.run_dir, n)) for n in kept), not os.path.exists(os.path.join(old.ssh, "hostkey")))

    def baseline(**extra):
        r = subprocess.run(old.cmd("baseline", "--yes"), env=old.env(**guest, **extra), capture_output=True, text=True, timeout=300,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def marker():
        return open(old.marker).read() if os.path.exists(old.marker) else None

    try:
        rc, out, asked = new_build()
        check("a build that works: its baseline is made, and nothing of the build is left", rc == 0 and "build complete" in out
              and sorted(b.vms()) == ["second", "second-baseline"] and told() == (True,) * 4 and marker() is None
              and not os.path.exists(seed), (rc, out[-700:], told(), marker()))
        rc, out, asked = new_build(FAKE_STAYS="1")
        check("a VM that doesn't stop at the build's end: no baseline, and the build says that the VM is built and what makes its "
              "baseline", rc != 0 and "The VM is built, but its baseline wasn't made: once it has stopped, run metacomputer --vm "
              "second baseline" in out and b.vms() == ["second"] and "ssh poweroff" in asked, (rc, out[-700:], b.vms()))
        check("...and it is: what it can do and the version that built it are on record, its guest's last step is done, and its "
              "private host key is off this Mac", told() == (True,) * 4, (told(), out[-900:]))
        check("...while the build isn't over: its marker is there, and the seed disk the VM still has", marker() is not None
              and os.path.exists(seed), marker())
        rc, out, asked = old.build("--replace", **guest)
        check("...build --replace doesn't call it a build that didn't finish", rc != 0 and "Delete the VM 'second'" in out
              and "didn't finish" not in out, out[-600:])
        was = marker()
        n = len(old.asked())
        rc, out, asked = old.build("--replace", "--yes", FAKE_SSH="down")
        check("...and stops when its recordings can't be copied, as for any finished VM", rc != 0 and "nothing was deleted" in out
              and not {"ssh poweroff", "stop second", "delete second"} & set(asked[n:]) and marker() == was,
              (rc, out[-600:], asked[n:], marker()))
        rc, out, asked = old.build("--replace", "--yes", **guest, FAKE_NO_DELETE="second")
        check("...and one that can't delete it leaves that as it was", rc != 0 and "wasn't deleted" in out
              and marker() == was and told() == (True,) * 4, (rc, out[-500:], was, marker()))
        b.set_vms([vm("second", "running")])
        rc, out = baseline(FAKE_STAYS="1")
        check("`baseline` while it still doesn't stop: refused, and the build isn't over", rc != 0 and b.vms() == ["second"]
              and marker() == was and os.path.exists(seed), (rc, out[-500:], marker()))
        b.set_vms([vm("second", "stopped")])
        rc, out = baseline(FAKE_NO_CLONE="1")
        check("...nor when its copy fails", rc != 0 and marker() == was and os.path.exists(seed), (rc, out[-500:], marker()))
        rc, out = baseline()
        check("`baseline` once it has stopped: it's made, and with it the build is complete (no marker, no seed disk)", rc == 0
              and sorted(b.vms()) == ["second", "second-baseline"] and marker() is None and not os.path.exists(seed)
              and told() == (True,) * 4 and "build" in out, (rc, out[-500:], marker(), os.path.exists(seed)))
        write(seed, "someone's")
        rc, out = baseline()
        check("...and the next `baseline` is the usual one", rc == 0 and "second-baseline-prev" in b.vms() and os.path.exists(seed)
              and "build" not in out, (rc, out[-500:], b.vms()))
        rc, out, asked = new_build(FAKE_NO_CLONE="1")
        check("a baseline whose copy fails: the same, saying the same", rc != 0 and "once it has stopped, run metacomputer --vm "
              "second baseline" in out and told() == (True,) * 4 and marker() is not None, (rc, out[-700:], told(), marker()))
        rc, out = baseline()
        check("...and `baseline` completes it", rc == 0 and marker() is None and "second-baseline" in b.vms(), (rc, out[-500:]))

        rc, out, asked = new_build(earlier=True, FAKE_FINALIZE="no")
        check("a build that fails before its VM is finalized claims nothing: no features, no version, no last step; its private "
              "host key and its marker stay", rc != 0 and "finalize" in out and told() == (False,) * 4 and marker() is not None
              and "is built" not in out, (rc, out[-700:], told(), marker()))
        was = marker()
        rc, out, asked = old.build("--replace", **guest)
        check("...build --replace calls it one that didn't finish", rc != 0 and "didn't finish" in out, out[-600:])
        b.set_vms([vm("second", "stopped")])
        rc, out = baseline()
        check("...and a `baseline` of it doesn't make it complete", rc == 0 and marker() == was and os.path.exists(seed)
              and told() == (False,) * 4, (rc, out[-500:], marker(), told()))
        r = subprocess.run(old.cmd("reset", "--yes"), env=old.env(**guest), capture_output=True, text=True, timeout=300,
                           stdin=subprocess.DEVNULL)
        out = r.stdout + r.stderr
        check("...and a VM made again from a baseline (`reset`) is no build in progress", "restored from baseline" in out
              and "second" in b.vms() and marker() is None and not os.path.exists(seed), (r.returncode, out[-700:], marker(), b.vms()))
    finally:
        old.close()


def run(td):
    ssh = os.path.join(td, "ssh")
    os.makedirs(ssh, mode=0o700)
    for k in ("admin", "ops", "mcp", "fill", "proxy", "hostkey"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"test-{k}", "-f", os.path.join(ssh, k)], check=True)
    os.remove(os.path.join(ssh, "hostkey"))          # a finished build deletes the private half
    with open(os.path.join(ssh, "known_hosts"), "w") as f:
        f.write("[127.0.0.1]:2399 " + " ".join(open(os.path.join(ssh, "hostkey.pub")).read().split()[:2]) + "\n")
    before = snapshot(ssh)
    bindir = os.path.join(td, "bin")
    os.makedirs(bindir)
    calls = os.path.join(td, "lume-calls")
    with open(os.path.join(bindir, "lume"), "w") as f:
        f.write("#!/bin/sh\n"
                f"echo \"$*\" >> '{calls}'\n"
                "case \"$1\" in\n"
                "  ls) echo '[{\"name\": \"fake-build-vm\"}, {\"name\": \"fake-build-vm-baseline\"}]' ;;\n"
                "  get) echo '{\"status\": \"stopped\"}' ;;\n"
                # Where it keeps VMs: build-vm.sh's identity check fails closed without it.
                f"  config) printf 'Configured VM storage locations:\\n  - home: {td}/vms (default)\\n' ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n")
    os.chmod(os.path.join(bindir, "lume"), 0o755)

    def build(extra_cfg="", replace=False):
        cfg = os.path.join(td, "test.env")
        with open(cfg, "w") as f:
            f.write(f'VM_NAME=fake-build-vm\nBASELINE_NAME=fake-build-vm-baseline\nLUME="{bindir}/lume"\n'
                    f'SSH_DIR="{ssh}"\nSSH_PORT=2399\nRUN_DIR="{td}/run"\nLOG_DIR="{td}/logs"\n{extra_cfg}\n')
        env = dict(os.environ, MCOMP_CONFIG=cfg, MCOMP_EVENTS_DIR=os.path.join(td, "events"),
                   MCOMP_LOCK_DIR=os.path.join(td, "locks"),   # the build's VM lock: never the real per-user folder
                   PATH=bindir + os.pathsep + os.environ.get("PATH", ""))
        if os.path.exists(calls):
            os.remove(calls)
        return subprocess.run([BUILD] + (["--replace"] if replace else []), env=env, capture_output=True, text=True,
                              timeout=60)

    cases = [
        ("the VM exists, no --replace", "", False, "already exists"),
        ("EXTRA_PACKAGES with a name that isn't a package", 'EXTRA_PACKAGES="gimp ;rm"', False, "EXTRA_PACKAGES"),
        ("...also with --replace", 'EXTRA_PACKAGES="gimp ;rm"', True, "EXTRA_PACKAGES"),
        ("VIRTUAL_AUDIO other than on or off", "VIRTUAL_AUDIO=yes", True, "VIRTUAL_AUDIO"),
    ]
    for what, extra, replace, msg in cases:
        r = build(extra, replace)
        out = r.stdout + r.stderr
        lume_calls = open(calls).read() if os.path.exists(calls) else ""
        check(f"refused: {what}", r.returncode != 0 and msg in out, (r.returncode, out[-400:]))
        check("...the host key, the other keys and known_hosts are unchanged", snapshot(ssh) == before,
              (sorted(set(snapshot(ssh)) ^ set(before)), [n for n in before if snapshot(ssh).get(n) != before[n]]))
        check("...and nothing was stopped or deleted", "delete" not in lume_calls and "stop" not in lume_calls, lume_calls)


if __name__ == "__main__":
    sys.exit(main())
