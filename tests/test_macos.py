#!/usr/bin/env python3
"""macOS computers without a VM (docs/macos.md): what tests/test_macos_vm.py can't reach or shouldn't need to.

- The 2-running-macOS-VM limit (scripts/lib.sh vm_running_limit_ok), counted from a stand-in runner's list that holds
  VMs this checkout has no settings for: every running VM of that system counts, whoever's; a start that would be the
  third is refused before anything runs; a list that can't be had or read refuses; the default guest has no limit.
- `macos approve`: from an agent it opens a handoff that says what the owner runs and changes nothing (no sitting, no
  start, stop or baseline, no approved mark), and it ends as the handoff and Cua Driver's own check say; on an Ubuntu
  computer, with no VM, or with the VM off it's refused. `macos consents` reads the driver's check as it says it.
- `macos approve` left early, at a real terminal (q, Ctrl-C, the terminal closed, a kill): the setup run it opened, with
  its typing channel and the clipboard shared for it, ends before the computer is let go; one that can't be ended, or
  whose command was killed outright, keeps it held.
- ...and the one-time administrator of `--setup-help none`, its commands run in a stand-in guest (tests/macos_accounts.py):
  switched off however the approval ends, given a new password by the next one, never in a baseline.
- `vm create --os macos --from`: an unapproved source, one whose baseline runs or is missing, and a non-macOS source
  are refused before anything is copied; a running source is not (its baseline is what's copied).
- What else a macOS computer refuses or says without a VM: `view --open` from an agent, `vm create --os macos`'s options
  and places, `vm delete` keeping the setup admin's Keychain item.
- The copy itself (guests/macos/cli.sh gs_macos_clone_from, its runner and guest stood in for): Cua Driver's check
  asked again while it can't tell yet, and no baseline for a copy whose consents it never says are on; a copy that isn't
  finished, whatever stopped it, isn't left running.
- macOS's limit before a copy: with two macOS VMs running, `vm create --from` is refused before anything is copied.
- `record start`, `stop` and `status`: refused on a macOS computer before the guest is asked.
- A handoff on a macOS computer (`macos approve` from an agent, an agent's `handoff`): its own live-view words, and no
  input reset (there's nothing to reset).

A copy of the checkout with its own HOME and tests/test_multi_vm.py's fake runner (with `set`, and a list it can be
told to garble), a stand-in `ssh` first on PATH that answers as a macOS guest would (Cua Driver's permissions check
from a file the test writes; no input-reset program), and a small program named `codex` (tests/userterm.py) standing
in for an agent session. Nothing of this Mac's VMs, settings, keys or Keychain is read or touched.

    python3 tests/test_macos.py
"""
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import macos_accounts  # noqa: E402
import runports  # noqa: E402
import userterm  # noqa: E402
import test_multi_vm as tmv  # noqa: E402
from test_multi_vm import Box, PY, vm, write  # noqa: E402

FAILS, PASSES = [], [0]
TD = tempfile.mkdtemp(prefix="mcmac-", dir="/tmp")       # short: the copies' sockets live under it
ARM = os.uname().machine == "arm64"

# The fake runner, plus `set NAME --network MODE` (what a copy stores) and a list it can be told to garble.
_END = "else:\n    sys.exit(1)\n"
_LS = 'if os.environ.get("FAKE_LS_FAIL") and a[:1] == ["ls"]:\n    sys.exit(1)\n'
RUNNER = (tmv.FAKE_RUNNER
          .replace(_LS, _LS + 'if os.environ.get("FAKE_LS_TEXT") is not None and a[:1] == ["ls"]:\n'
                              '    print(os.environ["FAKE_LS_TEXT"])\n    sys.exit(0)\n', 1)
          .replace(_END, 'elif a[:1] == ["set"] and "--network" in a:\n    d = load()\n    for v in d:\n'
                         '        if v["name"] == a[1]:\n            v["networkMode"] = a[a.index("--network") + 1]\n'
                         '    save(d)\n' + _END, 1))

# A stand-in for ssh, first on PATH: it logs each call (the account and the remote command) and answers as a macOS
# guest would. Cua Driver's permissions check prints FAKE_CONSENTS's file; there is no input-reset program.
FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
i = next((k for k, w in enumerate(a) if w.endswith("@127.0.0.1")), None)
user, cmd = (a[i].split("@")[0], " ".join(a[i + 1:])) if i is not None else ("", "")
port = a[a.index("-p") + 1] if "-p" in a else ""
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(json.dumps({"user": user, "port": port, "cmd": cmd}) + "\n")
if "cua-driver permissions status --json" in cmd:
    p = os.environ.get("FAKE_CONSENTS", "")
    sys.stdout.write(open(p).read() if p and os.path.exists(p) else "")
    sys.exit(0)
if "/opt/metacomputer/bin/input-reset" in cmd:
    sys.stderr.write("zsh:1: no such file or directory: /opt/metacomputer/bin/input-reset\n")
    sys.exit(127)
sys.exit(0)
'''
ALL_ON = {"accessibility": {"granted": True}, "screen_recording": {"granted": True},
          "direct_capture_verification": {"verified_at": "2026-11-29T08:50:03Z"}}
NONE_ON = {"accessibility": {"granted": False}, "screen_recording": {"granted": False},
           "direct_capture_status": "not_verified"}
# Words of the default guest's live view (Screen Sharing and its password, the SSH tunnel) and of an input reset:
# none of them fits a macOS computer, whose live view is its own window and whose input leaves nothing to remove.
NOT_MACOS = ("Screen Sharing", "live-view password", "view --tailnet", "SSH tunnel", "leftover virtual input devices",
             "input-reset")


def check(name, cond, detail=""):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-700:]})" if detail and not cond else ""), flush=True)


class MacBox(Box):
    """A Box whose runner takes `set` and whose ssh is the stand-in above."""

    def __init__(self, td, tag):
        super().__init__(td, tag)
        check(f"({tag}: the fake runner took this suite's additions)", RUNNER.count("FAKE_LS_TEXT") == 2
              and '["set"]' in RUNNER)
        write(os.path.join(self.home, ".local", "bin", "mcomp-vm"), RUNNER.replace("/usr/bin/env python3", PY), 0o755)
        self.fakebin = os.path.join(self.root, "fakebin")
        write(os.path.join(self.fakebin, "ssh"), FAKE_SSH.replace("/usr/bin/env python3", PY), 0o755)
        self.keychain()
        self.ssh_log = os.path.join(self.root, "ssh.log")
        self.consents = os.path.join(self.root, "consents.json")
        open(self.ssh_log, "w").close()

    def env(self, **extra):
        e = super().env(**extra)
        if "PATH" not in extra:
            e["PATH"] = self.fakebin + ":" + e["PATH"]
        e.setdefault("FAKE_SSH_LOG", self.ssh_log)
        e.setdefault("FAKE_CONSENTS", self.consents)
        e.setdefault("MCOMP_HANDBACK_PANEL", "off")          # never a panel on this Mac's screen
        return e

    def keychain(self, password=None):
        """The setup admins' passwords, as `security` gives them: none, or this one (never this Mac's own Keychain)."""
        write(os.path.join(self.fakebin, "security"),
              "#!/bin/sh\n" + (f"echo {password}\n" if password else "exit 44\n"), 0o755)

    def set_consents(self, d):
        write(self.consents, json.dumps(d) if isinstance(d, dict) else d)

    def ssh_calls(self):
        return [json.loads(ln) for ln in open(self.ssh_log).read().splitlines() if ln.strip()]

    def runner_calls(self):
        return [ln.split() for ln in open(self.log).read().splitlines() if ln.strip()]

    def acted(self):
        """The runner calls that change something (anything but reading its list, a VM, its settings)."""
        return [c for c in self.runner_calls() if c[:1] not in (["ls"], ["get"], ["config"])]

    def fn(self, vm_arg, body, **env):
        """scripts/lib.sh loaded as `--vm vm_arg` loads it, then BODY: (rc, stdout, stderr)."""
        script = 'MCOMP_VM_ARG="$1"; . "$2/scripts/lib.sh"; ' + body
        r = subprocess.run(["/bin/bash", "-c", script, "_", vm_arg, self.co], env=self.env(**env), capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr


def as_agent(b, *args, env=None):
    """A command with a stand-in agent session (`codex`) above it, started in the background."""
    return subprocess.Popen([FAKE, b.mc, *args], env=env or b.env(), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def as_user(b, *args, env=None, timeout=60):
    """A command at the user's own terminal (a pseudo-terminal, no agent session above it): (rc, out, err)."""
    m, s = pty.openpty()
    p = userterm.spawn([b.mc, *args], env=env or b.env(), stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(s)
    try:
        o, e = p.communicate(timeout=timeout)
    finally:
        os.close(m)
    return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


def handoff_open(b, name, timeout=60):
    """The open handoff of NAME's computer (its record), once one is open; {} when none opened in time."""
    end = time.time() + timeout
    while time.time() < end:
        r = b.run("--vm", name, "handoff", "status", "--json")
        try:
            st = json.loads(r.stdout)
        except ValueError:
            st = {}
        if st.get("open"):
            return st.get("handoff") or {}
        time.sleep(0.25)
    return {}


def finish(p, timeout=90):
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return p.returncode, out, err


def mac_settings(b, name, port=None):
    port = port or runports.port()
    return b.settings(f"config/vms/{name}.env", f"GUEST=macos\nSSH_PORT={port}\nVNC_PORT={runports.port()}\n")


# --- the 2-running-macOS-VM limit -----------------------------------------------------------------------------------
def limit_checks():
    print("\nthe 2-running-macOS-VM limit, counted from the runner's list (whoever's VMs they are)")
    b = MacBox(TD, "limit")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        for n in ("mac1", "mac3"):
            mac_settings(b, n)
        theirs = [dict(vm("mainvm", "running"), os="linux"), dict(vm("mac1", "running"), os="macOS"),
                  dict(vm("spike", "running"), os="macOS"), dict(vm("mac3"), os="macOS"),
                  dict(vm("ubu-other", "running"), os="linux"), dict(vm("old-mac"), os="macOS")]
        b.set_vms(theirs)
        lim = 'vm_running_limit_ok "$1"; echo "RC=$?"; echo "REFUSAL=${MC_REFUSAL:-}"'
        rc, out, err = b.fn("mac3", lim)
        check("mac1 (this checkout's) and spike (no settings here: another checkout's or the owner's) run: a third "
              "macOS VM is refused, naming both; the Linux VMs and the stopped macOS VM don't count",
              "RC=1" in out and "macOS allows at most 2 macOS VMs running on a Mac at once, and 2 run now (mac1 and "
              "spike): stop one first (metacomputer --vm NAME stop)" in out, (rc, out, err))
        b.set_vms([v if v["name"] != "spike" else dict(v, status="stopped") for v in theirs])
        rc, out, err = b.fn("mac3", lim)
        check("...with only one running (spike stopped): allowed", "RC=0" in out, (out, err))
        b.set_vms([v if v["name"] != "spike" else dict(v, os="macos") for v in theirs])
        rc, out, err = b.fn("mac3", lim)
        check("...the runner's system word in any case counts (macos)", "RC=1" in out and "(mac1 and spike)" in out, out)
        b.set_vms([dict(v, status="running") if v["name"] == "mac3" else v for v in theirs
                   if v["name"] != "spike"] + [dict(vm("spike", "running"), os="macOS")])
        rc, out, err = b.fn("mac3", lim)
        check("...a VM never counts itself (mac3 listed as running, with two others: still the two others)",
              "RC=1" in out and "(mac1 and spike)" in out and "mac3" not in out.split("REFUSAL=")[1].split("stop one")[0],
              out)
        b.set_vms(theirs)
        rc, out, err = b.fn("mac3", lim, FAKE_LS_TEXT="this isn't JSON")
        check("...a list that can't be read: refused, saying so (never taken for none running)",
              "RC=1" in out and "couldn't read the runner's list of VMs" in out, (out, err))
        rc, out, err = b.fn("mac3", 'FAKE_LS_FAIL=1 vm_running_limit_ok "$1"; echo "RC=$?"; echo "REFUSAL=$MC_REFUSAL"')
        check("...a list that can't be had: refused, saying so", "RC=1" in out and "couldn't list the VMs" in out, out)
        b.set_vms(theirs + [dict(vm(f"u{i}", "running"), os="linux") for i in range(4)])
        rc, out, err = b.fn("", 'echo MARK >> "$FAKE_LOG"; vm_running_limit_ok mainvm; echo "RC=$?"')
        after = open(b.log).read().split("MARK\n", 1)[-1]
        check("the default guest has no limit of its own: six Linux VMs running, the main VM may start, and the runner "
              "isn't even asked", "RC=0" in out and "ls" not in after.split(), (out, after))
        # End to end: `start` of the third, refused before anything runs.
        b.set_vms(theirs)
        r = b.run("--vm", "mac3", "start")
        run_dir = os.path.join(b.co, ".run-vms", "mac3")
        check("metacomputer --vm mac3 start with two macOS VMs running: refused with those words, nothing run (no "
              "`run`, no gateway)", r.returncode == 1 and "not starting mac3: macOS allows at most 2 macOS VMs running"
              in r.stderr and not b.acted() and not os.path.exists(os.path.join(run_dir, "netgw.pid")),
              (r.returncode, r.stderr[-400:], b.acted()))
    finally:
        b.close()


# --- the runner's loopback live view (mcomp-vm's run --vnc loopback) ------------------------------------------------
def live_view_checks():
    print("\nthe live view the runner serves (runner_vnc): its run's options, the gateway's forwards, view's words")
    b = MacBox(TD, "liveview")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        # Its VNC_PORT free, not held by this run (runports holds its ports bound: the runner's own port would be taken).
        with socket.socket() as t:
            t.bind(("127.0.0.1", 0))
            vnc = t.getsockname()[1]
        b.settings("config/vms/mac1.env", f"GUEST=macos\nSSH_PORT={runports.port()}\nVNC_PORT={vnc}\n")
        show = 'runner_vnc_args 2>&1; printf "ARGS=%s\\n" "${MC_RUN_VNC[*]}"'
        rc, out, err = b.fn("mac1", show)
        check("a runner without the loopback live view (its run --help lacks --vnc-password-file): the macOS VM runs with "
              "--vnc disabled, saying it needs mcomp-vm 0.7.2-mcomp.4", "ARGS=--vnc disabled" in out
              and "0.7.2-mcomp.4" in out, (out, err))
        # A runner that has it: its help lists the flag; its own check answers as told.
        newer = RUNNER.replace('elif a[:1] == ["run"]:\n    print("--no-host-sharing")',
                               'elif a[:1] == ["run"]:\n    print("--no-host-sharing --vnc-password-file")\n'
                               'elif a[:1] == ["vnc-loopback-check"]:\n'
                               '    sys.exit(0 if os.environ.get("FAKE_VNC_CHECK", "ok") == "ok" else 1)', 1)
        check("(the newer runner stand-in took its additions)", "vnc-loopback-check" in newer)
        write(os.path.join(b.home, ".local", "bin", "mcomp-vm"), newer.replace("/usr/bin/env python3", PY), 0o755)
        sshdir = os.path.join(b.home, ".ssh", "metacomputer-mac1")
        pw = os.path.join(sshdir, "vnc-pass")
        rc, out, err = b.fn("mac1", show)
        check("a runner that has it, whose own check passes: --vnc loopback on the VM's own VNC_PORT, with the password "
              "file in its key folder (never the password on the command line)",
              f"ARGS=--vnc loopback --vnc-port {vnc} --vnc-password-file {pw}" in out, (out, err))
        check("...that file made the first time: 8 letters and digits, 0600, in a 0700 folder",
              os.path.exists(pw) and re.fullmatch(r"[A-Za-z0-9]{8}", open(pw).read().strip() or "")
              and oct(os.stat(pw).st_mode & 0o777) == "0o600" and oct(os.stat(sshdir).st_mode & 0o777) == "0o700",
              (os.path.exists(pw),))
        first = open(pw).read()
        rc, out, err = b.fn("mac1", show)
        check("...and kept from then on (the same password at every start)", open(pw).read() == first, out)
        check("...and the runner's own check ran before (vnc-loopback-check)",
              any(c[:1] == ["vnc-loopback-check"] for c in b.runner_calls()), b.runner_calls()[-5:])
        rc, out, err = b.fn("mac1", show, FAKE_VNC_CHECK="fail")
        check("...its own check failing (an Apple change to the private VNC server): --vnc disabled, saying why",
              "ARGS=--vnc disabled" in out and "vnc-loopback-check says why" in out, (out, err))
        hold = socket.socket()
        hold.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            hold.bind(("127.0.0.1", vnc))
            hold.listen(1)
            rc, out, err = b.fn("mac1", show)
            check("...its VNC_PORT taken by something else on this Mac: --vnc disabled, saying so (the VM still starts)",
                  "ARGS=--vnc disabled" in out and f"listens on port {vnc}" in out, (out, err))
        finally:
            hold.close()
        # Sockets on the port that don't listen (a viewer's connection left from before; one out to that port): not
        # a taken port. (Before: lsof without -sTCP:LISTEN counted them, and the VM ran without its live view.)
        lst = socket.socket()
        lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lst.bind(("127.0.0.1", vnc))
        lst.listen(1)
        cl = socket.create_connection(("127.0.0.1", vnc))
        ac, _ = lst.accept()
        lst.close()
        try:
            rc, out, err = b.fn("mac1", show)
            check("...connections on its VNC_PORT that aren't a listener (one left from a viewer, one out to that port): "
                  "the live view all the same", f"ARGS=--vnc loopback --vnc-port {vnc}" in out, (out, err))
        finally:
            cl.close()
            ac.close()
        # One password: with VNC_PASSWORD_STORE=command the runner's file is filled from your command at each start,
        # so what view --print and --remember hand out (your command) is what the runner takes. (Before: a random one.)
        local_env = os.path.join(b.co, "config", "vms", "mac1.env")      # (its own settings: --vm mac1 reads these)
        before = open(local_env).read()
        try:
            write(local_env, before + "VNC_PASSWORD_STORE=command\nVNC_PASSWORD_GET='printf Cmd5pass7'\n")
            rc, out, err = b.fn("mac1", show)
            check("VNC_PASSWORD_STORE=command: the runner's password file holds your command's password (one source), "
                  "and the live view is on", f"ARGS=--vnc loopback --vnc-port {vnc}" in out
                  and open(pw).read().strip() == "Cmd5pass7" and oct(os.stat(pw).st_mode & 0o777) == "0o600", (out, err))
            write(local_env, before + "VNC_PASSWORD_STORE=command\nVNC_PASSWORD_GET='printf ab'\n")
            rc, out, err = b.fn("mac1", show)
            check("...a command whose password the runner wouldn't take (under 6 characters): --vnc disabled, saying so, "
                  "never a password of its own instead, and the file left as it was", "ARGS=--vnc disabled" in out
                  and "VNC_PASSWORD_GET" in out and open(pw).read().strip() == "Cmd5pass7", (out, err))
        finally:
            write(local_env, before)
        # Its help in a variable: a runner whose help comes in several writes isn't cut off by an early grep (SIGPIPE
        # under pipefail made a capable runner look too old).
        chunky = newer.replace('elif a[:1] == ["run"]:\n    print("--no-host-sharing --vnc-password-file")',
                               'elif a[:1] == ["run"]:\n    print("--no-host-sharing --vnc-password-file", flush=True)\n'
                               '    __import__("time").sleep(0.3)\n    print("  more help\\n" * 20000)', 1)
        check("(the chunky-help runner stand-in took its additions)", "more help" in chunky)
        write(os.path.join(b.home, ".local", "bin", "mcomp-vm"), chunky.replace("/usr/bin/env python3", PY), 0o755)
        rc, out, err = b.fn("mac1", "set -o pipefail; " + show)
        check("...a runner whose run --help comes in several writes, under pipefail: still the live view",
              f"ARGS=--vnc loopback --vnc-port {vnc}" in out and "0.7.2-mcomp.4" not in out, (out, err))
        write(os.path.join(b.home, ".local", "bin", "mcomp-vm"), newer.replace("/usr/bin/env python3", PY), 0o755)
        rc, out, err = b.fn("", show)
        check("an Ubuntu VM: --vnc disabled, nothing said (its live view is in the guest)", out.strip() == "ARGS=--vnc disabled",
              (out, err))
        # The gateway's forwards: the live view's only for a guest whose live view is in it.
        os.makedirs(os.path.join(b.co, ".run-vms", "mac1"), exist_ok=True)
        rc, out, err = b.fn("mac1", 'netgw_render aa:bb:cc:dd:ee:01; cat "$RUN_DIR/gw.json"')
        fw = json.loads(out).get("forwards") if rc == 0 else None
        check("the macOS VM's gateway forwards its SSH only (its VNC_PORT is the runner's)",
              fw is not None and [f["host"] for f in fw] == [f"127.0.0.1:{int(open(os.path.join(b.co, 'config', 'vms', 'mac1.env')).read().split('SSH_PORT=')[1].split()[0])}"],
              (rc, out[-400:], err))
        rc, out, err = b.fn("", 'netgw_render aa:bb:cc:dd:ee:02; cat "$RUN_DIR/gw.json"')
        fw = json.loads(out).get("forwards") if rc == 0 else None
        check("...an Ubuntu VM's forwards its SSH and its VNC (the guest's x11vnc), as before",
              fw is not None and len(fw) == 2 and fw[1]["guest"].endswith(":5900"), (rc, out[-400:], err))
        # view's words for a macOS VM on this Mac
        r = b.run("--vm", "mac1", "view", "--print")
        check("view --print for a macOS VM: its window on this Mac (view --open), and for other devices the SSH tunnel to "
              "127.0.0.1:VNC_PORT, its password's place, the tailnet command; the runner's live view, loopback only",
              r.returncode == 0 and f"ssh -N -L {vnc}:127.0.0.1:{vnc}" in r.stdout and "view --open" in r.stdout
              and "listens on this" in r.stdout and "127.0.0.1 only while the VM runs" in r.stdout
              and "view --tailnet" in r.stdout, (r.returncode, r.stdout[-600:], r.stderr[-300:]))
        r = b.run("--vm", "mac1", "view", "--tunnel")
        check("view --tunnel for a macOS VM on this Mac: refused, its live view is on 127.0.0.1:VNC_PORT here already",
              r.returncode != 0 and f"127.0.0.1:{vnc}" in r.stderr and "--print" in r.stderr, (r.returncode, r.stderr[-300:]))
        r = b.run("--vm", "mac1", "view")
        check("plain view for a macOS VM with no terminal (an agent, SSH): how to reach it, as --print says (before this: "
              "only its window)", r.returncode == 0 and f"ssh -N -L {vnc}" in r.stdout, (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        r = b.run("--vm", "mac1", "view", "--tailnet")
        check("view --tailnet for a macOS VM: the tailscale serve command for its VNC_PORT, printed (never run)",
              r.returncode == 0 and f"tailscale serve --tcp {vnc} tcp://127.0.0.1:{vnc}" in r.stdout, (r.returncode, r.stdout[-300:]))
    finally:
        b.close()


# --- macos approve ---------------------------------------------------------------------------------------------------
def approve_checks():
    print("\nmacos approve: the owner's step; from an agent a handoff that changes nothing; refused where it can't be")
    b = MacBox(TD, "approve")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac1")
        b.settings("config/vms/ubu.env", f"SSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        running = [dict(vm("mainvm"), os="linux"), dict(vm("mac1", "running"), os="macOS"),
                   dict(vm("mac1-baseline"), os="macOS"), dict(vm("ubu", "running"), os="linux")]
        run_dir = os.path.join(b.co, ".run-vms", "mac1")
        mark = os.path.join(run_dir, "macos-approved")
        sitting = os.path.join(run_dir, "owners", "sitting")

        b.set_vms(running)
        b.set_consents(NONE_ON)
        p = as_agent(b, "--vm", "mac1", "macos", "approve")
        rec = handoff_open(b, "mac1")
        during = (os.path.exists(sitting), os.path.exists(mark), b.acted())
        check("from an agent (its consents not on): a handoff opens, asking the owner to run macos approve in Terminal "
              "on the Mac's screen", rec.get("why") == "other" and "in Terminal on this Mac's screen, run: metacomputer "
              "--vm mac1 macos approve" in rec.get("say", "") and rec.get("timeout_s") == 2700, rec)
        check("...and while it waits nothing is changed: no owner's sitting (that's the owner's own run), no approved "
              "mark, the runner only read (no run, stop, clone or set)", during == (False, False, []), during)
        rc, o, e = as_user(b, "--vm", "mac1", "handoff", "cancel")
        rc, out, err = finish(p)
        check("...the owner calls it off: approve ends with the handoff's exit 4, and still nothing changed",
              rc == 4 and "handoff cancelled" in out and not b.acted() and not os.path.exists(mark), (rc, out[-400:], err))
        words = out
        check("...and the handoff says nothing of the default guest's live view (Screen Sharing and its password, the "
              "SSH tunnel) and no input reset", "the VM's window" in words and not any(w in words for w in NOT_MACOS),
              words[-1500:])
        check("...and no input reset was tried in the guest", not any("input-reset" in c["cmd"] for c in b.ssh_calls()),
              b.ssh_calls())
        check("...its steps are the approval's own (run macos approve in Terminal on the Mac's screen; it ends this "
              "handoff itself), never the live view's and `handoff done`'s, each command naming the computer",
              "1. In Terminal on this Mac's screen, run `metacomputer --vm mac1 macos approve`" in words
              and "2. It ends this handoff itself once the three are on" in words
              and "`metacomputer --vm mac1 handoff cancel`" in words and "When you're done" not in words
              and "handoff done" not in words, words[-1500:])

        p = as_agent(b, "--vm", "mac1", "macos", "approve")
        handoff_open(b, "mac1")
        as_user(b, "--vm", "mac1", "handoff", "done")
        rc, out, err = finish(p)
        check("a handoff done while the consents still aren't on: refused, saying so (exit 1)", rc == 1
              and "the handoff ended, but mac1's consents aren't all on" in err, (rc, err[-300:]))

        p = as_agent(b, "--vm", "mac1", "macos", "approve")
        handoff_open(b, "mac1")
        b.set_consents(ALL_ON)                 # the owner approved meanwhile (their own `macos approve`)
        as_user(b, "--vm", "mac1", "handoff", "done")
        rc, out, err = finish(p)
        check("...and done once Cua Driver's own check says all three are on: approved (exit 0), the agent's run "
              "writing no mark of its own (that's the owner's run's, after its baseline)", rc == 0
              and "approved: mac1's three consents are on" in out and not os.path.exists(mark) and not b.acted(),
              (rc, out[-300:], err[-300:]))

        n = len(b.ssh_calls())
        r = b.run("--vm", "mac1", "macos", "approve")
        st = json.loads(b.run("--vm", "mac1", "handoff", "status", "--json").stdout or "{}")
        check("from an agent with the three on already: says so, exit 0, no handoff opened", r.returncode == 0
              and "three consents are on already" in r.stdout and not st.get("open") and not b.acted(),
              (r.returncode, r.stdout, r.stderr[-200:]))
        check("...having asked only Cua Driver's own check, as cua",
              [(c["user"], c["cmd"]) for c in b.ssh_calls()[n:]] == [("cua", "/usr/local/bin/cua-driver permissions status --json")],
              b.ssh_calls()[n:])

        b.set_vms([v if v["name"] != "mac1" else dict(v, status="stopped") for v in running])
        r = b.run("--vm", "mac1", "macos", "approve")
        check("from an agent with the VM off: refused, naming start (exit 1), no handoff", r.returncode == 1
              and "mac1 is off: metacomputer --vm mac1 start, then this again" in r.stderr
              and not json.loads(b.run("--vm", "mac1", "handoff", "status", "--json").stdout or "{}").get("open"), r.stderr)

        b.set_vms(running)
        for who, run in (("an agent", lambda *a: (lambda r: (r.returncode, r.stdout, r.stderr))(b.run(*a))),
                         ("the owner at their terminal", lambda *a: as_user(b, *a))):
            rc, out, err = run("--vm", "ubu", "macos", "approve")
            check(f"on an Ubuntu computer, from {who}: refused before anything runs, saying it's for macOS computers",
                  rc == 1 and "metacomputer macos isn't available for ubu, which runs Ubuntu (config/vms/ubu.env): it's "
                  "for macOS computers" in err and not b.acted(), (rc, err[-300:]))
        rc, out, err = (lambda r: (r.returncode, r.stdout, r.stderr))(b.run("--vm", "ubu", "macos", "consents"))
        check("...and so is macos consents", rc == 1 and "isn't available for ubu, which runs Ubuntu" in err, err)

        b.set_vms([v for v in running if not v["name"].startswith("mac1")])
        for who, run in (("an agent", lambda *a: (lambda r: (r.returncode, r.stdout, r.stderr))(b.run(*a))),
                         ("the owner at their terminal", lambda *a: as_user(b, *a))):
            rc, out, err = run("--vm", "mac1", "macos", "approve")
            check(f"with no VM (settings, but none in the runner), from {who}: refused, saying how to make one",
                  rc == 1 and "no VM 'mac1' (metacomputer vm create NAME --os macos)" in err and not b.acted()
                  and not os.path.exists(sitting), (rc, err[-300:]))
        r = b.run("--vm", "nosuch", "macos", "approve")
        check("...and with no settings for that name: refused by the settings' own check", r.returncode != 0
              and "nosuch" in r.stderr and not b.acted(), r.stderr[-300:])
        r = b.run("--vm", "mac1", "macos", "approve", "now")
        r2 = b.run("--vm", "mac1", "macos", "bogus")
        check("macos approve with a word after it, and an unknown macos command: usage errors (exit 2), nothing run",
              r.returncode == 2 and r2.returncode == 2 and "macos approve | consents" in r2.stderr, (r.stderr, r2.stderr))
    finally:
        b.close()


# --- macos approve, left early ----------------------------------------------------------------------------------------
# What a setup run needs of the stand-ins: a runner whose run lasts (its typing channel's socket, the state it had when
# it ended: whether the owner's sitting still held the computer), a gateway, a guest that shuts down when asked.
# FAKE_STUCK names a file that makes the run impossible to end while it's there; FAKE_OFF_S: how long it takes to end.
SETUP_RUN = r"""elif a[:1] == ["run"] and a[1:2] != ["--help"]:
    import signal, socket, time
    def state_is(word):
        d = load()
        for v in d:
            if v["name"] == a[1]:
                v["status"] = word
        with open(state + ".new", "w") as f:
            json.dump(d, f)
        os.replace(state + ".new", state)
    def end(*_):
        if os.path.exists(os.environ["FAKE_STUCK"]):
            return
        time.sleep(float(os.environ.get("FAKE_OFF_S") or 0))
        with open(log, "a") as f:
            f.write("run-ended " + ("held" if os.path.exists(os.environ["FAKE_SITTING"]) else "free") + "\n")
        if "--setup-typing-socket" in a:
            os.unlink(a[a.index("--setup-typing-socket") + 1])
        state_is("stopped")
        os._exit(0)
    signal.signal(signal.SIGTERM, end)
    if "--setup-typing-socket" in a:
        p = a[a.index("--setup-typing-socket") + 1]
        if os.path.exists(p):
            os.unlink(p)
        s = socket.socket(socket.AF_UNIX)
        s.bind(p)
    with open(os.environ["FAKE_RUN_PID"], "w") as f:
        f.write(str(os.getpid()))
    state_is("running")
    while True:
        time.sleep(0.1)
elif a[:1] == ["stop"] and os.path.exists(os.environ["FAKE_RUN_PID"]):
    import signal
    try:
        os.kill(int(open(os.environ["FAKE_RUN_PID"]).read()), signal.SIGTERM)
    except ProcessLookupError:
        pass
"""
GATEWAY = r"""#!/usr/bin/env python3
import json, os, socket, sys, time
if sys.argv[1] == "-check-rules":
    sys.exit(0)
c = json.load(open(sys.argv[2]))
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(c["listen"]["vfkit"][len("unixgram://"):])
open(c["pid_file"], "w").write(str(os.getpid()))
while True:
    time.sleep(1)
"""
GUEST_OFF = r"""if "metacomputer-admin poweroff" in cmd:
    import signal
    try:
        os.kill(int(open(os.environ["FAKE_RUN_PID"]).read()), signal.SIGTERM)
    except (OSError, ValueError):
        pass
    sys.exit(0)
"""
# The guest's accounts as they are when the VM is copied to its baseline.
AT_COPY = """if a[:1] == ["clone"] and a[2:3] == ["mac1-baseline"]:
    shutil.copy(os.environ["FAKE_ACCOUNTS"], os.environ["FAKE_ACCOUNTS"] + ".copied")
"""
# The setup admin's commands about the one-time account run in the stand-in guest (its programs only). A signal at the
# terminal ends ssh and not what it runs there, as with a VM.
GUEST_ADMIN = r"""if cmd == "id mcapprove" and os.path.exists(os.environ["FAKE_ACCOUNTS"] + ".silent"):
    os.unlink(os.environ["FAKE_ACCOUNTS"] + ".silent")       # (SSH that fails once: no answer from the VM)
    sys.exit(255)
if user != "cua" and "mcapprove" in cmd:
    import signal, subprocess
    if signal.getsignal(signal.SIGINT) != signal.SIG_IGN:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
    sys.exit(subprocess.Popen(json.loads(os.environ["FAKE_GUEST"]) + [cmd], start_new_session=True).wait())
"""
# (The signals are a terminal's own again: a test started in the background, with &, ignores Ctrl-C, and what it starts
# would too, for good: bash can't trap a signal that was ignored when it started.)
AT_TERMINAL = ("import fcntl, os, signal, sys, termios\nos.setsid()\nfcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
               "for s in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGPIPE):\n"
               "    signal.signal(s, signal.SIG_DFL)\n"
               "if os.environ.pop('NO_HANGUP', ''):\n    signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
               "os.dup2(0, 1)\nos.dup2(0, 2)\nos.execv(sys.argv[1], sys.argv[1:])\n")


class Terminal:
    """A command at a terminal of its own (its controlling terminal, so /dev/tty, Ctrl-C and closing it work), with no
    agent session above it."""

    def __init__(self, b, *args, env=None):
        self.master, slave = pty.openpty()
        self.p = userterm.spawn([PY, "-c", AT_TERMINAL, b.mc, *args], env=env or b.env(), stdin=slave)
        self.text, self.open = "", True
        os.close(slave)

    def read(self, seconds, until=None):
        """What it wrote, read for so long, until it shows `until`, or until it ends; whether it showed it."""
        end = time.time() + seconds
        while time.time() < end and self.open and not (until and until in self.text):
            if select.select([self.master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    self.close()
                self.text += chunk.decode(errors="replace")
            elif self.p.poll() is not None:
                break
        return bool(until) and until in self.text

    def type(self, text):
        os.write(self.master, text.encode())

    def close(self):
        if self.open:
            self.open = False
            os.close(self.master)

    def finish(self, seconds=120):
        """Its exit status once it has ended (None when it hasn't)."""
        end = time.time() + seconds
        while time.time() < end and self.p.poll() is None:
            self.read(0.5) if self.open else time.sleep(0.1)
        self.read(1)
        self.close()
        return self.p.poll()


class SetupBox(MacBox):
    """A MacBox whose macOS VM really runs (the stand-ins above), for `macos approve` at a terminal."""

    def __init__(self, td, tag):
        super().__init__(td, tag)
        plain = 'elif a[:1] == ["stop"]:\n'
        check(f"({tag}: the stand-in runner, guest and power-off took this suite's additions)", RUNNER.count(plain) == 1
              and FAKE_SSH.count("ALL = 1") == 0 and FAKE_SSH.count('if "/opt/metacomputer/bin/input-reset" in cmd:') == 1)
        first = 'if os.environ.get("FAKE_LS_FAIL") and a[:1] == ["ls"]:\n'
        write(os.path.join(self.home, ".local", "bin", "mcomp-vm"), RUNNER.replace(plain, SETUP_RUN + plain, 1)
              .replace(first, AT_COPY + first, 1).replace("/usr/bin/env python3", PY), 0o755)
        write(os.path.join(self.fakebin, "ssh"), FAKE_SSH.replace("/usr/bin/env python3", PY).replace(
            'if "/opt/metacomputer/bin/input-reset" in cmd:',
            GUEST_OFF + GUEST_ADMIN + 'if "/opt/metacomputer/bin/input-reset" in cmd:', 1), 0o755)
        self.guest = macos_accounts.Guest(os.path.join(self.root, "guest"), "acorn-amber-anchor-arch-07")
        write(os.path.join(self.fakebin, "security"), "#!/bin/sh\nexit 44\n", 0o755)       # never this Mac's Keychain
        write(os.path.join(self.fakebin, "sleep"), '#!/bin/sh\n[ ! -e "$FAKE_STUCK" ] || exec /bin/sleep 0.02\n'
              'exec /bin/sleep "$@"\n', 0o755)                    # (waiting for a run that won't end, without the wait)
        write(os.path.join(self.co, "vendor", "bin", "mcomp-netgw"), GATEWAY.replace("/usr/bin/env python3", PY), 0o755)
        for lib, line in (("liveview.py", "def gui_reason():\n"),            # a window can open on this Mac's screen
                          ("storage.py", "def stop_vm(vm_pid, vm_start, grace=10.0):\n")):
            path = os.path.join(self.co, "lib", lib)
            text = open(path).read()
            check(f"({tag}: lib/{lib} is where this suite steps in)", text.count(line) == 1)
            write(path, text.replace(line, line + ("    return None\n" if lib == "liveview.py" else
                                                   '    if os.path.exists(os.environ["FAKE_STUCK"]):\n        return False\n')))
        self.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(self, "mac1")
        write(os.path.join(self.storage, "mac1", "config.json"), json.dumps({"macAddress": "aa:bb:cc:dd:ee:07"}))
        write(os.path.join(self.home, ".ssh", "metacomputer-mac1", "admin-password"), "acorn-amber-anchor-arch-07\n", 0o600)
        self.sitting = os.path.join(self.co, ".run-vms", "mac1", "owners", "sitting")
        self.run_pid, self.stuck = os.path.join(self.root, "run.pid"), os.path.join(self.root, "stuck")
        self.off()

    def off(self):
        """The VM off, as before an approval (whatever an earlier check left running ends)."""
        if os.path.exists(self.stuck):
            os.unlink(self.stuck)
        if self.runs():
            os.kill(int(open(self.run_pid).read()), signal.SIGKILL)
        r = subprocess.run(["/bin/bash", "-c", '. "$1/scripts/lib.sh"; netgw_stop', "_", os.path.realpath(self.co)],
                           env=self.env(MCOMP_VM="mac1"), capture_output=True, text=True, timeout=60)
        for f in (self.sitting, self.run_pid):
            if os.path.exists(f):
                os.unlink(f)
        self.set_vms([dict(vm("mainvm"), os="linux"),
                      dict(vm("mac1"), os="macOS", macAddress="aa:bb:cc:dd:ee:07"), dict(vm("mac1-baseline"), os="macOS")])
        return r

    def env(self, **extra):
        e = super().env(**extra)
        for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
            e.pop(k, None)
        e.update(FAKE_RUN_PID=getattr(self, "run_pid", ""), FAKE_STUCK=getattr(self, "stuck", ""),
                 FAKE_SITTING=getattr(self, "sitting", ""))
        if getattr(self, "guest", None):
            e.update(FAKE_GUEST=json.dumps(self.guest.argv("")[:-1]), FAKE_ACCOUNTS=self.guest.state)
        return e

    def runs(self):
        try:
            os.kill(int(open(self.run_pid).read()), 0)
            return True
        except (OSError, ValueError):
            return False

    def ended(self):
        """How the runs ended: whether the owner's sitting still held the computer then ("held") or not ("free")."""
        return [c[1] for c in self.runner_calls() if c[:1] == ["run-ended"]]

    def approve(self, env=None):
        """`macos approve` at a terminal, once its setup run is open and it waits for the first switch."""
        t = Terminal(self, "--vm", "mac1", "macos", "approve", env=env)
        t.read(90, "turn on CuaDriver")
        return t

    def kill_approval(self, t):
        """The approval at T killed outright, while it waits for a line. (Killed just as it forks, what it forked can still
        take the terminal's hang-up as the approval would, and switch the account off.)"""
        t.read(1)
        os.kill(json.load(open(self.sitting))["pid"], signal.SIGKILL)
        t.finish()

    def agent(self):
        """What an agent's read gets: its exit code and words (4: the computer is held)."""
        r = self.run("--vm", "mac1", "sh", "--read-only", "-c", "true")
        return r.returncode, " ".join(r.stderr.split())


def leaving_checks():
    print("\nmacos approve, left early: the setup run (typing channel, shared clipboard) ends before the hold does")
    b = SetupBox(TD, "leave")
    b.set_consents(NONE_ON)
    t = None
    try:
        # (A macOS computer takes longer to shut down than the 5 s that approve waits for a line at a time.)
        slow = {"FAKE_OFF_S": "7"}
        for what, leave, rc, env in (
                ("q", lambda t: t.type("q\n"), 1, {}), ("Ctrl-C", lambda t: t.type("\x03"), 130, slow),
                ("its terminal closed", lambda t: t.close(), 129, slow),
                ("its terminal closed, with nothing to say so (nohup)", lambda t: t.close(), 1, {"NO_HANGUP": "1"}),
                ("a kill", lambda t: os.kill(json.load(open(b.sitting))["pid"], signal.SIGTERM), 143, slow)):
            b.off()
            t = b.approve(env=b.env(**env))
            up = (b.runs(), any("--setup-typing-socket" in c and "--no-share-clipboard" not in c for c in b.runner_calls()),
                  b.agent())
            check(f"({what}: its setup run is open, with the typing channel and the shared clipboard, and an agent's read "
                  "is refused)", up[:2] == (True, True) and up[2][0] == 4, (up, t.text[-500:]))
            leave(t)
            got = t.finish()
            check(f"left early by {what}: the setup run ends first, with the computer still held, then it's let go",
                  got == rc and b.ended() == ["held"] and not b.runs() and not os.path.exists(b.sitting),
                  (got, b.ended(), b.runs(), os.path.exists(b.sitting), t.text[-600:]))
            if what == "q":
                check("...and it says that the computer is off now, and how to go on or start it",
                      "macos approve goes on from here" in t.text and "metacomputer --vm mac1 start" in t.text, t.text[-600:])
        rc, words = b.agent()
        check("...then an agent's command isn't held any more (the computer is off)", rc != 4 and "off" in words, (rc, words))

        # Only Return takes the baseline: an end of input at that question is nobody's answer.
        for what, leave, env in (("Ctrl-D", lambda t: t.type("\x04"), {}),
                                 ("its terminal closed, with nothing to say so (nohup)", lambda t: t.close(),
                                  {"NO_HANGUP": "1"})):
            b.off()
            b.set_consents(NONE_ON)
            t = b.approve(env=b.env(**env))
            b.set_consents(ALL_ON)
            asked = t.read(60, "Press Return here to close")
            leave(t)
            got = t.finish()
            b.set_consents(NONE_ON)
            kept = not any(c[:1] in (["clone"], ["delete"]) for c in b.runner_calls())
            check(f"{what} at the last question isn't Return: no baseline is taken, and the setup run ends as with q",
                  asked and got == 1 and kept and b.ended() == ["held"] and not b.runs() and not os.path.exists(b.sitting)
                  and (what != "Ctrl-D" or "stopped before the baseline" in t.text),
                  (asked, got, b.runner_calls()[-6:], b.ended(), b.runs(), t.text[-600:]))

        b.off()
        t = b.approve()
        write(b.stuck, "")
        t.type("q\n")
        got = t.finish(300)
        rc, words = b.agent()
        check("a setup run that can't be ended: the computer stays held after the command, which says what to do",
              got == 1 and b.runs() and rc == 4 and "metacomputer --vm mac1 stop --force" in t.text
              and "stop --force" in words, (got, b.runs(), rc, words, t.text[-700:]))
        os.unlink(b.stuck)
        r = as_user(b, "--vm", "mac1", "stop", "--force", timeout=120)
        rc, words = b.agent()
        check("...and `stop --force` at the owner's terminal ends it, and the hold with it", r[0] == 0 and not b.runs()
              and rc != 4, (r, b.runs(), rc, words))

        b.off()
        t = b.approve()
        b.kill_approval(t)
        rc, words = b.agent()
        check("a command killed outright leaves its setup run open: the computer stays held, saying how to close it",
              b.runs() and rc == 4 and "still open" in words and "stop --force" in words, (b.runs(), rc, words))
        n = len(b.ended())
        t = b.approve()
        same = b.runs() and len(b.ended()) == n
        t.type("q\n")
        got = t.finish()
        check("...and macos approve again goes on in that window; left early, it ends that setup run the same way",
              same and got == 1 and b.ended()[n:] == ["held"] and not b.runs() and not os.path.exists(b.sitting),
              (same, got, b.ended(), b.runs(), t.text[-500:]))

        b.off()
        port = open(os.path.join(b.co, "config", "vms", "mac1.env")).read()
        b.settings("config/vms/mac1.env", port + "MACOS_SETUP_HELP=none\n")
        t = b.approve()
        t.type("q\n")
        got = t.finish()
        check("with no setup help there's no channel or clipboard to close: left early, the computer goes on running and "
              "is let go", got == 1 and b.runs() and not b.ended() and not os.path.exists(b.sitting) and b.agent()[0] != 4,
              (got, b.runs(), b.ended(), t.text[-500:]))
    finally:
        if t:
            t.close()
        b.off()
        left = subprocess.run(["/usr/bin/pgrep", "-f", os.path.realpath(b.root)], capture_output=True, text=True).stdout
        check("(and none of the stand-ins is left running)", not left.split(), left)
        b.close()


def approver_checks():
    print("\nmacos approve, --setup-help none: the one-time administrator can't be used once the command has ended")
    b, t = SetupBox(TD, "approver"), None
    said = lambda: (re.findall(r"password: (\S+)", t.text) or [None])[-1]  # noqa: E731
    try:
        env = os.path.join(b.co, "config", "vms", "mac1.env")
        write(env, open(env).read() + "MACOS_SETUP_HELP=none\n")
        b.set_consents(NONE_ON)
        for n, (what, leave, rc) in enumerate((("q", lambda t: t.type("q\n"), 1), ("Ctrl-C", lambda t: t.type("\x03"), 130),
                                               ("its terminal closed", lambda t: t.close(), 129))):
            b.off()
            t = b.approve()
            made = b.guest.account()
            check(f"({what}: " + ("the account that an earlier approval left is an administrator again, with a new password"
                                  if n else "it's made, with the password that's shown") + ", for the first switch)",
                  made and made["on"] and made["password"] == said(), (made, t.text[-500:]))
            leave(t)
            got, left = t.finish(), b.guest.account()
            check(f"left early by {what}: the one-time account is no administrator any more, has no shell and is disabled, "
                  "then the computer is let go", got == rc and left and not left["admin"]
                  and left["shell"] == "/usr/bin/false" and left["auth"] == [";DisabledUser;"]
                  and not os.path.exists(b.sitting), (got, left, os.path.exists(b.sitting), t.text[-500:]))
            if what == "q":
                check("...and it says so", "mcapprove is switched off" in t.text, t.text[-500:])

        b.off()
        t = b.approve()
        shown = said()
        t.type("\x03\x03")
        got, left = t.finish(), b.guest.account()
        check("...and a second Ctrl-C right after the first doesn't stop that", got == 130 and shown and left
              and not left["on"] and not left["admin"], (got, left, t.text[-500:]))

        b.off()
        b.guest.reset()
        b.guest.change(slow=3)
        t = Terminal(b, "--vm", "mac1", "macos", "approve")
        end = time.time() + 60
        while time.time() < end and not any(w[:2] == ["sysadminctl", "-addUser"] for w in b.guest.words()):
            t.read(0.1)
        t.type("\x03")
        got = t.finish()
        end = time.time() + 6                   # (longer than the VM still needs to make it)
        while time.time() < end and not b.guest.account():
            time.sleep(0.1)
        left = b.guest.account()
        check("Ctrl-C while the VM is still making the account: it's switched off once it's there", got == 130 and left
              and not left["on"] and not left["admin"], (got, left, t.text[-500:]))
        b.guest.change(slow=0)

        b.off()
        t = b.approve()
        b.guest.change(sudo_refuses=True)
        t.type("q\n")
        got, left = t.finish(), b.guest.account()
        check("an account that couldn't be switched off: it says that it may still be an administrator, and what to do",
              got == 1 and left["on"] and "it may still be an administrator in mac1" in t.text
              and "metacomputer --vm mac1 macos approve" in t.text.split("may still be an")[-1], (got, left, t.text[-700:]))
        b.guest.change(sudo_refuses=False)

        b.off()
        t = b.approve()
        old = said()
        b.kill_approval(t)
        left = b.guest.account()
        t = b.approve()
        now = b.guest.account()
        check("a command killed outright leaves it an administrator, and the next approval changes its password", left["on"]
              and left["password"] == old and now["on"] and now["password"] == said() != old, (left, now, t.text[-500:]))

        # The switches are on by now, and only the baseline is missing: that needs no administrator.
        b.set_consents(ALL_ON)
        t.read(60, "Press Return here to close")
        t.type("q\n")
        got, left = t.finish(), b.guest.account()
        b.off()
        b.guest.reset()
        t = Terminal(b, "--vm", "mac1", "macos", "approve")
        asked = t.read(90, "Press Return here to close")
        check("stopped before the baseline (q): switched off too; run again with the three on, no account is made at all",
              got == 1 and not left["on"] and asked and b.guest.account() is None and "one-time" not in t.text,
              (got, left, asked, b.guest.words(), t.text[-500:]))
        t.type("q\n")
        t.finish()

        # Just after the desktop comes up Cua Driver can't say yet: that isn't a switch that is off.
        made = lambda: any("mcapprove" in w and "-addUser" in w for w in b.guest.words())  # noqa: E731
        for then, what in ((ALL_ON, "...and once it says that all are on, none is made at all"),
                           (NONE_ON, "...and once it says that one is off, it's made for that switch")):
            b.off()
            b.guest.reset()
            b.set_consents("Error: not running\n")
            t = Terminal(b, "--vm", "mac1", "macos", "approve")
            waits = t.read(90, "Waiting for Cua Driver")
            t.read(4)
            early = made() or b.guest.account()
            b.set_consents(then)
            on = t.read(60, "Press Return here to close" if then is ALL_ON else "turn on CuaDriver")
            acct = b.guest.account()
            t.type("q\n")
            got = t.finish()
            if then is ALL_ON:
                check("while Cua Driver can't say which switches are on, no one-time administrator is made", waits and not early,
                      (waits, early, t.text[-500:]))
            check(what, on and got == 1 and bool(acct) == (then is NONE_ON) and made() == (then is NONE_ON),
                  (on, got, acct, b.guest.words()[-4:], t.text[-500:]))
        b.off()
        b.guest.reset()
        b.set_consents("Error: not running\n")
        t = Terminal(b, "--vm", "mac1", "macos", "approve")
        t.read(90, "Waiting for Cua Driver")
        t.type("q\n")
        got = t.finish()
        check("...and q ends that wait, with nothing made", got == 1 and not made() and "goes on from here" in t.text,
              (got, b.guest.words()[-4:], t.text[-500:]))

        # An SSH that fails isn't the VM's no: the account may be there, so leaving looks again and switches it off.
        b.off()
        b.set_consents(NONE_ON)
        b.guest.reset()
        b.guest.change(users={"mcapprove": {"password": "an-old-one", "admin": True, "shell": "/bin/zsh", "hidden": True,
                                            "auth": []}})
        write(env, open(env).read().replace("MACOS_SETUP_HELP=none", "MACOS_SETUP_HELP=type"))
        silent = b.guest.state + ".silent"
        write(silent, "")
        was = b.guest.account()
        t = b.approve()
        asked = not os.path.exists(silent)
        t.type("q\n")
        got, left = t.finish(), b.guest.account()
        write(env, open(env).read().replace("MACOS_SETUP_HELP=type", "MACOS_SETUP_HELP=none"))
        check("an account that a killed approval left, and a VM that gives no answer about it at first: it's switched off all "
              "the same when the next approval is left", was["on"] and asked and got == 1 and not left["on"] and not left["admin"],
              (was, asked, got, left, t.text[-500:]))

        # Into the baseline goes no account that can be used, whichever approval left it.
        for help_, note in (("none", "its own"), ("type", "one that a killed approval left, with another setup help")):
            b.off()
            b.set_consents(NONE_ON)
            b.guest.reset()
            t = b.approve()
            if help_ != "none":
                b.kill_approval(t)
                write(env, open(env).read().replace("MACOS_SETUP_HELP=none", "MACOS_SETUP_HELP=" + help_))
                b.off()
                t = b.approve()
            on = b.guest.account()
            b.set_consents(ALL_ON)
            t.read(60, "Press Return here to close")
            t.type("\n")
            asked = t.read(60, "then press Return here")
            t.type("\n")
            got = t.finish()
            copy = json.load(open(b.guest.state + ".copied"))["users"].get("mcapprove")
            os.unlink(b.guest.state + ".copied")
            check(f"the baseline ({note}): the person is asked to delete the account in the VM's window, and it's switched off "
                  "when they don't, before the VM is copied", on and on["on"] and asked and got == 0 and copy
                  and not copy["admin"] and copy["shell"] == "/usr/bin/false" and copy["auth"] == [";DisabledUser;"],
                  (on, asked, got, copy, t.text[-900:]))
    finally:
        if t:
            t.close()
        b.off()
        b.close()


def consents_checks():
    print("\nmacos consents: Cua Driver's own check (as cua), as it says it")
    b = MacBox(TD, "consents")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac1")
        b.set_vms([dict(vm("mainvm"), os="linux"), dict(vm("mac1", "running"), os="macOS")])
        cases = [
            ("all three granted, the capture verified", ALL_ON, ("yes", "yes", "yes"), 0),
            ("booleans, the capture's status 'verified', Screen Recording as screen_capture",
             {"accessibility": True, "screen_capture": True, "direct_capture_status": "verified"}, ("yes", "yes", "yes"), 0),
            ("Accessibility only", {"accessibility": {"granted": True}, "screen_recording": {"granted": False}},
             ("yes", "no", "no"), 1),
            ("a verification with no time", dict(ALL_ON, direct_capture_verification={"verified_at": None}),
             ("yes", "yes", "no"), 1),
            ("an answer that isn't JSON", "Error: not running\n", ("?", "?", "?"), 1),
            ("a JSON list", "[true, true, true]", ("?", "?", "?"), 1),
            ("granted given as a word", {"accessibility": {"granted": "yes"}, "screen_recording": {"granted": "true"},
                                         "direct_capture_status": "pending"}, ("?", "?", "no"), 1),
        ]
        for what, said, want, rc_want in cases:
            b.set_consents(said)
            r = b.run("--vm", "mac1", "macos", "consents", "--json")
            try:
                got = json.loads(r.stdout)
            except ValueError:
                got = {}
            check(f"{what}: {'/'.join(want)}, exit {rc_want}",
                  (got.get("accessibility"), got.get("screen_recording"), got.get("direct_capture")) == want
                  and got.get("vm") == "mac1" and r.returncode == rc_want, (r.returncode, r.stdout, r.stderr[-200:]))
        b.set_consents(NONE_ON)
        r = b.run("--vm", "mac1", "macos", "consents")
        check("...and the text form names each consent and, when one is off, the owner's step", r.returncode == 1
              and "Accessibility" in r.stdout and "Screen & System Audio Recording" in r.stdout
              and "direct screen capture" in r.stdout and "metacomputer --vm mac1 macos approve" in r.stdout, r.stdout)
        b.set_vms([dict(vm("mainvm"), os="linux"), dict(vm("mac1"), os="macOS")])
        r = b.run("--vm", "mac1", "macos", "consents")
        check("...with the VM off: refused (it reads the running computer)", r.returncode == 1
              and "is off" in r.stderr, r.stderr[-200:])
    finally:
        b.close()


# --- vm create --os macos --from -----------------------------------------------------------------------------------
def from_checks():
    print("\nvm create --os macos --from: the source's checks, before anything is copied")
    if not ARM:
        check("(not on Apple silicon: vm create --os macos refuses there before these checks)", True)
        return
    b = MacBox(TD, "from")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac1")
        b.settings("config/vms/ubu.env", f"SSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        base = [dict(vm("mainvm"), os="linux"), dict(vm("mac1"), os="macOS"), dict(vm("mac1-baseline"), os="macOS"),
                dict(vm("ubu"), os="linux"), dict(vm("ubu-baseline"), os="linux")]
        mark = os.path.join(b.co, ".run-vms", "mac1", "macos-approved")
        b.keychain("ADMIN-PW")

        def attempt(copy, vms, what, words, cloned=False):
            b.set_vms(vms)
            r = b.run("vm", "create", copy, "--os", "macos", "--from", "mac1" if copy != "c-ubu" else "ubu", "--yes")
            clones = [c for c in b.runner_calls() if c[:1] == ["clone"]]
            ok = r.returncode == 1 and (bool(clones) == cloned)
            if cloned:          # past every check of the source and the limit (it stops later, at the copy's start)
                ok = ok and "--from mac1:" not in r.stderr and "run now (" not in r.stderr
            else:
                ok = ok and words in r.stderr and not b.acted() and copy not in b.vms()
            check(what, ok and f"metacomputer vm delete {copy} removes it all, then metacomputer vm create {copy} --os "
                  f"macos --from" in r.stderr, (r.returncode, r.stderr[-500:], b.acted()))
            os.unlink(os.path.join(b.co, "config", "vms", f"{copy}.env"))

        attempt("c-unapproved", base, "a source whose baseline wasn't approved here (no mark): refused, nothing copied",
                "--from mac1: its baseline wasn't approved here (metacomputer --vm mac1 macos approve first)")
        write(mark, "2026-11-29T08:50:08Z\n")
        os.makedirs(os.path.join(b.co, ".run-vms", "ubu"), exist_ok=True)
        write(os.path.join(b.co, ".run-vms", "ubu", "macos-approved"), "2026-11-29T08:50:08Z\n")
        attempt("c-ubu", base, "a non-macOS source (an Ubuntu computer, even one with a mark): refused, nothing copied",
                "--from ubu: it isn't a macOS computer")
        attempt("c-baserun", [dict(v, status="running") if v["name"] == "mac1-baseline" else v for v in base],
                "an approved source whose baseline runs: refused, nothing copied", "--from mac1: its baseline isn't stopped")
        attempt("c-nobase", [v for v in base if v["name"] != "mac1-baseline"],
                "an approved source with no baseline: refused, nothing copied", "--from mac1: it has no baseline")
        two = [dict(v, status="running") if v["name"] == "mac1" else v for v in base] + \
              [dict(vm("spike", "running"), os="macOS")]
        attempt("c-two", two, "two macOS VMs running (the source and another's): refused before the clone, saying the "
                "limit (the copy would be the third), nothing copied",
                "not copying mac1 to c-two: macOS allows at most 2 macOS VMs running on a Mac at once, and 2 run now "
                "(mac1 and spike): stop one first (metacomputer --vm NAME stop); nothing was copied")
        attempt("c-srcrun", [dict(v, status="running") if v["name"] == "mac1" else v for v in base],
                "a running source is no reason to refuse (its stopped baseline is what's copied): past the source's "
                "checks and the limit, the clone is made (the stand-in runner's copy then stops at its start)",
                "", cloned=True)
        check("...which cloned the baseline, not the running VM, and stored its network as none",
              ["clone", "mac1-baseline", "c-srcrun"] in b.runner_calls()
              and ["set", "c-srcrun", "--network", "none"] in b.runner_calls(), b.runner_calls()[-8:])
    finally:
        b.close()


# guests/macos/cli.sh gs_macos_clone_from under /bin/bash with stand-ins for the runner, the start, SSH and Cua Driver's
# check: each step is logged. LIMIT=refused: two macOS VMs run; YES_AT=N: the driver's check can tell (all three on)
# from its Nth answer (before that, its daemon isn't up: "? ? no"). STAYS=1: the copy still runs after its stop. FAIL_AT:
# the step that fails (password: the source admin's isn't there; up: its SSH never answers; lists: its key lists can't be
# made; keys: its own keys can't be put in; back, desktop: it doesn't come up again), hang: its SSH says nothing, stop:
# its shutdown before the baseline is taken goes on and on (a second one doesn't), or, while the setup admin's password is
# kept for the copy: writing, its file isn't whole yet; keeping, the Keychain takes its time; kept: it couldn't take it.
CLONE_HARNESS = r"""
set -euo pipefail
LOG="$1"; TD="$2"; FAIL_AT="${FAIL_AT:-}"
. guests/macos/cli.sh
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { echo "WARN: $*" >&2; }
step() { echo "$*" >> "$LOG"; }
vm_lock_or_die() { :; }; handoff_hold_unless_user() { :; }; hub_stop() { :; }; mc_gs_load() { :; }
vm_lock_name() { echo "vm-$1.lock"; }; lock_hold() { step "lock $1 $4"; }     # its source's lock (scripts/lib.sh)
eval "$(sed -n '/^mc_key_lines() {/,/^}/p' scripts/lib.sh)"                    # the copy's key lines, as lib.sh makes them
[ "$FAIL_AT" != lists ] || eval 'mc_key_lines() { return 1; }'
mc_load_settings() { GUEST=macos; SSH_DIR="$TD/src-ssh"; RUN_DIR="$TD/src-run"; SSH_PORT=2999; }
vm_lookup() { case "$1" in src-baseline) echo present ;; *) echo absent ;; esac; }
vm_status() { echo stopped; }
vm_running_limit_ok() { step "limit $1"; [ "${LIMIT:-ok}" = ok ] && return 0; MC_REFUSAL="macOS allows at most 2 (a and b)"; return 1; }
lume_field() { echo none; }
mc_sa() { MC_SA=(); }; mc_clone_args() { MC_CA=(); }; mc_create_args() { MC_CR=(); }   # no VM_STORAGE: as before
vm_start() { step "start $1"; : > "$TD/runs"; }
vm_stop() {
  step "stop $*"
  if [ "$FAIL_AT" = stop ] && [ ! -e "$TD/stopping" ]; then : > "$TD/stopping"; step hanging; /bin/sleep 60; fi
  [ -n "${STAYS:-}" ] || rm -f "$TD/runs"
}
vm_may_run() { [ -e "$TD/runs" ]; }
vm_stopped_or_die() { ! vm_may_run || die "the virtual computer $1 is still running. Not $2. $3"; step "stopped $1"; }
wait_ssh() { [ "$FAIL_AT" != back ]; }; wait_session() { [ "$FAIL_AT" != desktop ]; }
sleep() { step "sleep $1"; SECONDS=$(( SECONDS + ${1%.*} )); }      # the harness's clock moves with its sleeps
gs_macos_admin_password() {
  [ "$FAIL_AT" != password ] || return 1
  echo ADMIN-PW
  if [ "$FAIL_AT" = writing ] && [ -e "$SSH_DIR/../ssh/admin-password.tmp" ]; then step hanging; /bin/sleep 60; fi
}
gs_macos_consents_now() {
  local n; n=$(( $(cat "$LOG.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$LOG.n"; step "consents $n"
  step "asked for at most ${1:-?} s"
  if [ -n "${ALL_NO:-}" ]; then echo "no no no"
  elif [ "$n" -ge "${YES_AT:-1}" ]; then echo "yes yes yes"; else echo "? ? no"; fi
}
mc_gs_opt() {      # (lume_done: into the Keychain and the file gone, or the file stays: guests/macos/build.sh)
  step "opt $1 $(cat "$SSH_DIR/admin-password")"
  if [ "$FAIL_AT" = keeping ]; then step hanging; /bin/sleep 60; fi
  [ "$FAIL_AT" = kept ] || rm -f "$SSH_DIR/admin-password"
}
LUME="$TD/lume"
VM_NAME=copy; BASELINE_NAME=copy-baseline; RUN_DIR="$TD/run"; SSH_DIR="$TD/ssh"; KNOWN_HOSTS="$TD/ssh/known_hosts"
GUEST_USER=cua; ADMIN_USER=lume; SSH_PORT=2998
gs_macos_clone_from src
"""


# The copy's ssh: nothing answers (FAIL_AT=up), the root commands that put its keys in fail (keys), or it says nothing
# until it's ended (hang).
CLONE_SSH = r'''#!/bin/sh
case "$FAIL_AT $*" in
  up*) exit 255 ;;
  hang*) echo hanging >> "$1"; exec sleep 60 ;;
  keys*sudo*) cat > /dev/null; exit 1 ;;
  *sudo*) cat > /dev/null ;;
esac
'''


def clone_run(sig=None, **env):
    """The copy: (its result, its steps, whether it's marked approved, whether its keys were made, whether it still
    runs, which of its private files are still here: its host key's private half, the setup admin's password). SIG: sent
    to it once it hangs, as its terminal does (to all of it)."""
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        for d in ("run", "src-run", "src-ssh", "fakebin"):
            os.makedirs(os.path.join(td, d))
        write(os.path.join(td, "src-run", "macos-approved"), "2026-11-29T21:28:01Z\n")    # the source's approval
        write(os.path.join(td, "src-ssh", "known_hosts"), "[127.0.0.1]:2999 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIx\n")
        write(os.path.join(td, "lume"), f'#!/bin/sh\necho "lume $*" >> "{log}"\n', 0o755)
        write(os.path.join(td, "fakebin", "ssh"), CLONE_SSH.replace("$1", log), 0o755)
        e = {k: v for k, v in os.environ.items() if k not in ("LIMIT", "YES_AT", "ALL_NO", "STAYS", "FAIL_AT")}
        e.update(PATH=os.path.join(td, "fakebin") + ":" + e.get("PATH", "/usr/bin:/bin"),
                 **{k: str(v) for k, v in env.items()})
        p = subprocess.Popen(["/bin/bash", "-c", CLONE_HARNESS, "harness", log, td], cwd=LAB, env=e, text=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        if sig:
            until = time.time() + 60
            while "hanging" not in open(log).read() and p.poll() is None and time.time() < until:
                time.sleep(0.05)
            os.killpg(p.pid, sig)
        out, err = p.communicate(timeout=120)
        r = subprocess.CompletedProcess(p.args, p.returncode, out, err)
        steps = [x for x in open(log).read().splitlines() if x]
        there = lambda *a: os.path.exists(os.path.join(td, *a))  # noqa: E731
        out = r, steps, there("run", "macos-approved"), there("ssh", "admin"), there("runs"), \
            [f for f in ("hostkey", "admin-password", "admin-password.tmp") if there("ssh", f)]
    return out


def in_order(steps, *items):
    """Each item is a step, in this order."""
    at = [steps.index(x) if x in steps else -1 for x in items]
    return -1 not in at and at == sorted(at)


def clone_flow_checks():
    print("\nvm create --from's copy (gs_macos_clone_from), its runner and guest stood in for")
    r, steps, marked, keys, runs, private = clone_run(LIMIT="refused")
    check("two macOS VMs running: refused at the limit's check, before any key is made or anything cloned or started "
          "(its source's lock taken first, on descriptor 8)",
          r.returncode == 3 and "not copying src to copy: macOS allows at most 2 (a and b); nothing was copied" in r.stderr
          and steps == ["lock vm-src.lock 8", "limit copy"] and not keys and not marked, (r.returncode, steps, r.stderr[-300:]))
    r, steps, marked, keys, runs, private = clone_run(YES_AT=3)
    cons = [x for x in steps if x.startswith("consents")]
    check("the copy's consents asked again while Cua Driver can't tell yet (its daemon not up): the third answer has all "
          "three, and only then its baseline and its mark", r.returncode == 0 and cons == ["consents 1", "consents 2",
                                                                                         "consents 3"]
          and in_order(steps, "consents 3", "stop copy", "stopped copy", "lume clone copy copy-baseline") and marked
          and [x for x in steps if x.startswith("stop ")] == ["stop copy"],
          (r.returncode, steps, r.stderr[-300:]))
    check("...the limit checked before the clone, and the clone made from the source's baseline, then started",
          in_order(steps, "limit copy", "lume clone src-baseline copy", "start copy"), steps)
    check("...each ask bounded (at most 15 s, SSH included)", set(x for x in steps if x.startswith("asked for"))
          == {"asked for at most 15 s"}, steps)
    r, steps, marked, keys, runs, private = clone_run(STAYS=1)
    check("a copy that still runs after its stop: no baseline of it (its disk is changing) and no mark, saying so",
          r.returncode == 3 and "stop copy" in steps and "lume clone copy copy-baseline" not in steps and not marked
          and "still running" in r.stderr and "No baseline was taken" in r.stderr, (r.returncode, steps, r.stderr[-300:]))
    r, steps, marked, keys, runs, private = clone_run(YES_AT=999)
    cons = [x for x in steps if x.startswith("consents")]
    waited = 3 * sum(1 for x in steps[steps.index("consents 1"):] if x == "sleep 3") if "consents 1" in steps else 0
    check("...and when the check never says all three: asked for a minute by the clock, then given up (no baseline, no "
          "mark, saying how to go on)", r.returncode == 3 and 57 <= waited <= 63 and len(cons) == waited // 3 + 1
          and "lume clone copy copy-baseline" not in steps and not marked
          and "doesn't have all three consents" in r.stderr and "macos approve" in r.stderr,
          (r.returncode, len(cons), waited, r.stderr[-300:]))
    r, steps, marked, keys, runs, private = clone_run(ALL_NO=1)
    check("...and a definite no for all three is its answer: asked once, not again, and no baseline",
          r.returncode == 3 and [x for x in steps if x.startswith("consents")] == ["consents 1"]
          and "lume clone copy copy-baseline" not in steps and not marked
          and "Accessibility no, Screen Recording no, direct screen capture no" in r.stderr, (steps, r.stderr[-300:]))
    # Until its own keys are in, a copy answers to the source's, so one that isn't finished doesn't go on running; and
    # vm delete, what the messages say, takes only one that's off.
    r, steps, marked, keys, runs, private = clone_run(FAIL_AT="password")
    check("the source's setup admin's password can't be had: said before any key is made or anything copied",
          r.returncode == 3 and "nothing was copied" in r.stderr and not keys
          and not [x for x in steps if x.startswith(("lume", "start"))], (r.returncode, steps, r.stderr[-300:]))
    for at, words in (("up", "the copy's SSH didn't come up"), ("lists", "key lists"), ("keys", "own keys"),
                      ("back", "didn't come back as itself"), ("desktop", "desktop didn't come up")):
        r, steps, marked, keys, runs, private = clone_run(FAIL_AT=at)
        check(f"a copy that fails ({words}): it's powered off, the private half of its host key goes from this Mac, and "
              "the command still says why", r.returncode == 3 and words in r.stderr and "start copy" in steps
              and steps[-1] == "stop copy --force" and not runs and not private and not marked,
              (r.returncode, steps[-3:], runs, private, r.stderr[-300:]))
    r, steps, marked, keys, runs, private = clone_run(ALL_NO=1)
    check("...a whole one that only lacks the consents is shut down the usual way (it can be approved)",
          r.returncode == 3 and steps[-1] == "stop copy" and not runs and not private, (r.returncode, steps[-3:], runs))
    for name, sig in (("Ctrl-C", signal.SIGINT), ("its terminal closed", signal.SIGHUP), ("ended", signal.SIGTERM)):
        r, steps, marked, keys, runs, private = clone_run(sig, FAIL_AT="hang")
        check(f"...and one left while it's made ({name}) is powered off the same way", r.returncode == 128 + sig
              and steps[-1] == "stop copy --force" and not runs and not private, (r.returncode, steps[-3:], runs, private))
        r, steps, marked, keys, runs, private = clone_run(sig, FAIL_AT="stop")
        check(f"...and one left during its shutdown, before its baseline is taken ({name}), is off too, with no baseline and "
              "no mark", r.returncode == 128 + sig and [x for x in steps if x.startswith("stop ")] == ["stop copy"] * 2
              and "lume clone copy copy-baseline" not in steps and not runs and not marked, (r.returncode, steps[-4:], runs))
    for at, when in (("writing", "while the setup admin's password is written for it"),
                     ("keeping", "before the Keychain has that password")):
        r, steps, marked, keys, runs, private = clone_run(signal.SIGINT, FAIL_AT=at)
        check(f"...and one left {when}: the password's file goes too", r.returncode == 130 and "hanging" in steps
              and steps[-1] == "stop copy --force" and not runs and not private, (r.returncode, steps[-4:], runs, private))
    r, steps, marked, keys, runs, private = clone_run(FAIL_AT="kept", ALL_NO=1)
    check("...but one that the Keychain couldn't take stays with a whole copy: its approval needs it",
          r.returncode == 3 and "opt lume_done ADMIN-PW" in steps and private == ["admin-password"],
          (r.returncode, steps[-4:], private))
    r, steps, marked, keys, runs, private = clone_run(FAIL_AT="keys", STAYS=1)
    check("...one that can't be powered off: it says that it runs on the source's keys, and what ends it",
          r.returncode == 3 and "still runs, maybe with the original's SSH keys" in r.stderr and "stop --force" in r.stderr,
          (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    r, steps, marked, keys, runs, private = clone_run(ALL_NO=1, STAYS=1)
    check("...and nothing of the source's keys once it has its own", r.returncode == 3 and "still runs" in r.stderr
          and "original" not in r.stderr and "stop --force" in r.stderr, (r.returncode, r.stderr[-300:]))
    # The ask itself (gs_macos_consents_now): bin/metacomputer's run_until around the guest's check, which never
    # answers here, is ended at its bound and read as "can't tell".
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    fns = "\n".join(src[src.index(f"\n{f}() {{") + 1:src.index("\n}\n", src.index(f"\n{f}() {{")) + 2]
                    if f == "run_until" else src[src.index(f"\n{f}() {{") + 1:src.index("\n", src.index(f"\n{f}() {{") + 1)]
                    for f in ("proc_tree", "run_until"))
    t0 = time.time()
    r = subprocess.run(["/bin/bash", "-c", fns + '\n. guests/macos/cli.sh\ngssh() { cat >/dev/null; sleep 30; }\n'
                        'gs_macos_consents_now 2'], cwd=LAB, env=dict(os.environ, PY=PY), capture_output=True, text=True,
                       timeout=60, stdin=subprocess.DEVNULL)
    took = time.time() - t0
    check("an ask the guest doesn't answer ends at its bound (2 s here) and says it can't tell: ? ? ?",
          r.stdout.split() == ["?", "?", "?"] and took < 10, (r.stdout, r.stderr[-200:], round(took, 1)))


# --- what else a macOS computer says or refuses -----------------------------------------------------------------------
def misc_checks():
    print("\nmacOS computers: view, vm create's options and places, vm delete, a plain handoff")
    b = MacBox(TD, "misc")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac1")
        b.set_vms([dict(vm("mainvm"), os="linux"), dict(vm("mac1", "running"), os="macOS"),
                   dict(vm("mac1-baseline"), os="macOS")])
        r = b.run("--vm", "mac1", "view", "--open")
        check("view --open from an agent, the VM running without its window: refused (it would restart it, closing its "
              "apps), naming the command for the user", r.returncode == 1 and "ask the user to run metacomputer --vm "
              "mac1 view --open in Terminal on the Mac's screen" in r.stderr and not b.acted(), r.stderr[-300:])
        r = b.run("--vm", "mac1", "input-reset", "--json")
        try:
            j = json.loads(r.stdout)
        except ValueError:
            j = None
        check("input-reset --json on a macOS computer (no input reset needed): still one JSON object, exit 0",
              r.returncode == 0 and isinstance(j, dict) and j.get("devices") is None and j.get("live_view") is None
              and "needs no input reset" in j.get("note", ""), (r.returncode, r.stdout[-300:]))
        if ARM:
            for args, words in (
                    # where a macOS computer can be is each place's manifest's word now (lib/placement.py os-ok)
                    (["--on", "hetzner"], "Hetzner Cloud doesn't offer macOS computers (it offers: Ubuntu). macOS "
                                          "computers can be on: this Mac (--on local); Amazon EC2 (--on aws); a Mac "
                                          "host you control"),
                    (["--setup-help", "typo"], "--setup-help: type,paste (the default), type, paste or none"),
                    (["--after-setup", "always"], "--after-setup: off (the default) or keep"),
                    (["--approve", "maybe"], "--approve: now (the default: at your terminal right after the build) or later"),
                    (["--from", "Bad_Name"], "--from: the name of an approved macOS VM of this checkout's")):
                r = b.run("vm", "create", "macx", "--os", "macos", *args, "--no-build", "--yes")
                check(f"vm create --os macos {' '.join(args)}: refused, nothing written", r.returncode == 1
                      and words in r.stderr and not os.path.exists(os.path.join(b.co, "config", "vms", "macx.env")),
                      r.stderr[-300:])
            check("...and no macOS words still say the place this Mac had before it was `local` (--on mac)",
                  "(--on mac)" not in open(os.path.join(LAB, "guests", "macos", "cli.sh")).read())
            r = b.run("vm", "create", "macx", "--os", "macos", "--no-build", "--yes")
            check("vm create --os macos says the 2-running limit up front (and the download, and the owner's step)",
                  r.returncode == 0 and "macOS allows at most 2 macOS VMs running on a Mac at once" in r.stderr
                  and "metacomputer --vm NAME macos approve" in r.stderr, r.stderr[-400:])
            check("...with the restore image's size and about how long it takes (MACOS_IPSW_GB)",
                  "about 26 GB the first time" in r.stderr and "about 21 minutes at 20 MB/s" in r.stderr, r.stderr[-400:])
            os.unlink(os.path.join(b.co, "config", "vms", "macx.env"))
            ran = os.path.join(TD, "ran")
            b.settings("config/local.env", f"VM_NAME=mainvm\nMACOS_IPSW_GB='a[$(touch {ran})]'\n")
            r = b.run("vm", "create", "macx", "--os", "macos", "--no-build", "--yes")
            b.settings("config/local.env", "VM_NAME=mainvm\n")
            check("vm create --os macos with a size that isn't a number in the settings: refused by name, nothing written, "
                  "and nothing in it runs", r.returncode == 1 and "MACOS_IPSW_GB" in r.stderr and "touch" not in r.stderr
                  and not os.path.exists(os.path.join(b.co, "config", "vms", "macx.env")) and not os.path.exists(ran),
                  (r.returncode, r.stderr[-300:]))
        for args in (["--setup-help", "type"], ["--after-setup", "keep"], ["--approve", "later"], ["--from", "mac1"]):
            r = b.run("vm", "create", "ubux", *args, "--no-build", "--yes")
            check(f"vm create (Ubuntu) {' '.join(args)}: refused, it's macOS's", r.returncode == 1
                  and "are for a guest that takes them (--os macos)" in r.stderr, r.stderr[-200:])
        b.set_vms([dict(vm("mainvm"), os="linux"), dict(vm("mac1"), os="macOS"), dict(vm("mac1-baseline"), os="macOS")])
        r = b.run("vm", "delete", "mac1", "--confirm", "mac1")
        check("vm delete of a macOS VM: the VM, its baseline and settings go; its plan says the setup admin's Keychain "
              "item is kept and names the command that removes it (nothing touches the Keychain)",
              r.returncode == 0 and "its setup admin's password in your login Keychain (metacomputer-macos-admin, "
              "account mac1" in r.stdout and "security delete-generic-password -s metacomputer-macos-admin -a mac1"
              in r.stdout and "mac1" not in b.vms() and "mac1-baseline" not in b.vms(), r.stdout[-600:])

        # metacomputer's own desktop recorder: none on macOS (Cua Driver's start_recording is its recorder).
        mac_settings(b, "mac2")
        b.set_vms([dict(vm("mainvm"), os="linux"), dict(vm("mac2", "running"), os="macOS")])
        n = len(b.ssh_calls())
        for sub in ("start", "status", "stop"):
            r = b.run("--vm", "mac2", "record", sub)
            check(f"record {sub} on a macOS computer: refused before the guest is asked, naming Cua Driver's recorder",
                  r.returncode == 1 and f"metacomputer record {sub} isn't available for macOS computers yet" in r.stderr
                  and "start_recording" in r.stderr, (r.returncode, r.stderr[-300:]))
        r = b.run("--vm", "mac2", "record")
        check("...and plain `record` (its status) the same way", r.returncode == 1
              and "record status isn't available for macOS computers yet" in r.stderr, r.stderr[-300:])
        check("...none of them reached the guest (no desktop-record there to ask)",
              not any("desktop-record" in c["cmd"] for c in b.ssh_calls()[n:]), b.ssh_calls()[n:])
        r = b.run("--vm", "mac2", "record", "moments", os.path.join(b.root, "none.mp4"))
        check("...while record moments (it reads a recording's file on this Mac) isn't refused for it",
              "isn't available" not in r.stderr, r.stderr[-300:])

        # A plain handoff on a macOS computer (an agent's, for a step that's the user's): macOS's words, no input reset.
        n = len(b.ssh_calls())
        p = as_agent(b, "--vm", "mac2", "handoff", "--why", "captcha", "--say", "Solve the check in Safari",
                     "--timeout", "2m")
        rec = handoff_open(b, "mac2")
        as_user(b, "--vm", "mac2", "handoff", "cancel")
        rc, out, err = finish(p)
        check("an agent's handoff on a macOS computer opens and waits (cancelled: exit 4)", rec.get("why") == "captcha"
              and rc == 4, (rec, rc, err[-300:]))
        check("...its words are macOS's (the VM's window on this Mac's screen), none of the default guest's live view "
              "and no input-reset note", "window on this Mac's screen" in out and not any(w in out for w in NOT_MACOS),
              out[-1500:])
        check("...and it tried no input reset in the guest (macOS's input leaves nothing to remove)",
              not any("input-reset" in c["cmd"] for c in b.ssh_calls()[n:]), b.ssh_calls()[n:])
    finally:
        b.close()


def handoff_naming_checks():
    print("\na handoff's commands name the computer when a command that names none wouldn't reach it (every guest)")
    b = MacBox(TD, "naming")
    try:
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac2")
        b.settings("config/vms/ubu.env", f"SSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        b.set_vms([dict(vm("mainvm", "running"), os="linux"), dict(vm("mac2", "running"), os="macOS"),
                   dict(vm("ubu", "running"), os="linux")])
        say = "run `metacomputer status` first"
        bare = ("`metacomputer view", "metacomputer handoff done", "metacomputer handoff cancel", "`metacomputer input-reset")

        def handed(*vm_args):
            p = as_agent(b, *vm_args, "handoff", "--why", "other", "--say", say, "--timeout", "2m")
            name = vm_args[1] if vm_args else "mainvm"
            rec = handoff_open(b, name)
            as_user(b, "--vm", name, "handoff", "cancel")
            rc, out, err = finish(p)
            return rec, rc, out

        rec, rc, out = handed("--vm", "mac2")
        check("a macOS computer (config/vms/mac2: never the main VM): every command the handoff gives names it "
              "(view --open, handoff done and cancel), none is bare", rec and rc == 4
              and "`metacomputer --vm mac2 view --open`" in out and "metacomputer --vm mac2 handoff done" in out
              and "metacomputer --vm mac2 handoff cancel" in out and not any(w in out for w in bare), out[-1500:])
        check("...while the agent's own words (--say) are shown as given, never rewritten",
              f"What to do: {say}" in out, out[-1500:])
        rec, rc, out = handed("--vm", "ubu")
        check("an Ubuntu computer that isn't the default (config/vms/ubu): the same, the live view's, the other "
              "device's and the input-reset note's commands included", rec and rc == 4
              and "`metacomputer --vm ubu view --open`" in out and "`metacomputer --vm ubu view`" in out
              and "metacomputer --vm ubu handoff done" in out and "`metacomputer --vm ubu input-reset`" in out
              and not any(w in out for w in bare), out[-1500:])
        rec, rc, out = handed()
        check("the default computer (the main VM, no computer named): its commands stay bare",
              rec and rc == 4 and "`metacomputer view --open`" in out and "metacomputer handoff done" in out
              and "--vm mainvm" not in out, out[-1500:])
        code = ("import json, sys; sys.path.insert(0, sys.argv[1]); import handoff\n"
                "print(json.dumps({'cli': handoff.cli_words(), 'action': handoff.action_words(), "
                "'approval': handoff.action_words('approval') if handoff.purpose_steps('approval') else None}))")

        def words(**env):
            r = subprocess.run([PY, "-c", code, os.path.join(b.co, "lib")], capture_output=True, text=True, timeout=60,
                               env=b.env(**env))
            try:
                return json.loads(r.stdout)
            except ValueError:
                return {"error": r.stderr[-300:]}
        mac_cfg = os.path.join(b.co, "config", "vms", "mac2.env")
        w = words(MCOMP_VM_NAME="mac2", MCOMP_CONFIG=mac_cfg, MCOMP_GUEST="macos")
        check("...and the needs_you event's action names it too (macOS's, and its approval's)",
              w.get("cli") == "metacomputer --vm mac2" and "`metacomputer --vm mac2 view --open`" in w.get("action", "")
              and "`metacomputer --vm mac2 macos approve`" in (w.get("approval") or ""), w)
        other = os.path.join(b.root, "elsewhere.env")
        write(other, "VM_NAME=far\n")
        w = words(MCOMP_VM_NAME="far", MCOMP_CONFIG=other)
        check("a computer whose settings file is outside this checkout: MCOMP_CONFIG=FILE metacomputer ...",
              w.get("cli") == f"MCOMP_CONFIG={os.path.realpath(other)} metacomputer"
              and f"`MCOMP_CONFIG={os.path.realpath(other)} metacomputer view --open`" in w.get("action", ""), w)
        r = b.run("default", "ubu")
        rec, rc, out = handed("--vm", "ubu")
        rec2, rc2, out2 = handed("--vm", "mainvm")
        check("with config/default-vm naming ubu: ubu's commands are bare (a bare command reaches it), and the main "
              "VM's name it", r.returncode == 0 and rc == 4 and "`metacomputer view --open`" in out
              and "--vm ubu" not in out.split("What to do")[1] and rc2 == 4 and "metacomputer --vm mainvm handoff done"
              in out2, (out[-800:], out2[-800:]))
        r = subprocess.run([PY, os.path.join(b.co, "lib", "handoff.py"), "--for", "approval", "--say", "x"],
                           env=b.env(MCOMP_GUEST="ubuntu"), capture_output=True, text=True, timeout=60)
        check("--for approval where the computer's guest has no approval step of its own: refused (exit 2), nothing "
              "handed over", r.returncode == 2 and "has no approval step of its own" in r.stderr, r.stderr[-300:])
    finally:
        b.close()


def vm_suite_checks():
    """tests/test_macos_vm.py's own safety, without a VM: its gate refuses a copy name with anything of an earlier VM
    of that name here (before anything is made), and its cleanup removes only what the run made, keeping the copy's
    credentials while the runner still lists any of its VMs."""
    print("\nthe macOS VM suite's gate and cleanup (tests/test_macos_vm.py), without a VM")
    b = MacBox(TD, "vmsuite")
    try:
        os.makedirs(os.path.join(b.co, "tests"), exist_ok=True)
        for f in ("test_macos_vm.py", "userterm.py"):
            shutil.copy(os.path.join(LAB, "tests", f), os.path.join(b.co, "tests", f))
        b.settings("config/local.env", "VM_NAME=mainvm\n")
        mac_settings(b, "mac1")
        write(os.path.join(b.co, ".run-vms", "mac1", "macos-approved"), "2026-11-29T21:28:01Z\n")
        base = [dict(vm("mainvm"), os="linux"), dict(vm("mac1"), os="macOS"), dict(vm("mac1-baseline"), os="macOS")]
        kept = {"its SSH keys": os.path.join(b.home, ".ssh", "metacomputer-mt-copy"),
                "its logs": os.path.join(b.co, "logs-vms", "mt-copy"),
                "its vault": os.path.join(b.app, "mt-copy"),
                "its runtime folder": os.path.join(b.co, ".run-vms", "mt-copy")}
        for what, path in list(kept.items()) + [("a VM of its name in the runner", None)]:
            b.set_vms(base + ([dict(vm("mt-copy-baseline"), os="macOS")] if path is None else []))
            if path:
                os.makedirs(path)
                write(os.path.join(path, "earlier"), "an earlier VM's\n")
            r = subprocess.run([PY, os.path.join(b.co, "tests", "test_macos_vm.py"), "--from", "mac1", "--copy", "mt-copy"],
                               env=b.env(), capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            check(f"the VM suite with --copy mt-copy where {what} {'are' if what.endswith('keys') else 'is'} still here: refused (exit 2) before anything is made, "
                  "naming it, and what was there is untouched", r.returncode == 2
                  and "has a VM or data of that name here already" in r.stdout and not b.acted()
                  and not os.path.exists(os.path.join(b.co, "config", "vms", "mt-copy.env"))
                  and (path is None or os.path.isfile(os.path.join(path, "earlier"))), (r.returncode, r.stdout[-400:]))
            if path:
                shutil.rmtree(path)
    finally:
        b.close()

    import importlib.util
    from types import SimpleNamespace
    spec = importlib.util.spec_from_file_location("macos_vm_suite", os.path.join(LAB, "tests", "test_macos_vm.py"))
    mvm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mvm)
    mvm.check = lambda name, cond, detail="": None if cond else mvm.FAILS.append(name)   # its verdicts, kept quiet

    class FakeRun:
        def __init__(self, copy, delete_rc=0):
            self.copy, self.env, self.calls, self.delete_rc = copy, {}, [], delete_rc

        def mc(self, *args, **_kw):
            self.calls.append(list(args))
            rc = self.delete_rc if args[:2] == ("vm", "delete") else 0
            return SimpleNamespace(returncode=rc, stdout="", stderr="the runner refused" if rc else "")

    def scene(listings, delete_rc=0, keychain=True):
        with tempfile.TemporaryDirectory() as td:
            made = {"SSH keys": os.path.join(td, "ssh"), "logs": os.path.join(td, "logs")}
            for p in made.values():
                os.makedirs(p)
            if keychain:
                made["Keychain item"] = True
            seq = list(listings)
            removed, forgot = [], []
            mvm.vm_list = lambda env: seq.pop(0) if len(seq) > 1 else seq[0]
            mvm.remove_tree = lambda p: (removed.append(p), shutil.rmtree(p, ignore_errors=True))
            mvm.forget_keychain = lambda n: forgot.append(n)
            mvm.FAILS.clear()
            run = FakeRun("mt-copy", delete_rc)
            try:
                mvm.cleanup(run, made)
                crashed = None
            except Exception as e:      # noqa: BLE001
                crashed = repr(e)
            return run.calls, removed, forgot, list(mvm.FAILS), crashed, {w: os.path.exists(p) for w, p in made.items()
                                                                         if isinstance(p, str)}
    there = {"vms": [], "other": [{"name": "mt-copy", "copies": [{"name": "mt-copy-baseline"}]}]}
    calls, removed, forgot, fails, crashed, exists = scene([there, there], delete_rc=1)
    check("cleanup when the delete fails and the runner still lists the copy and its baseline: its SSH keys and "
          "Keychain item are kept, and the run fails saying what's left", not crashed and ["vm", "delete", "mt-copy",
          "--confirm", "mt-copy", "--delete-vault", "--force"] in calls and not forgot and not removed
          and exists["SSH keys"] and fails, (calls, removed, forgot, fails, crashed))
    odd = {"vms": [{"name": None}], "other": [{"name": None, "copies": [{"name": "mt-copy-baseline"}, {}]}]}
    calls, removed, forgot, fails, crashed, exists = scene([there, odd])
    check("...and when, after a delete that said yes, the runner still lists its baseline (rows without a name in the "
          "listing): listed again, the baseline found, nothing crashes, the credentials kept",
          not crashed and not forgot and not removed and exists["SSH keys"] and fails, (removed, forgot, fails, crashed))
    settings_only = {"vms": [{"name": "mainvm", "baseline": {"name": "mainvm-baseline", "present": True}},
                             {"name": "other", "baseline": {"name": "mt-copy-baseline", "present": False}}], "other": []}
    calls, removed, forgot, fails, crashed, exists = scene([there, settings_only])
    check("...a baseline the listing names but says isn't there (present: false) isn't taken for one that is",
          not crashed and forgot == ["mt-copy"] and not fails, (removed, forgot, fails, crashed))
    calls, removed, forgot, fails, crashed, exists = scene([there, {"vms": [], "other": []}])
    check("...and once the runner lists none of them: the logs and SSH keys this run made go, then its Keychain item",
          not crashed and sorted(os.path.basename(p) for p in removed) == ["logs", "ssh"] and forgot == ["mt-copy"]
          and not any(exists.values()) and not fails, (removed, forgot, fails, crashed))
    calls, removed, forgot, fails, crashed, exists = scene([{"vms": [], "other": []}], keychain=False)
    check("...and a Keychain item this run's vm create didn't say it stored is never deleted",
          not crashed and not forgot and not fails, (forgot, fails, crashed))
    mvm_mc, mvm.MC = mvm.MC, "/bin/sh"
    try:
        marker = f"sleep 7{os.getpid() % 10}1"
        t0 = time.time()
        res = mvm.Run("mt-copy", dict(os.environ)).mc("-c", f"{marker} & {marker} & wait", vm=False, timeout=2)
        took = time.time() - t0
        left = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True).stdout.strip()
    finally:
        mvm.MC = mvm_mc
    check("a command of the suite's that runs past its time is ended with everything it started (its process group), "
          "as exit 124: no orphan keeps the copy's lock or VM", res.returncode == 124 and took < 30 and not left,
          (res.returncode, round(took, 1), left))
    said = ("  ✓ the setup admin's password is in your login Keychain (metacomputer-macos-admin, account mt-copy), "
            "never shown here")
    r = SimpleNamespace(copy="mt-copy", env={"HOME": "/nonexistent-home", "MCOMP_VMS_APP_DIR": "/nonexistent-app"})
    check("what the run made: its Keychain item only when its vm create said so, for its own name",
          mvm.made_by_run(r, said).get("Keychain item") is True and "Keychain item" not in mvm.made_by_run(r, "")
          and "Keychain item" not in mvm.made_by_run(r, said.replace("mt-copy", "mt-other")))


def handoff_words_checks():
    print("\na handoff's words, from the computer's guest")
    code = ("import json, sys; sys.path.insert(0, sys.argv[1]); import handoff\n"
            "print(json.dumps({'view': handoff.live_view_words(), 'action': handoff.action_words(), "
            "'elsewhere': handoff.elsewhere_words(), 'reset': handoff.no_input_reset()}))")
    got = {}
    for g in ("ubuntu", "macos", None):
        env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_GUEST", "MCOMP_VM_NAME", "MCOMP_CONFIG")}
        if g:
            env["MCOMP_GUEST"] = g
        r = subprocess.run([sys.executable, "-c", code, os.path.join(LAB, "lib")], env=env, capture_output=True,
                           text=True, timeout=60)
        try:
            got[g] = json.loads(r.stdout)
        except ValueError:
            got[g] = {"error": r.stderr[-300:]}
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from guestkit import manifests
    mac = manifests.manifest("macos").get("handoff") or {}
    check("the default guest's handoff keeps its words (Screen Sharing and the live-view password, the SSH tunnel from "
          "another device), and its input reset", got.get("ubuntu") == got.get(None) and "Screen Sharing"
          in got["ubuntu"].get("view", "") and "view --tailnet" in (got["ubuntu"].get("elsewhere") or "")
          and "live-view password" in got["ubuntu"].get("action", "") and got["ubuntu"].get("reset") is False, got)
    check("a macOS computer's handoff takes its manifest's words (handoff.live_view, handoff.action), has no line for "
          "another device, and no input reset (provides.input_reset none)", got.get("macos", {}).get("view")
          == mac.get("live_view") and got["macos"].get("action") == mac.get("action") and got["macos"].get("elsewhere")
          is None and got["macos"].get("reset") is True and not any(w in json.dumps(got["macos"]) for w in NOT_MACOS[:4]),
          got.get("macos"))
    check("...and its needs_you action fits an event (at most 300 characters)", 0 < len(mac.get("action", "")) <= 300,
          len(mac.get("action", "")))
    src = open(os.path.join(LAB, "lib", "handoff.py")).read()
    body = src[src.index("\ndef open_and_wait("):src.index("\n\n\n", src.index("\ndef open_and_wait("))]
    check("opening one works out what the computer's guest needs (no_input_reset) before anything is recorded, outside "
          "the record's try: the reset reads only its answer (known before the record when there's none to make, run "
          "after it otherwise)", body.count("no_input_reset()") == 1
          and body.index("skip_reset = no_input_reset()") < body.index("held = owners.dispatch(")
          < body.index("if skip_reset else") < body.index("write_record(rec)")
          < body.index("reset = reset or input_reset.at_handoff(TRANSPORT)"), body[:600])


def main():
    global FAKE
    FAKE = userterm.fake_agent("codex")
    if not FAKE:
        check("a C compiler to build the stand-in agent session (cc)", False, "no /usr/bin/cc")
        return 1
    try:
        handoff_words_checks()
        handoff_naming_checks()
        vm_suite_checks()
        limit_checks()
        live_view_checks()
        approve_checks()
        leaving_checks()
        approver_checks()
        consents_checks()
        from_checks()
        clone_flow_checks()
        misc_checks()
    finally:
        shutil.rmtree(TD, ignore_errors=True)
    print(f"\n{PASSES[0]}/{PASSES[0] + len(FAILS)} passed")
    if FAILS:
        print(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
        return 1
    print("all passed")
    return 0


FAKE = None
if __name__ == "__main__":
    sys.exit(main())
