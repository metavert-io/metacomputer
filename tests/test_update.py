#!/usr/bin/env python3
"""metacomputer version and update, and the step every install ends with (lib/update.py), no VM: a temporary
repository with three releases, a checkout of it with a stand-in install.sh and bin/metacomputer. `update --check`
says what's new and changes nothing; `update` moves main forward to the latest release (or a detached checkout to
it) and runs install.sh; local changes, another branch and going back are refused. The after-install step: the hub
and the watcher on older code are stopped (and the watcher started), a VM on an earlier gateway is restarted only
when allowed, a vault is asked to be bound again when what it pins changed (the gateway, or the program that connects to
a computer elsewhere), a VM built from other guest files gets a rebuild note, and what's installed is recorded.
status's update line comes from a daily check, which asks the same from any folder (its repositories are on this Mac's
loopback)."""
import concurrent.futures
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

import git_folders

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
TD = tempfile.mkdtemp(prefix="mcomp-update-")
HOME = os.path.join(TD, "home")
os.makedirs(HOME)
GENV = {"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "HOME": HOME, "GIT_ALLOW_PROTOCOL": "file"}
results = []


def check(label, cond, detail=""):
    results.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + label + ("" if cond else f"   [{str(detail)[-500:]}]"))


def git(*args, cwd):
    # (maintenance.auto off: a commit starts it in the background, and a clone right after can lose files it repacks)
    return subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "maintenance.auto=false",
                           *args], env=GENV, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


STUB_CLI = r'''#!/bin/bash
echo "$*" >> "$STUB_LOG"
vm=main; [ "$1" = --vm ] && { vm="$2"; shift 2; }
# In an agent session that holds another computer (STUB_SESSION: what it's told), what acts and names none is refused.
case "$1" in hub|stop|start|secrets) [ -z "${STUB_SESSION:-}" ] || [ "$vm" != main ] || [ -n "${MCOMP_EXPECT_VM:-}" ] \
  || { printf '%s\n' "$STUB_SESSION" >&2; exit 1; } ;; esac
case "$1" in
  _runinfo) cat "$STUB_RUNINFO/$vm.json" ;;
  hub) [ "$2 $3" = "stop --if-idle" ] && [ -n "${STUB_HUB_CLIENTS:-}" ] && { echo "hub not stopped: 1 client(s) connected"; exit 3; }
     [ -z "${STUB_FAIL_HUB:-}" ] || { printf '%s\n' "$STUB_FAIL_HUB" >&2; exit 1; }
     echo "expect=${MCOMP_EXPECT_VM:-}:${MCOMP_EXPECT_CONFIG_SHA:-}" >> "$STUB_LOG" ;;
  events) [ -z "${STUB_FAIL_WATCHER:-}" ] || [ "$3" != stop ] || { printf '%s\n' "$STUB_FAIL_WATCHER" >&2; exit 1; }
     [ "$3" != start ] || echo "  ✓ event watcher running" ;;
  stop|start) [ -z "${STUB_FAIL_STOP:-}" ] || [ "$1" != stop ] || { printf '%s\n' "$STUB_FAIL_STOP" >&2; exit 1; }
     echo "expect=${MCOMP_EXPECT_VM:-}:${MCOMP_EXPECT_CONFIG_SHA:-}" >> "$STUB_LOG" ;;
esac
exit 0
'''
STUB_INSTALL = '#!/bin/bash\necho "install $* restart=${MCOMP_UPDATE_RESTART:-}" >> "$STUB_LOG"\n'


def changelog(versions):
    out = "# Changelog\n\n## [Unreleased]\n\n"
    for v in reversed(versions):
        out += f"## [{v}] - 2026-11-0{versions.index(v) + 1}\n\n### Added\n\n- **Feature of {v}**: details.\n- **Second thing in {v}** too.\n\n"
    return out


origin = os.path.join(TD, "origin")
os.makedirs(origin)
git("init", "-q", "-b", "main", cwd=origin)
for i, v in enumerate(["0.1.0", "0.2.0", "0.3.0"]):
    shutil.copy(os.path.join(LAB, "lib", "update.py"), os.path.join(origin, "lib", "update.py")) if i else None
    if i == 0:
        os.makedirs(os.path.join(origin, "lib"))
        shutil.copy(os.path.join(LAB, "lib", "update.py"), os.path.join(origin, "lib", "update.py"))
        for f in ("strictargs.py", "defaultvm.py"):         # its parser, and the reader of config/default-vm
            shutil.copy(os.path.join(LAB, "lib", f), os.path.join(origin, "lib", f))
        for d in (os.path.join("lib", "agentkit"), "coding-agents",        # the agents' words (lib/agentkit/manifests.py)
                  os.path.join("lib", "guestkit"), "guests"):            # and the guests' (lib/guestkit/manifests.py)
            shutil.copytree(os.path.join(LAB, d), os.path.join(origin, d), ignore=shutil.ignore_patterns("__pycache__"))
        write(os.path.join(origin, "bin", "metacomputer"), STUB_CLI, 0o755)
        write(os.path.join(origin, "install.sh"), STUB_INSTALL, 0o755)
        write(os.path.join(origin, "guests", "ubuntu", "provision", "provision.sh"), "echo guest\n")
    # What connects to a computer elsewhere (a provider's tunnel): one that every release changes, one that none does.
    write(os.path.join(origin, "providers", "one", "tunnel.py"), f"# connects, as {v} does\n", 0o755)
    write(os.path.join(origin, "providers", "two", "tunnel.py"), "# connects\n", 0o755)
    write(os.path.join(origin, "CHANGELOG.md"), changelog(["0.1.0", "0.2.0", "0.3.0"][:i + 1]))
    git("add", "-A", cwd=origin)
    git("commit", "-qm", f"release {v}", cwd=origin)
    git("tag", f"v{v}", cwd=origin)
tags = {v: git("rev-parse", f"v{v}^{{commit}}", cwd=origin) for v in ("0.1.0", "0.2.0", "0.3.0")}
LOG = os.path.join(TD, "calls.log")
RUNINFO = os.path.join(TD, "runinfo")
os.makedirs(RUNINFO)


def fresh(at="0.1.0", detached=False, branch=None):
    d = tempfile.mkdtemp(prefix="co-", dir=TD)
    git("clone", "-q", origin, d, cwd=TD)
    if detached:
        git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", f"v{at}", cwd=d)
    else:
        git("reset", "-q", "--hard", f"v{at}", cwd=d)
    if branch:
        git("checkout", "-q", "-b", branch, cwd=d)
    return d


def upd(co, *args, **env):
    if os.path.exists(LOG):
        os.remove(LOG)
    r = subprocess.run([sys.executable, os.path.join(co, "lib", "update.py"), *args], capture_output=True, text=True,
                       timeout=120, stdin=subprocess.DEVNULL, start_new_session=True,
                       env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, **env))
    calls = open(LOG).read().splitlines() if os.path.exists(LOG) else []
    return r.returncode, r.stdout + r.stderr, calls


def runinfo(vm, **kw):
    base = {"vm": vm, "state": "off", "run_dir": os.path.join(TD, "run-" + vm), "netgw_bin": "/x/vendor/bin/mcomp-netgw",
            "gateway": None, "hub": None, "watcher": None, "vault_dir": "", "kind": "", "vms": [], "vault_exists": False,
            "guest_digest": "g1", "build": None, "exists": True}
    base.update(kw)
    os.makedirs(base["run_dir"], exist_ok=True)
    write(os.path.join(RUNINFO, vm + ".json"), json.dumps(base) + "\n")


runinfo("main")
# --- update --check, update -----------------------------------------------------------------------------------
co = fresh("0.1.0")
rc, out, calls = upd(co, "update", "--check")
check("update --check: from v0.1.0 to the latest, v0.3.0, with what's new in 0.2.0 and 0.3.0, nothing changed",
      rc == 0 and "v0.1.0 → v0.3.0" in out and "0.2.0: Feature of 0.2.0; Second thing in 0.2.0" in out
      and "0.3.0:" in out and "0.1.0:" not in out and git("rev-parse", "HEAD", cwd=co) == tags["0.1.0"] and not calls, (out, calls))
rc, out, _ = upd(co, "update", "--check", "--json")
j = json.loads(out)
check("update --check --json", j["current"] == "v0.1.0" and j["latest"] == "v0.3.0" and j["up_to_date"] is False
      and [w["version"] for w in j["whats_new"]] == ["0.3.0", "0.2.0"], j)
rc, out, calls = upd(co, "update")
check("update: main moves forward to v0.3.0 (still on main) and install.sh runs (--yes --no-build, asking before a restart)",
      rc == 0 and git("rev-parse", "HEAD", cwd=co) == tags["0.3.0"] and git("symbolic-ref", "--short", "HEAD", cwd=co) == "main"
      and calls == ["install --yes --no-build restart=ask"], (out, calls))
co2 = fresh("0.1.0")
rc, out, calls = upd(co2, "update", "--restart")
check("update --restart: install.sh is told to restart without asking", calls == ["install --yes --no-build restart=yes"], calls)
co3 = fresh("0.1.0", detached=True)
rc, out, calls = upd(co3, "update")
check("a detached checkout (as the install line leaves it) moves to the release, detached",
      rc == 0 and git("rev-parse", "HEAD", cwd=co3) == tags["0.3.0"] and subprocess.run(
          ["git", "symbolic-ref", "-q", "HEAD"], cwd=co3, env=GENV).returncode != 0, out)
co4 = fresh("0.1.0")
with open(os.path.join(co4, "CHANGELOG.md"), "a") as f:
    f.write("my edit\n")
rc, out, calls = upd(co4, "update")
check("local changes: refused (exit 3), nothing moved or installed", rc == 3 and "local changes" in out
      and git("rev-parse", "HEAD", cwd=co4) == tags["0.1.0"] and not calls, (rc, out))
co5 = fresh("0.1.0", branch="mywork")
rc, out, calls = upd(co5, "update")
check("another branch: refused", rc == 3 and "branch mywork" in out and not calls, out)
co6 = fresh("0.3.0")
rc, out, calls = upd(co6, "update", "--ref", "v0.2.0")
check("going back (--ref an older release): refused", rc == 3 and "isn't ahead" in out and "--allow-downgrade" in out
      and not calls, out)
check("…on main, the refusal says how to go back (check out the tag, then install.sh), not --allow-downgrade alone",
      "main only moves forward" in out and "git checkout v0.2.0" in out and "./install.sh --allow-downgrade" in out, out)
rc, out, calls = upd(co6, "update", "--ref", "v0.2.0", "--allow-downgrade")
check("…and on main it can't be moved back even with --allow-downgrade (main only goes forward)", rc == 3
      and git("rev-parse", "HEAD", cwd=co6) == tags["0.3.0"] and not calls, out)
# Past the newest release: main pulled from the repository after v0.3.0 (its own origin, so the others' isn't changed).
past = tempfile.mkdtemp(prefix="origin-past-", dir=TD)
git("clone", "-q", origin, past, cwd=TD)
write(os.path.join(past, "NOTES.md"), "after 0.3.0\n")
git("add", "-A", cwd=past)
git("commit", "-qm", "after 0.3.0", cwd=past)
co8 = tempfile.mkdtemp(prefix="co-", dir=TD)
git("clone", "-q", past, co8, cwd=TD)
head8 = git("rev-parse", "HEAD", cwd=co8)
rc, out, calls = upd(co8, "update")
check("past the newest release on the repository's main: nothing to do (exit 0), not a way back, nothing moved or run",
      rc == 0 and "past the newest release, v0.3.0" in out and "./install.sh" in out and "allow-downgrade" not in out
      and git("rev-parse", "HEAD", cwd=co8) == head8 and not calls, (rc, out, calls))
rc, out, _ = upd(co8, "update", "--check", "--json")
j = json.loads(out)
check("…update --check --json: up to date, past the latest", rc == 0 and j["latest"] == "v0.3.0" and j["up_to_date"] is True
      and j["past_latest"] is True and j["whats_new"] == [], j)
rc, out, calls = upd(co8, "update", "--ref", "v0.3.0")
check("…but asking for that release by name is going back: refused", rc == 3 and "main only moves forward" in out
      and git("rev-parse", "HEAD", cwd=co8) == head8 and not calls, out)
rc, out, calls = upd(co8, "update", "--allow-downgrade")
check("…and --allow-downgrade on main: still refused, main only moves forward (nothing moved or run)", rc == 3
      and "main only moves forward" in out and git("rev-parse", "HEAD", cwd=co8) == head8 and not calls, (rc, out, calls))
# The same commit, detached (an upstream commit checked out to try it): nothing newer without --allow-downgrade; with
# it, back to the release, detached, and install.sh runs with --allow-downgrade.
co10 = tempfile.mkdtemp(prefix="co-", dir=TD)
git("clone", "-q", past, co10, cwd=TD)
git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "HEAD", cwd=co10)
rc, out, calls = upd(co10, "update")
check("past the newest release, detached at a commit of the repository's main: nothing newer (exit 0), nothing moved "
      "or run", rc == 0 and "past the newest release, v0.3.0" in out and git("rev-parse", "HEAD", cwd=co10) == head8
      and not calls, (rc, out, calls))
rc, out, calls = upd(co10, "update", "--allow-downgrade")
check("…with --allow-downgrade: back to v0.3.0, detached, and install.sh runs with --allow-downgrade",
      rc == 0 and git("rev-parse", "HEAD", cwd=co10) == tags["0.3.0"] and subprocess.run(
          ["git", "symbolic-ref", "-q", "HEAD"], cwd=co10, env=GENV).returncode != 0
      and calls == ["install --yes --no-build --allow-downgrade restart=ask"], (rc, out, calls))
# The repository can't be reached: refused at the fetch, nothing moved or run.
co12 = fresh("0.1.0")
git("remote", "set-url", "origin", os.path.join(TD, "gone"), cwd=co12)
rc, out, calls = upd(co12, "update")
check("the fetch fails (the repository can't be reached): refused (exit 3), nothing moved or run", rc == 3
      and "git fetch" in out and git("rev-parse", "HEAD", cwd=co12) == tags["0.1.0"] and not calls, (rc, out, calls))
co9 = fresh("0.3.0")
write(os.path.join(co9, "MINE.md"), "my commit\n")
git("add", "-A", cwd=co9)
git("commit", "-qm", "mine", cwd=co9)
head9 = git("rev-parse", "HEAD", cwd=co9)
rc, out, calls = upd(co9, "update")
check("past the newest release with commits of its own: refused as the owner's to move, not as a way back",
      rc == 3 and "commits of its own after v0.3.0" in out and "allow-downgrade" not in out
      and git("rev-parse", "HEAD", cwd=co9) == head9 and not calls, out)
# An install whose Claude Code step didn't finish (install.sh hands MCOMP_INSTALL_INCOMPLETE=claude to the after-install
# step) is recorded as such, and `update` runs install.sh again although the checkout is at the release.
co7 = fresh("0.3.0")
stamp7 = os.path.join(HOME, ".local", "share", "metacomputer", "installed.json")
write(stamp7, json.dumps({"version": "v0.3.0", "tag": "v0.3.0", "commit": tags["0.3.0"], "checkout": co7}))
rc, out, calls = upd(co7, "update")
check("up to date and installed from here: install.sh isn't run again", rc == 0
      and not [c for c in calls if c.startswith("install ")], (out, calls))
write(stamp7, json.dumps({"version": "v0.3.0", "tag": "v0.3.0", "commit": tags["0.3.0"], "checkout": co7,
                          "incomplete": ["claude"]}))
rc, out, calls = upd(co7, "update")
check("…but when that install left Claude Code's setup unfinished, update runs install.sh again",
      rc == 0 and "install --yes --no-build restart=ask" in calls, (out, calls))
rc, out, _ = upd(co7, "version")
check("…and `metacomputer version` says so", "setup didn't finish: metacomputer update runs the install again" in out, out)
for env, want in (({"MCOMP_INSTALL_INCOMPLETE": "claude"}, ["claude"]), ({}, None)):
    r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1] + '/lib'); import update; "
                        "update.tty = lambda: None; update.after_install(restart='no', quiet=True)", co7],
                       capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, start_new_session=True,
                       env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, **env))
    got = json.load(open(stamp7)).get("incomplete")
    check(f"the after-install step records {'an unfinished' if want else 'a finished'} Claude Code setup "
          f"({'incomplete: claude' if want else 'no incomplete key'})", got == want, (got, r.stdout[-300:], r.stderr[-300:]))

# --- the after-install step ------------------------------------------------------------------------------------
DRIVER = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1] + "/lib")
import update
update.tty = lambda: None
res = update.after_install(restart=sys.argv[2])
print("RESULT " + json.dumps(res))
'''


def after(co, restart="no", **env):
    if os.path.exists(LOG):
        os.remove(LOG)
    r = subprocess.run([sys.executable, "-c", DRIVER, co, restart], capture_output=True, text=True, timeout=120,
                       env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, **env), stdin=subprocess.DEVNULL,
                       start_new_session=True)
    calls = open(LOG).read().splitlines() if os.path.exists(LOG) else []
    res = json.loads(r.stdout.split("RESULT ", 1)[1]) if "RESULT " in r.stdout else {}
    return r.stdout + r.stderr, calls, res


co = fresh("0.3.0")
os.makedirs(os.path.join(co, "vendor", "bin"))
write(os.path.join(co, "vendor", "bin", "mcomp-netgw"), "new gateway\n", 0o755)
long_ago = time.time() - 30 * 86400
stamp = os.path.join(HOME, ".local", "share", "metacomputer", "installed.json")
NETGW = os.path.join(co, "vendor", "bin", "mcomp-netgw")
import hashlib  # noqa: E402
GW_SHA = hashlib.sha256(open(NETGW, "rb").read()).hexdigest()
CODE = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.path.join(co, 'lib')!r}); import update; "
                       "print(update.code_digest())"], capture_output=True, text=True, env=GENV).stdout.strip()


def old_stamp():
    write(stamp, json.dumps({"version": "v0.1.0", "tag": "v0.1.0", "commit": tags["0.1.0"], "checkout": co,
                             "gateway": {"program": "/old/cua-netgw", "sha": "old"}}))


old_stamp()
runinfo("main", state="running", vms=["b"], vault_exists=True, netgw_bin=NETGW, config_sha="cfgmain",
        gateway={"pid": 1, "started": long_ago, "command": "/old/vendor/bin/cua-netgw -config /x/gw.json"},
        gateway_started={}, hub={"pid": 2, "started": long_ago, "command": "python3 mcp_hub.py", "code": "older"},
        watcher={"pid": 3, "started": long_ago, "command": "python3 events.py watch"})
runinfo("b", state="running", netgw_bin=NETGW, vault_exists=False, config_sha="cfgb",
        gateway={"pid": 4, "started": time.time(), "command": NETGW + " -config /y/gw.json"},
        gateway_started={"bin": NETGW, "sha256": GW_SHA}, hub={"pid": 5, "started": time.time(), "command": "x", "code": "older"},
        build={"guest": "g1", "version": "v0.3.0"})
out, calls, res = after(co, "no")
check("an idle hub on older code, on a VM whose gateway is current (b): stopped; the watcher on older code: restarted",
      "--vm b hub stop --if-idle" in calls and "--vm b hub stop" not in calls and "events watcher stop" in calls and "events watcher start" in calls, calls)
check("…but main's hub, whose VM needs a restart anyway, is left to that restart (it stops the hub after its own "
      "owners check)", "hub stop --if-idle" not in calls and "hub stop" not in calls, calls)
check("a VM on an earlier gateway, restarts not allowed: not stopped, and told how", "stop" not in calls
      and any("restart the VM to run the new gateway" in t for t in res.get("todo", [])), (calls, res))
check("the gateway changed and a vault exists: told to bind it again", any("secrets bind" in t for t in res.get("todo", [])), res)
check("a VM with no build record: a rebuild note; one built from the same guest files: none",
      res.get("rebuild") == ["main"], res)
check("…saying what the rebuild does first and what goes with it", "main: a rebuild (metacomputer build --replace: it asks "
      "first, copies a running VM's recordings to this Mac and replaces everything in the VM; your volumes and vault stay) "
      "would add" in out, out)
st = json.load(open(stamp))
check("what's installed is recorded (version, commit, the gateway program)", st["version"] == "v0.3.0"
      and st["commit"] == tags["0.3.0"] and st["gateway"]["program"].endswith("mcomp-netgw") and st["gateway"]["sha"], st)
check("…and the update is summed up with what's new since v0.1.0", "Updated: v0.1.0 → v0.3.0" in out and "0.2.0:" in out, out)
# Another computer the default (config/default-vm), or one that can't be read: what's left to do for the main VM names it.
pointer = os.path.join(co, "config", "default-vm")
for how, words in (("names b", "b\n"), ("can't be read", "two words\n")):
    write(pointer, words)
    old_stamp()
    out, calls, res = after(co, "no")
    todo = "\n".join(res.get("todo", []))
    check(f"config/default-vm {how}: the main VM's restart, bind and rebuild commands name it",
          "metacomputer --vm main stop && metacomputer --vm main start" in todo and "metacomputer --vm main secrets bind" in todo
          and "main: a rebuild (metacomputer --vm main build --replace" in out
          and "metacomputer build --replace" not in out, (res, out))
write(pointer, "main\n")
out, calls, res = after(co, "no")
check("…and not while the main VM is itself the default", "main: a rebuild (metacomputer build --replace" in out, out)
os.remove(pointer)
old_stamp()
out, calls, res = after(co, "yes")
check("restarts allowed (update --restart): the VM is stopped and started", "stop" in calls and "start" in calls
      and any("restarted on the new gateway" in t for t in res.get("done", [])), (calls, res))
check("…pinned to the VM and settings file it inspected (stop and start refuse any other: expect_guard)",
      calls.count("expect=main:cfgmain") == 2, calls)


def answered(typed, **env):
    """The after-install step at a terminal of its own, each of its questions answered with what's typed. -> its calls, its output"""
    if os.path.exists(LOG):
        os.remove(LOG)
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(sys.executable, [sys.executable, "-c", DRIVER.replace("update.tty = lambda: None\n", ""), co, "ask"],
                  dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, **env))
    out, asked, end = b"", 0, time.time() + 120
    while time.time() < end and select.select([fd], [], [], max(0, end - time.time()))[0]:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        if out.count(b"[Y/n] ") > asked:
            asked += 1
            os.write(fd, typed)
    os.close(fd)                    # (a step that's still there goes with its terminal)
    os.waitpid(pid, 0)
    return (open(LOG).read().splitlines() if os.path.exists(LOG) else []), out.decode(errors="replace")


for typed, said, yes in ((b"\n", "Return alone is their yes", True), (b"\x04", "the end of the input (Ctrl-D) is a no: the VM isn't "
                                                                                "restarted, the vault isn't bound", False)):
    old_stamp()
    calls, out = answered(typed)
    check("its questions at a terminal: " + said, ("stop" in calls, "start" in calls, "secrets bind" in calls) == (yes,) * 3
          and out.count("[Y/n]") == 2, (calls, out))
os.environ["STUB_HUB_CLIENTS"] = '[{"kind": "session"}]'
out, calls, res = (None, None, None)
os.remove(LOG) if os.path.exists(LOG) else None
r = subprocess.run([sys.executable, "-c", DRIVER, co, "no"], capture_output=True, text=True, timeout=120,
                   env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, STUB_HUB_CLIENTS='[{"kind": "session"}]'),
                   stdin=subprocess.DEVNULL)
res = json.loads(r.stdout.split("RESULT ", 1)[1])
calls = open(LOG).read().splitlines()
check("a hub on older code that a session is using: only the guarded stop is asked for (the hub refuses it: exit 3), "
      "and said so", "--vm b hub stop --if-idle" in calls and "--vm b hub stop" not in calls
      and any("is in use (1 client(s) connected)" in t for t in res.get("todo", [])), (calls, res))
del os.environ["STUB_HUB_CLIENTS"]
sys.path.insert(0, os.path.join(LAB, "lib"))
import mcp_hub  # noqa: E402
idle = {"pid": 9, "clients": [], "driver": {"connected": True, "pending": 0, "left_running": 0}, "recordings": 0, "idle_s": 40}
check("`hub stop --if-idle`: idle = no client, no call pending or left running, no recording, unused for a few seconds",
      mcp_hub.idle_reason(idle) is None
      and mcp_hub.idle_reason(dict(idle, clients=[{"kind": "claude-code"}])) == "1 client(s) connected"
      and mcp_hub.idle_reason(dict(idle, driver={"pending": 1, "left_running": 0})) == "a call is still running"
      and mcp_hub.idle_reason(dict(idle, driver={"pending": 0, "left_running": 2})) == "a call is still running"
      and mcp_hub.idle_reason(dict(idle, recordings=1)) == "a recording is running"
      and mcp_hub.idle_reason(dict(idle, idle_s=1)) == "it was used moments ago", idle)
check("…and a report it can't read is never taken for idle", all(mcp_hub.idle_reason(x) for x in
      (None, {}, {"clients": None}, dict(idle, driver=None), dict(idle, idle_s="40"), dict(idle, recordings=None))))
# Run by an agent whose session is on another computer: there a command that acts and names none is refused (in
# lib/sessionvm.py's own words here), so what's done for the main VM names it.
import sessionvm  # noqa: E402
REFUSAL = sessionvm.refusal([{"kind": "mcp", "selected": False, "computer": {
    "vm": "work", "ssh_port": "2402", "run_dir": "/r", "lab": LAB, "config": "", "kind": "vm"}}],
    {"vm": "main"}, "hub", "main", "config/local.env", "Claude Code")
runinfo("main", state="running", vault_exists=True, netgw_bin=NETGW, config_sha="cfgmain",
        gateway={"pid": 1, "started": time.time(), "command": NETGW + " -config /x/gw.json"},
        gateway_started={"bin": NETGW, "sha256": GW_SHA}, hub={"pid": 2, "started": long_ago, "command": "x", "code": "older"},
        watcher={"pid": 3, "started": long_ago, "command": "python3 events.py watch"})
old_stamp()
calls, out = answered(b"\n", STUB_SESSION=REFUSAL)
check("from an agent session on another computer, the main VM's vault is bound again when its question is answered yes",
      "secrets bind" in calls and "main: secrets bind done" in out, (calls, out))
old_stamp()
out, calls, res = after(co, "no", STUB_SESSION=REFUSAL)
check("…and its idle hub on older code is stopped: both name the VM they're for",
      any(t.startswith("main: hub stopped") for t in res.get("done", [])) and "expect=main:cfgmain" in calls
      and "Nothing was done" not in out, (calls, res))
# What a step that fails says, in one line of the report.
LONG = "the hub can't be reached: " + "one more word of it, " * 40
for how, said, shown in (
        ("a refusal's first line, whole, without the list under it", REFUSAL,
         REFUSAL.splitlines()[0][len("metacomputer: "):].rstrip(".")),
        ("what the command said in its own name, not what it told of itself before", "metacomputer: VM main (config/local.env)\n"
         "  ! a warning\nmetacomputer handoff: a handoff is being opened; not going ahead\n  ! another",
         "a handoff is being opened; not going ahead"),
        ("anything else's first line", "zsh: the first line\nand a second", "zsh: the first line")):
    out, calls, res = after(co, "no", STUB_FAIL_HUB=said)
    check(f"a hub that isn't stopped: {how}, and what to run later",
          f"main: hub not stopped: {shown}; later: metacomputer hub stop" in res.get("todo", []), res)
out, calls, res = after(co, "no", STUB_FAIL_HUB="metacomputer: " + LONG)
told = "".join(t for t in res.get("todo", []) if "hub not stopped" in t)
check("…one that's too long for a line is cut at its end, never at its start", len(told) < 400 and " …; later: " in told
      and LONG.startswith(told[len("main: hub not stopped: "):].split(" …; later: ")[0]), told)
out, calls, res = after(co, "no", STUB_FAIL_WATCHER="metacomputer: the watcher can't be stopped")
check("an event watcher that isn't stopped: what its stop said, not what the start after it did",
      "main: event watcher not restarted: the watcher can't be stopped" in res.get("todo", []), res)
runinfo("main", state="running", vms=["b"], vault_exists=True, netgw_bin=NETGW,
        gateway={"pid": 1, "started": time.time(), "command": NETGW + " -config /x/gw.json"},
        gateway_started={"bin": NETGW, "sha256": GW_SHA}, hub={"pid": 2, "started": time.time(), "command": "x", "code": CODE})
out, calls, res = after(co, "no")
check("the next run, everything current: nothing restarted, but the bind reminder stays until it's done (or 30 days)",
      "stop" not in calls and "hub stop" not in calls and "hub stop --if-idle" not in calls
      and res.get("bind_pending") == ["main"]
      and any("secrets bind" in t for t in res.get("todo", [])), (calls, res))
# A digest that can't be had counts as other code: a hub that recorded none, and a checkout whose own can't be had
# either (a file under lib/ it can't read), is stopped when idle, not taken for the same code.
runinfo("main", state="running", vms=["b"], vault_exists=True, netgw_bin=NETGW,
        gateway={"pid": 1, "started": time.time(), "command": NETGW + " -config /x/gw.json"},
        gateway_started={"bin": NETGW, "sha256": GW_SHA}, hub={"pid": 2, "started": time.time(), "command": "x", "code": None})
unreadable = os.path.join(co, "lib", "zz_unreadable.py")
write(unreadable, "x\n")
os.chmod(unreadable, 0)
try:
    out, calls, res = after(co, "no")
finally:
    os.remove(unreadable)
check("a hub that recorded no digest, in a checkout whose digest can't be had: stopped when idle (no digest is other "
      "code)", "hub stop --if-idle" in calls, (calls, res))      # (main's: b's is "--vm b hub stop --if-idle")
runinfo("main", state="running", vms=["b"], vault_exists=True, netgw_bin=NETGW,
        gateway={"pid": 1, "started": time.time(), "command": NETGW + " -config /x/gw.json"},
        gateway_started={"bin": NETGW, "sha256": GW_SHA}, hub={"pid": 2, "started": time.time(), "command": "x", "code": CODE})
st = json.load(open(stamp))
st["bind_pending"] = {"main": time.time() - 31 * 86400}
write(stamp, json.dumps(st))
out, calls, res = after(co, "no")
check("…and a reminder older than 30 days lapses", res.get("bind_pending") == [], res)
write(stamp, json.dumps({"version": "v0.1.0", "tag": "v0.1.0", "commit": tags["0.1.0"], "checkout": "/somewhere/else",
                         "gateway": {"program": NETGW, "sha": GW_SHA}}))
out, calls, res = after(co, "no")
check("another checkout's record says nothing about this one: no 'Updated from' it", "Updated:" not in out, out)

# A computer elsewhere: its vault's binding pins the program that connects to it, and no gateway.
ONE, TWO = (os.path.join(co, "providers", x, "tunnel.py") for x in ("one", "two"))
THEIRS = os.path.join(TD, "bin", "connect")
write(THEIRS, "# a provider's own command\n", 0o755)
ELSEWHERE = {"far": ONE, "same": TWO, "theirs": THEIRS, "plain": None}
runinfo("main", vms=sorted(ELSEWHERE), vault_exists=True)
for name, program in ELSEWHERE.items():
    runinfo(name, vault_exists=True, elsewhere=True, tunnel=program, build={"guest": "g1", "version": "v0.1.0"})
CONNECTS = "the program that connects to it"


def installed(commit, gateway=GW_SHA, **more):
    """The record of an install at commit, whose gateway was the one with that digest."""
    write(stamp, json.dumps(dict({"version": "v0.1.0", "tag": "v0.1.0", "commit": commit, "checkout": co,
                                  "gateway": {"program": NETGW, "sha": gateway}}, **more)))


def to_bind(res):
    """{computer: what it says} for each one whose vault is to be bound again."""
    return {t.split(":", 1)[0]: t for t in res.get("todo", []) if "secrets bind" in t}


installed(tags["0.1.0"])
out, calls, res = after(co, "no")
told = to_bind(res)
check("the program that connects to a computer elsewhere changed with an update: its vault is to be bound again, by a "
      "command with its name", list(told) == ["far"] and "`metacomputer --vm far secrets bind`" in told["far"]
      and f"the vault pins {CONNECTS}, which changed" in told["far"], res)
check("…and nothing is said of one whose program is the same, isn't this checkout's, or that's reached with none",
      not {"same", "theirs", "plain"} & (set(told) | set(res.get("bind_pending", ["same"]))), res)
installed(tags["0.1.0"], gateway="old")
out, calls, res = after(co, "no")
told = to_bind(res)
check("the gateway changed too: that's said of the VM on this Mac, and of no computer elsewhere", sorted(told) == ["far", "main"]
      and "the vault pins the gateway program, which changed" in told["main"] and CONNECTS in told["far"], res)
out, calls, res = after(co, "no")
check("…both stay on the next run, each in its own words", sorted(to_bind(res)) == ["far", "main"]
      and CONNECTS in to_bind(res)["far"] and "the gateway program" in to_bind(res)["main"], res)
calls, out = answered(b"\n")
check("…and at a terminal, answered yes, each is bound by its name and no longer waits", "secrets bind" in calls
      and "--vm far secrets bind" in calls and f"far: the secrets vault pins {CONNECTS}, which changed. Run" in out
      and "far: secrets bind done" in out and to_bind(after(co, "no")[2]) == {}, (calls, out))
installed(tags["0.3.0"], bind_pending={"main": time.time(), "same": time.time(), "plain": time.time()})
out, calls, res = after(co, "no")
check("what an earlier version left to do for a computer elsewhere because the gateway changed isn't repeated",
      list(to_bind(res)) == ["main"] and res.get("bind_pending") == ["main"], res)
for commit, what in (("0" * 40, "a commit this checkout doesn't have"), (None, "no commit"), ("--output=x", "something else")):
    installed(commit)
    out, calls, res = after(co, "no")
    check(f"a record of {what} doesn't say what the last install had: nothing is claimed of the program, and the rest goes on",
          to_bind(res) == {} and json.load(open(stamp))["commit"] == tags["0.3.0"], (res, out))
out, calls, res = (lambda: (None, None, None))()
runinfo("main", state="running", vms=[], vault_exists=False, netgw_bin=NETGW,
        gateway={"pid": 1, "started": long_ago, "command": "/old/cua-netgw -config /x/gw.json"}, gateway_started={})
r = subprocess.run([sys.executable, "-c", DRIVER, co, "yes"], capture_output=True, text=True, timeout=120,
                   env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, STUB_FAIL_STOP=(
                       "metacomputer: VM main (config/local.env)\nThe virtual computer is in use by:\n  Claude Code (pid 7)\n"
                       "metacomputer: another session is using the virtual computer (metacomputer who)")),
                   stdin=subprocess.DEVNULL)
res = json.loads(r.stdout.split("RESULT ", 1)[1])
import fcntl  # noqa: E402
lk = os.open(os.path.join(fresh_lock_co := fresh("0.1.0"), ".git", "metacomputer-update.lock"), os.O_RDWR | os.O_CREAT)
fcntl.flock(lk, fcntl.LOCK_EX)
rc2, out2, calls2 = upd(fresh_lock_co, "update")
os.close(lk)
check("two updates of one checkout at once: the second is refused (nothing moved)", rc2 == 3 and "another update" in out2
      and git("rev-parse", "HEAD", cwd=fresh_lock_co) == tags["0.1.0"], out2)
check("a VM another session is using (stop refuses): not restarted, and that's reported, with why and what to run later",
      "main: VM not restarted (another session is using the virtual computer (metacomputer who)); later: metacomputer stop && "
      "metacomputer start" in res.get("todo", []), res)

# When a running program started (to tell whether it runs older code), for people whose Mac writes dates another way.
wco = fresh("0.3.0")
shutil.copy(os.path.join(LAB, "lib", "procinfo.py"), os.path.join(wco, "lib", "procinfo.py"))
prog = subprocess.Popen(["sleep", "120"])
try:
    since = {}
    for loc in ("C", "en_GB.UTF-8", "fr_FR.UTF-8"):
        _, out, _ = upd(wco, "_runinfo-json", "main", "running", os.path.join(TD, "run-main"), NETGW, "", "", str(prog.pid),
                        "", "", LC_ALL=loc)
        try:
            since[loc] = json.loads(out.strip().splitlines()[-1])["watcher"]["started"]
        except (ValueError, IndexError, KeyError, TypeError):
            since[loc] = out[-300:]
finally:
    prog.kill()
    prog.wait()
check("when a running program started is read the same whatever language the Mac writes dates in",
      all(isinstance(v, float) and abs(time.time() - v) < 60 for v in since.values()), since)

# --- status's update line ----------------------------------------------------------------------------------------
SL = r'''
import sys, subprocess
sys.path.insert(0, sys.argv[1] + "/lib")
import update
started = []
update.spawn_refresh = lambda: started.append(1)
update.status_line()
print("STARTED", len(started))
'''
cache = os.path.join(HOME, ".cache", "metacomputer", "update-check.json")


def status(co, **env):
    r = subprocess.run([sys.executable, "-c", SL, co], capture_output=True, text=True, timeout=60, env=dict(GENV, **env))
    return r.stdout + r.stderr


old_co = fresh("0.1.0")
write(cache, json.dumps({"checked": time.time(), "latest": "v0.3.0"}))
out = status(old_co)
check("status: a newer release out, from today's check", "v0.3.0 is out (this is v0.1.0): metacomputer update" in out
      and "STARTED 0" in out, out)
out = status(co)
check("…nothing when up to date", "is out" not in out, out)
out = status(old_co, MCOMP_UPDATE_CHECK="off")
check("…and nothing with UPDATE_CHECK=off", "is out" not in out and "STARTED 0" in out, out)
write(cache, json.dumps({"checked": time.time() - 2 * 86400, "latest": "v0.3.0"}))
out = status(old_co)
check("a check older than a day: a new one starts in the background (status doesn't wait for it)", "STARTED 1" in out, out)

# The check itself, from a project's folder: status is asked from anywhere, and git takes the settings of the folder it
# runs in. The project's public address is a repository on the loopback here (its newest release v1.1.0): the git below,
# the real one, says so for that question alone, and only where the folder's own settings don't.
src = open(os.path.join(LAB, "lib", "update.py")).read()
PUBLIC = re.search(r'^PUBLIC_REPO = "(https://.+)"$', src, re.M)[1]
shelf = git_folders.Shelf(TD)
bins = os.path.join(TD, "bins")
write(os.path.join(bins, "git"), f'''#!/bin/bash
export GIT_ALLOW_PROTOCOL=file:http:ssh
printf '%s %s\\n' "$(pwd -P)" "$*" >> "$STUB_D/calls"
case " $* " in *" ls-remote "*) set -- -c "url.{shelf.url}real.git.insteadOf={PUBLIC}" "$@" ;; esac
exec /usr/bin/git "$@"
''', 0o755)
write(os.path.join(bins, "ssh"), '#!/bin/bash\ntouch "$STUB_D/ran"\nexit 1\n', 0o755)
ours = fresh("0.1.0")
git("remote", "set-url", "origin", PUBLIC, cwd=ours)


def asked(job):
    """The project's releases, asked by plain git or by status with the day's check due, from a hostile folder: what else
    that did, the newest release found, what status says next, and the folders the check's git calls ran in."""
    n, who, harm, way = job
    d = os.path.join(TD, f"folder{n}")
    from_dir = git_folders.hostile_folder(d, shelf, harm, way, PUBLIC)[1]
    home, says, ran_in = os.path.join(d, "home"), "", []
    env = dict(GENV, HOME=home, PATH=bins + ":" + GENV["PATH"], STUB_D=d)
    run = lambda *argv: subprocess.run(argv, cwd=from_dir, env=env, capture_output=True, text=True, timeout=60,
                                       stdin=subprocess.DEVNULL).stdout
    if who == "plain git":
        latest = (re.findall(r"refs/tags/(v\S+)", run("git", "ls-remote", "--tags", "--refs", PUBLIC)) or [None])[-1]
    else:
        found = os.path.join(home, ".cache", "metacomputer", "update-check.json")
        line = (sys.executable, os.path.join(ours, "lib", "update.py"), "_status-line")
        run(*line)
        end = time.time() + 60                # the answer is written once the check is over, and its claim goes last
        while time.time() < end and (os.path.exists(found + ".running") or not os.path.exists(found)):
            time.sleep(0.05)
        latest = json.load(open(found))["latest"] if os.path.exists(found) else "no answer in 60 s"
        ran_in = [c.split(" ")[0] for c in open(d + "/calls").read().splitlines()
                  if " ls-remote " in c or c.endswith(" remote get-url origin")]
        says = run(*line)
    did = [w for w, yes in (("ran a command", os.path.exists(d + "/ran")),
                            ("sent its header", os.path.basename(d) in shelf.headers),
                            ("another repository's answer", latest == "v9.9.9")) if yes]
    return who, harm, way, did, latest, says, ran_in


jobs = [(n, *x) for n, x in enumerate((who, harm, way) for who in ("plain git", "status") for harm in git_folders.HARMS[:3]
                                      for way in git_folders.FOLDER_WAYS)]
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    out = list(pool.map(asked, jobs))
shelf.close()
spared = [x[1:3] for x in out if x[0] == "plain git" and not x[3]]          # (a git may refuse a bare one by itself)
check("plain git, asked for the project's releases from a folder with settings of its own, does what they say: a command, "
      "another repository's answer, a header", {way for _, way in spared} <= {"a bare repository's own files"}, spared)
days = [x for x in out if x[0] == "status"]
check(f"the daily check asks the same whatever folder status is run in ({len(days)} of them): no git settings of that "
      "folder's run a command, change who answers or go with the question",
      all(x[3:5] == ([], "v1.1.0") for x in days), [x[1:5] for x in days])
check("... so the newer release status names next is the project's",
      all(x[5] == "update        v1.1.0 is out (this is v0.1.0): metacomputer update\n" for x in days), [x[5] for x in days])
# (three calls: status's own look at the checkout, the check's, and its question)
check("... and the check runs from /, holding on to no one's folder", all((len(x[6]), x[6].count("/")) == (3, 2) for x in days),
      [x[6] for x in days][:3])

check("update never moves main backwards (fast-forward only)", '"merge", "-q", "--ff-only"' in src)
low = fresh("0.1.0")
r = subprocess.run([sys.executable, os.path.join(low, "lib", "update.py"), "update", "--check"], capture_output=True, text=True,
                   env=dict(GENV, STUB_LOG=LOG, STUB_RUNINFO=RUNINFO, GIT_DIR=os.path.join(co3, ".git"),
                            GIT_WORK_TREE=co3), timeout=60)
check("the caller's GIT_DIR / GIT_WORK_TREE (another checkout, at v0.3.0) don't point it at another repository",
      "v0.1.0 → v0.3.0" in r.stdout, r.stdout + r.stderr)
tag_branch = fresh("0.3.0")
git("checkout", "-q", "-b", "side", cwd=origin)
write(os.path.join(origin, "side.txt"), "x\n")
git("add", "-A", cwd=origin)
git("commit", "-qm", "side", cwd=origin)
git("tag", "v0.9.0", cwd=origin)
git("checkout", "-q", "main", cwd=origin)
rc, out, calls = upd(tag_branch, "update", "--check")
check("a release tag that isn't on main (a side branch's v0.9.0) isn't taken as the latest", "up to date" in out
      and "v0.9.0" not in out, out)
rc, out, calls = upd(tag_branch, "update", "--ref", "v0.9.0")
check("…nor accepted with --ref", rc == 3 and "isn't on the repository's main branch" in out and not calls, out)
rc, out, calls = upd(tag_branch, "update", "--ref", "main")
check("--ref takes only a release tag", rc == 3 and "release tag" in out, out)
# The same off-main tag, seen from a detached checkout past the newest release on main: not taken as newer, and not
# a place to go back to either.
git("fetch", "-q", "origin", "refs/tags/v0.9.0:refs/tags/v0.9.0", cwd=past)
co11 = tempfile.mkdtemp(prefix="co-", dir=TD)
git("clone", "-q", past, co11, cwd=TD)
git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "HEAD", cwd=co11)
rc, out, calls = upd(co11, "update", "--check")
check("past the newest release with an off-main v0.9.0 about: nothing newer than v0.3.0", rc == 0
      and "past the newest release, v0.3.0" in out and "v0.9.0" not in out and not calls, (rc, out))
rc, out, calls = upd(co11, "update", "--ref", "v0.9.0", "--allow-downgrade")
check("…and --ref v0.9.0 --allow-downgrade is refused (not on main), nothing moved or run", rc == 3
      and "isn't on the repository's main branch" in out and git("rev-parse", "HEAD", cwd=co11) == head8 and not calls,
      (rc, out, calls))
link_co = fresh("0.1.0")
os.rename(os.path.join(link_co, "install.sh"), os.path.join(TD, "elsewhere-install.sh"))
os.symlink(os.path.join(TD, "elsewhere-install.sh"), os.path.join(link_co, "install.sh"))
git("update-index", "--assume-unchanged", "install.sh", cwd=link_co)
rc, out, calls = upd(link_co, "update")
check("an install.sh that's a link out of the checkout isn't run", rc == 3 and "isn't a file of this checkout" in out
      and not calls, (rc, out, calls))

# The code digest a hub records (lib/mcp_hub.py) and the one update compares it with (lib/update.py): the same recipe,
# over every file under lib/ (its packages and data), each registered folder's own manifests, tables and modules
# (browsers/, guests/, coding-agents/, sinks/) and the committed settings a hub reads at start, so an update that
# changes only those still finds an idle hub on older code.
dig = os.path.join(TD, "digest-co")
for sub in ("lib", "browsers", "guests", "coding-agents", "sinks"):
    shutil.copytree(os.path.join(LAB, sub), os.path.join(dig, sub), ignore=shutil.ignore_patterns("__pycache__"))
os.makedirs(os.path.join(dig, "config"))
for f in ("defaults.env", "driver-mcp-cache.json"):
    shutil.copy(os.path.join(LAB, "config", f), os.path.join(dig, "config", f))
DIGESTS = ("import json, sys; sys.path.insert(0, sys.argv[1]); import mcp_hub, update; "
           "print(json.dumps([mcp_hub.code_digest(sys.argv[2]), update.code_digest(sys.argv[2]), "
           "mcp_hub.code_digest() == update.code_digest()]))")


def digests(root=None):
    r = subprocess.run([sys.executable, "-c", DIGESTS, os.path.join(LAB, "lib"), root or dig], capture_output=True,
                       text=True,
                       env=dict(GENV, MCOMP_RUN_DIR=os.path.join(TD, "run-digest")), stdin=subprocess.DEVNULL,
                       timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return [None, r.stderr[-500:], False]


d0 = digests()
check("the code digest: the hub's copy and update's agree, on this checkout and on another", d0[0] and d0[0] == d0[1]
      and d0[2] is True, d0)
seen = [d0[0]]
for what, rel in (("a browserkit file", "lib/browserkit/manifests.py"),
                  ("a browser's manifest", "browsers/chrome/manifest.json"),
                  ("a browser's module", "browsers/chrome/browser.py"),
                  ("a guest's manifest", "guests/ubuntu/manifest.json"),
                  ("a guestkit file", "lib/guestkit/registry.py"), ("a hub guard", "lib/hubguards/registry.py"),
                  ("the secret formats the hub masks with (data under lib/)", "lib/secret_formats.json"),
                  ("another data file under lib/", "lib/handback_panel.js"),
                  ("an agentkit file", "lib/agentkit/recognition.py"),
                  ("a coding agent's recognition table", "coding-agents/claude-code/recognition.json"),
                  ("a coding agent's manifest", "coding-agents/codex/manifest.json"),
                  ("a coding agent's module", "coding-agents/codex/sessions.py"),
                  ("a sinkkit file", "lib/sinkkit/registry.py"),
                  ("a sink's manifest", "sinks/webhook/manifest.json"), ("a sink's module", "sinks/webhook/sink.py"),
                  ("the settings' pins", "config/defaults.env"),
                  ("the driver's tools the hub starts from", "config/driver-mcp-cache.json")):
    with open(os.path.join(dig, rel), "a") as f:
        f.write("\n")
    d = digests()
    check(f"changing {what} ({rel}) changes the digest, and both copies agree",
          d[0] and d[0] == d[1] and d[0] not in seen, (d, seen))
    seen.append(d[0])
with open(os.path.join(dig, "guests", "ubuntu", "README.md"), "a") as f:
    f.write("\n")
for what, rel in (("a guest's README", "guests/ubuntu/README.md"), ("a sink's README", "sinks/webhook/README.md"),
                  ("a coding agent's test cases", "coding-agents/claude-code/tests/recognition_cases.json"),
                  ("a sink's test cases", "sinks/webhook/tests/vault_cases.json"),
                  ("a coding agent's install hook (bash)", "coding-agents/codex/setup.sh")):
    with open(os.path.join(dig, rel), "a") as f:
        f.write("\n")
    check(f"…{what} ({rel}), which the hub doesn't read, doesn't", digests()[0] == seen[-1])

# One recipe: the two copies' text is the same, from the constants to the digest.
RECIPE_START, RECIPE_END = "# The code digest (code_digest): besides every file under lib/", "    return h.hexdigest()\n"


def recipe(rel):
    src = open(os.path.join(LAB, rel)).read()
    i = src.find(RECIPE_START)
    return src[i:src.index(RECIPE_END, i) + len(RECIPE_END)] if i >= 0 else None


check("the recipe's text in lib/mcp_hub.py and lib/update.py is the same (constants, code_files, code_digest)",
      recipe("lib/mcp_hub.py") and recipe("lib/mcp_hub.py") == recipe("lib/update.py"))

# What a hub loads from the repository is all in the recipe: a hub made in a process of its own, with the data its
# guards and its event worker load (the secret formats, each sink's manifest and module, each agent's tables), every
# file it opens or imports under the checkout (Python's audit hook, its modules) is one code_files lists, or this Mac's
# own settings.
LOADS = r"""
import json, os, sys
lab = os.path.realpath(sys.argv[1])
seen = set()
def hook(ev, args):
    if ev == "open" and args and isinstance(args[0], (str, bytes)):
        p = os.path.realpath(os.fsdecode(args[0]))
        if p.startswith(lab + os.sep) and "__pycache__" not in p:
            seen.add(os.path.relpath(p, lab))
sys.addaudithook(hook)
sys.path.insert(0, os.path.join(lab, "lib"))
import mcp_hub, secretmask, events
from sinkkit import registry as sinks
from agentkit import registry as agents
hub = mcp_hub.Hub(env=dict(os.environ), inject_sessions=False)
secretmask.detector()
for kind in sinks.SINKS:
    sinks.data(kind), sinks.hooks(kind)
for name in agents.AGENTS:
    agents.data(name, "manifest"), agents.data(name, "recognition")
hub.shutdown()
for m in list(sys.modules.values()):       # (a module read from its cached bytecode opens no source: its file counts)
    f = os.path.realpath(getattr(m, "__file__", None) or "")
    if f.startswith(lab + os.sep) and "__pycache__" not in f:
        seen.add(os.path.relpath(f, lab))
print(json.dumps({"opened": sorted(seen), "covered": [rel for rel, _p in mcp_hub.code_files(lab)]}))
"""
run = os.path.join(TD, "loads-run")
r = subprocess.run([sys.executable, "-c", LOADS, LAB], capture_output=True, text=True, timeout=120,
                   stdin=subprocess.DEVNULL,
                   env=dict(GENV, MCOMP_RUN_DIR=run, MCOMP_LOG_DIR=os.path.join(run, "logs"),
                            MCOMP_EVENTS_DIR=os.path.join(run, "events"), MCOMP_EVENTS_SPOOL=os.path.join(run, "spool"),
                            MCOMP_SESSIONS_DIR=os.path.join(run, "sessions"), MCOMP_VAULT_DIR=os.path.join(run, "vault"),
                            MCOMP_VM_NAME="digesttest", MCOMP_SSH_PORT="1", MCOMP_LESSONS="off", MCOMP_ACTION_LOG="off"))
try:
    loads = json.loads(r.stdout.strip().splitlines()[-1])
except (ValueError, IndexError):
    loads = {"opened": [], "covered": [], "error": r.stderr[-800:]}
LOCAL = ("config/local.env", "config/default-vm", "config/vms/", "config/hosts/")
left = [p for p in loads["opened"] if p not in loads["covered"] and not p.startswith(LOCAL)]
check("every file a hub opens under the checkout is in the digest's recipe (this Mac's own settings aside)",
      loads["opened"] and not left and {"lib/secret_formats.json", "sinks/webhook/sink.py",
                                        "coding-agents/claude-code/recognition.json"} <= set(loads["opened"]),
      left or loads)
# A digest that can't be had is None from both copies, never a digest of less (os.walk skips what it can't read unless
# told): a root that isn't there (its lib/ missing), and a folder under lib/ that can't be read.
d = digests(os.path.join(TD, "no-such-checkout"))
check("a root that isn't there: None from both copies, never the digest of nothing", d[:2] == [None, None], d)
locked = os.path.join(dig, "lib", "hubguards")
os.chmod(locked, 0)
try:
    d = digests()
finally:
    os.chmod(locked, 0o755)
check("a folder under lib/ that can't be read: None from both copies", d[:2] == [None, None], d)
check("…and once it can be read again, the digest it had", digests()[0] == seen[-1])
shutil.rmtree(TD, ignore_errors=True)
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
