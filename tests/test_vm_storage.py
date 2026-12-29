#!/usr/bin/env python3
"""Where a VM's copies live (VM_STORAGE; docs/storage.md, "Where VMs live"): every runner call about a VM's own names
names its storage location when it has one, and nothing changes when it hasn't; the location is checked where it's
used (in the runner's list, its drive there, not in a VM's folder or the checkout); `vm move` (copied, checked, the
setting written, only then the originals deleted; any failure before that leaves the originals and deletes the
copies); `vm create --storage`; and the listings.

No VM: a copy of the checkout (tests/test_multi_vm.py's Box) with a stand-in runner that keeps VMs in two storage
locations, records every argument it's given, and fails where a test asks it to. Nothing of this Mac's VMs, runner
settings, vault or keys is read or changed.

    python3 tests/test_vm_storage.py [SECTION ...]     (plumbing_checks, move_checks, ...: those only)
"""
import json
import os
import re
import resource
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_multi_vm import Box, PY, hold_lock, release, write  # noqa: E402

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []

# The stand-in runner: Lume's storage locations as Lume has them (a name per location, a bare name meaning the first
# location, in its settings' order, that has it; a clone gets a new MAC address and machine identifier), every call
# logged (one line, its arguments), and failures on request (FAKE_FAIL: what=NAME[@LOC], comma-separated).
RUNNER = r'''#!/usr/bin/env python3
import json, os, shutil, sys
S, LOG = os.environ["FAKE_STATE"], os.environ["FAKE_LOG"]
a = sys.argv[1:]
with open(LOG, "a") as f:
    f.write(" ".join(a) + "\n")
st = json.load(open(S))
fails = [x for x in os.environ.get("FAKE_FAIL", "").split(",") if x]
def save():
    json.dump(st, open(S, "w"))
def opt(name):
    return a[a.index(name) + 1] if name in a else None
def path(loc):
    return next(l["path"] for l in st["locations"] if l["name"] == loc)
def known(loc):
    return any(l["name"] == loc for l in st["locations"])
def order():
    return [l["name"] for l in st["locations"]]
def find(name, loc=None):
    for l in ([loc] if loc else order()):
        if not os.path.isdir(path(l)):
            continue        # a location whose folder isn't there: Lume skips it
        for v in st["vms"]:
            if v["name"] == name and v["loc"] == l:
                return v
    return None
def entry(v):
    return {"name": v["name"], "status": v["status"], "locationName": v["loc"], "macAddress": v["mac"],
            "machineIdentifier": v.get("mid"), "os": v.get("os", "linux"),
            "diskSize": {"total": v["total"], "allocated": v["alloc"]}}
def make_dir(v):
    d = os.path.join(path(v["loc"]), v["name"])
    os.makedirs(d)
    for f in ("disk.img", "nvram.bin"):
        open(os.path.join(d, f), "w").write("x")
    json.dump({"macAddress": v["mac"]}, open(os.path.join(d, "config.json"), "w"))
def fail(what, name, loc=None):
    return what + ":" + name in fails or (loc and what + ":" + name + "@" + loc in fails)
def signal_after(verb, name):
    # sig-VERB:NAME:SIG: once VERB of NAME is done, the signal to the command that ran this (its process group's
    # leader: the test starts it in a session of its own), as an interrupt would come
    import signal
    for x in fails:
        if x.startswith("sig-" + verb + ":" + name + ":"):
            os.kill(os.getpgrp(), getattr(signal, "SIG" + x.rsplit(":", 1)[1]))
def repoint_third(loc, empty=False):
    # LOC now names a third folder, which holds an unrelated VM's folder named demo (another drive, say), or nothing
    third = os.path.join(os.path.dirname(S), "third-drive", "vms")
    os.makedirs(third, exist_ok=True)
    d = os.path.join(third, "demo")
    if not empty and not os.path.isdir(d):
        os.makedirs(d)
        for f in ("disk.img", "nvram.bin"):
            open(os.path.join(d, f), "w").write("unrelated")
        json.dump({"macAddress": "aa:00:00:00:00:77"}, open(os.path.join(d, "config.json"), "w"))
    for l in st["locations"]:
        if l["name"] == loc:
            l["path"] = third
    save()
def replace_in_place(loc, victim=None, plant=None):
    # LOC's folder (or VICTIM's folder in it) replaced in place: the old one moved aside, a new one at the same path
    # (another drive mounted there, say); a VICTIM's new folder holds an unrelated VM
    t = path(loc) if victim is None else os.path.join(path(loc), victim)
    if os.path.exists(t + ".moved-away"):
        return
    os.rename(t, t + ".moved-away")
    os.makedirs(t)
    if victim is None:                                    # what the old folder held isn't listed in LOC any more
        for v in st["vms"]:
            if v["loc"] == loc:
                v["loc"] = loc + "-gone"
        save()
        if plant:                                         # ...and the new one holds an unrelated VM's folder, PLANT
            os.makedirs(os.path.join(t, plant))
            for f in ("disk.img", "nvram.bin"):
                open(os.path.join(t, plant, f), "w").write("unrelated")
            json.dump({"macAddress": "aa:00:00:00:00:79"}, open(os.path.join(t, plant, "config.json"), "w"))
    if victim is not None:
        for f in ("disk.img", "nvram.bin"):
            open(os.path.join(t, f), "w").write("unrelated")
        json.dump({"macAddress": "aa:00:00:00:00:78"}, open(os.path.join(t, "config.json"), "w"))
# FAKE_AT="N|ARGV|ACTION": just before the Nth call with exactly these arguments is handled, ACTION: loc:LOC (LOC's
# folder replaced in place), loc-plant:LOC:NAME (...and an unrelated VM's folder NAME in the new one), victim:LOC:NAME
# (NAME's folder in LOC replaced in place), repoint:LOC (LOC names an empty third folder)
if os.environ.get("FAKE_AT"):
    n_at, argv_at, act = os.environ["FAKE_AT"].split("|", 2)
    if " ".join(a) == argv_at:
        st["at-count"] = st.get("at-count", 0) + 1
        save()
        if st["at-count"] == int(n_at):
            k = act.split(":")
            if k[0] == "loc":
                replace_in_place(k[1])
            elif k[0] == "loc-plant":
                replace_in_place(k[1], plant=k[2])
            elif k[0] == "victim":
                replace_in_place(k[1], k[2])
            elif k[0] == "repoint":
                repoint_third(k[1], empty=True)
            elif k[0] == "repoint-unplug":                # LOC names a third folder, and its old drive goes away
                old = os.path.dirname(path(k[1]))
                repoint_third(k[1], empty=True)
                os.rename(old, old + "-unplugged")
for x in fails:
    # replace-when-set-victim:LOC:VICTIM: once the watched settings file names a location, VICTIM's folder replaced
    if x.startswith("replace-when-set-victim:") and "VM_STORAGE=" in open(os.environ["FAKE_WATCH"]).read():
        replace_in_place(x.split(":")[1], x.split(":")[2])
    # replace-when-exists:LOC[:VICTIM]: once the watched file is there, LOC's folder (or VICTIM's) replaced in place
    if x.startswith("replace-when-exists:") and os.path.exists(os.environ["FAKE_WATCH"]):
        parts = x.split(":")
        replace_in_place(parts[1], parts[2] if len(parts) > 2 else None)
    # repoint-when-set:LOC: once the watched settings file names a location, LOC names the third folder;
    # repoint-when-exists:LOC: once the watched file is there
    if x.startswith("repoint-when-set:") and "VM_STORAGE=" in open(os.environ["FAKE_WATCH"]).read():
        repoint_third(x.split(":", 1)[1])
    if x.startswith("repoint-when-exists:") and os.path.exists(os.environ["FAKE_WATCH"]):
        repoint_third(x.split(":")[1], empty=x.endswith(":empty"))
st["n"] = st.get("n", 0) + 1
def new_mac():
    return "02:00:00:00:%02x:%02x" % (st["n"] // 256 % 256, st["n"] % 256)
c = a[0] if a else ""
if c == "config" and a[1:2] == ["get"]:
    if os.environ.get("FAKE_CONFIG_FAIL"):
        sys.exit(1)
    print("Default VM storage: %s (%s)\n\nConfigured VM storage locations:" % (st["default"], path(st["default"])))
    for l in sorted(st["locations"], key=lambda l: l["name"]):
        print("  - %s: %s%s" % (l["name"], l["path"], " (default)" if l["name"] == st["default"] else ""))
    print()
elif c == "ls":
    if st.get("lsfail"):
        sys.exit(1)     # the runner's list no longer to be had (clone-lsfail)
    loc = opt("--storage")
    if loc:
        # repoint-at-ls:N:LOC: at the Nth list of LOC, LOC names the third folder first
        st["ls-" + loc] = st.get("ls-" + loc, 0) + 1
        save()
        for x in fails:
            if x == "repoint-at-ls:%d:%s" % (st["ls-" + loc], loc):
                repoint_third(loc)
    print(json.dumps([entry(v) for l in order() if os.path.isdir(path(l)) and (loc is None or l == loc)
                      for v in st["vms"] if v["loc"] == l]))
elif c == "get":
    loc = opt("--storage")
    if loc and not known(loc):
        sys.exit(1)
    if loc:
        # repoint-at-get:N:NAME@LOC: at the Nth `get NAME --storage LOC`, LOC names the third folder first
        key = "get-%s@%s" % (a[1], loc)
        st[key] = st.get(key, 0) + 1
        save()
        if "repoint-at-get:%d:%s@%s" % (st[key], a[1], loc) in fails:
            repoint_third(loc)
    if ("getfail-set:" + a[1] + "@" + str(loc)) in fails and "VM_STORAGE=" in open(os.environ["FAKE_WATCH"]).read():
        sys.exit(1)     # once the watched settings file names a location: the runner can't describe NAME in LOC
    v = find(a[1], loc)
    if not v:
        sys.exit(1)
    print(json.dumps([entry(v)]))
elif c == "create":
    loc = opt("--storage") or st["default"]
    if not known(loc) or find(a[1], loc) or fail("create", a[1]):
        sys.exit(1)
    v = {"name": a[1], "loc": loc, "status": "stopped", "mac": new_mac(), "total": 53687091200, "alloc": 10 ** 9}
    st["vms"].append(v); make_dir(v); save()
elif c == "clone":
    src, dst = a[1], a[2]
    s = find(src, opt("--source-storage"))
    dloc = opt("--dest-storage") or st["default"]
    if "replace-loc-before-clone:" + dst in fails:          # the destination's folder replaced in place (another drive
        replace_in_place(dloc)                                # at that path) as this copy begins: it lands there
    if not s or not known(dloc) or os.path.exists(os.path.join(path(dloc), dst)):
        sys.exit(1)
    for x in fails:                                       # replace-after-clone:NAME:VICTIM: this copy fails, and
        if x.startswith("replace-after-clone:" + dst + ":"):   # VICTIM's folder in the destination is replaced
            replace_in_place(dloc, x.split(":")[2]); save(); sys.exit(1)
    if fail("clone-repoint-third", dst):                  # this copy fails, its location now naming the third folder
        repoint_third(dloc); sys.exit(1)
    if fail("clone-partial-repoint", dst):                # half a copy, then the location names the source's folder
        os.makedirs(os.path.join(path(dloc), dst)); open(os.path.join(path(dloc), dst, "config.json"), "w").write("{}")
        sp = path(s["loc"])
        for l in st["locations"]:
            if l["name"] == dloc:
                l["path"] = sp
        save(); sys.exit(1)
    if fail("clone-partial", dst) or fail("clone-partial-ro", dst):
        os.makedirs(os.path.join(path(dloc), dst)); open(os.path.join(path(dloc), dst, "config.json"), "w").write("{}")
        if fail("clone-partial-ro", dst):
            os.chmod(os.path.join(path(dloc), dst), 0o555)     # a partial copy that can't be deleted
        save(); sys.exit(1)
    if fail("clone-lsfail", dst):
        st["lsfail"] = True; save(); sys.exit(1)               # this copy fails, and the runner's list with it
    if fail("unplug-clone", dst):
        d = os.path.dirname(path(dloc))                       # the drive goes away in the middle of this copy
        os.rename(d, d + "-unplugged"); save(); sys.exit(1)
    if fail("clone", dst):
        save(); sys.exit(1)
    v = dict(s, name=dst, loc=dloc, status="stopped", mac=s["mac"] if "keep-mac" in fails else new_mac())
    if s.get("mid"):
        v["mid"] = "TmV3TWFjaGluZQ=="
    if fail("clone-size", dst):
        v["total"] = s["total"] + 1
    st["vms"].append(v); make_dir(v)
    for x in fails:
        # replace-loc-after-clone:NAME: once NAME is copied, the destination's folder replaced in place (another drive
        # at that path); replace-after-good-clone:NAME:VICTIM: once NAME is copied, VICTIM's folder there replaced
        if x == "replace-loc-after-clone:" + dst:
            replace_in_place(dloc)
        if x.startswith("replace-after-good-clone:" + dst + ":"):
            replace_in_place(dloc, x.split(":")[2])
    if fail("repoint-clone", dst):                       # the destination location now names the source's folder
        sp = path(s["loc"])
        for l in st["locations"]:
            if l["name"] == dloc:
                l["path"] = sp
    save()
    signal_after("clone", dst)
elif c == "set":
    v = find(a[1], opt("--storage"))
    if not v or fail("set", a[1]):
        sys.exit(1)
    if opt("--mac-address") and "set-ignored" not in fails:
        v["mac"] = opt("--mac-address")
        d = os.path.join(path(v["loc"]), v["name"])
        json.dump({"macAddress": v["mac"]}, open(os.path.join(d, "config.json"), "w"))
    if opt("--machine-identifier"):
        v["mid"] = opt("--machine-identifier")
    if opt("--network"):
        v["network"] = opt("--network")
    save()
    signal_after("set", a[1])
elif c == "delete":
    v = find(a[1], opt("--storage"))
    if not v or fail("delete", a[1], v["loc"]):
        sys.exit(1)
    if fail("delete-noop", a[1], v["loc"]):
        sys.exit(0)     # says done, deletes nothing
    st["vms"].remove(v)
    shutil.rmtree(os.path.join(path(v["loc"]), v["name"]), ignore_errors=True)
    save()
    for x in fails:                                       # replace-after-delete:NAME:VICTIM: once NAME is deleted,
        if x.startswith("replace-after-delete:" + a[1] + ":"):  # VICTIM's folder beside it is replaced in place
            replace_in_place(v["loc"], x.split(":")[2])
    signal_after("delete", a[1])
elif c == "stop":
    v = find(a[1], opt("--storage"))
    if v:
        v["status"] = "stopped"; save()
elif c == "run" and "--help" in a:
    print("--no-host-sharing")
else:
    sys.exit(1)
'''


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


class Lab(Box):
    """A Box whose runner keeps VMs in two storage locations: home (its default) and ext (an external drive)."""

    def __init__(self, td, tag):
        super().__init__(td, tag)
        write(os.path.join(self.home, ".local", "bin", "mcomp-vm"), RUNNER.replace("/usr/bin/env python3", PY), 0o755)
        # The room a move needs is measured on this Mac's own disk (statvfs): the stand-in VMs are a few MB and the
        # copy's margin (IMPORT_MIN_FREE_GB) is 0, so no check depends on how full this Mac happens to be.
        dfl = os.path.join(self.co, "config", "defaults.env")
        text, n = re.subn(r"(?m)^IMPORT_MIN_FREE_GB=10(\s)", r"IMPORT_MIN_FREE_GB=0\1", open(dfl).read())
        assert n == 1, "config/defaults.env has no IMPORT_MIN_FREE_GB=10 line"
        write(dfl, text)
        self.loc = {"home": os.path.join(self.root, "lume-home"), "ext": os.path.join(self.root, "drive", "vms")}
        for p in self.loc.values():
            os.makedirs(p, exist_ok=True)
        self.reset([])
        self.settings("config/local.env", "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n")
        self.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n")

    def reset(self, vms, locations=None):
        for p in self.loc.values():          # the stand-in's folders start empty (this test's own temporary folders)
            if os.path.isdir(p):
                shutil.rmtree(p)
                os.makedirs(p)
        st = {"default": "home", "vms": [],
              "locations": locations or [{"name": "home", "path": self.loc["home"]}, {"name": "ext", "path": self.loc["ext"]}]}
        json.dump(st, open(self.state, "w"))
        for v in vms:
            self.add(**v)
        open(self.log, "w").close()

    def add(self, name, loc="home", mac=None, status="stopped", total=2 * 10 ** 6, alloc=10 ** 6, mid=None):
        st = json.load(open(self.state))
        v = {"name": name, "loc": loc, "status": status, "mac": mac or "aa:00:00:00:00:%02x" % (len(st["vms"]) + 1),
             "total": total, "alloc": alloc}
        if mid:
            v["mid"] = mid
        st["vms"].append(v)
        json.dump(st, open(self.state, "w"))
        lp = next(x["path"] for x in st["locations"] if x["name"] == loc)
        d = os.path.join(lp, name)
        if os.path.isdir(lp) and not os.path.exists(d):
            os.makedirs(d)
            for f in ("disk.img", "nvram.bin"):
                open(os.path.join(d, f), "w").write("x")
            json.dump({"macAddress": v["mac"]}, open(os.path.join(d, "config.json"), "w"))

    def vms_at(self):
        """{(name, location): MAC} the runner has."""
        return {(v["name"], v["loc"]): v["mac"] for v in json.load(open(self.state))["vms"]}

    def calls(self):
        return open(self.log).read().splitlines()

    def setting(self, rel):
        return open(os.path.join(self.co, rel)).read()

    def run_alone(self, *args, env=None, timeout=300):
        """b.run, in a session of its own: a signal the stand-in runner sends its group's leader reaches only it. INT,
        TERM and HUP start at their defaults there, whatever this test inherited (a job started in the background
        has INT ignored, and bash can't trap a signal ignored when it started)."""
        def defaults():
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, signal.SIG_DFL)
        return subprocess.run([self.mc, *args], env=env or self.env(), capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL, start_new_session=True, preexec_fn=defaults)


def named(calls, verb, name):
    """The runner calls of VERB whose first argument is NAME."""
    return [c for c in calls if c.split()[:2] == [verb, name]]


# --- every runner call names the location when VM_STORAGE is set, and nothing changes when it isn't ---------------
def plumbing_checks(td):
    print("\nthe runner's calls about a VM's own names, with VM_STORAGE and without")
    b = Lab(td, "plumb")
    try:
        for kind, vmarg, rel, name, base in (("a named VM", ["--vm", "demo"], "config/vms/demo.env", "demo", "demo-baseline"),
                                             ("the main VM", [], "config/local.env", "mainvm", "mainvm-baseline")):
            for setting in ("ext", ""):
                text = b.setting(rel)
                text = re.sub(r"(?m)^VM_STORAGE=.*\n", "", text) + (f"VM_STORAGE={setting}\n" if setting else "")
                b.settings(rel, text)
                loc = setting or "home"
                say = f"{kind}, VM_STORAGE={setting or '(empty)'}"
                b.reset([dict(name=name, loc=loc), dict(name=base, loc=loc)])
                r = b.run(*vmarg, "checkpoint", "c1")
                calls = b.calls()
                ck = named(calls, "clone", name)
                want = f" --source-storage {setting} --dest-storage {setting}" if setting else ""
                check(f"{say}: checkpoint: the clone {'names the location both ways' if setting else 'is as before (no location)'}",
                      r.returncode == 0 and ck == [f"clone {name} {name}-ckpt-c1{want}"], (r.returncode, ck, r.stderr[-300:]))
                check(f"{say}: ...the checkpoint is kept with the VM", (f"{name}-ckpt-c1", loc) in b.vms_at(), b.vms_at())
                own = [c for c in calls if c.split()[:1] in (["get"], ["ls"], ["delete"], ["stop"], ["run"])
                       and len(c.split()) > 1]
                if setting:
                    bare = [c for c in calls if c.split()[:1] in (["get"], ["delete"], ["stop"])
                            and c.split()[1:2] and c.split()[1] in (name, base, f"{name}-ckpt-c1") and "--storage ext" not in c]
                    check(f"{say}: ...every get of its own names names the location", own and not bare, bare)
                else:
                    check(f"{say}: ...and no call names a location", not any("storage" in c for c in calls), calls)
                b.reset([dict(name=name, loc=loc), dict(name=base, loc=loc), dict(name=f"{name}-ckpt-c1", loc=loc)])
                r = b.run(*vmarg, "checkpoints")
                ls = [c for c in b.calls() if c.startswith("ls")]
                check(f"{say}: checkpoints lists it, from the runner's list of its location",
                      r.returncode == 0 and "c1" in r.stdout and ls and ("--storage ext" in ls[-1]) == bool(setting),
                      (r.stdout, b.calls()))
                # restore: the VM deleted and cloned again from the checkpoint, in its location; its start (which needs
                # the gateway this copy hasn't) gets as far as the VM's MAC address, read from that location too.
                b.reset([dict(name=name, loc=loc), dict(name=base, loc=loc), dict(name=f"{name}-ckpt-c1", loc=loc)])
                r = b.run(*vmarg, "restore", "c1", "--yes")
                calls = b.calls()
                ds = named(calls, "delete", name)
                cl = named(calls, "clone", f"{name}-ckpt-c1")
                check(f"{say}: restore: the VM's delete and the clone back {'name the location' if setting else 'are as before'}",
                      ds == [f"delete {name} --force" + (f" --storage {setting}" if setting else "")]
                      and cl == [f"clone {name}-ckpt-c1 {name}{want}"], (ds, cl, r.stderr[-300:]))
                check(f"{say}: ...the restored VM is in its location", (name, loc) in b.vms_at()
                      and len([k for k in b.vms_at() if k[0] == name]) == 1, b.vms_at())
                gets = named(calls, "get", name)
                check(f"{say}: ...and its start reads it from there", gets and all(("--storage ext" in g) == bool(setting)
                                                                                   for g in gets), gets)
                b.reset([dict(name=name, loc=loc), dict(name=base, loc=loc)])
                r = b.run(*vmarg, "reset", "--yes")
                cl = named(b.calls(), "clone", base)
                check(f"{say}: reset: the clone from the baseline {'names the location' if setting else 'is as before'}",
                      cl == [f"clone {base} {name}{want}"], (cl, r.stderr[-300:]))
                b.reset([dict(name=name, loc=loc), dict(name=base, loc=loc)])
                r = b.run(*vmarg, "baseline", "--yes")
                calls = b.calls()
                cl = [c for c in calls if c.startswith("clone ")]
                check(f"{say}: baseline: the -prev kept and the new baseline made {'in the location' if setting else 'as before'}",
                      r.returncode == 0 and cl == [f"clone {base} {base}-prev{want}", f"clone {name} {base}{want}"]
                      and named(calls, "delete", base) == [f"delete {base} --force" + (f" --storage {setting}" if setting else "")],
                      (r.returncode, cl, r.stderr[-300:]))
                check(f"{say}: ...all of them kept in its location", {(base, loc), (f"{base}-prev", loc), (name, loc)}
                      <= set(b.vms_at()), b.vms_at())
            b.settings(rel, re.sub(r"(?m)^VM_STORAGE=.*\n", "", b.setting(rel)))
        # vm delete: the VM, its baseline and -prev deleted where they're kept.
        b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\nVM_STORAGE=ext\n")
        b.reset([dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")])
        r = b.run("vm", "delete", "demo", "--confirm", "demo")
        dl = [c for c in b.calls() if c.startswith("delete ")]
        check("VM_STORAGE=ext: vm delete deletes its VM and baseline in ext, naming it",
              r.returncode == 0 and dl == ["delete demo --force --storage ext", "delete demo-baseline --force --storage ext"]
              and not b.vms_at(), (r.returncode, dl, r.stderr[-300:]))
    finally:
        b.close()


def start_stop_checks(td):
    print("\nrun and stop (scripts/lib.sh vm_start, vm_force_stop): the location on the runner's command line")
    b = Lab(td, "run")
    try:
        out = os.path.join(b.root, "run-args")
        for setting in ("ext", ""):
            b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n" + (f"VM_STORAGE={setting}\n" if setting else ""))
            b.reset([dict(name="demo", loc=setting or "home")])
            if os.path.exists(out):
                os.remove(out)
            script = ('. "$1/scripts/lib.sh"; netgw_start() { :; }; runner_vnc_args() { MC_RUN_VNC=(--vnc disabled); }; '
                      'host_sharing_args() { :; }; daemonize() { shift; printf "%s\\n" "$*" > "$2"; }; '
                      'vm_running() { [ -s "$2" ]; }; vm_start demo && vm_force_stop demo && echo DONE')
            r = subprocess.run(["/bin/bash", "-c", script.replace('"$2"', f'"{out}"'), "_", b.co], capture_output=True,
                               text=True, timeout=120, env=b.env(MCOMP_VM="demo"))
            run = open(out).read().strip() if os.path.exists(out) else ""
            stops = [c for c in b.calls() if c.startswith("stop ")]
            say = f"VM_STORAGE={setting or '(empty)'}"
            check(f"{say}: the run {'names the location' if setting else 'names none (as before)'}",
                  "DONE" in r.stdout and " run demo " in f" {run} " and (" --storage ext " in f" {run} ") == bool(setting),
                  (r.stdout[-200:], r.stderr[-300:], run))
            check(f"{say}: ...and so does the forced stop", stops == ["stop demo --force" + (" --storage ext" if setting else "")],
                  stops)
            # A copy of the VM that someone started: how to stop it is a runner command a person runs.
            b.reset([dict(name="demo", loc=setting or "home"), dict(name="demo-baseline", loc=setting or "home", status="running")])
            r = b.run("vm", "delete", "demo", "--confirm", "demo", "--force")
            check(f"{say}: ...and what it says to run to stop its baseline", r.returncode == 1
                  and f"/mcomp-vm stop demo-baseline{' --storage ext' if setting else ''})" in r.stderr, r.stderr[-400:])
    finally:
        b.close()


def stand_in_gateway(run):
    """A VM's gateway as `start` leaves one (RUN: that VM's run folder): its settings file on its command line, its pid
    kept. It ends when it's stopped, or with this test (its input closes)."""
    os.makedirs(run, exist_ok=True)
    p = subprocess.Popen(["/bin/bash", "-c", "read -r x", "gateway", "-config", os.path.join(run, "gw.json")],
                         stdin=subprocess.PIPE)
    write(os.path.join(run, "netgw.pid"), f"{p.pid}\n")
    threading.Thread(target=p.wait, daemon=True).start()     # (reaped as it ends: what stops it waits for that)
    return p


def linked_checkout_checks(td):
    print("\na checkout reached through a link: its scripts and bin/metacomputer keep the same folders and gateway")
    b = Lab(td, "linked")
    gw = None
    try:
        link, real = os.path.join(td, "a link to it"), os.path.realpath(b.co)
        os.symlink(b.co, link)
        run = os.path.join(real, ".run-vms", "demo")          # (bin/metacomputer resolves the checkout's folder first)
        gw = stand_in_gateway(run)

        def lib(way, do):
            r = subprocess.run(["/bin/bash", "-c", f'. "$1/scripts/lib.sh"; {do}', "_", way], capture_output=True, text=True,
                               timeout=120, env=b.env(MCOMP_VM="demo"))
            return r.stdout.splitlines(), r.stderr[-300:]
        said = 'printf "%s\\n" "$LAB_ROOT" "$RUN_DIR" "$SOCK_DIR" "$(netgw_pid)"'
        direct, linked = lib(real, said), lib(link, said)
        check("a script run through a link to the checkout has the folders and the gateway's sockets the command has",
              direct[0][:2] == [real, run] and linked[0][:3] == direct[0][:3], (direct, linked))
        check("... and knows the VM's gateway", direct[0][3:] == linked[0][3:] == [str(gw.pid)], (gw.pid, direct, linked))
        lib(link, "netgw_stop")
        check("... so stopping the VM ends it, rather than leaving it on the VM's ports", gw.poll() is not None)
    finally:
        if gw and gw.poll() is None:
            gw.kill()
        b.close()


def other_spelling_checks(td):
    print("\nMCOMP_CONFIG naming a settings file of this checkout, spelled another way: that VM, never a second one")
    b = Lab(td, "spelled")
    gws = {}
    try:
        b.settings("config/vms/demo.env", "VM_NAME=demo\nBASELINE_NAME=demo-baseline\nSSH_PORT=2401\nVNC_PORT=6101\n")   # (as vm create writes it)
        link, upper = os.path.join(td, "a link to config"), os.path.join(b.co, "CONFIG")
        os.symlink(os.path.join(b.co, "config"), link)
        ways = [("its folder through a link", os.path.join(link, "vms", "demo.env"), os.path.join(link, "local.env"))]
        if os.path.isdir(upper):
            ways += [("its folder in another case", os.path.join(upper, "VMS", "demo.env"), os.path.join(upper, "local.env")),
                     ("its own name in another case", os.path.join(b.co, "config", "vms", "demo.ENV"),
                      os.path.join(b.co, "config", "LOCAL.ENV")),
                     ("its folder and its name in another case", os.path.join(upper, "VMS", "DEMO.env"),
                      os.path.join(upper, "Local.env"))]
        else:
            print("  (this disk tells capitals from small letters: the checks in another case were skipped)")
        for way, demo, main_vm in ways:
            for name, rel, path in (("demo", "config/vms/demo.env", demo), ("mainvm", "config/local.env", main_vm)):
                b.reset([dict(name="mainvm", status="running"), dict(name="demo", status="running")])
                env = b.env(MCOMP_CONFIG=path, MCOMP_STOP_DEADLINE="0")
                r = b.run("vm", "list", "--json", env=env)
                d = json.loads(r.stdout) if r.returncode == 0 else {}
                got = [(v["name"], v["settings"], v["selected"]) for v in d.get("vms", [])]
                check(f"{rel}, {way}: vm list has each VM once, {name} the one chosen, and no problem",
                      got == [("mainvm", "config/local.env", name == "mainvm"), ("demo", "config/vms/demo.env", name == "demo")]
                      and d.get("problems") == [], (got, d.get("problems"), r.stderr[-300:]))
                gws = {n: stand_in_gateway(os.path.join(os.path.realpath(b.co), *run))
                       for n, run in (("mainvm", (".run",)), ("demo", (".run-vms", "demo")))}
                r = b.run("stop", env=env)
                gone = [n for n, p in gws.items() if p.poll() is not None]
                state = {v["name"]: v["status"] for v in json.load(open(b.state))["vms"]}
                check(f"... and stop stops {name} with its own gateway, and nothing of the other VM's",
                      r.returncode == 0 and gone == [name] and [n for n in state if state[n] == "stopped"] == [name],
                      (r.returncode, gone, state, r.stderr[-300:]))
                for p in gws.values():
                    if p.poll() is None:
                        p.kill()
    finally:
        for p in gws.values():
            if p.poll() is None:
                p.kill()
        b.close()


def build_checks(td):
    print("\nthe build (scripts/build-vm.sh): the VM created in its location, after the location is checked")
    b = Lab(td, "build")
    try:
        for s in ("build-tools.sh", "fetch-artifacts.sh"):        # stand-ins: no downloads, no tools built
            write(os.path.join(b.co, "scripts", s), "#!/bin/sh\nexit 0\n", 0o755)
        for setting in ("ext", ""):
            b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n" + (f"VM_STORAGE={setting}\n" if setting else ""))
            b.reset([])
            r = b.run("--vm", "demo", "build")
            cr = named(b.calls(), "create", "demo")
            say = f"VM_STORAGE={setting or '(empty)'}"
            check(f"{say}: the create {'names the location' if setting else 'names none (as before)'}",
                  len(cr) == 1 and cr[0].endswith("--network nat" + (" --storage ext" if setting else "")),
                  (cr, r.stderr[-300:]))
            check(f"{say}: ...the VM is made there", ("demo", setting or "home") in b.vms_at(), b.vms_at())
        src = open(os.path.join(b.co, "scripts", "build-vm.sh")).read()
        check("the build's baseline is cloned with the location's options, checked again right before",
              re.search(r'mc_clone_args "\$VM_NAME" "\$BASELINE_NAME"[^\n]*\n"\$LUME" clone "\$VM_NAME" "\$BASELINE_NAME" '
                        r'\$\{MC_CA\[@\]\+"\$\{MC_CA\[@\]\}"\}\n', src) is not None)
        # The drive isn't there: refused before anything is created or deleted.
        b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\nVM_STORAGE=ext\n")
        b.reset([])
        ssh = os.path.join(b.home, ".ssh", "metacomputer-demo")
        kept = {os.path.join(ssh, "known_hosts"): "[127.0.0.1]:2401 ssh-ed25519 AAAAkept\n",
                os.path.join(ssh, "guest-features"): "storage=1\nbuild=kept\n"}
        for p, t in kept.items():
            write(p, t)
        marker = os.path.join(b.co, ".run-vms", "demo", "build-unfinished-demo")
        if os.path.exists(marker):
            os.remove(marker)              # (the builds above stopped at the disk step and left theirs)
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        r = b.run("--vm", "demo", "build")
        os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("its drive not connected: the build refuses, saying so, before anything is created",
              r.returncode != 0 and "isn't there: is its drive connected?" in r.stdout + r.stderr
              and not [c for c in b.calls() if c.split()[:1] in (["create"], ["delete"], ["clone"])], (r.stderr[-300:], b.calls()))
        check("...and before anything of the VM's own changes (its known_hosts, its features, no build marker)",
              all(os.path.exists(p) and open(p).read() == t for p, t in kept.items())
              and not os.path.exists(marker),
              {p: os.path.exists(p) and open(p).read() for p in kept})
    finally:
        b.close()


# --- the location, checked where it's used -------------------------------------------------------------------------
def location_checks(td):
    print("\nVM_STORAGE refused when it isn't a place for the VM's copies")
    b = Lab(td, "loc")
    try:
        base = "SSH_PORT=2401\nVNC_PORT=6101\n"

        def ckpt(setting, vms, **env):
            b.settings("config/vms/demo.env", base + f"VM_STORAGE={setting}\n")
            b.reset(vms)
            r = b.run("--vm", "demo", "checkpoint", "c1", env=b.env(**env))
            changed = [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["create"], ["set"])]
            return r, changed
        here = [dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")]
        r, ch = ckpt("nosuch", here)
        check("a location the runner doesn't have: refused, naming the ones it has, nothing changed",
              r.returncode != 0 and "no storage location named nosuch" in r.stderr and "ext, home" in r.stderr and not ch,
              (r.stderr[-300:], ch))
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            r, ch = ckpt("ext", here)
            check("its drive not connected: refused, saying so, nothing changed", r.returncode != 0
                  and "isn't there: is its drive connected?" in r.stderr and not ch, (r.stderr[-300:], ch))
            r = b.run("--vm", "demo", "start")
            check("...start says so too (not \"no VM\")", r.returncode != 0 and "is its drive connected?" in r.stderr
                  and "no VM" not in r.stderr, r.stderr[-300:])
            r = b.run("--vm", "demo", "status")
            check("...and status says why the VM looks missing", "is its drive connected?" in r.stderr, r.stderr[-300:])
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        r, ch = ckpt("ext", here, FAKE_CONFIG_FAIL="1")
        check("the runner's list of locations can't be had: refused", r.returncode != 0 and not ch, r.stderr[-300:])
        r, ch = ckpt("ext", [dict(name="demo", loc="home"), dict(name="demo-baseline", loc="ext")])
        check("one of its copies kept in another location: refused, saying where and how to move it",
              r.returncode != 0 and "demo in home" in r.stderr and "vm move demo --storage ext" in r.stderr and not ch,
              (r.stderr[-300:], ch))
        for bad in ("/tmp/vms", "../x", "ephemeral", "-x", "a b"):
            b.settings("config/vms/demo.env", base + f"VM_STORAGE='{bad}'\n")
            r = b.run("--vm", "demo", "where")
            check(f"VM_STORAGE={bad!r} (not a location's name): the settings are refused when they're read",
                  r.returncode != 0 and "VM_STORAGE" in r.stderr and "not a folder" in r.stderr, r.stderr[-300:])
        # A location inside the checkout, or holding a VM's folder: refused (checked before vm create writes anything,
        # and again where it's used: the identity rule refuses the second too, as a VM's folder in the runner's storage).
        for what, p, said in (("inside this checkout", os.path.join(b.co, "vms-here"), "is inside this checkout"),
                              ("holding a VM's folder", os.path.join(b.home, ".ssh"), "holds this VM's SSH_DIR folder"),
                              ("that is the checkout", b.co, "is this checkout")):
            os.makedirs(p, exist_ok=True)
            st = json.load(open(b.state))
            st["locations"].append({"name": "bad", "path": p})
            json.dump(st, open(b.state, "w"))
            r = b.run("vm", "create", "badloc", "--storage", "bad", "--no-build")
            check(f"a location {what}: vm create --storage refuses it, saying why, nothing written", r.returncode != 0
                  and "the storage location bad" in r.stderr and said in r.stderr
                  and not os.path.exists(os.path.join(b.co, "config/vms/badloc.env")), r.stderr[-300:])
            b.settings("config/vms/demo.env", base + "VM_STORAGE=bad\n")
            r = b.run("--vm", "demo", "checkpoint", "c1")
            check(f"a location {what}: a command that uses it refuses too", r.returncode != 0
                  and ("the storage location bad" in r.stderr or "runner's VM storage" in r.stderr), r.stderr[-300:])
            b.reset([])
        b.settings("config/vms/demo.env", base + "PLACE=server\nPROVIDER=ubuntu-vm\nSSH_HOST=192.0.2.9\nVM_STORAGE=ext\n")
        r = b.run("--vm", "demo", "status")
        check("VM_STORAGE for a computer elsewhere: refused", r.returncode != 0 and "for a VM on this Mac" in r.stderr,
              r.stderr[-300:])
    finally:
        b.close()


# --- vm move --------------------------------------------------------------------------------------------------------
FULL = [("demo", "aa:00:00:00:00:11"), ("demo-baseline", "aa:00:00:00:00:12"), ("demo-baseline-prev", "aa:00:00:00:00:13"),
        ("demo-ckpt-one", "aa:00:00:00:00:14")]


def move_setup(b, loc="home", vms=FULL, rel="config/vms/demo.env", text="SSH_PORT=2401\nVNC_PORT=6101\n", **kw):
    b.settings(rel, text)
    b.reset([dict(name=n, loc=loc, mac=m, **kw) for n, m in vms])


def unchanged(b, before, rel, text):
    """The originals where they were (same MAC addresses), no copy in ext, and the settings file as it was."""
    left = os.listdir(b.loc["ext"]) if os.path.isdir(b.loc["ext"]) else []
    return b.vms_at() == before and b.setting(rel) == text and not [n for n in left if not n.startswith(".")]


def move_checks(td):
    print("\nvm move: the happy path, a named VM and the main VM")
    b = Lab(td, "move")
    try:
        for kind, rel, name, text in (("a named VM", "config/vms/demo.env", "demo", "SSH_PORT=2401\nVNC_PORT=6101\n"),
                                      ("the main VM", "config/local.env", "mainvm",
                                       "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n")):
            vms = [(n.replace("demo", name), m) for n, m in FULL]
            move_setup(b, vms=vms, rel=rel, text=text)
            r = b.run("vm", "move", name, "--storage", "ext", "--confirm", name)
            at = b.vms_at()
            check(f"{kind}: moved (exit 0), saying where", r.returncode == 0 and "is kept in ext" in r.stdout,
                  (r.returncode, r.stdout[-300:], r.stderr[-300:]))
            check(f"{kind}: ...the VM, its baseline, -prev and checkpoint are all in ext, none left in home",
                  set(at) == {(n, "ext") for n, _ in vms}, at)
            check(f"{kind}: ...each with its original MAC address", all(at.get((n, "ext")) == m for n, m in vms), at)
            check(f"{kind}: ...and its settings say VM_STORAGE=ext, every other line kept",
                  b.setting(rel) == text + "VM_STORAGE=ext\n", b.setting(rel))
            calls = b.calls()
            clones = [c for c in calls if c.startswith("clone ")]
            check(f"{kind}: ...each copied under its own name, from its location to ext (named both ways)",
                  clones == [f"clone {n} {n} --source-storage home --dest-storage ext" for n, _ in vms], clones)
            sets = [c for c in calls if c.startswith("set ")]
            check(f"{kind}: ...each copy's new MAC address set back to the original's, in ext",
                  sets == [f"set {n} --storage ext --mac-address {m}" for n, m in vms], sets)
            dl = [c for c in calls if c.startswith("delete ")]
            last_set = max(i for i, c in enumerate(calls) if c.startswith("set "))
            check(f"{kind}: ...the originals deleted only after every copy was checked, each named by its location",
                  dl == [f"delete {n} --force --storage home" for n, _ in vms]
                  and all(i > last_set for i, c in enumerate(calls) if c.startswith("delete ")), dl)
            r = b.run("vm", "move", name, "--storage", "ext", "--confirm", name)
            check(f"{kind}: moving it again: nothing to do", r.returncode == 0 and "already" in r.stdout
                  and not [c for c in b.calls()[len(calls):] if c.split()[:1] in (["clone"], ["delete"], ["set"])],
                  (r.stdout[-200:], r.stderr[-200:]))
        # A macOS VM's machine identifier is kept too.
        move_setup(b, vms=FULL[:2], mid="T3JpZ2luYWw=")
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        st = json.load(open(b.state))
        check("a VM with a machine identifier: the copy gets the original's back",
              r.returncode == 0 and all(v.get("mid") == "T3JpZ2luYWw=" for v in st["vms"]) and len(st["vms"]) == 2,
              (r.stderr[-300:], st["vms"]))
        # A clone that kept its MAC address: nothing set.
        move_setup(b, vms=FULL[:2])
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL="keep-mac"))
        check("a copy that kept its MAC address: nothing to set back", r.returncode == 0
              and not [c for c in b.calls() if c.startswith("set ")], (r.stderr[-300:], b.calls()))
        # And back again.
        r = b.run("vm", "move", "demo", "--storage", "home", "--confirm", "demo")
        check("and back to home: moved, VM_STORAGE=home", r.returncode == 0 and set(b.vms_at()) ==
              {("demo", "home"), ("demo-baseline", "home")} and "VM_STORAGE=home\n" in b.setting("config/vms/demo.env")
              and "VM_STORAGE=ext" not in b.setting("config/vms/demo.env"), (r.stderr[-300:], b.vms_at()))
        # Nothing built yet: only the setting.
        move_setup(b, vms=[])
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("a VM not built yet: only VM_STORAGE is written (its next build goes there)", r.returncode == 0
              and "VM_STORAGE=ext" in b.setting("config/vms/demo.env") and "next build goes to ext" in r.stdout,
              (r.stdout[-300:], r.stderr[-300:]))
    finally:
        b.close()


def move_dry_run_checks(td):
    print("\nvm move --dry-run: what, where, the sizes and the room; nothing changes")
    b = Lab(td, "dry")
    try:
        text = "SSH_PORT=2401\nVNC_PORT=6101\n"
        move_setup(b)
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--dry-run")
        out = r.stdout
        check("dry run: exit 0, every copy listed with where it's from and its sizes, and the free space there",
              r.returncode == 0 and all(n + ": from home" in out for n, _ in FULL) and "1 MB used of 2 MB" in out
              and "It writes up to 8 MB at " + os.path.realpath(b.loc["ext"]) in out and "free there" in out
              and "room enough" in out, (out[-600:], r.stderr[-300:]))
        check("...and nothing was copied, written or deleted", unchanged(b, before, "config/vms/demo.env", text)
              and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])], b.calls())
        move_setup(b, total=10 ** 18)
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--dry-run")
        check("dry run without room for everything and its margin: refused (exit 1), saying so",
              r.returncode == 1 and "not enough room" in r.stdout + r.stderr, (r.stdout[-300:], r.stderr[-300:]))
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("...and the move itself refuses before copying anything", r.returncode != 0
              and unchanged(b, before, "config/vms/demo.env", text) and not [c for c in b.calls() if c.startswith("clone")],
              (r.stderr[-300:], b.calls()))
    finally:
        b.close()


def move_failure_checks(td):
    print("\nvm move: a failure before the setting is written leaves the originals and deletes the copies")
    b = Lab(td, "fail")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"
        for what, fail in (("the second copy fails", "clone:demo-baseline"),
                           ("the second copy fails half-made (a folder the runner doesn't list)", "clone-partial:demo-baseline"),
                           ("the last copy fails", "clone:demo-ckpt-one"),
                           ("setting a copy's MAC address back fails", "set:demo-baseline"),
                           ("the MAC address doesn't take", "set-ignored"),
                           ("a copy's disk size differs", "clone-size:demo-baseline-prev")):
            move_setup(b)
            before = b.vms_at()
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL=fail))
            check(f"{what}: refused, saying the originals are untouched and the copies were deleted",
                  r.returncode != 0 and "The originals are untouched" in r.stderr and "could NOT" not in r.stderr,
                  (r.returncode, r.stderr[-400:]))
            if "half-made" in what:
                # A copy that failed pins nothing, so what it left is never deleted: named, with its path.
                left = sorted(x for x in os.listdir(b.loc["ext"]) if not x.startswith("."))
                check(f"{what}: ...the originals as they were, the settings unchanged, the half copy kept and named "
                      "(never pinned), nothing else left in ext", b.vms_at() == before and b.setting(rel) == text
                      and left == ["demo-baseline"] and "demo-baseline at " in r.stderr and "never verified" in r.stderr,
                      (b.vms_at(), left, r.stderr[-300:]))
            else:
                check(f"{what}: ...the originals as they were, nothing left in ext, the settings unchanged",
                      unchanged(b, before, rel, text), (b.vms_at(), os.listdir(b.loc["ext"]), b.setting(rel)))
            check(f"{what}: ...and no original was deleted", not [c for c in b.calls() if c.startswith("delete")
                                                                 and "--storage home" in c], b.calls())
        # The setting can't be written: the copies go, the file stays as it was.
        move_setup(b)
        before = b.vms_at()
        vmsdir = os.path.join(b.co, "config", "vms")
        os.chmod(vmsdir, 0o555)
        try:
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        finally:
            os.chmod(vmsdir, 0o755)
        check("VM_STORAGE can't be written: refused, the copies deleted, the originals and the file as they were",
              r.returncode != 0 and "couldn't be written" in r.stderr and unchanged(b, before, rel, text)
              and not [f for f in os.listdir(vmsdir) if f != "demo.env"], (r.stderr[-300:], b.vms_at(), os.listdir(vmsdir)))
        # The setting written but not read back as it should be (scripts/vm-commands.sh vm_move_set_storage, with the
        # reading stood in for): the file goes back to what it was, byte for byte, and no copy of it is left beside it.
        for reads, want in (("return 1", "back"), ("VM_STORAGE=ext", "written")):
            write(os.path.join(b.co, rel), text + "# a comment kept as it is\n", 0o640)
            script = ('. "$1/scripts/lib.sh"; . "$1/scripts/vm-commands.sh"; loc=ext; '
                      f'mc_load_settings() {{ {reads}; }}; vm_move_set_storage; echo "rc=$?"')
            r = subprocess.run(["/bin/bash", "-c", script, "_", b.co], capture_output=True, text=True, timeout=120,
                               env=b.env(MCOMP_VM="demo"))
            got = b.setting(rel)
            left = [f for f in os.listdir(os.path.dirname(os.path.join(b.co, rel))) if ".move-backup." in f or ".tmp." in f]
            mode = stat.S_IMODE(os.stat(os.path.join(b.co, rel)).st_mode)
            if want == "back":
                check("VM_STORAGE written but not read back: the settings file put back as it was (its mode too), "
                      "no copy left beside it", "rc=1" in r.stdout and got == text + "# a comment kept as it is\n"
                      and not left and mode == 0o640, (r.stdout, r.stderr[-300:], got, left, oct(mode)))
            else:
                check("...read back: VM_STORAGE=ext added, every other line and its mode kept, no copy left beside it",
                      "rc=0" in r.stdout and got == text + "# a comment kept as it is\nVM_STORAGE=ext\n" and not left
                      and mode == 0o640, (r.stdout, r.stderr[-300:], got, left, oct(mode)))
        # An original that can't be deleted after the setting: the move says so; running it again finishes it.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL="delete:demo-baseline@home"))
        at = b.vms_at()
        check("an original's delete fails after the setting: exit 1, saying which is left and how to finish",
              r.returncode == 1 and "couldn't be deleted" in r.stderr and "demo-baseline (in home, " in r.stderr
              and "not deleted" in r.stderr
              and "VM_STORAGE=ext" in b.setting(rel) and ("demo-baseline", "home") in at
              and all((n, "ext") in at for n, _ in FULL), (r.stderr[-300:], at))
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        at = b.vms_at()
        check("...run again: the original left behind is deleted (its copy in ext the same), nothing copied again",
              r.returncode == 0 and set(at) == {(n, "ext") for n, _ in FULL}
              and [c for c in b.calls() if c.startswith("delete")][-1] == "delete demo-baseline --force --storage home"
              and not [c for c in b.calls() if c.startswith("clone")][len(FULL):], (r.stderr[-300:], at))
    finally:
        b.close()


def move_refusal_checks(td):
    print("\nvm move: refused while it's in use, without its name, and for a location that won't do")
    b = Lab(td, "refuse")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"

        def attempt(*extra, env=None, **kw):
            move_setup(b, **kw)
            before = b.vms_at()
            r = b.run("vm", "move", "demo", *extra, env=env)
            return r, unchanged(b, before, rel, text) and not [c for c in b.calls()
                                                               if c.split()[:1] in (["clone"], ["delete"], ["set"])]
        r, same = attempt("--storage", "ext", "--confirm", "demo", status="running")
        check("the VM running: refused, nothing copied", r.returncode != 0 and "demo (in home) is running" in r.stderr and same,
              r.stderr[-300:])
        b.settings(rel, text + "VM_STORAGE=ext\n")
        b.reset([dict(name="demo", loc="ext", status="running"), dict(name="demo-baseline", loc="home")])
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("...also when it runs in the location already and only its baseline would be copied",
              r.returncode != 0 and "demo (in ext) is running" in r.stderr and b.vms_at() == before
              and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])], r.stderr[-300:])
        b.reset([dict(name="demo", loc="ext", mac="aa:00:00:00:00:21"), dict(name="demo-baseline", loc="ext"),
                 dict(name="demo", loc="home", mac="aa:00:00:00:00:21", status="running")])
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("...and when an original an earlier move left behind runs: refused, not deleted",
              r.returncode != 0 and "demo (in home) is running" in r.stderr and b.vms_at() == before
              and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])], r.stderr[-300:])
        b.reset([dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")])
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            r = b.run("vm", "move", "demo", "--storage", "home", "--confirm", "demo")
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("where it's kept now (VM_STORAGE=ext) not connected: refused, nothing written (not a VM with nothing to move)",
              r.returncode != 0 and "where it's kept now" in r.stderr and "VM_STORAGE=ext" in b.setting(rel)
              and set(b.vms_at()) == {("demo", "ext"), ("demo-baseline", "ext")}, r.stderr[-300:])
        h = hold_lock(os.path.join(b.co, ".run-vms", "demo", "owners", ".lock"))
        try:
            r, same = attempt("--storage", "ext", "--confirm", "demo", env=b.env(MCOMP_LOCK_WAIT="1"))
        finally:
            release(h)
        check("a session holding its owners lock: refused, nothing copied", r.returncode != 0 and "owners lock" in r.stderr
              and same, r.stderr[-300:])
        hold = hold_lock(os.path.join(b.root, "locks", "vm-demo.lock"))
        try:
            r, same = attempt("--storage", "ext", "--confirm", "demo", env=b.env(MCOMP_LOCK_WAIT="1"))
        finally:
            release(hold)
        check("a build or change of it running (its lock): refused, nothing copied", r.returncode != 0
              and "another build or change" in r.stderr and same, r.stderr[-300:])
        d = os.path.join(b.co, ".run-vms", "demo", "owners")
        os.makedirs(d, exist_ok=True)
        now = time.time()
        write(os.path.join(d, "handoff.state"), json.dumps({
            "v": 1, "id": "h-%012x" % (int(now * 1000) & 0xFFFFFFFFFFFF), "status": "open", "why": "captcha", "say": "x",
            "opened": now, "deadline": now + 1800, "timeout_s": 1800, "cwd": d, "claude_pid": None}), 0o600)
        try:
            r, same = attempt("--storage", "ext", "--confirm", "demo")
        finally:
            os.remove(os.path.join(d, "handoff.state"))
        check("during a handoff: exit 4, saying so, nothing copied", r.returncode == 4 and same, (r.returncode, r.stderr[-300:]))
        r, same = attempt("--storage", "ext")
        check("no terminal and no --confirm: refused, asking for its name, nothing copied", r.returncode != 0
              and "needs its name typed" in r.stderr and same, r.stderr[-300:])
        r, same = attempt("--storage", "ext", "--yes")
        check("--yes doesn't count for the name", r.returncode != 0 and "doesn't count" in r.stderr and same, r.stderr[-300:])
        r, same = attempt("--storage", "ext", "--confirm", "other")
        check("--confirm naming another VM: refused", r.returncode != 0 and "not demo" in r.stderr and same, r.stderr[-300:])
        r, same = attempt("--storage", "nosuch", "--confirm", "demo")
        check("a location the runner doesn't have: refused, nothing copied", r.returncode != 0
              and "no storage location named nosuch" in r.stderr and same, r.stderr[-300:])
        r, same = attempt("--storage", "/tmp/x", "--confirm", "demo")
        check("a path instead of a location's name: refused", r.returncode != 0 and "isn't the name" in r.stderr and same,
              r.stderr[-300:])
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            r, same = attempt("--storage", "ext", "--confirm", "demo")
            r2 = b.run("vm", "move", "demo", "--storage", "ext", "--dry-run")
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("its drive not connected: refused, saying so (and the dry run too)", r.returncode != 0
              and "is its drive connected?" in r.stderr and r2.returncode != 0 and "is its drive connected?" in r2.stderr,
              (r.stderr[-300:], r2.stderr[-300:]))
        move_setup(b)
        b.add("demo-baseline", loc="ext", mac="aa:00:00:00:00:99")
        open(b.log, "w").close()
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("its baseline already in two locations (which is the VM can't be told): refused, nothing changed",
              r.returncode != 0 and "they differ" in r.stderr and b.vms_at() == before
              and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])], r.stderr[-300:])
        move_setup(b)
        before = b.vms_at()
        os.makedirs(os.path.join(b.loc["ext"], "demo-baseline"))
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        os.rmdir(os.path.join(b.loc["ext"], "demo-baseline"))
        check("a folder of that name in the location already: refused before anything is copied",
              r.returncode != 0 and "exists already" in r.stderr and b.vms_at() == before
              and not [c for c in b.calls() if c.startswith("clone")], r.stderr[-300:])
        # An original its delete would refuse afterwards (a link to its folder elsewhere): refused before any copy.
        move_setup(b)
        before = b.vms_at()
        real = os.path.join(b.root, "elsewhere", "demo-baseline")
        os.makedirs(os.path.dirname(real))
        shutil.move(os.path.join(b.loc["home"], "demo-baseline"), real)
        os.symlink(real, os.path.join(b.loc["home"], "demo-baseline"))
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("an original whose folder is a link (its delete would refuse): refused before anything is copied",
              r.returncode != 0 and "couldn't be deleted after the copy" in r.stderr and b.vms_at() == before
              and not [c for c in b.calls() if c.startswith("clone")], r.stderr[-300:])
        b.settings("config/vms/far.env", "SSH_PORT=2402\nVNC_PORT=6102\nPLACE=server\nPROVIDER=ubuntu-vm\nSSH_HOST=192.0.2.9\n")
        r = b.run("vm", "move", "far", "--storage", "ext", "--confirm", "far")
        check("a computer elsewhere: refused", r.returncode != 0 and "computer elsewhere" in r.stderr, r.stderr[-300:])
        os.remove(os.path.join(b.co, "config/vms/far.env"))
        r = b.run("vm", "move", "nosuch", "--storage", "ext", "--confirm", "nosuch")
        check("a VM this checkout has no settings for: refused", r.returncode != 0 and "no settings for a VM named nosuch"
              in r.stderr, r.stderr[-300:])
    finally:
        b.close()


# --- vm create --storage, and the listings ----------------------------------------------------------------------------
def create_and_list_checks(td):
    print("\nvm create --storage, and where list and vm list say each VM is kept")
    b = Lab(td, "create")
    try:
        r = b.run("vm", "create", "newvm", "--storage", "ext", "--no-build")
        f = os.path.join(b.co, "config/vms/newvm.env")
        check("vm create NAME --storage ext --no-build: VM_STORAGE=ext in its settings", r.returncode == 0
              and os.path.exists(f) and "\nVM_STORAGE=ext\n" in open(f).read(), (r.stderr[-300:],))
        r = b.run("vm", "create", "other", "--storage", "nosuch", "--no-build")
        check("...a location the runner doesn't have: refused, nothing written", r.returncode != 0
              and "no storage location named nosuch" in r.stderr and not os.path.exists(os.path.join(b.co, "config/vms/other.env")),
              r.stderr[-300:])
        r = b.run("vm", "create", "other", "--storage", "ext", "--on", "server", "--host", "192.0.2.9", "--user", "u",
                  "--no-build")
        check("...with --on elsewhere: refused, nothing written", r.returncode != 0 and "--storage is for a VM on this Mac" in r.stderr
              and not os.path.exists(os.path.join(b.co, "config/vms/other.env")), r.stderr[-300:])
        r = b.run("vm", "create", "plain", "--no-build")
        check("...without --storage: no VM_STORAGE line (Lume's default, as before)", r.returncode == 0
              and "VM_STORAGE" not in open(os.path.join(b.co, "config/vms/plain.env")).read(), r.stderr[-300:])
        b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\nVM_STORAGE=ext\n")
        b.reset([dict(name="mainvm"), dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext"),
                 dict(name="loose", loc="ext")])
        r = b.run("list")
        lines = r.stdout.splitlines()
        head = next((ln for ln in lines if ln.lstrip().startswith("VM ")), "")
        row = next((ln for ln in lines if ln.split()[:1] == ["demo"] or ln.split()[1:2] == ["demo"]), "")
        mainrow = next((ln for ln in lines if "mainvm" in ln.split()), "")
        check("list: a STORAGE column, demo's in ext, the main VM's the default (-)",
              r.returncode == 0 and "STORAGE" in head.split() and " ext " in f" {row} " and " - " in f" {mainrow} ",
              r.stdout[-800:])
        check("...and a VM the runner keeps there without settings here shows its location too",
              any("loose" in ln and " ext" in ln for ln in lines), r.stdout[-500:])
        r = b.run("vm", "list", "--json")
        d = json.loads(r.stdout) if r.returncode == 0 else {}
        demo = next((v for v in d.get("vms", []) if v.get("name") == "demo"), {})
        main = next((v for v in d.get("vms", []) if v.get("name") == "mainvm"), {})
        check("vm list --json: storage, storage_setting and storage_default for each",
              demo.get("storage") == "ext" and demo.get("storage_setting") == "ext" and demo.get("storage_default") is False
              and main.get("storage") == "home" and main.get("storage_setting") == "" and main.get("storage_default") is True,
              (demo, main))
        b.reset([dict(name="mainvm"), dict(name="demo", loc="home"), dict(name="demo-baseline", loc="home")])
        r = b.run("list")
        check("its settings say ext but the runner has it in home: listed as a problem, with the move that fixes it",
              "settings keep it in the storage location ext" in r.stdout and "vm move demo --storage ext" in r.stdout,
              r.stdout[-500:])
        b.settings("config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n")
        os.remove(os.path.join(b.co, "config/vms/newvm.env"))
        b.reset([dict(name="mainvm"), dict(name="demo"), dict(name="demo-baseline")])
        r = b.run("list")
        check("no VM_STORAGE anywhere and everything in the default location: no STORAGE column (as before)",
              r.returncode == 0 and "STORAGE" not in r.stdout, r.stdout[-500:])
    finally:
        b.close()


def full_disk_checks(td):
    """A settings file is written whole or not at all. The disk that fills up halfway is stood in for by a limit on the
    size of a file: a write past it fails as one on a full disk does."""
    print("\nsettings written when the disk fills up halfway")
    b = Lab(td, "full")

    def limited(*args, most=1024):
        def limit():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)       # (the write fails; the program isn't ended)
            resource.setrlimit(resource.RLIMIT_FSIZE, (most, most))
        return subprocess.run([b.mc, *args], env=b.env(), capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL, preexec_fn=limit, restore_signals=False)
    try:
        rel = "config/local.env"
        path = os.path.join(b.co, rel)
        text = ("VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n" + "".join(f"# note {i} {'x' * 60}\n" for i in range(30))
                + "MODE=human\nBROWSER_PACING=human\nEVENTS=off\n")
        for words, line in ((("default", "chrome"), "BROWSER=chrome"), (("mode", "page"), "MODE=page"),
                            (("pacing", "fast"), "BROWSER_PACING=fast")):
            write(path, text, 0o640)
            r = limited("browser", *words)
            left = [f for f in os.listdir(os.path.dirname(path)) if f.startswith((".settings-", "local.env."))
                    and f != "local.env.example"]
            check(f"browser {' '.join(words)} with no room to write: refused, saying so, the settings file as it was",
                  r.returncode == 1 and open(path).read() == text and "nothing was changed" in r.stderr and not left
                  and line.split("=")[1] not in r.stdout, (r.returncode, len(open(path).read()), r.stdout, r.stderr[-300:], left))
            r = b.run("browser", *words)
            key = line.split("=")[0]
            want = "".join(x for x in text.splitlines(True) if not x.startswith(key + "=")) + line + "\n"
            check(f"...with room: {line} written, every other line and the file's mode kept", r.returncode == 0
                  and open(path).read() == want and stat.S_IMODE(os.stat(path).st_mode) == 0o640,
                  (r.returncode, r.stderr[-300:], oct(os.stat(path).st_mode)))
        write(path, "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n")
        r = limited("vm", "create", "tight", "--no-build", most=512)
        there = [f for f in os.listdir(os.path.join(b.co, "config/vms")) if f.startswith("tight")]
        check("vm create with no room to write its settings: refused, saying so, no settings file left",
              r.returncode == 1 and "couldn't write" in r.stderr and not there, (r.returncode, r.stderr[-400:], there))
        bare = [f"{os.path.relpath(p, LAB)}: {ln.strip()}" for p in [os.path.join(LAB, "bin", "metacomputer")]
                + [os.path.join(d, f) for d, _s, fs in os.walk(os.path.join(LAB, "providers")) for f in fs if f == "cli.sh"]
                for ln in open(p).read().replace("\\\n", " ").splitlines() if re.search(r"(?<![\w`])browser_set [A-Z]", ln)
                and "||" not in ln.split("browser_set ", 1)[1]]
        check("every command that writes a setting says so when it couldn't (its status is looked at)", not bare, bare)
        # Two at once: both settings are there afterwards.
        write(path, text)
        ps = [subprocess.Popen(["/bin/bash", "-c", '. "$1/scripts/lib.sh"; settings_set "$2" "$3" x', "_", b.co, path, f"K_{i}"],
                               env=b.env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
              for i in range(8)]
        ended = [p.wait(timeout=60) for p in ps]
        got = open(path).read()
        check("eight settings written at the same time: all eight there, every other line kept", ended == [0] * 8
              and got.startswith(text) and sorted(got[len(text):].split()) == [f"K_{i}=x" for i in range(8)],
              (ended, got[len(text):]))
    finally:
        b.close()


# --- review round 1: every copy's state, aliased locations, folder volumes, interrupts, and the rest -------------------
def move_state_checks(td):
    print("\nvm move: anything of the VM running, in either location, refuses (its run process too)")
    b = Lab(td, "state")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\nVM_STORAGE=ext\n"
        env = b.env(MCOMP_VM_SETTLE_S="1")

        def setup(vms):
            b.settings(rel, text)
            b.reset(vms)
            return b.vms_at()

        def nothing_done(before):
            return b.vms_at() == before and b.setting(rel) == text and not [
                c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])]
        # VM_STORAGE names the destination already, while the VM runs in the old location.
        before = setup([dict(name="demo", loc="home", status="running"), dict(name="demo-baseline", loc="home")])
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=env)
        check("VM_STORAGE naming the destination already, the VM running in the old location: refused, nothing copied",
              r.returncode != 0 and "demo (in home) is running" in r.stderr and nothing_done(before), r.stderr[-300:])
        # ...and the runner says stopped there, but its own run process is still there.
        before = setup([dict(name="demo", loc="home"), dict(name="demo-baseline", loc="home")])
        proc = subprocess.Popen(["/bin/bash", "-c", "exec -a 'mcomp-vm run demo --display none' sleep 120"])
        try:
            write(os.path.join(b.co, ".run-vms", "demo", "lume.pid"), f"{proc.pid}\n")
            time.sleep(0.3)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=env)
        finally:
            proc.kill()
            proc.wait()
            os.remove(os.path.join(b.co, ".run-vms", "demo", "lume.pid"))
        check("...the runner says stopped but its run process is still there: refused (not told stopped), nothing copied",
              r.returncode != 0 and f"pid {proc.pid}" in r.stderr and nothing_done(before), r.stderr[-300:])
        # An original an earlier move left behind: its copy in the destination running refuses too (F7).
        before = setup([dict(name="demo", loc="ext", mac="aa:00:00:00:00:21", status="running"),
                        dict(name="demo", loc="home", mac="aa:00:00:00:00:21"), dict(name="demo-baseline", loc="ext")])
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=env)
        check("an original left behind whose copy in the destination runs: refused, the original not deleted",
              r.returncode != 0 and "demo (in ext) is running" in r.stderr and nothing_done(before), r.stderr[-300:])
        # ...and one whose copy has another machine identifier is no copy of it.
        before = setup([dict(name="demo", loc="ext", mac="aa:00:00:00:00:21", mid="T3RoZXI="),
                        dict(name="demo", loc="home", mac="aa:00:00:00:00:21", mid="T3JpZ2luYWw="),
                        dict(name="demo-baseline", loc="ext")])
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=env)
        check("...or whose copy has another machine identifier: they differ, refused, nothing deleted",
              r.returncode != 0 and "they differ" in r.stderr and nothing_done(before), r.stderr[-300:])
    finally:
        b.close()


def alias_checks(td):
    print("\naliased storage locations: one folder under two names, or one inside another, is refused")
    b = Lab(td, "alias")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"
        link = os.path.join(b.root, "ext-link")
        os.symlink(b.loc["ext"], link)
        nested = os.path.join(b.loc["ext"], "inner")
        for what, extra in (("another name for its folder (a link)", {"name": "twin", "path": link}),
                            ("the same folder, spelled the same", {"name": "twin", "path": b.loc["ext"]}),
                            ("a folder inside it", {"name": "twin", "path": nested}),
                            ("a folder holding it", {"name": "twin", "path": os.path.dirname(b.loc["ext"])})):
            move_setup(b)
            os.makedirs(nested, exist_ok=True)
            st = json.load(open(b.state))
            st["locations"].append(extra)
            json.dump(st, open(b.state, "w"))
            before = b.vms_at()
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
            check(f"vm move to a location with {what}: refused, saying which, nothing copied or deleted",
                  r.returncode != 0 and "the runner's storage location twin" in r.stderr and b.vms_at() == before
                  and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"], ["set"])], r.stderr[-300:])
            r = b.run("vm", "create", "newvm", "--storage", "ext", "--no-build")
            check(f"...vm create --storage refuses it too, nothing written", r.returncode != 0
                  and "twin" in r.stderr and not os.path.exists(os.path.join(b.co, "config/vms/newvm.env")), r.stderr[-300:])
            b.settings(rel, text + "VM_STORAGE=ext\n")
            b.reset([dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")],
                    locations=[{"name": "home", "path": b.loc["home"]}, {"name": "ext", "path": b.loc["ext"]}, extra])
            os.makedirs(nested, exist_ok=True)
            r = b.run("--vm", "demo", "checkpoint", "c1")
            check(f"...and VM_STORAGE naming it: refused where it's used", r.returncode != 0 and "twin" in r.stderr
                  and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"])], r.stderr[-300:])
            b.settings(rel, text)
        # The case the review found: two names for one folder, the setting naming one, the runner listing the VM under
        # both (one copy on the disk): never an "original left behind", never deleted.
        st = {"default": "home", "vms": [], "locations": [{"name": "home", "path": b.loc["home"]},
                                                          {"name": "ext", "path": b.loc["ext"]},
                                                          {"name": "twin", "path": link}]}
        json.dump(st, open(b.state, "w"))
        b.settings(rel, text + "VM_STORAGE=ext\n")
        b.add("demo", loc="ext", mac="aa:00:00:00:00:31")
        st = json.load(open(b.state))
        st["vms"].append(dict(st["vms"][0], loc="twin"))       # the same folder, listed under its other name
        json.dump(st, open(b.state, "w"))
        open(b.log, "w").close()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("one copy the runner lists under two names for its folder: refused, never deleted as an original",
              r.returncode != 0 and os.path.isdir(os.path.join(b.loc["ext"], "demo"))
              and not [c for c in b.calls() if c.startswith("delete")], r.stderr[-300:])
        # ...and, the setting not naming either, taken for an earlier move's copy: --undo never deletes it.
        b.settings(rel, text)
        open(b.log, "w").close()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--undo")
        check("...the same, taken for a copy an earlier move left: --undo refused, never deleted",
              r.returncode != 0 and os.path.isdir(os.path.join(b.loc["ext"], "demo"))
              and not [c for c in b.calls() if c.startswith("delete")], r.stderr[-300:])
        # The VM kept in a location that is another's folder under a second name, moved to that other: its "copy" would
        # be the original itself; refused, the original never deleted (nor by an undo of a copy that failed).
        st = {"default": "home", "vms": [], "locations": [{"name": "home", "path": b.loc["home"]},
                                                          {"name": "ext", "path": b.loc["ext"]},
                                                          {"name": "twin", "path": link}]}
        json.dump(st, open(b.state, "w"))
        for n in ("demo", "demo-baseline"):
            shutil.rmtree(os.path.join(b.loc["ext"], n), ignore_errors=True)
        b.settings(rel, text + "VM_STORAGE=twin\n")
        b.add("demo", loc="twin", mac="aa:00:00:00:00:41")
        b.add("demo-baseline", loc="twin", mac="aa:00:00:00:00:42")
        open(b.log, "w").close()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("the VM kept under the second name of the destination's folder: refused, the original never deleted",
              r.returncode != 0 and all(os.path.isfile(os.path.join(b.loc["ext"], n, "disk.img")) for n in ("demo", "demo-baseline"))
              and not [c for c in b.calls() if c.startswith("delete")], r.stderr[-300:])
        b.settings(rel, text)
        # vms.py apart: the folders compared as they physically are.
        os.makedirs(os.path.join(b.loc["ext"], "a"), exist_ok=True)
        for x, y, want in ((b.loc["ext"], link, "is the same folder as"), (os.path.join(link, "a"), b.loc["ext"], "is inside"),
                           (b.loc["home"], b.loc["ext"], None)):
            r = subprocess.run([PY, os.path.join(LAB, "lib", "vms.py"), "apart", "--home", b.home, x, y],
                               capture_output=True, text=True, timeout=60)
            check(f"vms.py apart: {os.path.basename(x)} and {os.path.basename(y)}: "
                  + (f"{want} (exit 1)" if want else "apart (exit 0)"),
                  (r.returncode == 1 and want in r.stdout) if want else r.returncode == 0, (r.returncode, r.stdout))
    finally:
        b.close()


def folder_volume_checks(td):
    print("\nfolder volumes: never a storage location of the runner's, inside one or holding one")
    b = Lab(td, "fvol")
    # (in /private/tmp, as test_storage's folders are: a temporary folder in /private/var is refused as a system one)
    base = tempfile.mkdtemp(prefix="mcvs-", dir="/private/tmp" if os.path.isdir("/private/tmp") else None)
    try:
        ext = os.path.join(base, "drive", "vms")
        os.makedirs(os.path.join(ext, "sub"))
        outside = os.path.join(base, "shared-docs")
        os.makedirs(outside)
        b.reset([], locations=[{"name": "home", "path": b.loc["home"]}, {"name": "ext", "path": ext}])
        for i, (what, path, refused) in enumerate((
                ("a storage location's own folder", ext, True),
                ("a folder inside one", os.path.join(ext, "sub"), True),
                ("a folder holding one", os.path.dirname(ext), True),
                ("a folder of its own elsewhere", outside, False))):
            r = b.run("volume", "create", f"docs{i}", "--folder", path)
            if refused:
                check(f"volume create --folder {what}: refused, naming the storage location's folder", r.returncode != 0
                      and f"is or holds {os.path.realpath(ext)}," in r.stdout + r.stderr,
                      (r.returncode, (r.stdout + r.stderr)[-300:]))
            else:
                check(f"volume create --folder {what}: made", r.returncode == 0, (r.stdout + r.stderr)[-300:])
        r = b.run("volume", "create", "docs9", "--folder", outside, env=b.env(FAKE_CONFIG_FAIL="1"))
        check("...and where the runner keeps VMs can't be told (its config get failing): refused, never shared on a guess",
              r.returncode != 0 and "can't be told" in r.stdout + r.stderr, (r.stdout + r.stderr)[-300:])
        # Settings that bash fills in ($HOME, $LAB_ROOT) are read as bash reads them: their folders are refused, and no other.
        own = os.path.join(base, "home")
        os.makedirs(own)
        b.settings("config/local.env", b.setting("config/local.env")
                   + 'VAULT_DIR="$HOME/own-vault"\nEVENTS_SPOOL="$LAB_ROOT/own-spool"\n')
        alone = [PY, "-B", os.path.join(b.co, "lib", "storage.py")]
        for how, run in (("metacomputer", b.run), ("lib/storage.py on its own", lambda *a, env: subprocess.run(
                [*alone, *a], env=env, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL))):
            env = b.env(HOME=own)
            os.makedirs(os.path.join(own, ".local"), exist_ok=True)
            if not os.path.lexists(os.path.join(own, ".local", "bin")):
                os.symlink(os.path.join(b.home, ".local", "bin"), os.path.join(own, ".local", "bin"))
            tag = "a" if how == "metacomputer" else "b"
            os.makedirs(os.path.join(own, "own-vault", "in"), exist_ok=True)
            r = run("volume", "create", "vault" + tag, "--folder", os.path.join(own, "own-vault", "in"), env=env)
            check(f"VAULT_DIR with $HOME and EVENTS_SPOOL with $LAB_ROOT ({how}): the vault's folder refused",
                  r.returncode != 0 and "own-vault, which stays private" in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:])
            r = run("volume", "create", "docs" + tag, "--folder", outside, env=env)
            check(f"...and a folder of its own still made a volume ({how})", r.returncode == 0, (r.stdout + r.stderr)[-400:])
    finally:
        b.close()
        shutil.rmtree(base, ignore_errors=True)


def interrupt_checks(td):
    print("\nvm move interrupted (INT, TERM, HUP) at each step, and a move that was killed")
    b = Lab(td, "intr")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"
        for what, sig, fail, code in (("during the first copy", "TERM", "sig-clone:demo:TERM", 143),
                                      ("during a later copy", "INT", "sig-clone:demo-baseline:INT", 130),
                                      ("while a copy's MAC address is set back", "HUP", "sig-set:demo-baseline-prev:HUP", 129)):
            move_setup(b)
            before = b.vms_at()
            r = b.run_alone("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL=fail))
            check(f"{sig} {what}: exit {code}, the copies made deleted, the originals and settings as they were",
                  r.returncode == code and "interrupted" in r.stderr and unchanged(b, before, rel, text),
                  (r.returncode, r.stderr[-300:], b.vms_at()))
        # After the setting: nothing undone; running it again deletes the originals left.
        move_setup(b)
        r = b.run_alone("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                        env=b.env(FAKE_FAIL="sig-delete:demo:TERM"))
        at = b.vms_at()
        check("TERM while the originals are deleted: exit 143, VM_STORAGE=ext kept, the copies kept, saying how to finish",
              r.returncode == 143 and "VM_STORAGE=ext" in b.setting(rel) and all((n, "ext") in at for n, _ in FULL)
              and "deletes them" in r.stderr, (r.returncode, r.stderr[-300:], at))
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo")
        check("...run again: the originals left are deleted", r.returncode == 0
              and set(b.vms_at()) == {(n, "ext") for n, _ in FULL}, (r.stderr[-300:], b.vms_at()))
        # As the settings file is replaced: a stand-in for each program that could do it (Python, mv) does its work and
        # then, once the file says ext, sends the signal: to the command alone, or to every program of it as a Ctrl-C
        # does (the one that did the work then says it failed).
        tools = os.path.join(b.root, "tools")
        os.makedirs(tools)
        for tool, real in (("python3", PY), ("mv", "/bin/mv")):
            write(os.path.join(tools, tool), f"""#!/bin/bash
{shlex.quote(real)} "$@"; rc=$?
if [ ! -e "$SIG_MARK" ] && grep -q '^VM_STORAGE=ext' "$FAKE_WATCH"; then
  : > "$SIG_MARK"
  g="$(ps -o pgid= $$ | tr -d ' ')"
  if [ "$SIG_TO" = all ]; then kill -s INT -- "-$g"; else kill -s "$SIG_TO" "$g"; fi
fi
exit $rc
""", 0o755)
        for to, code in (("all", 130), ("TERM", 143), ("HUP", 129)):
            move_setup(b)
            mark = os.path.join(b.root, "sent-" + to)
            r = b.run_alone("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(
                PATH=tools + os.pathsep + b.env()["PATH"], PY=os.path.join(tools, "python3"), SIG_MARK=mark, SIG_TO=to,
                FAKE_WATCH=os.path.join(b.co, rel)))
            at, says = b.vms_at(), "VM_STORAGE=ext" in b.setting(rel)
            whole = all((n, "ext" if says else "home") in at for n, _ in FULL)
            left = [f for f in os.listdir(os.path.dirname(os.path.join(b.co, rel))) if f.startswith((".settings-", "demo.env."))]
            check(f"{'Ctrl-C' if to == 'all' else to} right as the settings file is replaced: exit {code}, everything of "
                  "the VM is where its settings say, nothing left beside them", os.path.exists(mark)
                  and r.returncode == code and "interrupted" in r.stderr and whole and not left,
                  (r.returncode, says, at, left, r.stderr[-400:]))
        # The setting neither read back nor put back: nothing deleted, and the file as it was is named.
        write(os.path.join(tools, "mv"), """#!/bin/bash
case "$*" in *.move-backup.*) exit 1 ;; esac
exec /bin/mv "$@"
""", 0o755)
        vm = os.path.join(b.co, "scripts/vm-commands.sh")
        code_was = open(vm).read()
        write(vm, code_was + '\neval "real_$(declare -f mc_load_settings)"\n'
              'mc_load_settings() { ! grep -q "^VM_STORAGE=ext" "$LOCAL_CONFIG" && real_mc_load_settings "$@"; }\n', 0o755)
        try:
            move_setup(b)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                      env=b.env(PATH=tools + os.pathsep + b.env()["PATH"]))
        finally:
            write(vm, code_was, 0o755)
        d = os.path.dirname(os.path.join(b.co, rel))
        back = [f for f in os.listdir(d) if ".move-backup." in f]
        at = b.vms_at()
        check("the setting neither read back nor put back: no original and no copy deleted, the file as it was named",
              r.returncode == 1 and len(back) == 1 and os.path.join(d, back[0]) in r.stderr
              and open(os.path.join(d, back[0])).read() == text and all((n, x) in at for n, _ in FULL for x in ("home", "ext")),
              (r.returncode, back, at, r.stderr[-500:]))
        for f in back:
            os.remove(os.path.join(d, f))
        # A move killed outright (no trap ran): copies in ext that check out, the settings not yet changed.
        for mode in ("refused", "--finish", "--undo"):
            move_setup(b)
            for n, m in FULL[:2]:
                b.add(n, loc="ext", mac=m)
            open(b.log, "w").close()
            before = b.vms_at()
            extra = [] if mode == "refused" else [mode]
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", *extra)
            at = b.vms_at()
            if mode == "refused":
                check("a move that was killed: refused, offering --finish and --undo (with --confirm), nothing changed",
                      r.returncode != 0 and "--finish --confirm demo" in r.stderr and "--undo --confirm demo" in r.stderr
                      and at == before and b.setting(rel) == text, r.stderr[-400:])
            elif mode == "--finish":
                check("...--finish: its copies kept and checked again, the rest copied, VM_STORAGE=ext, the originals deleted",
                      r.returncode == 0 and set(at) == {(n, "ext") for n, _ in FULL} and all(at[(n, "ext")] == m for n, m in FULL)
                      and "VM_STORAGE=ext" in b.setting(rel)
                      and [c for c in b.calls() if c.startswith("clone")] == [
                          f"clone {n} {n} --source-storage home --dest-storage ext" for n, _ in FULL[2:]], (r.stderr[-300:], at))
            else:
                check("...--undo: its copies in ext deleted, the originals and the settings as they were",
                      r.returncode == 0 and set(at) == {(n, "home") for n, _ in FULL} and b.setting(rel) == text
                      and [c for c in b.calls() if c.startswith("delete")] == [
                          f"delete {n} --force --storage ext" for n, _ in FULL[:2]], (r.stderr[-300:], at))
        move_setup(b)
        b.add("demo", loc="ext", mac="aa:00:00:00:00:99")
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--finish")
        check("...a copy that doesn't check out (another MAC address): --finish refused, nothing changed",
              r.returncode != 0 and "they differ" in r.stderr and b.vms_at() == before, r.stderr[-300:])
        # ...--finish, an original's folder that can't be told once the setting is written: said as such (never another
        # item's leftover text), not deleted, the rest deleted.
        move_setup(b)
        for n, m in FULL[:2]:
            b.add(n, loc="ext", mac=m)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--finish",
                  env=b.env(FAKE_FAIL="getfail-set:demo@home", FAKE_WATCH=os.path.join(b.co, rel)))
        at = b.vms_at()
        check("...--finish, an original whose folder can't be told after the setting: kept, saying why (its own reason)",
              r.returncode == 1 and "demo (in home: the folder the runner keeps it in, in home, can not be told; not deleted)"
              in r.stderr and "(in home: demo, demo-baseline" not in r.stderr and ("demo", "home") in at
              and ("demo-baseline", "home") not in at, (r.stderr[-400:], at))
        # ...and one the same by the runner's word whose folder isn't a VM's (its disk gone): checked again, refused.
        move_setup(b)
        b.add("demo", loc="ext", mac=FULL[0][1])
        os.remove(os.path.join(b.loc["ext"], "demo", "disk.img"))
        open(b.log, "w").close()
        before = b.vms_at()
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--finish")
        check("...a copy whose folder isn't a VM's (its disk gone): --finish checks it again and refuses, nothing deleted",
              r.returncode != 0 and "didn't check out" in r.stderr and b.vms_at() == before and b.setting(rel) == text
              and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"])], r.stderr[-300:])
        # ...--undo, the destination repointed (to a third folder holding another VM named demo) right after its plans,
        # as the delete resolves its folder: that VM is never deleted. Where that falls (the first description of
        # demo in ext after the two plans) is found from a dry run, which makes one plan.
        third = os.path.join(b.root, "third-drive", "vms", "demo")
        move_setup(b)
        for n, m in FULL[:2]:
            b.add(n, loc="ext", mac=m)
        b.run("vm", "move", "demo", "--storage", "ext", "--undo", "--dry-run")
        k = 2 * sum(1 for c in b.calls() if c.startswith("get demo ") and "--storage ext" in c) + 1
        open(b.log, "w").close()
        move_setup(b)
        for n, m in FULL[:2]:
            b.add(n, loc="ext", mac=m)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--undo",
                  env=b.env(FAKE_FAIL=f"repoint-at-get:{k}:demo@ext"))
        check("...--undo, the destination repointed to a third folder holding another VM named demo just before its "
              "delete: that VM never deleted", k > 0 and r.returncode != 0 and os.path.isfile(os.path.join(third, "disk.img"))
              and "not deleted" in r.stderr and not [c for c in b.calls() if c.startswith("delete demo ")],
              (k, r.stderr[-400:]))
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # ...and repointed while the move was being confirmed (between its two plans): refused, nothing copied.
        move_setup(b)
        lock = os.path.join(b.co, ".run-vms", "demo", "owners", ".lock")
        if os.path.exists(lock):
            os.remove(lock)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="repoint-when-exists:ext:empty", FAKE_WATCH=lock))
        check("the destination repointed (to an empty folder) while the move was confirmed: refused (it changed), nothing "
              "copied",
              r.returncode != 0 and "changed while you were confirming" in r.stderr
              and not [c for c in b.calls() if c.startswith("clone")], r.stderr[-300:])
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # --undo: an earlier move's copy replaced in place (after the copy before it was deleted): only the folder the
        # plan pinned is deleted, so the one now there stays.
        move_setup(b)
        for n, m in FULL[:2]:
            b.add(n, loc="ext", mac=m)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--undo",
                  env=b.env(FAKE_FAIL="replace-after-delete:demo:demo-baseline"))
        newd = os.path.join(b.loc["ext"], "demo-baseline", "disk.img")
        check("...--undo, an earlier copy replaced in place before its delete: the folder now there never deleted",
              r.returncode != 0 and os.path.isfile(newd) and open(newd).read() == "unrelated"
              and "not the folder this move meant" in r.stderr, r.stderr[-400:])
        # ...and, while a move is confirmed, the destination's folder replaced in place (same path), or an earlier
        # copy: refused (it changed), nothing copied or deleted.
        for what, mode, extra in (("the destination's folder", "replace-when-exists:ext", []),
                                  ("an earlier copy (--undo)", "replace-when-exists:ext:demo", ["--undo"])):
            move_setup(b)
            if extra:
                for n, m in FULL[:2]:
                    b.add(n, loc="ext", mac=m)
            lock = os.path.join(b.co, ".run-vms", "demo", "owners", ".lock")
            if os.path.exists(lock):
                os.remove(lock)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", *extra,
                      env=b.env(FAKE_FAIL=mode, FAKE_WATCH=lock))
            check(f"{what} replaced in place while the move was confirmed: refused (it changed), nothing copied or deleted",
                  r.returncode != 0 and "changed while you were confirming" in r.stderr
                  and not [c for c in b.calls() if c.split()[:1] in (["clone"], ["delete"])], r.stderr[-300:])
            for t in (b.loc["ext"], os.path.join(b.loc["ext"], "demo")):
                if os.path.exists(t + ".moved-away"):
                    shutil.rmtree(t + ".moved-away", ignore_errors=True)
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", "--undo")
        check("--undo with no earlier move to undo: refused, nothing changed", r.returncode != 0
              and "there's none" in r.stderr and unchanged(b, b.vms_at(), rel, text), r.stderr[-300:])
    finally:
        b.close()


def move_misc_checks(td):
    print("\nvm move and the rest: a hosted VM, undo's real answers, a drive gone mid-move, the default location, "
          "checkpoints and vm list on a drive that isn't there")
    b = Lab(td, "misc")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"
        # F5: a VM kept for a controlling Mac.
        b.settings("config/vms/abcdef-hv.env", "SSH_PORT=2402\nVNC_PORT=6102\n# Kept for a controlling Mac (lib/hostkit/agent.py): "
                   "controller abcdef, VM id " + "0" * 32 + " (.hosted/abcdef/vms.json).\nSSH_AUTH=key\n")
        b.reset([dict(name="abcdef-hv"), dict(name="abcdef-hv-baseline")])
        r = b.run("vm", "move", "abcdef-hv", "--storage", "ext", "--confirm", "abcdef-hv")
        check("a VM kept for a controlling Mac: refused, nothing copied", r.returncode != 0
              and "controlling Mac" in r.stderr and not [c for c in b.calls() if c.startswith("clone")], r.stderr[-300:])
        os.remove(os.path.join(b.co, "config/vms/abcdef-hv.env"))
        # F6: a partial copy that can't be deleted is reported, with its path.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="clone-partial-ro:demo-baseline"))
        part = os.path.join(b.loc["ext"], "demo-baseline")
        check("a partial copy that can't be deleted: said, with its path (never reported deleted)", r.returncode != 0
              and "NOT deleted" in r.stderr and os.path.realpath(part) in r.stderr.replace(os.path.realpath(b.root), os.path.realpath(b.root))
              and "the copies made in ext were deleted: demo" in r.stderr, r.stderr[-400:])
        os.chmod(part, 0o755)
        # ...a copy whose delete fails, or says done but leaves it listed: named, with its path, never reported deleted.
        for what, fail in (("whose delete fails", "clone:demo-baseline,delete:demo@ext"),
                           ("whose delete says done but leaves it listed", "clone:demo-baseline,delete-noop:demo@ext")):
            move_setup(b)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL=fail))
            check(f"a copy {what}: said, with its path (never reported deleted)", r.returncode != 0
                  and "NOT deleted" in r.stderr and "demo at " in r.stderr and "/drive/vms/demo (" in r.stderr
                  and "were deleted" not in r.stderr and ("demo", "ext") in b.vms_at(), r.stderr[-400:])
        # F8: the destination drive goes away mid-move: the copies made are named as maybe left.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="unplug-clone:demo-baseline"))
        os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("the destination drive gone mid-move: every copy made named as maybe left there (none left out)",
              r.returncode != 0 and "demo: may be left at" in r.stderr and "the drive wasn't reachable" in r.stderr
              and "demo-baseline: may be left at" in r.stderr, r.stderr[-400:])
        # ...and the runner's list no longer to be had: the same, saying so.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="clone-lsfail:demo-baseline"))
        check("the runner's list gone mid-move: every copy made named (none left out): the one made as maybe left there, "
              "the one that failed as never verified", r.returncode != 0 and "demo: may be left at" in r.stderr
              and "couldn't be had" in r.stderr and "never verified" in r.stderr and "demo-baseline at " in r.stderr,
              r.stderr[-400:])
        # The destination location changed between a copy and the undo (it names the original's folder now): the
        # folder the runner's delete would take is resolved again, found to be the original's, and kept.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(FAKE_FAIL="repoint-clone:demo"))
        check("the destination location changed to the original's folder before the undo: the original never deleted",
              r.returncode != 0 and os.path.isfile(os.path.join(b.loc["home"], "demo", "disk.img")) and ("demo", "home") in b.vms_at()
              and "NOT deleted" in r.stderr and not [c for c in b.calls() if c.startswith("delete demo ")],
              (r.stderr[-400:], b.calls()[-5:]))
        # ...and half a copy, after which the location names another folder: kept and named (where the copy was made
        # isn't where the location is now, so it isn't taken for it), the original untouched.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="clone-partial-repoint:demo-baseline"))
        part = os.path.join(b.loc["ext"], "demo-baseline")
        check("half a copy, the location then naming another folder: the half copy kept and named, the original untouched",
              r.returncode != 0 and os.path.isdir(part) and "demo-baseline at " in r.stderr and "NOT deleted" in r.stderr
              and os.path.isfile(os.path.join(b.loc["home"], "demo-baseline", "disk.img")), r.stderr[-400:])
        # The destination's folder replaced in place (another drive at that path) as a copy begins: that copy lands on
        # the new one; before the next copy (or, after the last, before the setting) the move stops, nothing written, no
        # original deleted. The copy made on the drive that went away is named (never deleted on a guess); the one on
        # the new drive, pinned there, is deleted.
        for what, at_clone, made in (("between two copies", "demo-baseline", 2),
                                     ("after the last copy, before the setting", FULL[-1][0], 4)):
            move_setup(b)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                      env=b.env(FAKE_FAIL=f"replace-loc-before-clone:{at_clone}"))
            moved = b.loc["ext"] + ".moved-away"
            clones = [c for c in b.calls() if c.startswith("clone")]
            check(f"the destination's folder replaced in place {what}: stopped ({made} copied), the setting not written, "
                  "no original deleted, the copy on the drive that went away named and kept",
                  r.returncode != 0 and "isn't the one this move began with" in r.stderr and len(clones) == made
                  and b.setting(rel) == text and all((n, "home") in b.vms_at() for n, _ in FULL)
                  and os.path.isdir(os.path.join(moved, "demo")) and "NOT deleted" in r.stderr
                  and "demo: may be left where this move made it" in r.stderr
                  and not [c for c in b.calls() if c.startswith("delete demo ")], (r.stderr[-500:], clones))
            shutil.rmtree(moved, ignore_errors=True)
        # (A copy replaced in place before the setting, and one replaced after it, before step 3: guard_checks.)
        # A copy made, then replaced in place (an unrelated VM's folder at the same path) before the undo: the undo
        # deletes only the folder pinned right after the clone, so the unrelated one stays.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="replace-after-clone:demo-baseline:demo"))
        newd = os.path.join(b.loc["ext"], "demo", "disk.img")
        check("a copy replaced in place before the undo: the folder now there (another VM's) never deleted",
              r.returncode != 0 and os.path.isfile(newd) and open(newd).read() == "unrelated" and "NOT deleted" in r.stderr
              and "not the folder this move meant" in r.stderr, r.stderr[-400:])
        # The destination location repointed mid-move to a third folder holding another VM of that name (the
        # re-check's case): the undo's delete resolves the copy there, isn't where the copy was made, and keeps it.
        move_setup(b)
        third = os.path.join(b.root, "third-drive", "vms", "demo")
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="clone-repoint-third:demo-baseline"))
        check("the destination repointed to a third folder holding another VM named demo: that VM never deleted",
              r.returncode != 0 and os.path.isfile(os.path.join(third, "disk.img")) and "NOT deleted" in r.stderr
              and "were deleted: demo" not in r.stderr and not [c for c in b.calls() if c.startswith("delete demo ")],
              (r.stderr[-400:], b.calls()[-4:]))
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # ...and the original's location repointed so, once the setting is written: step 3 deletes an original only
        # while the runner's word leads to the folder its plan saw.
        move_setup(b)
        r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo",
                  env=b.env(FAKE_FAIL="repoint-when-set:home", FAKE_WATCH=os.path.join(b.co, rel)))
        check("the originals' location repointed to a third folder after the setting: no original deleted there (nor the "
              "other VM), each named", r.returncode == 1 and os.path.isfile(os.path.join(third, "disk.img"))
              and "not the folder this move meant" in r.stderr and not [c for c in b.calls() if c.startswith("delete ")],
              (r.stderr[-400:], b.calls()[-4:]))
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # F10: no VM_STORAGE, and the runner's default location is on a drive that isn't connected.
        b.settings(rel, text)
        b.reset([dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")])
        st = json.load(open(b.state))
        st["default"] = "ext"
        json.dump(st, open(b.state, "w"))
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            r = b.run("vm", "move", "demo", "--storage", "home", "--confirm", "demo")
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("no VM_STORAGE and the runner's default location's drive not connected: refused, saying so (not "
              "\"nothing to move\"), nothing written", r.returncode != 0 and "default storage location, ext" in r.stderr
              and "is its drive connected?" in r.stderr and b.setting(rel) == text, r.stderr[-300:])
        # F12, F13: checkpoints and vm list with the location's drive not connected.
        b.settings(rel, text + "VM_STORAGE=ext\n")
        b.reset([dict(name="mainvm"), dict(name="demo", loc="ext"), dict(name="demo-ckpt-c1", loc="ext")])
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            r = b.run("--vm", "demo", "checkpoints")
            r2 = b.run("list")
            r3 = b.run("vm", "list", "--json")
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("checkpoints with its drive not connected: refused, saying so (not \"no checkpoints\")",
              r.returncode != 0 and "is its drive connected?" in r.stderr and "no checkpoints" not in r.stdout,
              (r.stdout, r.stderr[-300:]))
        st = json.load(open(b.state))
        st["lsfail"] = True
        json.dump(st, open(b.state, "w"))
        r4 = b.run("--vm", "demo", "checkpoints")
        check("checkpoints with the runner's list not to be had: refused, saying so (not \"no checkpoints\")",
              r4.returncode != 0 and ("can't be listed" in r4.stderr or "can't list demo's checkpoints" in r4.stderr)
              and "no checkpoints" not in r4.stdout,
              (r4.stdout, r4.stderr[-300:]))
        st["lsfail"] = False
        json.dump(st, open(b.state, "w"))
        row = next((ln for ln in r2.stdout.splitlines() if " demo " in f" {ln} "), "")
        d = json.loads(r3.stdout) if r3.stdout.strip().startswith("{") else {}
        demo = next((v for v in d.get("vms", []) if v.get("name") == "demo"), {})
        check("list: a VM whose drive isn't connected shows \"drive not connected\", not \"not built\"",
              "drive not connected" in row and "not built" not in row, r2.stdout[-500:])
        check("...and --json says so too (its state and storage_problem)", demo.get("state") == "drive not connected"
              and "isn't there" in (demo.get("storage_problem") or ""), demo)
    finally:
        b.close()


CLONE = r"""
set -u
LOG="$1"; TD="$2"
. guests/macos/cli.sh
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
step() { echo "$*" >> "$LOG"; }
vm_lock_or_die() { :; }; handoff_hold_unless_user() { :; }; hub_stop() { :; }; mc_gs_load() { :; }
vm_lock_name() { echo "vm-$1.lock"; }; lock_hold() { :; }
mc_load_settings() { GUEST=macos; SSH_DIR="$TD/src-ssh"; RUN_DIR="$TD/src-run"; SSH_PORT=2999; VM_STORAGE="${SRC_STORE:-}"; }
gs_macos_approved_marker() { echo "$TD/approved"; }
mc_storage_check() { step "check $1"; [ "${STORE_GONE:-}" != "$1" ] || { MC_REFUSAL="its folder isn't there: is its drive connected?"; return 1; }; }
vm_lookup() {     # a bare name: wherever the runner has it (as Lume takes one); with MC_LOC, only there
  if [ "$1" = src-baseline ] && { { [ -z "${MC_LOC:-}" ] && [ -n "${BASE_AT:-}" ]; } || [ "${MC_LOC:-}" = "${BASE_AT:-}" ]; }; then
    echo present; else echo absent; fi; }
vm_status() { echo stopped; }
vm_running_limit_ok() { return 0; }
mc_loc_of() { echo home; }
mc_create_args() { MC_CR=(); [ -z "${VM_STORAGE:-}" ] || MC_CR=(--storage "$VM_STORAGE"); }
mc_sa() { MC_SA=(); }
lume_field() { echo none; }
gs_macos_admin_password() { echo ADMIN-PW; }     # (never this Mac's own Keychain)
vm_may_run() { return 1; }
vm_start() { step "start $1"; exit 0; }
LUME="$TD/lume"
VM_NAME=copy; BASELINE_NAME=copy-baseline; RUN_DIR="$TD/run"; SSH_DIR="$TD/ssh"; KNOWN_HOSTS="$TD/ssh/known_hosts"
GUEST_USER=cua; ADMIN_USER=lume; SSH_PORT=2998; VM_STORAGE="${DST_STORE:-}"
gs_macos_clone_from src
"""


def macos_clone_checks(td):
    print("\na macOS copy (vm create --from): its source's baseline where the source's VM_STORAGE keeps it")
    for what, env, want in (
            ("the source keeps it in ext: cloned from ext", dict(SRC_STORE="ext", BASE_AT="ext"), "--source-storage ext"),
            ("the source keeps it in ext, whose drive isn't there: refused", dict(SRC_STORE="ext", BASE_AT="ext", STORE_GONE="ext"),
             "DIE: --from src: where its settings keep it (VM_STORAGE=ext)"),
            ("the source keeps it in ext, and only a same-named baseline elsewhere: refused",
             dict(SRC_STORE="ext", BASE_AT="home"), "DIE: --from src: it has no baseline in ext"),
            ("neither has a location: as before (no location named)", dict(), "clone src-baseline copy\n"),
            ("only the copy has one: from where the runner has it, to the copy's", dict(DST_STORE="ext"),
             "--source-storage home --dest-storage ext")):
        sub = tempfile.mkdtemp(dir=td)
        for d in ("run", "src-run", "src-ssh", "ssh"):
            os.makedirs(os.path.join(sub, d))
        write(os.path.join(sub, "approved"), "2026-12-21T00:00:00Z\n")
        log = os.path.join(sub, "log")
        write(log, "")
        write(os.path.join(sub, "lume"), f'#!/bin/sh\necho "$*" >> "{log}"\n', 0o755)
        e = {k: v for k, v in os.environ.items() if k not in ("SRC_STORE", "BASE_AT", "STORE_GONE", "DST_STORE")}
        e.update(env)
        r = subprocess.run(["/bin/bash", "-c", CLONE, "harness", log, sub], cwd=LAB, env=e, capture_output=True,
                           text=True, timeout=120, stdin=subprocess.DEVNULL)
        got = open(log).read()
        clones = [ln for ln in got.splitlines() if ln.startswith("clone ")]
        if want.startswith("DIE"):
            check(f"macOS copy, {what}", r.returncode == 3 and want in r.stderr and not clones, (r.stderr[-300:], got))
        elif want.endswith("\n"):
            check(f"macOS copy, {what}", clones == [want.strip()], (clones, r.stderr[-300:]))
        else:
            check(f"macOS copy, {what}", len(clones) == 1 and clones[0].endswith(want), (clones, r.stderr[-300:]))


def install_checks(td):
    print("\ninstall.sh: where it checks the disk space and looks for the VM, with VM_STORAGE")
    b = Lab(td, "inst")
    try:
        src = open(os.path.join(LAB, "install.sh")).read()

        def fn(name):
            m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), src, re.S | re.M)
            return m.group(0)
        funcs = fn("vm_storage_dir") + fn("vm_lookup")
        runner = os.path.join(b.home, ".local", "bin", "mcomp-vm")

        def run(storage):
            script = (f'account_home() {{ printf "%s" "$HOME"; }}; tool_ok() {{ command -v "$1" >/dev/null; }}\n'
                      f'LUME_BIN="{runner}"; VM_NAME=demo; BASELINE_NAME=demo-baseline; VM_STORAGE="{storage}"\n'
                      f'{funcs}\nd="$(vm_storage_dir)"; echo "dir=$d rc=$?"; echo "state=$(vm_lookup "{runner}")"')
            r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, env=b.env())
            return dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln), r
        b.reset([dict(name="demo", loc="ext"), dict(name="demo-baseline", loc="ext")])
        out, r = run("ext")
        ls = [c for c in b.calls() if c.startswith("ls")]
        check("VM_STORAGE=ext: the disk-space check looks at ext's folder, and the VM is found there (ls in ext)",
              out.get("dir", "").startswith(b.loc["ext"] + " rc=0") and out.get("state") == "built"
              and ls and all("--storage ext" in c for c in ls), (out, ls, r.stderr[-200:]))
        open(b.log, "w").close()
        out, r = run("")
        ls = [c for c in b.calls() if c.startswith("ls")]
        check("...without VM_STORAGE: the runner's default location (home), and the VM looked for in every location "
              "(as before)", out.get("dir", "").startswith(b.loc["home"] + " rc=0") and out.get("state") == "built"
              and ls and not any("--storage" in c for c in ls), (out, ls, r.stderr[-200:]))
        os.rename(os.path.join(b.root, "drive"), os.path.join(b.root, "drive-unplugged"))
        try:
            out, r = run("ext")
        finally:
            os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        check("...VM_STORAGE=ext with its drive not connected: where can't be told (status 1), the VM's state unknown "
              "(never \"none\", which would build it again)", out.get("dir", "").endswith("rc=1")
              and out.get("state") == "unknown", (out, r.stderr[-200:]))
        # No runner installed yet: Lume's settings file, with no defaultLocationName, still says where ext is.
        bare = os.path.join(b.root, "bare-home")
        os.makedirs(os.path.join(bare, ".config", "lume"), exist_ok=True)
        write(os.path.join(bare, ".config", "lume", "config.yaml"),
              f'vmLocations:\n  - name: home\n    path: "{b.loc["home"]}"\n  - name: ext\n    path: "{b.loc["ext"]}"\n')
        for storage, want in (("ext", b.loc["ext"] + " rc=0"), ("", " rc=1")):
            script = (f'account_home() {{ printf "%s" "$HOME"; }}; tool_ok() {{ command -v "$1" >/dev/null; }}\n'
                      f'LUME_BIN="{bare}/no-runner"; VM_STORAGE="{storage}"\n{fn("vm_storage_dir")}\n'
                      f'd="$(vm_storage_dir)"; echo "dir=$d rc=$?"')
            r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60,
                               env=dict(b.env(), HOME=bare))
            got = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln).get("dir", "")
            check(f"...no runner, Lume's settings without defaultLocationName, VM_STORAGE={storage or '(none)'}: "
                  + ("ext's folder" if storage else "can't be told (status 1)"),
                  got == want if storage else got.endswith(want), (got, r.stderr[-200:]))
    finally:
        b.close()


def guard_checks(td):
    print("\nvm move's one guard (vm_move_guard), before each thing it writes, sets or deletes: the destination still the "
          "folder it began with, the folder acted on and the one that must stay the ones recorded or pinned")
    b = Lab(td, "guard")
    try:
        rel, text = "config/vms/demo.env", "SSH_PORT=2401\nVNC_PORT=6101\n"
        clone2 = "clone demo-baseline demo-baseline --source-storage home --dest-storage ext"
        moved = b.loc["ext"] + ".moved-away"

        def run(**env):
            move_setup(b)
            for t in (moved, os.path.join(b.loc["ext"], "demo.moved-away")):
                shutil.rmtree(t, ignore_errors=True)
            r = b.run("vm", "move", "demo", "--storage", "ext", "--confirm", "demo", env=b.env(**env))
            return r, b.calls(), b.vms_at()

        def untouched(at):
            return all((n, "home") in at for n, _ in FULL) and b.setting(rel) == text
        # Where "just before the second clone" falls: the last `config get` before it, in a move with nothing odd; and
        # the last description of its source (demo-baseline in home) before it.
        _, calls, _ = run()
        k = sum(1 for c in calls[:calls.index(clone2)] if c == "config get") if clone2 in calls else 0
        src = "get demo-baseline --format json --storage home"
        ks = sum(1 for c in calls[:calls.index(clone2)] if c == src) if clone2 in calls else 0
        # 1. The clone: the destination replaced in place (another drive at that path) just before it. Not cloned.
        r, calls, at = run(FAKE_AT=f"{k}|config get|loc:ext")
        check("the clone: the destination replaced in place just before the second copy: not copied, nothing written, "
              "no original deleted", k > 0 and r.returncode != 0 and clone2 not in calls and untouched(at)
              and "isn't the one this move began with" in r.stderr, (k, r.stderr[-300:]))
        # 1b. The clone's source: replaced in place (an unrelated VM's folder at the original's path) just before it is
        # copied. Not copied.
        r, calls, at = run(FAKE_AT=f"{ks}|{src}|victim:home:demo-baseline")
        check("the clone's source replaced in place just before it's copied: not copied, nothing written, no original "
              "deleted", ks > 0 and r.returncode != 0 and clone2 not in calls and untouched(at)
              and "isn't the one this move recorded" in r.stderr, (ks, r.stderr[-300:]))
        shutil.rmtree(os.path.join(b.loc["home"], "demo-baseline.moved-away"), ignore_errors=True)
        # 2. The pin: the destination replaced as the second copy is made (it lands on the new drive): not pinned, so
        # never deleted, only named.
        r, calls, at = run(FAKE_AT=f"1|{clone2}|loc:ext")
        tail = r.stderr[r.stderr.find("look at each before deleting it by hand: "):] if "look at each" in r.stderr else ""
        check("the pin: the second copy made on a drive put in place meanwhile: not pinned (named as never verified), "
              "not deleted", r.returncode != 0 and "demo-baseline at " in tail and untouched(at)
              and os.path.isdir(os.path.join(b.loc["ext"], "demo-baseline")), r.stderr[-400:])
        # 2b. ...and the location repointed (to a third folder) as the second copy is made: not pinned, and named
        # where the runner keeps it as well as where the move made its copies.
        r, calls, at = run(FAKE_AT=f"1|{clone2}|repoint:ext")
        third = os.path.realpath(os.path.join(b.root, "third-drive", "vms", "demo-baseline"))
        check("an unpinned copy: named where the runner keeps it (the location repointed meanwhile) too",
              r.returncode != 0 and f"(the runner keeps it at {third})" in r.stderr and untouched(at), r.stderr[-400:])
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # 2c. ...and with the drive it was meant for gone too (repointed, then unplugged): still named as unpinned, where
        # the runner keeps it; the copy made before it, pinned, named as maybe left on the drive that went away.
        r, calls, at = run(FAKE_AT=f"1|{clone2}|repoint-unplug:ext")
        os.rename(os.path.join(b.root, "drive-unplugged"), os.path.join(b.root, "drive"))
        third = os.path.realpath(os.path.join(b.root, "third-drive", "vms", "demo-baseline"))
        tail = r.stderr[r.stderr.find("look at each before deleting it by hand: "):] if "look at each" in r.stderr else ""
        check("an unpinned copy with the destination's drive gone: named as unpinned, where the runner keeps it; the "
              "pinned one as maybe left", r.returncode != 0 and "demo-baseline: may be left at" in tail
              and f"(the runner keeps it at {third})" in tail and "demo: may be left at" in r.stderr
              and "demo: may be left at" not in tail and untouched(at), r.stderr[-500:])
        shutil.rmtree(os.path.join(b.root, "third-drive"), ignore_errors=True)
        # 3. A clone that fails pins nothing: the drive put in place holds an unrelated demo-baseline, the clone fails on
        # it, and it's never deleted.
        r, calls, at = run(FAKE_AT=f"1|{clone2}|loc-plant:ext:demo-baseline")
        planted = os.path.join(b.loc["ext"], "demo-baseline", "disk.img")
        check("a clone that fails (an unrelated folder in its place) pins nothing: that folder never deleted",
              r.returncode != 0 and os.path.isfile(planted) and open(planted).read() == "unrelated" and untouched(at),
              r.stderr[-400:])
        # 4. `lume set`: the copy replaced in place after its pin, before its MAC address is set back. Nothing set.
        r, calls, at = run(FAKE_AT="1|get demo --storage ext --format json|victim:ext:demo")
        cfg = os.path.join(b.loc["ext"], "demo", "config.json")
        check("lume set: the copy replaced in place before its MAC address is set back: nothing set on it",
              r.returncode != 0 and not [c for c in calls if c.startswith("set demo ")] and untouched(at)
              and os.path.isfile(cfg) and json.load(open(cfg)).get("macAddress") == "aa:00:00:00:00:78", r.stderr[-300:])
        # 5. The setting: a copy replaced in place after it was checked, before VM_STORAGE is written. Not written.
        r, calls, at = run(FAKE_AT="1|get demo-ckpt-one --storage ext --format json|victim:ext:demo")
        check("the setting: a copy replaced in place before VM_STORAGE is written: not written, no original deleted",
              r.returncode != 0 and untouched(at) and "not writing VM_STORAGE" in r.stderr, r.stderr[-300:])
        # 6. Step 3's delete: a copy replaced in place once the setting is written: its original is never deleted (the
        # folder that must stay isn't the one pinned); the others are.
        r, calls, at = run(FAKE_FAIL="replace-when-set-victim:ext:demo", FAKE_WATCH=os.path.join(b.co, rel))
        check("step 3: a copy replaced in place after the setting: its original kept (named), the others deleted",
              r.returncode == 1 and ("demo", "home") in at and os.path.isfile(os.path.join(b.loc["home"], "demo", "disk.img"))
              and ("demo-baseline", "home") not in at and "isn't the one this move recorded" in r.stderr, (r.stderr[-400:], at))
        # 7. The undo's delete of a half copy (the --partial branch): the destination replaced in place, the new one
        # holding an unrelated demo where the first copy was made: never deleted.
        r, calls, at = run(FAKE_AT=f"1|{clone2}|loc-plant:ext:demo")
        planted = os.path.join(b.loc["ext"], "demo", "disk.img")
        check("the undo (a folder the runner doesn't list): the destination replaced, an unrelated demo where the copy was "
              "made: never deleted", r.returncode != 0 and os.path.isfile(planted) and open(planted).read() == "unrelated"
              and untouched(at), r.stderr[-400:])
    finally:
        b.close()


CHOOSE = r"""
MC_LIB_DEFS_ONLY=1 . "$1/scripts/lib.sh" >/dev/null 2>&1 || { echo "ERROR lib.sh couldn't be sourced"; exit 0; }
name="${MCOMP_VM:-}"
if [ -z "$name" ] && [ -z "${MCOMP_CONFIG:-}" ] && [ -z "${MCOMP_NO_DEFAULT_VM:-}" ]; then
  if mc_read_default; then name="$MC_DEFAULT_PTR"; else echo "REFUSED $MC_REFUSAL"; exit 0; fi
fi
if mc_load_settings "$name" "${MCOMP_CONFIG:-}" >/dev/null 2>&1; then
  if [ -n "${MC_MISSING_CONFIG:-}" ]; then echo "REFUSED MCOMP_CONFIG names a file that isn't there"
  elif [ "$MC_SETTINGS_KIND" = defaults ]; then echo "DEFAULTS"
  else echo "FILE $(mc_realpath "$LOCAL_CONFIG")"; fi
else echo "REFUSED $MC_REFUSAL"; fi
"""


def other_spellings(co):
    """This checkout's settings files with their folder or their own name in another case, where this disk takes both:
    {the matrix's words for it: (its path, the words for the same file by its own name)}."""
    if not os.path.isdir(os.path.join(co, "CONFIG", "VMS")):
        return {}
    return {f"MCOMP_CONFIG {odd} (in another case)": (os.path.join(co, *odd.split("/")), f"MCOMP_CONFIG {plain}")
            for odd, plain in (("CONFIG/VMS/work.env", "config/vms/work.env"),
                               ("config/VMS/archive/work.env", "config/vms/archive/work.env"),
                               ("CONFIG/local.env", "config/local.env"),
                               ("config/vms/work.ENV", "config/vms/work.env"),
                               ("CONFIG/VMS/WORK.env", "config/vms/work.env"),
                               ("config/LOCAL.ENV", "config/local.env"))}


def settings_choice_cases(td, co):
    """The matrix: which settings file a command acts on (MCOMP_CONFIG set or not, there or not, in config/vms/ or not,
    a valid stem or not, its VM_NAME its stem's or not; MCOMP_VM unset, the default name or another, its file there or
    not; config/local.env absent, claiming another name, the default name or the name asked for, or unreadable;
    config/default-vm there or not). Each case: (label, {path: text or None}, env, unreadable path or None)."""
    vms = os.path.join(co, "config", "vms")
    local, work, meta = (os.path.join(co, "config", "local.env"), os.path.join(vms, "work.env"),
                         os.path.join(vms, "metacomputer.env"))
    # (each file's other settings its own, so that nothing but the choice can refuse: ports, baseline names)
    locals_ = {"no local.env": None, "local.env names mainvm": "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n",
               "local.env with the default name": "IMPORT_MIN_FREE_GB=10\n",
               "local.env names work": "VM_NAME=work\nBASELINE_NAME=work-baseline\n",
               "local.env unreadable": "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n"}
    works = {"no work.env": None, "work.env": "SSH_PORT=2411\nVNC_PORT=6111\n",
             "work.env naming other": "SSH_PORT=2411\nVNC_PORT=6111\nVM_NAME=other\n"}
    metas = {"no metacomputer.env": None, "metacomputer.env": "SSH_PORT=2412\nVNC_PORT=6112\n"}
    clean, alias, sub = os.path.join(td, "clean.env"), os.path.join(td, "alias.env"), os.path.join(vms, "archive", "work.env")
    cfgs = {"": None, "MCOMP_CONFIG elsewhere": clean, "MCOMP_CONFIG elsewhere, missing": os.path.join(td, "nope.env"),
            "MCOMP_CONFIG a link to config/vms/work.env": alias, "MCOMP_CONFIG /nonexistent/none": "/nonexistent/none",
            "MCOMP_CONFIG config/vms/archive/work.env": sub,
            "MCOMP_CONFIG config/vms/gone/../work.env (a missing folder before ..)": os.path.join(vms, "gone", "..", "work.env"),
            "MCOMP_CONFIG config/vms/work.env/../work.env (a file before ..)": os.path.join(vms, "work.env", "..", "work.env"),
            "MCOMP_CONFIG config/vms/work.env": work, "MCOMP_CONFIG config/vms/metacomputer.env": meta,
            "MCOMP_CONFIG config/vms/-bad.env": os.path.join(vms, "-bad.env"),
            "MCOMP_CONFIG config/vms/.env": os.path.join(vms, ".env"),
            "MCOMP_CONFIG config/vms/missing.env": os.path.join(vms, "missing.env"),
            "MCOMP_CONFIG config/local.env": local}
    spelled = other_spellings(co)
    cfgs.update({what: path for what, (path, _) in spelled.items()})
    odd_work, odd_sub = ([path for path, plain in spelled.values() if plain.endswith(end)]
                         for end in (" config/vms/work.env", "/archive/work.env"))
    out = []
    for vm in ("", "metacomputer", "work"):
        for cl, cfg in cfgs.items():
            for dv in (("", None), ("default-vm work", "work\n")) if not vm and not cl else (("", None),):
                wset = works if (vm == "work" or cfg in (work, alias, *odd_work) or (cfg and "/../" in cfg) or dv[1]) \
                    else {"no work.env": None}
                mset = metas if (vm == "metacomputer" or cfg == meta) else {"no metacomputer.env": None}
                for ll, lt in locals_.items():
                    for wl, wt in wset.items():
                        for ml, mt in mset.items():
                            files = {local: lt, work: wt, meta: mt, os.path.join(co, "config", "default-vm"): dv[1],
                                     clean: "IMPORT_MIN_FREE_GB=10\n"}
                            for odd in (os.path.join(vms, "-bad.env"), os.path.join(vms, ".env")):
                                files[odd] = "SSH_PORT=2413\nVNC_PORT=6113\n" if cfg == odd else None
                            files[alias] = ("link", work) if cfg == alias else None
                            files[sub] = "SSH_PORT=2414\nVNC_PORT=6114\n" if cfg in (sub, *odd_sub) else None
                            env = {}
                            if vm:
                                env["MCOMP_VM"] = vm
                            if cfg:
                                env["MCOMP_CONFIG"] = cfg
                            label = ", ".join(x for x in (f"MCOMP_VM={vm}" if vm else "", cl, dv[0], ll, wl, ml) if x)
                            out.append((label, files, env, local if ll == "local.env unreadable" else None))
    # config/vms/ there but impossible to enter (no execute permission), for every choice, config/local.env absent or
    # naming mainvm, work.env and metacomputer.env there.
    for vm in ("", "metacomputer", "work"):
        for cl, cfg in cfgs.items():
            for ll in ("no local.env", "local.env names mainvm"):
                files = {local: locals_[ll], work: works["work.env"], meta: metas["metacomputer.env"],
                         os.path.join(co, "config", "default-vm"): None, clean: "IMPORT_MIN_FREE_GB=10\n",
                         alias: ("link", work) if cfg == alias else None, sub: None,
                         os.path.join(vms, "-bad.env"): None, os.path.join(vms, ".env"): None}
                env = {}
                if vm:
                    env["MCOMP_VM"] = vm
                if cfg:
                    env["MCOMP_CONFIG"] = cfg
                label = ", ".join(x for x in (f"MCOMP_VM={vm}" if vm else "", cl, ll, "config/vms/ locked") if x)
                out.append((label, files, env, vms))
    return out


def settings_choice_checks(td):
    print("\nthe settings file chosen: lib/labconfig.py strict_choice against scripts/lib.sh's mc_load_settings, case by case")
    import importlib.util
    b = Lab(td, "choice")
    try:
        os.makedirs(os.path.join(b.co, "config", "vms"), exist_ok=True)
        os.remove(os.path.join(b.co, "config", "vms", "demo.env"))     # (the Lab's own VM: not part of the matrix)
        spec = importlib.util.spec_from_file_location("labconfig_copy", os.path.join(b.co, "lib", "labconfig.py"))
        lc = importlib.util.module_from_spec(spec)
        saved_path = list(sys.path)
        try:
            spec.loader.exec_module(lc)
        finally:
            sys.path[:] = saved_path
        cases = settings_choice_cases(td, b.co)
        differ, locked, got_py, answers = [], [], "", {}
        for label, files, extra, unreadable in cases:
            for f, text in files.items():
                if os.path.lexists(f):
                    if not os.path.islink(f):
                        os.chmod(f, 0o600)
                    os.remove(f)
                if isinstance(text, tuple):
                    os.symlink(text[1], f)
                elif text is not None:
                    os.makedirs(os.path.dirname(f), exist_ok=True)
                    write(f, text)
            if unreadable:
                os.chmod(unreadable, 0o600 if os.path.isdir(unreadable) else 0o000)
            env = {k: v for k, v in b.env().items() if k not in ("MCOMP_VM", "MCOMP_CONFIG", "MCOMP_NO_DEFAULT_VM")}
            env.update(extra)
            r = subprocess.run(["/bin/bash", "-c", CHOOSE, "choose", b.co], env=env, capture_output=True, text=True,
                               timeout=120, stdin=subprocess.DEVNULL)
            got = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "ERROR no answer: " + r.stderr[-200:]
            bash = ("REFUSED" if got.startswith("REFUSED") else "DEFAULTS" if got == "DEFAULTS"
                    else got if got.startswith("FILE ") else "ERROR " + got)
            try:
                path, _ = lc.strict_choice(env, b.home)
                py = ("DEFAULTS" if path is None or not os.path.exists(path) else "FILE " + lc._mc_realpath(path))
            except (OSError, lc.Unclear, lc.Refused) as e:
                py, got_py = "REFUSED", str(e)
            if unreadable:
                os.chmod(unreadable, 0o755 if os.path.isdir(unreadable) else 0o600)
            if unreadable == os.path.join(b.co, "config", "vms"):
                locked.append((label, got, got_py if py == "REFUSED" else py))
            answers[label] = (bash, py)
            if bash != py:
                differ.append(f"{label}: lib.sh {got[:160]!r}, strict_choice {py!r}")
        print(f"  {len(cases)} cases, {len(differ)} disagreeing")
        for d in differ[:40]:
            print("    " + d.replace(b.co, "CO").replace(td, "TD"))
        check(f"strict_choice chooses what mc_load_settings chooses, refusals included, in every one of {len(cases)} cases",
              not differ and len(cases) > 200, f"{len(differ)} disagree")
        # A settings file of this checkout, its folder or its own name in another case: the answer that file gets by its
        # own name.
        twins = [(label, label.replace(what, plain)) for what, (_, plain) in other_spellings(b.co).items()
                 for label in answers if what in label]
        wrong = [(label, answers[label], answers.get(twin)) for label, twin in twins if answers[label] != answers.get(twin)]
        check(f"MCOMP_CONFIG naming a settings file of this checkout in another case: chosen, or refused, as the file by its "
              f"own name is, on both sides, in every one of {len(twins)} cases",
              not wrong and (len(twins) > 80 or not other_spellings(b.co)), (len(wrong), wrong[:3]))
        # config/vms/ that can't be entered: both refuse in words of their own (never every file taken for one in a
        # folder under it, as an empty prefix would make it).
        # config/vms/ that can't be entered is looked at before anything is looked for in it, whichever file would be
        # chosen: every such case refused on both sides, in the same words (never the defaults, another VM's settings,
        # nor every file taken for one in a folder under it).
        said = "config/vms/ is there but can't be read (it can't be entered), so which settings are meant can't be told"
        bad = [x for x in locked if said not in x[1] or said not in x[2]]
        check(f"config/vms/ that can't be entered: refused on both sides, in the same words, in every one of "
              f"{len(locked)} cases", len(locked) >= 50 and not bad, [(l, g[:100], p[:100]) for l, g, p in bad[:3]])
        # mc_realpath (scripts/lib.sh) and its mirror (lib/labconfig.py _mc_realpath): the same answer for odd paths.
        rp = os.path.join(td, "rp")
        os.makedirs(os.path.join(rp, "real", "sub"), exist_ok=True)
        if not os.path.islink(os.path.join(rp, "link")):
            os.symlink("real", os.path.join(rp, "link"))
        if not os.path.exists(os.path.join(rp, "real", "file")):
            write(os.path.join(rp, "real", "file"), "")
        if not os.path.islink(os.path.join(rp, "dangling")):
            os.symlink("nowhere", os.path.join(rp, "dangling"))
        odd = ("real/x.env", "link/x.env", "link/sub/../x.env", "real/sub/", "link/", "real/sub/..", "x.env",
               "./x.env", "nope/x.env", "link/sub//x.env", "real//", "nope/../x.env", "real/file/../x.env",
               "dangling/../x.env", "link/../x.env", "real/sub/../../x.env")
        sh = ('MC_LIB_DEFS_ONLY=1 . "$1/scripts/lib.sh" >/dev/null 2>&1; shift; '
              'for p in "$@"; do mc_realpath "$p" || printf FAIL; printf "\\n"; done')
        r = subprocess.run(["/bin/bash", "-c", sh, "rp", b.co, *odd], cwd=rp, env=b.env(), capture_output=True, text=True)
        here = os.getcwd()
        os.chdir(rp)
        try:
            mine = [lc._mc_realpath(p) or "FAIL" for p in odd]
        finally:
            os.chdir(here)
        check("mc_realpath and lib/labconfig.py's mirror of it agree (links, .., a trailing slash, a missing folder; a .. "
              "after a missing folder, a file or a dangling link)",
              r.stdout.splitlines() == mine, list(zip(odd, r.stdout.splitlines(), mine)))
        # mc_given_config and lib/labconfig.py's mirror of it: the same name for a path that leads into this checkout's
        # config/ (from the folder it's used in, through a link, with .. or a doubled slash, in another case), and any
        # other left alone. What's in config/ under a name of its own is no settings file in another case: not a link
        # there to one, nor another file, a missing one or one in a folder under config/vms/.
        write(os.path.join(b.co, "config", "vms", "work.env"), "SSH_PORT=2411\nVNC_PORT=6111\n")
        write(os.path.join(b.co, "config", "local.env"), "VM_NAME=mainvm\nBASELINE_NAME=mainvm-baseline\n")
        write(os.path.join(b.co, "config", "vms", "notes.txt"), "")
        os.makedirs(os.path.join(b.co, "config", "vms", "archive"), exist_ok=True)
        os.symlink(os.path.join(b.co, "config"), os.path.join(td, "to-config"))
        for own, to in (("mine.env", "vms/work.env"), ("vms/.old.env", "work.env"), ("vms/archive/old.env", "../work.env")):
            os.symlink(to, os.path.join(b.co, "config", own))
        there = os.path.join(os.path.realpath(b.co), "config")
        into = {"config/vms/work.env": "vms/work.env", "./config//vms//work.env": "vms/work.env", "config/local.env": "local.env",
                "bin/../config/vms/work.env": "vms/work.env", "config/vms/../vms/work.env": "vms/work.env",
                "config/vms/gone.env": "vms/gone.env", os.path.join(td, "to-config", "vms", "work.env"): "vms/work.env",
                os.path.join(td, "to-config", "local.env"): "local.env", "config/vms/GONE.env": "vms/GONE.env",
                "config/vms/NOTES.txt": "vms/NOTES.txt", "config/DEFAULTS.env": "DEFAULTS.env", "config/mine.env": "mine.env",
                "config/vms/.old.env": "vms/.old.env", "config/vms/archive/old.env": "vms/archive/old.env"}
        for what, (path, plain) in other_spellings(b.co).items():
            into[path] = plain.split(" config/")[1]
        into = {p: f"{there}/{rel}" for p, rel in into.items()}
        into.update({p: p for p in ("", "/", "work.env", "/nonexistent/config/vms/work.env", os.path.join(td, "clean.env"),
                                    os.path.join(td, "rp", "real", "file"))})
        sh = ('MC_LIB_DEFS_ONLY=1 . "$1/scripts/lib.sh" >/dev/null 2>&1; shift; '
              'for p in "$@"; do mc_given_config "$p"; printf "%s\\n" "$MC_GIVEN"; done')
        r = subprocess.run(["/bin/bash", "-c", sh, "given", b.co, *into], cwd=b.co, env=b.env(), capture_output=True, text=True)
        os.chdir(b.co)
        try:
            mine = [os.path.join(os.path.realpath(b.co), os.path.relpath(g, b.co)) if g.startswith(b.co + os.sep) else g
                    for g in (lc._given_config(p) if hasattr(lc, "_given_config") else "none" for p in into)]
        finally:
            os.chdir(here)
        check("a path into this checkout's config/, however it's spelled, is that file by its own name, on both sides; any other "
              "is left as it was given", r.stdout.splitlines() == mine == list(into.values()),
              [x for x in zip(into, into.values(), r.stdout.splitlines() + ["none"] * len(into), mine) if len(set(x[1:])) != 1][:4])
        # computers() (what the handoff gates read): the same computers, or refusal, for a settings file in another case.
        def known(path):
            try:
                return [(c["name"], c["file"], c["run_dir"]) for c in lc.computers(root=b.co, home=b.home, env={"MCOMP_CONFIG": path})]
            except (OSError, lc.Unclear) as x:
                return type(x).__name__
        got = {odd: (known(odd), known(os.path.join(b.co, *plain.split(" ")[1].split("/"))))
               for odd, plain in other_spellings(b.co).values()}
        check(f"computers(): a settings file in another case: what the file by its own name gives ({len(got)} spellings)",
              all(odd == plain for odd, plain in got.values()), [x for x in got.items() if x[1][0] != x[1][1]][:2])
        # computers() refuses as scripts/lib.sh does: a file in a folder under
        # config/vms/, and a link to config/vms/work.env as MCOMP_CONFIG beside MCOMP_VM=work.
        for f in (os.path.join(b.co, "config", "local.env"),):
            if os.path.exists(f):
                os.remove(f)
        write(os.path.join(b.co, "config", "vms", "work.env"), "SSH_PORT=2411\nVNC_PORT=6111\n")
        write(os.path.join(b.co, "config", "vms", "archive", "work.env"), "SSH_PORT=2414\nVNC_PORT=6114\n")
        alias = os.path.join(td, "alias.env")
        if os.path.lexists(alias):
            os.remove(alias)
        os.symlink(os.path.join(b.co, "config", "vms", "work.env"), alias)
        for what, env_, want in (("a file in a folder under config/vms/",
                                  {"MCOMP_CONFIG": os.path.join(b.co, "config", "vms", "archive", "work.env")},
                                  "in a folder under config/vms/"),
                                 ("a link to config/vms/work.env beside MCOMP_VM=work",
                                  {"MCOMP_CONFIG": alias, "MCOMP_VM": "work"}, "choose different settings")):
            try:
                lc.computers(root=b.co, home=b.home, env=env_)
                e = None
            except lc.Unclear as x:
                e = str(x)
            check(f"computers(): MCOMP_CONFIG {what}: refused, as scripts/lib.sh refuses it", e is not None and want in e, e)
    finally:
        b.close()


SECTIONS = (plumbing_checks, start_stop_checks, linked_checkout_checks, other_spelling_checks, build_checks, location_checks,
            move_checks, move_dry_run_checks, move_failure_checks, move_refusal_checks, create_and_list_checks, full_disk_checks, move_state_checks,
            alias_checks, folder_volume_checks, interrupt_checks, move_misc_checks, macos_clone_checks, install_checks,
            guard_checks, settings_choice_checks)


def main(argv):
    """Every section, or those named (python3 tests/test_vm_storage.py move_checks location_checks)."""
    pick = [f for f in SECTIONS if not argv or f.__name__ in argv]
    if argv and len(pick) != len(set(argv)):
        print(f"sections: {', '.join(f.__name__ for f in SECTIONS)}")
        return 2
    td = tempfile.mkdtemp(prefix="mcomp-vmstorage-")
    try:
        for f in pick:
            f(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
