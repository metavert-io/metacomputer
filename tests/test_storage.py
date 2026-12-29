#!/usr/bin/env python3
"""Shared and persistent storage, on the Mac's side (lib/storage.py, lib/guest_put.py). No VM.

    python3 tests/test_storage.py

Everything runs in a temporary registry and data folder (MCOMP_STORAGE_HOME, MCOMP_STORAGE_DIR);
nothing of this Mac's own storage, config or Keychain is read or changed. It checks:
- VOLUMES / REFDISKS parsing: default and custom mount points, ro/rw, the guest paths refused
  (system folders, dot-folders, the home folder itself), the same rules in the guest's helper;
- the folders that may never go into the VM (personal folders and their parents, Library and
  iCloud Drive, keys, this checkout, system folders, the gateway's sockets), with links resolved;
- locks: one VM per volume, a live holder refuses, a dead one (pid gone or reused) doesn't, the
  same VM may take its own again, a lock file from another computer refuses, release;
- network filesystems: the statfs classifier, a local folder is local, a network one warns; and a
  real one (WebDAV served by the pinned rclone on 127.0.0.1, mounted with macOS's mount_webdav):
  detected, warned about at create and start, refused once unmounted;
- the plan for a start: missing images refuse, read-only disk volumes refuse, a VM built before
  storage support refuses, bounded mode leaves out what the manifest doesn't list, the run
  arguments' order, and the guest's helper accepts the plan the Mac writes;
- sizes and names; sparse copies and checkpoints of volumes (save, change, restore);
- reference disks leave links out of what they pack;
- put: SHA-256 comparison (missing, changed, extra files) and the "name (1).ext" collision names;
- folder volumes: read-only by default, read-write only with .noindex in the path, refused
  folders, ':' refused, one VM read-write at a time (nested folders too), --shared-dir arguments
  and the share names the VM runner gives them;
- the folder watcher, on a real folder: a new file gets the quarantine attribute (and Gatekeeper
  then refuses to run an unsigned binary carrying it), a removed or rewritten attribute is put back,
  a link out of the folder becomes a note while one inside stays, a FIFO goes, set-id bits go, and
  what was there before the VM booted is left alone;
- S3 volumes: names, endpoints, prefixes and regions checked; the keys never reach argv (of
  `security` or rclone), the registry, rclone.conf, logs or events, only rclone's environment
  (stand-ins for `security` and rclone record what they were given); `volume keys` refuses
  without a terminal and takes no value; a sync's conflicts are reported and both copies
  kept; the pinned rclone: a changed binary or wrong version is refused, and
  scripts/fetch-artifacts.sh rclone, against a local server and a throwaway signing key,
  installs a correctly signed and pinned release but refuses a wrong pinned digest, a
  SHA256SUMS signed by another key, and a tampered zip.
"""
import contextlib
import ctypes
import errno
import importlib.machinery
import io
import importlib.util
import json
import os
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unicodedata
import uuid

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
FAILS = []
TMP = tempfile.mkdtemp(prefix="mcst-test-", dir="/private/tmp" if os.path.isdir("/private/tmp") else None)
os.environ.update(MCOMP_STORAGE_HOME=os.path.join(TMP, "state"), MCOMP_STORAGE_DIR=os.path.join(TMP, "data"),
                  MCOMP_VM_NAME="testvm", MCOMP_RUN_DIR=os.path.join(TMP, "run"), MCOMP_GUEST_USER="cua",
                  MCOMP_SSH_DIR=os.path.join(TMP, "ssh"), MCOMP_VOLUMES="", MCOMP_REFDISKS="",
                  MCOMP_DRIVER_MODE="standard", MCOMP_DRIVER_MANIFEST="", MCOMP_EVENTS_DIR=os.path.join(TMP, "events"),
                  MCOMP_LOG_DIR=os.path.join(TMP, "logs"))
for d in ("run", "ssh", "logs", "runner-vms"):
    os.makedirs(os.path.join(TMP, d), exist_ok=True)
# The VM runner, stood in for: where it keeps VMs (its `config get`), which no folder volume may reach
# (lib/storage.py runner_storage). Never this Mac's runner or its settings.
with open(os.path.join(TMP, "runner"), "w") as _f:
    _f.write("#!/bin/sh\n[ \"$1 $2\" = \"config get\" ] || exit 1\n"
             f"printf 'Configured VM storage locations:\\n  - home: {os.path.join(TMP, 'runner-vms')} (default)\\n'\n")
os.chmod(os.path.join(TMP, "runner"), 0o755)
os.environ["MCOMP_LUME"] = os.path.join(TMP, "runner")
import procinfo  # noqa: E402
import storage  # noqa: E402
# The Keychain, stood in for: nothing in it, which `security` says with exit 44. Never this Mac's.
with open(os.path.join(TMP, "security"), "w") as _f:
    _f.write("#!/bin/sh\nexit 44\n")
os.chmod(os.path.join(TMP, "security"), 0o755)
storage.SECURITY = os.path.join(TMP, "security")
H = storage.guest_home()   # the desktop user's home in the VM
import guest_put  # noqa: E402
sys.path.insert(0, os.path.join(LAB, "tests"))
from waits import until  # noqa: E402


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def raises(fn, *a, **k):
    try:
        fn(*a, **k)
    except storage.StorageError as e:
        return str(e)
    return None


def helper():
    """The guest's storage-helper, loaded as a module (its libc is loaded only on first use)."""
    path = os.path.join(LAB, "guests", "ubuntu", "provision", "rootfs", "opt", "metacomputer", "bin", "storage-helper")
    loader = importlib.machinery.SourceFileLoader("storage_helper", path)
    spec = importlib.util.spec_from_loader("storage_helper", loader)
    mod = importlib.util.module_from_spec(spec)
    was, sys.dont_write_bytecode = sys.dont_write_bytecode, True        # nothing of the tests' in the guest's files
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = was
    return mod


class Mounts:
    """The guest's kernel, as far as its storage helper asks it: mounts on real folders of this Mac, told by device and
    inode (so a folder moved aside takes its mount with it, as on Linux, and a path leads wherever it leads now).
    `after(what)` is called once a mount is somewhere the desktop user gets to: what they do then."""
    NOSUID, NODEV, REMOUNT, BIND, NOFOLLOW, CLONE, FD = 2, 4, 32, 4096, 8, 1, "/proc/self/fd/"

    def __init__(self, root):
        self.root, self.on, self.trees, self.after = root, [], {}, lambda what: None      # on: [folder's id, mount]

    @staticmethod
    def errno(e):
        ctypes.set_errno(e)
        return -1

    def where(self, target, follow=True):
        """The id of the folder target leads to now."""
        st = (os.fstat(int(target[len(self.FD):])) if target.startswith(self.FD) else os.stat(target, follow_symlinks=follow))
        return st.st_dev, st.st_ino

    def top(self, at):
        return next((i for i in reversed(range(len(self.on))) if self.on[i][0] == at), None)

    def put(self, target, mount):
        self.on.append([self.where(target), mount])
        # What's mounted on a folder is reached with the mount's own mode: only the folders above it keep someone out.
        up = os.path.dirname(storage.fd_path(int(target[len(self.FD):])) if target.startswith(self.FD) else target)
        while up.startswith(self.root + "/"):
            if not os.stat(up).st_mode & 1:
                return
            up = os.path.dirname(up)
        self.after(mount["what"])

    def mount(self, src, target, fstype, flags, data):
        src, target = src and src.decode(), target.decode()
        try:
            at = self.where(target)
        except OSError as e:
            return self.errno(e.errno)
        if flags & self.REMOUNT:
            i = self.top(at)
            if i is None:
                return self.errno(errno.EINVAL)
            self.on[i][1]["flags"] = flags & 7
            return 0
        if flags & self.BIND:       # its source's mount gives a bind its flags: the share's own mount here
            self.put(target, {"what": os.path.basename(storage.fd_path(int(src[len(self.FD):]))),
                              "flags": self.NOSUID | self.NODEV})
        else:
            self.put(target, {"what": src, "flags": flags & 7})
        return 0

    def umount2(self, target, flags):
        target = target.decode()
        if target.startswith(self.FD) and int(target[len(self.FD):]) in self.trees:
            if flags & self.NOFOLLOW:               # (that path is a link, of the kernel's own)
                return self.errno(errno.EINVAL)
            mine = self.trees[int(target[len(self.FD):])]
            i = next((i for i, (_, m) in enumerate(self.on) if m is mine), None)
        else:
            try:
                i = self.top(self.where(target, follow=not flags & self.NOFOLLOW))
            except OSError as e:
                return self.errno(e.errno)
        if i is None:
            return self.errno(errno.EINVAL)
        del self.on[i]
        return 0

    def open_tree(self, dirfd, path, flags):
        i = self.top(self.where(path.decode()))
        if i is None or not flags & self.CLONE:
            return self.errno(errno.EINVAL)
        fd = os.open(os.devnull, os.O_RDONLY)
        self.trees[fd] = dict(self.on[i][1])
        return fd

    def move_mount(self, from_fd, from_path, to_fd, to_path, flags):
        if from_path or to_path or flags != 0x44 or from_fd not in self.trees:
            return self.errno(errno.EINVAL)
        if os.fstat(to_fd).st_nlink == 0:
            return self.errno(errno.ENOENT)
        self.put(f"{self.FD}{to_fd}", self.trees[from_fd])
        return 0

    def at(self, path):
        """What's mounted at a path, as /proc/self/mountinfo has it."""
        try:
            i = self.top(self.where(path, follow=False))
        except OSError:
            return None
        return None if i is None else self.on[i][1]


def guest_box(name):
    """The guest's helper on a stand-in kernel (Mounts), its folders and the desktop user's home in the test's own."""
    h, d = helper(), os.path.join(os.path.realpath(TMP), "guest-" + name)
    home = os.path.join(d, "home", "cua")
    for sub in (home, os.path.join(d, "vfs", "docs"), os.path.join(d, "dev", "shm")):
        os.makedirs(sub)
    k = h._libc = Mounts(d)
    for const in ("STATE_DIR", "STATE", "VFS_DIR", "STAGE_DIR", "STAGE"):
        setattr(h, const, getattr(h, const, "").replace("/run/metacomputer", os.path.join(d, "run")))
    h.desktop_user = lambda: types.SimpleNamespace(pw_dir=home, pw_uid=os.getuid(), pw_gid=os.getgid())
    h.mounted_at = lambda path: k.at(path) is not None
    h.mount_id_at = lambda path: str(id(k.at(path))) if k.at(path) else None
    h.mount_id_of = lambda fd: str(id(k.trees[fd]))
    h.vfs_root = lambda: os.open(os.path.join(d, "vfs"), h.DIR_FLAGS)
    h.host_holds_read_only = lambda sfd: True
    h.root_disk, h.extra_disks, h.dev_size = (lambda: "vda"), (lambda root, labels: ["vdb"]), lambda dev: 1 << 26
    h.fs_bytes = h.dev_size
    h.probe = lambda dev: {"TYPE": "ext4", "UUID": DISK_UUID}
    h.run = lambda cmd, timeout=600: subprocess.CompletedProcess(cmd, 0, "", "")
    return h, k, d, home


DISK_UUID = "0b4f3c1e-1111-4222-8333-444455556666"


def guest_plan_of(home, disk, folder):
    return json.dumps({"version": 1, "refdisks": [],
                       "disks": [{"name": "work", "mount": f"{home}/{disk}", "uuid": DISK_UUID, "size": 1 << 26}],
                       "folders": [{"name": "docs", "mount": f"{home}/{folder}", "share": "docs", "rw": False}]})


def test_guest_mounts():
    """In the VM: the helper's mounts are made and taken off by the folders and mounts it opened, never by a path walked
    again, which the desktop user, whose folders lead there, may have made lead somewhere else by then."""
    h, k, d, home = guest_box("plain")
    st = h.attach(guest_plan_of(home, "b/x", "a/x"))
    disk, docs = k.at(f"{home}/b/x"), k.at(f"{home}/a/x")
    check("(the helper on the stand-in kernel mounts a disk and a read-only folder, each with its flags)",
          [i["ok"] for i in st["items"]] == [True, True] and disk == {"what": "/dev/vdb", "flags": 6}
          and docs == {"what": "docs", "flags": 7} and len(k.on) == 2, (st, k.on))

    # The folder's parent is moved aside and the disk's put in its place, the moment the folder is mounted.
    h, k, d, home = guest_box("swap")
    seen = []

    def swap(what):
        if what == "docs":
            seen.append(k.at(f"{home}/a/x"))
            os.rename(f"{home}/a", f"{home}/a.hide")
            os.rename(f"{home}/b", f"{home}/a")
    k.after = swap
    try:
        said = h.attach(guest_plan_of(home, "b/x", "a/x"))
    except h.Refused as e:
        said = str(e)
    left = [m for _, m in k.on]
    check("a read-only folder is never where the desktop user gets to it without its flags, even for a moment",
          seen == [{"what": "docs", "flags": 7}], seen)
    check("...and with its parent swapped for the disk's just then, neither it nor the disk has the wrong ones",
          all(m["flags"] == (6 if m["what"] == "/dev/vdb" else 7) for m in left), left)
    check("...nor does the helper say it's mounted where it isn't: it refuses, and leaves neither mounted",
          isinstance(said, str) and left == [], (said, left))

    # Both parents change places once both are mounted: each path has a mount then, the other one.
    h, k, d, home = guest_box("cross")

    def cross(what):
        if what == "docs":
            for old, new in (("a", "aside"), ("b", "a"), ("aside", "b")):
                os.rename(f"{home}/{old}", f"{home}/{new}")
    k.after = cross
    try:
        said = h.attach(guest_plan_of(home, "b/x", "a/x"))
    except h.Refused as e:
        said = str(e)
    left = [m["what"] for _, m in k.on]
    check("...nor where another mount of its own is at the path by then: it refuses, and leaves neither mounted",
          isinstance(said, str) and "was moved" in said and left == [], (said, left))

    # What it reads of the kernel for that: the mount at a path (the topmost, where one is on another), and the one a
    # descriptor is on.
    h, proc = helper(), os.path.join(TMP, "proc")
    os.makedirs(os.path.join(proc, "fdinfo"))
    h.PROC = proc
    with open(os.path.join(proc, "mountinfo"), "w") as f:
        f.write("22 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n"
                "91 22 0:52 /docs /home/u/my\\040docs ro,nosuid,nodev shared:9 - virtiofs share rw\n"
                "88 85 254:32 / /data rw,nosuid,nodev,noatime shared:8 - ext4 /dev/vdc rw\n"
                "85 22 254:16 / /data rw,nosuid,nodev,noatime shared:7 - ext4 /dev/vdb rw\n")
    for n, text in (("7", "pos:\t0\nflags:\t012100000\nmnt_id:\t88\nino:\t2\n"), ("8", "pos:\t0\n")):
        with open(os.path.join(proc, "fdinfo", n), "w") as f:
            f.write(text)
    got = [h.mount_id_at(p) for p in ("/data", "/home/u/my docs", "/", "/dat", "/data/x")]
    check("(which mount is at a path, as the kernel lists them: the topmost of two)", got == ["88", "91", "22", None, None], got)
    got = h.mount_id_of(7), h.mount_id_of(8)
    check("(...and which one a descriptor is on; where the kernel doesn't say, none at any path)", got == ("88", ""), got)

    # The next item fails, and by then the first one's folder has been moved aside, a link to the system's in its place.
    h, k, d, home = guest_box("undo")
    k.on.append([k.where(os.path.join(d, "dev", "shm")), {"what": "the system's", "flags": 6}])

    def link(what):
        os.rename(f"{home}/data", f"{home}/data.moved")
        os.symlink(os.path.join(d, "dev"), f"{home}/data")
    k.after = link
    try:
        said = h.attach(guest_plan_of(home, "data/shm", "data/other"))
    except h.Refused as e:
        said = str(e)
    left = [m["what"] for _, m in k.on]
    check("a start that fails takes its own mounts off again, wherever their folders are by then, and no other",
          isinstance(said, str) and left == ["the system's"], (said, left))
    check("...and says why it failed", isinstance(said, str) and "isn't a plain folder" in said, said)

    # One that can't be taken off again is named, never passed over.
    h, k, d, home = guest_box("stuck")
    os.symlink(os.path.join(d, "dev"), f"{home}/link")
    real = k.umount2
    k.umount2 = lambda target, flags: k.errno(errno.EBUSY) if len(k.on) == 1 and k.on[0][1]["what"] == "/dev/vdb" \
        and k.at(f"{home}/b/x") else real(target, flags)
    try:
        said = h.attach(guest_plan_of(home, "b/x", "link/x"))
    except h.Refused as e:
        said = str(e)
    check("a mount that can't be taken off again is named in what the helper says", isinstance(said, str)
          and "work" in said and "still mounted" in said, said)


class Args:
    def __init__(self, **k):
        self.__dict__.update(k)


def test_parsing():
    p = storage.parse_list("work, cache:/volume docs:~/papers:rw", "volume", H)
    check("VOLUMES: the default mount point is ~/data/NAME in the VM",
          p[0] == {"name": "work", "mount": f"{H}/data/work", "mode": None}, p[0])
    check("VOLUMES: a custom mount point (/volume, as scripts for Cua Spaces expect)", p[1]["mount"] == "/volume", p[1])
    check("VOLUMES: ~ is the desktop user's home in the VM, and :rw is read", p[2] == {
        "name": "docs", "mount": f"{H}/papers", "mode": "rw"}, p[2])
    r = storage.parse_list("docs", "refdisk", H)
    check("REFDISKS: the default mount point is ~/ref/NAME", r[0]["mount"] == f"{H}/ref/docs", r)
    bad = {"/etc": "work:/etc", "/usr/local": "work:/usr/local", "a dot-folder": "work:~/.ssh",
           "the home folder itself": "work:~", "a relative path": "work:data", "..": "work:/mnt/../etc",
           "a bad name": "Work", "twice": "a,a", "two mount points": "a:/mnt/x:/mnt/y", "junk": "a:xyz",
           "/home of another user": "a:/home/someone/x", "/boot": "a:/boot", "/root": "a:/root",
           "/var": "a:/var/data", "/opt": "a:/opt/x"}
    for what, text in bad.items():
        check(f"VOLUMES refuses {what} ({text})", raises(storage.parse_list, text, "volume", H) is not None)
    for good in ("/mnt", "/mnt/shared", "/data/x", "/srv/www", "/workspace", "/volume/sub", f"{H}/data/x"):
        check(f"mount point allowed: {good}", storage.valid_mountpoint(good, H))
    h = helper()
    paths = ["/mnt", "/mnt/shared", "/volume", "/data/x", "/srv", "/workspace/a", f"{H}/data/x", f"{H}/x",
             "/etc", H, f"{H}/.ssh", f"{H}/.config/x", "/usr/local", "/", "/mnt/../etc",
             "/mnt//x", "mnt", "/mnt/a b", "/home/someone/x", "/tmp/x", "/run/x", "/proc/x", "/mnt/.hidden"]
    same = [p for p in paths if storage.valid_mountpoint(p, H) != h.valid_mountpoint(p, H)]
    check("the Mac and the VM's helper agree on every mount point", not same, same)


def fake_home():
    root = os.path.join(TMP, "fs")
    home = os.path.join(root, "Users", "u")
    for d in ("Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music", "Library/Mobile Documents/com~apple~CloudDocs",
              "Library/Application Support/x", ".ssh", ".aws", "project/sub", "Documents/shared-with-vm",
              ".local/share/metacomputer/volumes/s3copy.noindex", "lab/sub", "keys"):
        os.makedirs(os.path.join(home, d), exist_ok=True)
    os.symlink(os.path.join(home, "Documents"), os.path.join(home, "docs-link"))
    os.symlink(os.path.join(home, "project"), os.path.join(home, "proj-link"))
    os.symlink(os.path.join(home, ".ssh"), os.path.join(home, "project", "sneaky"))
    return home


def test_refusals():
    home = fake_home()
    where = dict(home=home, lab=os.path.join(home, "lab"), ssh_dir=os.path.join(home, "keys"),
                 data=os.path.join(home, ".local", "share", "metacomputer"), state=os.path.join(TMP, "state"))
    refused = {
        "the home folder": home, "Documents": os.path.join(home, "Documents"), "Desktop": os.path.join(home, "Desktop"),
        "Downloads": os.path.join(home, "Downloads"), "Pictures": os.path.join(home, "Pictures"),
        "Movies": os.path.join(home, "Movies"), "Music": os.path.join(home, "Music"),
        "a parent of the home folder": os.path.dirname(home),
        "Library": os.path.join(home, "Library"), "inside Library": os.path.join(home, "Library", "Application Support", "x"),
        "iCloud Drive": os.path.join(home, "Library", "Mobile Documents", "com~apple~CloudDocs"),
        ".ssh": os.path.join(home, ".ssh"), "another dot-folder (.aws)": os.path.join(home, ".aws"),
        "SSH_DIR": os.path.join(home, "keys"), "the metacomputer checkout": os.path.join(home, "lab"),
        "inside the checkout": os.path.join(home, "lab", "sub"),
        "a link to Documents": os.path.join(home, "docs-link"),
        "a link (inside an allowed folder) to .ssh": os.path.join(home, "project", "sneaky"),
        "/": "/", "/Volumes": "/Volumes", "/tmp itself": "/tmp", "/System": "/System", "/usr": "/usr",
        "/Applications": "/Applications", "STORAGE_DIR itself": where["data"],
        "a storage location of the VM runner's (its config get)": os.path.join(TMP, "runner-vms"),
        "inside one": os.path.join(TMP, "runner-vms", "sub"),
    }
    os.makedirs(os.path.join(TMP, "runner-vms", "sub"), exist_ok=True)
    for what, p in refused.items():
        if os.path.isdir(p):
            check(f"refused: {what}", raises(storage.check_shareable, p, **where) is not None)
    allowed = {"a project folder": os.path.join(home, "project"), "a folder inside Documents":
               os.path.join(home, "Documents", "shared-with-vm"),
               "an S3 copy inside STORAGE_DIR/volumes": os.path.join(where["data"], "volumes", "s3copy.noindex")}
    for what, p in allowed.items():
        e = raises(storage.check_shareable, p, **where)
        check(f"allowed: {what}", e is None, e)
    check("refused (with this Mac's real settings): this metacomputer checkout", raises(storage.check_shareable, LAB))
    real = storage.check_shareable(os.path.join(home, "proj-link"), **where)
    check("a link to an allowed folder resolves to the real folder", real == os.path.realpath(os.path.join(home, "project")), real)
    sock = tempfile.mkdtemp(prefix="mcomp-x", dir="/tmp")
    try:
        check("refused: the gateway's socket folders (/tmp/mcomp-*)", raises(storage.check_shareable, sock, **where) is not None)
    finally:
        os.rmdir(sock)
    check("refused: a folder that doesn't exist", raises(storage.check_shareable, os.path.join(home, "nope"), **where))


def test_computers_folders_refused():
    """The folders every computer of this checkout keeps its keys, its vault, its event spool, its logs and its running
    state in are private wherever the settings put them, and nothing is shared when they can't all be known."""
    print("\nevery computer's own folders stay on this Mac")
    base = os.path.join(TMP, "owned")
    lab, own = os.path.join(base, "lab"), os.path.join(base, "own")
    for d in ("lab/scripts", "lab/config/vms", "own", "keys/sub", "vault", "spool", "logs", "run", "given", "real"):
        os.makedirs(os.path.join(base, d))
    os.symlink(os.path.join(base, "real"), os.path.join(base, "linked"))
    for d in ("scripts", "lib", "providers", "guests"):
        shutil.copytree(os.path.join(LAB, d), os.path.join(lab, d), dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "node_modules"))
    shutil.copy(os.path.join(LAB, "config", "defaults.env"), os.path.join(lab, "config"))
    j = os.path.join
    main, given = j(lab, "config", "local.env"), j(base, "given.env")
    with open(main, "w") as f:
        f.write("".join(f'{k}="{j(base, v)}"\n' for k, v in (
            ("SSH_DIR", "keys"), ("VAULT_DIR", "vault"), ("EVENTS_SPOOL", "spool"), ("LOG_DIR", "logs"), ("RUN_DIR", "run"))))
    with open(given, "w") as f:
        f.write(f'VM_NAME=given\nSSH_DIR="{j(base, "given")}"\nVAULT_DIR="{j(base, "linked", "later")}"\n')
    kept = {k: os.environ.get(k) for k in ("MCOMP_CONFIG",)}
    whole = storage.lab_root
    storage.lab_root = lambda: lab

    def told(p):
        return raises(storage.check_shareable, p, runner=[]) or ""
    try:
        os.environ.pop("MCOMP_CONFIG", None)
        for what, d in (("the folder of another computer's keys", "keys"), ("a folder in it", "keys/sub"),
                        ("a vault kept in a place of its own", "vault"), ("an event spool", "spool"), ("the logs", "logs"),
                        ("the running state", "run")):
            e = told(j(base, d))
            check(f"refused: {what}", "can't go into the VM" in e, e)
        check("...and a folder holding them", "can't go into the VM" in told(base))
        check("a folder of its own beside them still goes in", told(own) == "", told(own))
        os.environ["MCOMP_CONFIG"] = given
        check("refused: the keys of a computer whose settings file MCOMP_CONFIG names", "can't go into the VM" in told(j(base, "given")),
              told(j(base, "given")))
        check("...and the real parent of its vault, which isn't made yet and is reached through a link",
              "can't go into the VM" in told(j(base, "real")), told(j(base, "real")))
        os.environ.pop("MCOMP_CONFIG")
        for what, change, back in (
                ("a computer's settings file that can't be read", lambda: open(j(lab, "config/vms/work.env"), "w").write("if\n"),
                 lambda: os.unlink(j(lab, "config/vms/work.env"))),
                ("config/vms/ that can't be read", lambda: os.chmod(j(lab, "config/vms"), 0), lambda: os.chmod(j(lab, "config/vms"), 0o755)),
                ("a vault folder that isn't an absolute path", lambda: open(main, "a").write("VAULT_DIR=vault-here\n"), lambda: None)):
            change()
            try:
                e = told(own)
            finally:
                back()
            check(f"{what}: no folder goes in, and it's named", "no folder of this Mac's goes into a VM" in e
                  and ("config/" in e), e)
    finally:
        storage.lab_root = whole
        for k, v in kept.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def test_registry_unread():
    """A volume whose record is there and can't be read is still a volume: nothing that depends on knowing them all goes
    ahead, and the file is named."""
    print("\na volume's record that can't be read")
    base, home = os.path.join(TMP, "unread"), os.environ.get("MCOMP_STORAGE_HOME")
    d, shared, own = (os.path.join(base, x) for x in ("disks", "shared/sub", "own"))
    for x in (d, shared, own):
        os.makedirs(x)
    os.environ["MCOMP_STORAGE_HOME"] = os.path.join(base, "home")

    def rec(name, kind="volume"):
        return storage.reg_path(kind, name)
    try:
        storage.reg_save("volume", {"name": "work", "kind": "disk", "path": os.path.join(d, "work.img"), "size": 1 << 30})
        storage.reg_save("volume", {"name": "pics", "kind": "folder", "path": os.path.dirname(shared)})
        storage.reg_save("refdisk", {"name": "ref", "kind": "refdisk", "path": os.path.join(d, "ref.iso")})
        check("(a folder holding a volume's image is refused, one of its own isn't)",
              "volume images" in (raises(storage.check_shareable, d, runner=[]) or "")
              and raises(storage.check_shareable, own, runner=[]) is None, raises(storage.check_shareable, own, runner=[]))
        folder = os.path.dirname(rec("work"))
        elsewhere = os.path.join(base, "elsewhere.json")

        def linked():
            os.rename(rec("work"), elsewhere)
            os.symlink(elsewhere, rec("work"))
        for what, change, back, named in (
                ("a volume's record without permission to read it", lambda: os.chmod(rec("work"), 0), lambda: os.chmod(rec("work"), 0o600), rec("work")),
                ("a damaged one", lambda: open(rec("work"), "w").write('{"name": "wo'), None, rec("work")),
                ("one that's another volume's", lambda: open(rec("work"), "w").write('{"name": "x", "path": "/x"}'), None, rec("work")),
                ("one that says no path", lambda: open(rec("work"), "w").write('{"name": "work", "kind": "disk"}'), None, rec("work")),
                ("a reference disk's", lambda: os.chmod(rec("ref", "refdisk"), 0), lambda: os.chmod(rec("ref", "refdisk"), 0o600), rec("ref", "refdisk")),
                ("the folder of the records", lambda: os.chmod(folder, 0), lambda: os.chmod(folder, 0o700), folder)):
            was = open(rec("work")).read()
            change()
            try:
                e = [raises(storage.check_shareable, own, runner=[]) or ""]
                if "refdisk" not in named:
                    e.append(raises(storage.destination, "volumes", shared, "image") or "")
            finally:
                if back:
                    back()
                else:
                    open(rec("work"), "w").write(was)
            check(f"{what}: no folder goes into a VM and no image is made, naming it", all(named in x and "CRASH" not in x for x in e), e)
        os.chmod(rec("pics"), 0)
        e = raises(storage.cmd_volume_create, Args(name="pics", folder=own, size=None, s3=False, dir=None)) or ""
        os.chmod(rec("pics"), 0o600)
        check("...and its name isn't given to another volume", rec("pics") in e and storage.reg_load("volume", "pics")["path"] == os.path.dirname(shared), e)
        linked()
        check("a record reached through a link still counts", "volume images" in (raises(storage.check_shareable, d, runner=[]) or ""))
        os.unlink(elsewhere)
        check("...and a link to a record that isn't there can't be read", rec("work") in (raises(storage.check_shareable, own, runner=[]) or ""))
        os.unlink(rec("work"))
        for other in ("._work.json", ".DS_Store"):
            open(os.path.join(folder, other), "wb").write(b"\0")
        check("what macOS keeps beside the records isn't one", raises(storage.check_shareable, own, runner=[]) is None,
              raises(storage.check_shareable, own, runner=[]))
    finally:
        os.environ.pop("MCOMP_STORAGE_HOME") if home is None else os.environ.__setitem__("MCOMP_STORAGE_HOME", home)


def test_runner_storage():
    """The runner's storage folders are read strictly (lib/storage.py runner_dir): one that isn't absolute, has .. in
    it or can't be read refuses every folder; one not made yet, under a linked parent, is judged where it really is;
    and the runner is the settings' LUME when lib/storage.py runs on its own."""
    print("\nthe VM runner's storage folders, read strictly")
    base = os.path.join(TMP, "rs")
    real, link, allowed = os.path.join(base, "real-parent"), os.path.join(base, "link-parent"), os.path.join(base, "own")
    for d in (real, allowed, os.path.join(base, "noperm")):
        os.makedirs(d, exist_ok=True)
    if not os.path.islink(link):
        os.symlink(real, link)
    for what, runner in (("a relative path", ["relative/vms"]), ("a path with ..", [os.path.join(base, "own", "..", "x")]),
                         ("a folder under one it can't read", [os.path.join(base, "noperm", "vms")])):
        os.chmod(os.path.join(base, "noperm"), 0o000)
        try:
            e = raises(storage.check_shareable, allowed, runner=runner)
        finally:
            os.chmod(os.path.join(base, "noperm"), 0o755)
        check(f"a storage location of the runner's that is {what}: every folder refused (never a guessed spelling)",
              e is not None and "where the VM runner keeps VMs can't be told" in e, e)
    runner = [os.path.join(link, "vms")]          # not made yet, under a linked parent
    e = raises(storage.check_shareable, real, runner=runner)
    check("a storage location not made yet, under a linked parent: its real parent refused (it would hold it)",
          e is not None and "is or holds" in e and os.path.join(os.path.realpath(real), "vms") in e, e)
    check("...a folder of its own beside it still allowed", raises(storage.check_shareable, allowed, runner=runner) is None)
    # From the runner itself: a location it lists that isn't absolute refuses every folder.
    rel_runner = os.path.join(base, "rel-runner")
    with open(rel_runner, "w") as f:
        f.write("#!/bin/sh\n[ \"$1 $2\" = \"config get\" ] || exit 1\n"
                "printf 'Configured VM storage locations:\\n  - rel: vms-here (default)\\n'\n")
    os.chmod(rel_runner, 0o755)
    saved = os.environ["MCOMP_LUME"]
    os.environ["MCOMP_LUME"] = rel_runner
    try:
        e = raises(storage.check_shareable, allowed)
    finally:
        os.environ["MCOMP_LUME"] = saved
    check("the runner listing a location that isn't absolute: every folder refused", e is not None
          and "must be an absolute folder" in e, e)
    # lib/storage.py on its own (no MCOMP_LUME): the settings' LUME, read strictly (labconfig.strict_setting), each
    # form bash would expand, and nothing else.
    fake_home = os.path.join(base, "home")
    os.makedirs(os.path.join(fake_home, "bin"), exist_ok=True)
    shutil.copy(saved, os.path.join(fake_home, "bin", "runner"))
    settings = os.path.join(base, "settings.env")
    saved_env = {k: os.environ.get(k) for k in ("MCOMP_LUME", "HOME", "MCOMP_CONFIG", "LUME", "MCOMP_VM")}

    def with_lume(line, extra=None):
        with open(settings, "w") as f:
            f.write(line + "\n")
        os.environ.pop("MCOMP_LUME", None)
        os.environ.pop("LUME", None)
        os.environ.pop("MCOMP_VM", None)
        os.environ.update(dict({"HOME": fake_home, "MCOMP_CONFIG": settings}, **(extra or {})))
    try:
        lab = os.path.realpath(LAB)
        for line, want in ((f"LUME={os.path.join(fake_home, 'bin', 'runner')}", os.path.join(fake_home, "bin", "runner")),
                           ("LUME=~/bin/runner", os.path.join(fake_home, "bin", "runner")),
                           ("LUME=$HOME/bin/runner", os.path.join(fake_home, "bin", "runner")),
                           ('LUME="${HOME}/bin/runner"', os.path.join(fake_home, "bin", "runner")),
                           ("LUME=$LAB_ROOT/bin/runner", os.path.join(storage.labconfig.LAB, "bin", "runner")),
                           ('LUME="${LAB_ROOT}/bin/runner"', os.path.join(storage.labconfig.LAB, "bin", "runner"))):
            with_lume(line)
            got = None
            try:
                got = storage.runner_bin()
            except storage.StorageError as x:
                got = str(x)
            check(f"run on its own, {line}: the runner is {want.replace(fake_home, '~').replace(lab, 'LAB')}",
                  got == want, got)
        with_lume("LUME=$HOME/bin/runner")
        got, err = None, None
        try:
            got = storage.runner_storage()
        except storage.StorageError as x:
            err = str(x)
        check("...and its storage is that runner's, not lib.sh's default", got is not None
              and os.path.join(TMP, "runner-vms") in got, err or got)
        for line in ('LUME="$HOME/${RUNNER_DIR:-.local}/bin/mcomp-vm"', 'LUME="/usr/local/bin/$(which lume)"',
                     "LUME='$HOME/bin/runner'", 'LUME="~/bin/runner"', "LUME=$ELSEWHERE/runner", "LUME=/opt/../bin/runner",
                     "LUME=`which lume`", "LUME=$1/runner"):
            with_lume(line)
            e = raises(storage.runner_bin)
            check(f"run on its own, {line}: refused (never taken as a path)", e is not None and "LUME" in e, e)
        with_lume("LUME=", {"MCOMP_LUME": "/usr/local/bin/$(id)"})
        e = raises(storage.runner_bin)
        check("MCOMP_LUME that isn't a plain absolute path: refused", e is not None and "plain absolute path" in e, e)
        # The settings file chosen as scripts/lib.sh's mc_load_settings chooses it (a checkout of its own: its config/
        # folder), never a fallback to the defaults' or config/local.env's LUME, and config/local.env read only where
        # scripts/lib.sh reads it.
        lc = storage.labconfig
        fake_lab = os.path.join(base, "lab")
        os.makedirs(os.path.join(fake_lab, "config", "vms"), exist_ok=True)
        shutil.copy(os.path.join(LAB, "config", "defaults.env"), os.path.join(fake_lab, "config", "defaults.env"))
        local, work = os.path.join(fake_lab, "config", "local.env"), os.path.join(fake_lab, "config", "vms", "work.env")
        saved_lc = {k: getattr(lc, k) for k in ("LAB", "VMS_DIR", "MAIN_CONFIG", "DEFAULT_VM_FILE")}
        lc.LAB, lc.VMS_DIR = fake_lab, os.path.join(fake_lab, "config", "vms")
        lc.MAIN_CONFIG, lc.DEFAULT_VM_FILE = local, os.path.join(fake_lab, "config", "default-vm")
        runner = os.path.join(fake_home, "bin", "runner")

        def pick(files, extra, drop_cfg=False):
            for f in (local, work, os.path.join(fake_lab, "config", "vms", "metacomputer.env")):
                if os.path.exists(f):
                    os.chmod(f, 0o600)
                    os.remove(f)
            for f, text in files.items():
                with open(f, "w") as fh:
                    fh.write(text)
            with_lume(f"LUME={runner}", extra)
            if drop_cfg:
                os.environ.pop("MCOMP_CONFIG")
        try:
            pick({}, {"MCOMP_CONFIG": settings + ".missing"})
            e = raises(storage.runner_bin)
            check("MCOMP_CONFIG naming a settings file that isn't there: refused (never the defaults' LUME)",
                  e is not None and "isn't a settings file" in e, e)
            pick({}, {"MCOMP_VM": "no-such-vm"}, drop_cfg=True)
            e = raises(storage.runner_bin)
            check("MCOMP_VM naming a computer with no settings here: refused (never config/local.env's)",
                  e is not None and "no settings for" in e, e)
            pick({work: "SSH_PORT=2401\nVNC_PORT=6101\n"}, {"MCOMP_VM": "work"})
            e = raises(storage.runner_bin)
            check("MCOMP_CONFIG and MCOMP_VM choosing different settings: refused", e is not None
                  and "choose different settings" in e, e)
            pick({local: "LUME=/opt/other/runner\n"}, {})
            os.chmod(local, 0o000)
            got = raises(storage.runner_bin) or storage.runner_bin()
            check("MCOMP_CONFIG alone with config/local.env unreadable: its own LUME (config/local.env not read)",
                  got == runner, got)
            for what, files, extra, drop in (
                    ("config/local.env naming it", {local: "VM_NAME=work\n", work: "SSH_PORT=2401\nVNC_PORT=6101\n"},
                     {"MCOMP_VM": "work"}, True),
                    ("config/local.env with the default name",
                     {local: "SSH_PORT=2400\n", os.path.join(fake_lab, "config", "vms", "metacomputer.env"):
                      "SSH_PORT=2401\nVNC_PORT=6101\n"}, {"MCOMP_VM": "metacomputer"}, True),
                    ("MCOMP_CONFIG naming config/vms/work.env, config/local.env naming work",
                     {local: "VM_NAME=work\n", work: "SSH_PORT=2401\nVNC_PORT=6101\n"}, {"MCOMP_CONFIG": work}, False)):
                pick(files, extra, drop_cfg=drop)
                e = raises(storage.runner_bin)
                check(f"both config/local.env and config/vms/ claiming the VM ({what}): refused, as scripts/lib.sh does",
                      e is not None and "are both settings for the VM" in e, e)
        finally:
            for f in (local, work):
                if os.path.exists(f):
                    os.chmod(f, 0o600)
            for k, v in saved_lc.items():
                setattr(lc, k, v)
        with_lume('LUME=""', {"LUME": saved})
        e = raises(storage.runner_storage)
        check("LUME empty in the settings and another in the environment: lib.sh's default, never the environment's",
              e is not None and "isn't installed" in e, e)
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def dead_pid():
    p = subprocess.Popen(["sleep", "30"])
    start = storage.proc_start(p.pid)
    p.send_signal(signal.SIGKILL)
    p.wait()
    return p.pid, start


def test_locks():
    img = os.path.join(TMP, "lockvol.img")
    open(img, "w").close()
    it = {"kind": "disk", "name": "lv", "path": img, "lock": storage.lock_key("disk", img)}
    me = os.getpid()
    w = storage.acquire([it], "vm-a", "/lab", me)
    check("a disk volume locks for its VM", len(w) == 1 and storage.holder_of(img, "disk") is not None)
    e = raises(storage.acquire, [it], "vm-b", "/lab", me)
    check("...and another VM is refused while the holder lives, naming the holder", e and "vm-a" in e, e)
    check("...the same VM may take it again (a restart)", raises(storage.acquire, [it], "vm-a", "/lab", me) is None)
    side = json.load(open(img + ".lock"))
    check("...with a lock file beside the image naming this computer", side.get("host") == storage.hostname(), side)
    n = storage.release_locks("vm-a", "/lab")
    check("release lets go of it and its lock file", n == 1 and storage.holder_of(img, "disk") is None
          and not os.path.exists(img + ".lock"))
    pid, start = dead_pid()
    rec = {"kind": "disk", "name": "lv", "path": img, "vm": "crashed", "lab": "/lab", "pid": pid, "pstart": start,
           "host": storage.hostname(), "since": "then", "state": "running"}
    storage.atomic_json(os.path.join(storage.locks_dir(), it["lock"] + ".json"), rec)
    check("a holder whose process is gone doesn't count (a VM that crashed)",
          raises(storage.acquire, [it], "vm-b", "/lab", me) is None)
    storage.release_locks("vm-b", "/lab")
    rec.update(pid=me, pstart="Mon Jan  1 00:00:00 2001")
    storage.atomic_json(os.path.join(storage.locks_dir(), it["lock"] + ".json"), rec)
    check("nor does one whose pid now belongs to another process (start time differs)",
          raises(storage.acquire, [it], "vm-b", "/lab", me) is None)
    storage.release_locks("vm-b", "/lab")
    storage.atomic_json(img + ".lock", {"host": "other-mac", "vm": "far", "since": "then"})
    e = raises(storage.acquire, [it], "vm-b", "/lab", me)
    check("a lock file from another computer refuses, and says how to clear it", e and "other-mac" in e and ".lock" in e, e)
    os.unlink(img + ".lock")
    storage.acquire([it], "vm-c", "/lab", me)
    child = subprocess.Popen(["sleep", "30"])
    try:
        n = storage.update_holder("vm-c", "/lab", child.pid)
        rec = json.load(open(os.path.join(storage.locks_dir(), it["lock"] + ".json")))
        check("after lume run starts, the VM's process holds the lock", n == 1 and rec["pid"] == child.pid
              and rec["state"] == "running", rec)
    finally:
        child.kill()
        child.wait()
    check("...and when that process is gone, the lock is free", storage.holder_of(img, "disk") is None)
    storage.release_locks("vm-c", "/lab")


def elsewhere(code, *args, **env):
    """What CODE prints when another program runs it with these settings of its own (a terminal with another language, a
    program that kept the time zone it started with): lib/storage.py imported, its state folder the same."""
    r = subprocess.run([sys.executable, "-B", "-c", "import sys; sys.path.insert(0, %r); import storage\n"
                        % os.path.join(LAB, "lib") + code, *map(str, args)], env=dict(os.environ, **env),
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() or r.stderr[-300:]


def quiet_ps():
    """A folder whose ps fails, saying nothing (as one does under load, or past a limit), to put first on PATH."""
    d = os.path.join(TMP, "quiet-ps")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "ps"), "w") as f:
        f.write("#!/bin/sh\nexit 1\n")
    os.chmod(os.path.join(d, "ps"), 0o755)
    return d


def test_told_apart():
    """A holder is told apart by the kernel's start time: read in another language or time zone, or where ps fails, a
    running VM's locks and a running operation's space claim still count. Records in the older form (ps's words only)
    are read too, and one of a live process never reads as nobody's."""
    img = os.path.join(TMP, "apart.img")
    open(img, "w").close()
    it = {"kind": "disk", "name": "apart", "path": img, "lock": storage.lock_key("disk", img)}
    me, f = os.getpid(), os.path.join(storage.locks_dir(), it["lock"] + ".json")
    storage.acquire([it], "vm-a", "/lab", me)
    rec = json.load(open(f))
    words = subprocess.run(["ps", "-o", "lstart=", "-p", str(me)], capture_output=True, text=True).stdout.strip()
    check("a holder record keeps when the kernel says its process started, and ps's words for it (what an older version "
          "on this Mac reads)", rec.get("kernel_start") == procinfo.start(me) and rec.get("pstart") == words, rec)
    take = ("import json, os\nit = json.loads(sys.argv[1])\ntry:\n    storage.acquire([it], 'vm-b', '/lab', os.getpid())\n"
            "    storage.release_locks('vm-b', '/lab')\n    print('taken')\nexcept storage.StorageError as e:\n"
            "    print('refused: ' + str(e))\n")
    far = {"LC_ALL": "fr_FR.UTF-8", "TZ": "Asia/Tokyo"}
    got = elsewhere(take, json.dumps(it), **far)
    check("a running VM's disk is refused to another VM's start in another language and time zone",
          got.startswith("refused") and "vm-a" in got and json.load(open(f))["vm"] == "vm-a", got)
    old = {k: v for k, v in rec.items() if k != "kernel_start"}
    storage.atomic_json(f, old)
    got = elsewhere(take, json.dumps(it), **far)
    check("...and so is one whose record an older version wrote (ps's words only)", got.startswith("refused") and "vm-a" in got,
          got)
    fr = subprocess.run(["ps", "-o", "lstart=", "-p", str(me)], capture_output=True, text=True,
                        env=dict(os.environ, **far)).stdout.strip()
    storage.atomic_json(f, dict(old, pstart=fr))
    e = raises(storage.acquire, [it], "vm-b", "/lab", me)
    check("...or wrote in another language", e and "vm-a" in e, (fr, e))
    storage.atomic_json(f, rec)
    real = procinfo.kernel_proc
    procinfo.kernel_proc = lambda pid: None              # there, and when it started can't be had
    try:
        e = raises(storage.acquire, [dict(it, path=img)], "vm-b", "/lab", me)
        n = raises(storage.update_holder, "vm-a", "/lab", me), json.load(open(f))
    finally:
        procinfo.kernel_proc = real
    check("...and one whose process can't be told about; a record is never moved to a process that can't be",
          e is not None and n == (None, rec), (e, n))
    storage.release_locks("vm-a", "/lab")

    pool = storage.space_pool(TMP)
    base = storage.claims_on(pool)
    with storage.space_claims([TMP], "apart") as held:
        name = next(x for x in os.listdir(storage.space_dir()) if x.startswith("apart-"))
        claim = os.path.join(storage.space_dir(), name)
        rec = json.load(open(claim))
        check("a space claim keeps the same two", rec.get("kernel_start") == procinfo.start(me)
              and rec.get("pstart") == words, rec)
        counted = elsewhere("print(storage.claims_on(sys.argv[1]))", pool, **far)
        check("a running operation's claim counts for a program in another language and time zone, and stays",
              counted == str(base + held[TMP]) and os.path.exists(claim), (counted, base, held))
        storage.atomic_json(claim, {k: v for k, v in rec.items() if k != "kernel_start"})
        counted = elsewhere("print(storage.claims_on(sys.argv[1]))", pool, **far)
        check("...an older version's too", counted == str(base + held[TMP]) and os.path.exists(claim), (counted, base, held))
        counted = elsewhere("print(storage.claims_on(sys.argv[1]))", pool, PATH=quiet_ps() + ":" + os.environ["PATH"])
        check("...and where ps fails", counted == str(base + held[TMP]) and os.path.exists(claim), (counted, base, held))
        procinfo.kernel_proc = lambda pid: None
        try:
            n = storage.claims_on(pool)
        finally:
            procinfo.kernel_proc = real
        check("...and while its process can't be told about", n == base + held[TMP] and os.path.exists(claim), (n, base, held))
    pid, start = dead_pid()
    gone = os.path.join(storage.space_dir(), f"apart-{pid}-0123abcd.json")
    storage.atomic_json(gone, {"pool": pool, "bytes": 1 << 30, "pid": pid, "pstart": start, "what": "apart", "since": "then"})
    check("(one whose process is gone doesn't, and goes)", storage.claims_on(pool) == base and not os.path.exists(gone))


def refusal(fn, *a):
    """fn's refusal (StorageError's words), "CRASH ..." for any other exception, None when it went ahead."""
    try:
        quiet(fn, *a)
    except storage.StorageError as e:
        return str(e)
    except Exception as e:      # noqa: BLE001  (an older reader's PermissionError: not a refusal)
        return f"CRASH {type(e).__name__}: {e}"
    return None


def said_by(fn, *a):
    """(fn's refusal, or None when it went ahead; what it printed)"""
    out, e = io.StringIO(), None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            fn(*a)
        except storage.StorageError as refused:
            e = str(refused)
    return e, out.getvalue()


def test_held_strictly():
    """Codex check r5, #2: every decision whether something is held reads the holder records strictly. A record, a
    disk's lock file or the locks folder that's there and can't be read or parsed refuses, naming it and how to clear a
    stale one, with nothing taken or changed: a start's acquire, a reservation's (volume resize), a folder volume's
    delete. What's only shown (volume list) and a holder letting go of its own records stay lenient."""
    rec = make_volume("sv")
    img, size = rec["path"], os.path.getsize(rec["path"])
    it = {"kind": "disk", "name": "sv", "path": img, "lock": storage.lock_key("disk", img)}
    locks = storage.locks_dir()
    own = os.path.join(locks, it["lock"] + ".json")      # a running VM's record of this volume
    good = {"kind": "disk", "name": "sv", "path": img, "vm": "running-vm", "lab": "/lab", "pid": os.getpid(),
            "pstart": storage.proc_start(os.getpid()), "since": "then", "state": "running", "lock": it["lock"]}
    # Codex check r6: JSON null, an empty list or a string is there and isn't a record (never read as no file), and a
    # file larger than 1 MiB refuses whole (never its first MiB parsed: null, padding to 1 MiB, then not JSON).
    for how, text, mode in (("unreadable", json.dumps(good), 0), ("not JSON", "{", 0o600),
                            ("JSON but not a holder record", "[1]", 0o600),
                            ("a record whose vm isn't text", json.dumps(dict(good, vm=3)), 0o600),
                            ("JSON null", "null", 0o600), ("an empty list", "[]", 0o600),
                            ("a string", '"text"', 0o600),
                            ("larger than 1 MiB", "null" + " " * (storage.MIB - 4) + "INVALID", 0o600)):
        with open(own, "w") as f:
            f.write(text)
        os.chmod(own, mode)
        ino = os.stat(own).st_ino
        try:
            e = refusal(storage.acquire, [it], "vm-s", "/lab", os.getpid())
            taken = os.stat(own).st_ino != ino          # a record of its own written over the running VM's
            check(f"the volume's holder record {how}: a start's storage refuses, naming the file and how to clear a "
                  "stale one, nothing taken", e and not e.startswith("CRASH") and own in e and "stale" in e
                  and not taken, (e, taken))
            if e is None:
                storage.release_locks("vm-s", "/lab")
            e = refusal(storage.cmd_volume_resize, Args(name="sv", size="32M"))
            check("...and volume resize refuses, the image not truncated", e and not e.startswith("CRASH") and own in e
                  and os.path.getsize(img) == size, (e, os.path.getsize(img)))
            st = refusal(lambda: print(storage.volume_state(storage.reg_load("volume", "sv"))))
            check("...while volume list (shown only) still reads it, leniently", st is None, st)
        finally:
            if os.path.lexists(own):            # (an older reader took it over, then let go of it)
                os.chmod(own, 0o600)
                os.remove(own)
    storage.acquire([it], "vm-own", "/lab", os.getpid())
    bad = os.path.join(locks, "disk-0123456789abcdef01234567.json")
    with open(bad, "w") as f:
        f.write("{")
    try:
        n = storage.release_locks("vm-own", "/lab")
        check("a holder lets go of its own records while another's can't be read (its own only: lenient)",
              n == 1 and not os.path.exists(own) and os.path.exists(bad), n)
    finally:
        os.remove(bad)
        storage.release_locks("vm-own", "/lab")
    for mode in (0, 0o300):
        os.chmod(locks, mode)
        try:
            e = refusal(storage.cmd_volume_resize, Args(name="sv", size="32M"))
        finally:
            os.chmod(locks, 0o700)
        check(f"the locks folder unreadable (mode {mode:o}): volume resize refuses, naming it, the image not "
              "truncated", e and not e.startswith("CRASH") and "locks folder" in e and locks in e
              and os.path.getsize(img) == size, (e, os.path.getsize(img)))
    for f in os.listdir(locks):     # (an older reader's reservation, left behind by a release that couldn't list them)
        if f.endswith(".json") and json.load(open(os.path.join(locks, f))).get("pid") == os.getpid():
            os.remove(os.path.join(locks, f))
    with open(img + ".lock", "w") as f:
        f.write("{")
    try:
        e = refusal(storage.cmd_volume_resize, Args(name="sv", size="32M"))
        check("the disk's lock file (beside it) not JSON: volume resize refuses, naming it, the image not truncated",
              e and not e.startswith("CRASH") and img + ".lock" in e and os.path.getsize(img) == size,
              (e, os.path.getsize(img)))
    finally:
        if os.path.lexists(img + ".lock"):
            os.remove(img + ".lock")
    # Codex check r6: a disk's lock file that's there says which computer has the disk (a host that's text and not
    # empty, as acquire writes it), or it refuses: {} and an empty host aren't "nobody", nor is null; nor is one larger
    # than 1 MiB (never its first MiB parsed). Nothing is taken, the lock file is kept as it was, nothing truncated.
    for how, text in (("{}", "{}"), ('{"host": ""}', '{"host": ""}'), ("null", "null"),
                      ('{"host": 3}', '{"host": 3}'),
                      ("larger than 1 MiB ({}, padding to 1 MiB, then not JSON)", "{}" + " " * (storage.MIB - 2) + "INVALID")):
        with open(img + ".lock", "w") as f:
            f.write(text)
        try:
            e = refusal(storage.acquire, [it], "vm-s", "/lab", os.getpid())
            taken = os.path.exists(own)
            kept = open(img + ".lock").read() == text
            check(f"the disk's lock file {how}: a start's storage refuses, naming it, nothing taken, the file kept",
                  e and not e.startswith("CRASH") and img + ".lock" in e and not taken and kept, (e, taken, kept))
            if e is None:
                storage.release_locks("vm-s", "/lab")
            e = refusal(storage.cmd_volume_resize, Args(name="sv", size="32M"))
            check("...and volume resize refuses, naming it, the image not truncated", e and not e.startswith("CRASH")
                  and img + ".lock" in e and os.path.getsize(img) == size, (e, os.path.getsize(img)))
            st = refusal(lambda: print(storage.volume_state(storage.reg_load("volume", "sv"))))
            check("...while volume list (shown only) still shows the volume", st is None, st)
        finally:
            if os.path.lexists(img + ".lock"):
                os.remove(img + ".lock")
            for f in os.listdir(locks):     # (an older reader's reservation or start, left behind)
                if f.endswith(".json") and json.load(open(os.path.join(locks, f))).get("pid") == os.getpid():
                    os.remove(os.path.join(locks, f))
    # The only writer of a disk's lock file, acquire, never writes one with an empty host: with no name for this
    # computer it refuses before anything is written.
    real_hostname = storage.hostname
    storage.hostname = lambda: ""
    try:
        e = refusal(storage.acquire, [it], "vm-s", "/lab", os.getpid())
    finally:
        storage.hostname = real_hostname
    check("a disk's start with no name for this computer (an empty hostname): refused, no record or lock file written",
          e and not e.startswith("CRASH") and "hostname" in e and not os.path.exists(own)
          and not os.path.lexists(img + ".lock"), e)
    if e is None:
        storage.release_locks("vm-s", "/lab")
    e = refusal(storage.cmd_volume_resize, Args(name="sv", size="32M"))
    check("...and with every record readable, volume resize goes ahead",
          e is None and os.path.getsize(img) == 32 << 20 and size < 32 << 20, (e, size))
    fdir = os.path.join(TMP, "held", "hf.noindex")
    os.makedirs(fdir)
    quiet(storage.cmd_volume_create, Args(name="hf", folder=fdir, size=None, dir=None))
    frec = storage.reg_load("volume", "hf")
    fown = os.path.join(locks, storage.lock_key("folder", frec["path"]) + ".json")
    with open(fown, "w") as f:
        f.write("{")
    try:
        e = refusal(storage.cmd_volume_delete, Args(name="hf", yes=True, keep_image=False))
        check("a folder volume whose read-write holder's record isn't JSON: volume delete refuses, naming it, the "
              "volume kept", e and not e.startswith("CRASH") and fown in e and storage.reg_load("volume", "hf"),
              (e, storage.reg_load("volume", "hf")))
    finally:
        if os.path.lexists(fown):
            os.remove(fown)
    e = refusal(storage.cmd_volume_delete, Args(name="hf", yes=True, keep_image=False))
    check("...and with it readable (nobody's), the delete goes ahead", e is None and not storage.reg_load("volume", "hf"),
          e)
    refusal(storage.cmd_volume_delete, Args(name="sv", yes=True, keep_image=False))


def test_network():
    check("smbfs, nfs, afpfs and webdav count as network filesystems",
          all(storage.is_network(t, True) for t in ("smbfs", "nfs", "afpfs", "webdav")))
    check("...and so does anything not marked local", storage.is_network("apfs", False))
    check("apfs and exfat on a local disk don't", not storage.is_network("apfs", True) and not storage.is_network("exfat", True))
    t, mnt, local = storage.fs_info(TMP)
    check("statfs on a temporary folder: a local filesystem", local and t in ("apfs", "hfs"), (t, mnt, local))
    check("network_fs() is None for it", storage.network_fs(TMP) is None)
    real = storage.fs_info
    storage.fs_info = lambda p: ("smbfs", "/Volumes/nas", False)
    try:
        rec = make_volume("netvol")
        items, problems, notes = [], [], []
        it = storage.plan_volume(rec, {"name": "netvol", "mount": f"{H}/data/netvol", "mode": None}, problems, notes)
        check("a disk volume on a network filesystem is attached with a warning about drops and locks",
              it and not problems and any("network filesystem" in n and "locks" in n for n in notes), notes)
    finally:
        storage.fs_info = real


def checkpoint(a):
    """A step of a checkpoint (its op and name), as bin/metacomputer takes it: once a save has gone through, it copies the VM, and
    then has the checkpoint's list say that it's whole."""
    rc = storage.cmd_checkpoint(a)
    if a.op == "save":
        storage.cmd_checkpoint(Args(op="saved", name=a.name))
    return rc


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


def snapshot_of(volume, name):
    """The file that holds volume's snapshot in this VM's checkpoint name, by the checkpoint's list."""
    with open(storage.ckpt_manifest(storage.vm_name(), name)) as f:
        return next(v["snapshot"] for v in json.load(f)["volumes"] if v["name"] == volume)


def test_webdav_standin():
    """A real network filesystem on this Mac, with nothing outside it: the pinned rclone serves a folder over
    WebDAV on 127.0.0.1 and macOS's own mount_webdav mounts it (no root needed)."""
    ver = storage.env("RCLONE_VERSION", "")
    rclone = os.path.join(LAB, ".cache", f"rclone-v{ver}", "rclone")
    if not (os.path.isfile(rclone) and os.path.exists("/sbin/mount_webdav")):
        print("SKIP the WebDAV stand-in (needs the pinned rclone: scripts/fetch-artifacts.sh rclone)")
        return
    import socket
    sk = socket.socket()
    sk.bind(("127.0.0.1", 0))
    port = sk.getsockname()[1]
    sk.close()
    d = os.path.join(TMP, "netfs")
    os.makedirs(os.path.join(d, "served"))
    os.makedirs(os.path.join(d, "mnt"))
    srv = subprocess.Popen([rclone, "serve", "webdav", "--addr", f"127.0.0.1:{port}", "--config", "/dev/null",
                            os.path.join(d, "served")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env={"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")})
    mnt = os.path.join(d, "mnt")
    try:
        import time
        time.sleep(1.5)
        r = subprocess.run(["/sbin/mount_webdav", "-S", f"http://127.0.0.1:{port}/", mnt], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            print(f"SKIP the WebDAV stand-in (mount_webdav: {r.stderr.strip()[:100]})")
            return
        t, where, local = storage.fs_info(mnt)
        check("a WebDAV mount (a real network filesystem) is detected by statfs as not local",
              t == "webdav" and not local and storage.network_fs(mnt) is not None, (t, where, local))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            storage.cmd_volume_create(Args(name="netdav", size="16M", dir=mnt))
        check("...a disk volume created on it is warned about (drops, locks across computers)",
              "network filesystem (webdav" in out.getvalue(), out.getvalue())
        os.environ["MCOMP_VOLUMES"] = "netdav"
        items, problems, notes = storage.build_plan()
        check("...and so is every start that attaches it", items and any("network filesystem" in n for n in notes), notes)
        subprocess.run(["/sbin/umount", mnt], capture_output=True, timeout=30)
        check("with the share gone, the start is refused (is its drive connected?)",
              any("missing" in p and "connected" in p for p in storage.build_plan()[1]))
        rec = storage.reg_load("volume", "netdav")
        r = subprocess.run(["/sbin/mount_webdav", "-S", f"http://127.0.0.1:{port}/", mnt], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0 or numbers(rec["path"])[1] == rec["ident"][1]:
            print(f"SKIP the share mounted again ({r.stderr.strip()[:100] or 'its files kept their numbers'})")
            return
        items, problems, _ = storage.build_plan()
        check("the share mounted again, its files have other numbers: a volume with nothing on it can't be told, and the "
              "refusal says what to do", not items and "volume delete netdav" in " ".join(problems), (items, problems))
        formatted(rec)
        items, problems, _ = storage.build_plan()
        check("...and one a VM has formatted is known by the filesystem on it", items and not problems, (items, problems))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        subprocess.run(["/sbin/umount", mnt], capture_output=True, timeout=30)
        srv.terminate()
        try:
            srv.wait(10)
        except subprocess.TimeoutExpired:
            srv.kill()
        storage.reg_delete("volume", "netdav")


def make_volume(name, size="16M"):
    quiet(storage.cmd_volume_create, Args(name=name, size=size, dir=None))
    return storage.reg_load("volume", name)


def test_plan():
    os.environ["MCOMP_VOLUMES"] = "pv"
    check("start refuses an unknown volume", any("no volume named pv" in p for p in storage.build_plan()[1]))
    rec = make_volume("pv")
    items, problems, notes = storage.build_plan()
    check("a VM built before storage support is refused, with the rebuild and --no-volumes routes",
          any("build --replace" in p and "--no-volumes" in p for p in problems), problems)
    with open(os.path.join(TMP, "ssh", "guest-features"), "w") as f:
        f.write("storage=1\nbuild=x\n")
    items, problems, notes = storage.build_plan()
    check("a disk volume plans as --disk, read-write, locked", not problems and items and items[0]["rw"]
          and items[0]["lock"] and storage.lume_args(items) == ["--disk", rec["path"]], (problems, items))
    check("--no-volumes plans nothing", storage.build_plan(no_volumes=True) == ([], [], []))
    os.rename(rec["path"], rec["path"] + ".away")
    check("a missing image refuses the start (is its drive connected?)",
          any("missing" in p for p in storage.build_plan()[1]))
    os.rename(rec["path"] + ".away", rec["path"])
    os.environ["MCOMP_VOLUMES"] = "pv:ro"
    check("a disk volume can't be attached read-only (that's a reference disk)",
          any("reference disk" in p for p in storage.build_plan()[1]))
    src = os.path.join(TMP, "refsrc")
    os.makedirs(os.path.join(src, "sub"), exist_ok=True)
    open(os.path.join(src, "a.txt"), "w").write("a")
    open(os.path.join(src, "sub", "b.txt"), "w").write("b")
    os.symlink("/etc/passwd", os.path.join(src, "escape"))
    for n in ("r1", "r2"):
        quiet(storage.cmd_refdisk_create, Args(name=n, src=src, dir=None))
    r1 = storage.reg_load("refdisk", "r1")
    check("a reference disk is a read-only image, and leaves links out", os.stat(r1["path"]).st_mode & 0o222 == 0
          and r1["left_out"] == 1 and r1["files"] == 2, r1)
    os.environ.update(MCOMP_VOLUMES="pv:/volume", MCOMP_REFDISKS="r1, r2:/mnt/r2")
    items, problems, notes = storage.build_plan()
    args = storage.lume_args(items)
    check("run arguments: disks, then the first reference disk as --mount and the rest as --usb-storage", args == [
        "--disk", rec["path"], "--mount", r1["path"], "--usb-storage", storage.reg_load("refdisk", "r2")["path"]], args)
    plan = storage.guest_plan(items)
    h = helper()
    try:
        h.check_plan(plan, H)
        ok = True
    except h.Refused as e:
        ok = str(e)
    check("the VM's helper accepts the plan the Mac writes", ok is True, ok)
    check("...and refuses a plan with a system mount point", raises_helper(h, dict(plan, disks=[dict(
        plan["disks"][0], mount="/etc")])))
    check("...or overlapping mount points", raises_helper(h, dict(plan, refdisks=[dict(plan["refdisks"][0],
                                                                                         mount="/volume/x")])))
    os.environ["MCOMP_REFDISKS"] = "r1:rw"
    check("reference disks can't be read-write", any("read-only" in p for p in storage.build_plan()[1]))
    os.environ["MCOMP_REFDISKS"] = "r1:/volume/inside"
    check("overlapping mount points refuse the start", any("overlaps" in p for p in storage.build_plan()[1]))
    man = os.path.join(TMP, "manifest.yaml")
    with open(man, "w") as f:
        f.write("version: 3\nallow:\n  tools: [list_windows]\nresources:\n  files:\n    read:\n"
                "      - {dir: /mnt, recursive: true}\n    write:\n      - {dir: " + H + "/metacomputer-runs, recursive: true}\n"
                "  desktop:\n    display: true\n")
    os.environ.update(MCOMP_DRIVER_MODE="bounded", MCOMP_DRIVER_MANIFEST=man, MCOMP_VOLUMES="pv:/volume",
                      MCOMP_REFDISKS="r2:/mnt/r2")
    items, problems, notes = storage.build_plan()
    names = [i["name"] for i in items]
    check("bounded mode attaches only what the manifest lists (a read folder covers the read-only disk)",
          names == ["r2"] and any("bounded mode" in n and "pv" in n for n in notes), (names, notes))
    os.environ.update(MCOMP_DRIVER_MODE="standard", MCOMP_DRIVER_MANIFEST="", MCOMP_REFDISKS="")


def raises_helper(h, plan):
    try:
        h.check_plan(plan, H)
    except h.Refused:
        return True
    return False


def test_sizes_names():
    check("sizes: 20G is 20 GiB", storage.parse_size("20G") == 20 << 30)
    check("sizes round up to whole MiB", storage.parse_size("16.5M") == 17 << 20)
    for bad in ("1K", "abc", "-5G", "100T"):
        check(f"size refused: {bad}", raises(storage.parse_size, bad) is not None)
    for bad in ("Work", "-x", "a_b", "a" * 41, "", "../x"):
        check(f"name refused: {bad!r}", raises(storage.check_name, bad) is not None)


def test_names_to_the_end():
    """What a name, a bucket or the quarantine attribute may be is checked to its last character: a line break at the end
    isn't let through."""
    print("\na name that ends in a line break")
    check("a volume's name", raises(storage.check_name, "work") is None and raises(storage.check_name, "work\n"))
    check("a mount point's last folder", storage.valid_mountpoint("/data/x") and not storage.valid_mountpoint("/data/x\n"))
    s3 = dict(name="nl", size=None, folder=None, bucket="my-bucket", endpoint="https://s3.example.com", region="us-east-1",
              prefix="a/b", dir=os.path.join(TMP, "not-there"))
    for k, option in ((None, "--dir"), ("bucket", "--bucket"), ("endpoint", "--endpoint"), ("region", "--region"), ("prefix", "--prefix")):
        e = raises(storage.create_s3, types.SimpleNamespace(**{**s3, **({k: s3[k] + "\n"} if k else {})})) or ""
        check(f"an S3 volume's {k or 'settings, which are fine without one'}", e.startswith(option), e)
    p = os.path.join(TMP, "quarantined-nl")
    open(p, "w").close()
    fd = os.open(p, os.O_RDONLY)
    try:
        storage.fsetxattr_fd(fd, storage.QUARANTINE, b"0081;66000000;metacomputer;\n")
        was = storage.ensure_quarantine_fd(fd)
        v = storage.fget_xattr(fd, storage.QUARANTINE)
    finally:
        os.close(fd)
    check("the quarantine attribute of a file: set again", was and v and not v.endswith(b"\n"), (was, v))
    h = helper()
    disk = {"name": "d", "mount": "/data/d", "uuid": str(uuid.uuid4()), "size": 1 << 20}
    ref = {"name": "r", "mount": "/data/r", "label": "MC" + "A" * 16}

    def plan(d=disk, r=ref):
        try:
            return bool(h.check_plan({"version": h.VERSION, "disks": [d], "refdisks": [r]}, "/home/me"))
        except h.Refused:
            return False
    check("the VM's helper checks its plan the same way", plan() and not any(
        [plan(d=dict(disk, **{k: disk[k] + "\n"})) for k in ("name", "mount", "uuid")] + [plan(r=dict(ref, label=ref["label"] + "\n"))]))


def test_copies_and_checkpoints():
    src = os.path.join(TMP, "sparse.img")
    with open(src, "wb") as f:
        f.truncate(64 << 20)
        f.seek(5 << 20)
        f.write(b"A" * 4096)
        f.seek(40 << 20)
        f.write(b"B" * 4096)
    dst = os.path.join(TMP, "sparse-copy.img")
    storage.sparse_copy(src, dst)
    same = open(src, "rb").read() == open(dst, "rb").read()
    check("a sparse copy has the same bytes and stays sparse", same and os.stat(dst).st_blocks * 512 < 8 << 20,
          os.stat(dst).st_blocks * 512)
    how = storage.clone_or_copy(src, os.path.join(TMP, "clone.img"))
    check("on APFS a snapshot is a clone", how == "clone", how)
    rec = storage.reg_load("volume", "pv")
    os.environ["MCOMP_VOLUMES"] = "pv"
    with open(rec["path"], "r+b") as f:
        f.write(b"before")
    quiet(checkpoint, Args(op="save", name="c1"))
    with open(rec["path"], "r+b") as f:
        f.write(b"after!")
    check("the checkpoint lists its volume", storage.read_json(storage.ckpt_manifest("testvm", "c1"))["volumes"][0]["name"] == "pv")
    quiet(checkpoint, Args(op="restore", name="c1"))
    check("restore puts the volume back as it was at the checkpoint", open(rec["path"], "rb").read(6) == b"before")
    img = rec["path"]
    storage.acquire([{"kind": "disk", "name": "pv", "path": img, "lock": storage.lock_key("disk", img)}],
                    "another-vm", "/lab", os.getpid())
    check("a checkpoint refuses while another VM holds the volume",
          raises(checkpoint, Args(op="save", name="c2")) is not None)
    check("...and so does a restore", raises(checkpoint, Args(op="restore", name="c1")) is not None)
    check("...and resize and delete", raises(storage.cmd_volume_resize, Args(name="pv", size="32M")) is not None
          and raises(storage.cmd_volume_delete, Args(name="pv", yes=True)) is not None)
    storage.release_locks("another-vm", "/lab")
    check("volumes only grow", raises(storage.cmd_volume_resize, Args(name="pv", size="8M")) is not None)
    quiet(storage.cmd_volume_resize, Args(name="pv", size="32M"))
    check("resize grows the image", os.stat(img).st_size == 32 << 20)
    snap = snapshot_of("pv", "c1")
    there = os.path.exists(snap)
    checkpoint(Args(op="delete", name="c1"))
    check("deleting the checkpoint deletes its snapshot", there and not os.path.exists(snap), snap)


def test_put():
    ns = {}
    exec(guest_put.MOVE_SCRIPT.split('if __name__ == "__main__":')[0], ns)
    names = list(zip(range(3), ns["candidates"]("report.pdf", False)))
    check("put: a taken name lands as 'name (1).ext', then (2)",
          [n for _, n in names] == ["report.pdf", "report (1).pdf", "report (2).pdf"], names)
    check("put: folders and dot-files keep their whole name", next(iter([n for i, n in zip(range(2), ns["candidates"](
        "my.folder", True))][1:])) == "my.folder (1)" and [n for i, n in zip(range(2), ns["candidates"](
            ".bashrc", False))][1] == ".bashrc (1)")
    d = os.path.join(TMP, "puttree")
    os.makedirs(os.path.join(d, "sub"))
    open(os.path.join(d, "a.txt"), "w").write("a")
    open(os.path.join(d, "sub", "b.txt"), "w").write("b")
    os.symlink("a.txt", os.path.join(d, "link"))
    h = guest_put.host_hashes(TMP, "puttree")
    check("put hashes every regular file under the folder (links travel as links, unhashed)",
          sorted(h) == ["puttree/a.txt", "puttree/sub/b.txt"], h)
    check("matching hashes: no problems", guest_put.compare(h, dict(h)) == [])
    bad = dict(h)
    bad["puttree/a.txt"] = "0" * 64
    check("a changed file is caught", any("different" in p for p in guest_put.compare(h, bad)))
    miss = dict(h)
    del miss["puttree/sub/b.txt"]
    check("a missing file is caught", any("missing" in p for p in guest_put.compare(h, miss)))
    extra = dict(h, **{"puttree/evil": "1" * 64})
    check("an extra file is caught", any("not sent" in p for p in guest_put.compare(h, extra)))
    check("no answer from the VM is a failure", guest_put.compare(h, None) != [])
    for p in ("~/In box", "/tmp/x", "~"):
        guest_put.guest_dir(p, "cua")
    try:
        guest_put.guest_dir("~/$(reboot)", "cua")
        ok = False
    except guest_put.PutError:
        ok = True
    check("put refuses shell characters in the guest folder", ok)


def test_put_names():
    """However an item is named on the command line (`.`, `..`, a path ending in / or in one of them, a name that starts
    with - or @), put sends it under the one name it has in its own folder, and the move in the VM takes such a name only."""
    # The VM's half by itself, its delete a stand-in that only writes down what it was asked (nothing is removed).
    base = os.path.realpath(tempfile.mkdtemp(prefix="putnames-", dir=TMP))
    asked = []
    ns = {}
    exec(guest_put.MOVE_SCRIPT.split('if __name__ == "__main__":')[0], ns)
    ns["shutil"] = types.SimpleNamespace(rmtree=lambda p, **kw: asked.append(p))
    for i, name in enumerate((".", "..", "", "sub/a.txt")):
        box = os.path.join(base, "move", str(i), "Inbox")
        tmp = os.path.join(box, ".mcomp-put.aaaaaa")
        os.makedirs(tmp)
        for p, text in ((os.path.join(box, "a.txt"), "theirs"), (os.path.join(tmp, "a.txt"), "new")):
            with open(p, "w") as f:
                f.write(text)
        asked.clear()
        try:
            said = ns["put"](tmp, box, True, ["a.txt", name])
        except OSError as e:
            said = str(e)
        with open(os.path.join(box, "a.txt")) as f:
            now = f.read()
        check(f"the move in the VM, given {name!r} as a name: refused before anything is moved or deleted",
              "not an item's name" in str(said) and not asked and now == "theirs", (said, asked, now))

    # A whole put. The VM is a shell on this Mac that can write in one temporary folder and nowhere else (macOS's
    # sandbox); without that sandbox, this isn't run.
    sandbox = "/usr/bin/sandbox-exec"
    if not os.path.exists(sandbox):
        print("SKIP put's names, whole: no sandbox-exec to hold the stand-in VM to its folder")
        return
    proj, vm = os.path.join(base, "proj"), os.path.join(base, "vm")
    dest = os.path.join(vm, "home", "Inbox")
    shell = [sandbox, "-p", f'(version 1)(allow default)(deny file-write*)(allow file-write* (subpath "{vm}") '
             '(literal "/dev/null"))', "/bin/sh", "-c"]
    for p, text in (("a.txt", "a"), ("sub/b.txt", "b"), ("-v.txt", "dash"), ("@types/index.d.ts", "at"), ("empty/x", None)):
        os.makedirs(os.path.dirname(os.path.join(proj, p)), exist_ok=True)
        if text is not None:
            with open(os.path.join(proj, p), "w") as f:
                f.write(text)
    os.symlink(os.path.join(proj, "sub"), os.path.join(base, "to-sub"))
    whole = ["-v.txt", "@types/index.d.ts", "a.txt", "sub/b.txt"]

    def put(cwd, *files, overwrite=False):
        shutil.rmtree(vm, ignore_errors=True)
        os.makedirs(dest)
        with open(os.path.join(dest, "theirs.txt"), "w") as f:
            f.write("the VM's own")
        here = os.getcwd()
        os.chdir(cwd)
        try:
            items, _ = guest_put.put(shell, list(files), dest, overwrite, "cua")
            said = [os.path.relpath(i["dest"], dest) for i in items]
        except guest_put.PutError as e:
            said = str(e)
        finally:
            os.chdir(here)
        return said, sorted(os.path.relpath(os.path.join(d, f), dest) for d, _, fs in os.walk(dest) for f in fs)

    for cwd, typed, name, files in (
            (proj, ".", "proj", whole), (os.path.join(proj, "sub"), "..", "proj", whole),
            (base, "proj/", "proj", whole), (base, "proj/sub/..", "proj", whole), (proj, "sub/.", "sub", ["b.txt"]),
            (base, "to-sub/", "sub", ["b.txt"]), (proj, "@types", "@types", ["index.d.ts"]), (proj, "./-v.txt", "-v.txt", None)):
        want = sorted([f"{name}/{f}" for f in files] if files else [name]) + ["theirs.txt"]
        for over in (False, True):
            said, there = put(cwd, typed, overwrite=over)
            check(f"put {typed}{' --overwrite' if over else ''}: it lands as {name}, whole, beside what was there",
                  said == [name] and there == sorted(want), (said, there))
    said, there = put(os.path.join(proj, "empty"), ".", overwrite=True)
    check("put . --overwrite in a folder with no files: the VM's folder keeps what it had, and the empty one lands in it",
          said == ["empty"] and there == ["theirs.txt"] and os.path.isdir(os.path.join(dest, "empty")), (said, there))
    said, there = put(proj, ".", "../proj")
    check("put . ../proj: one name twice, refused before anything is sent", "two items named proj" in said
          and there == ["theirs.txt"], (said, there))
    name_of = getattr(guest_put, "source", None)
    try:
        said = name_of("/") if name_of else "no guest_put.source"
    except guest_put.PutError as e:
        said = str(e)
    check("the whole disk (/) has no name to land under: refused", "has no name" in said, said)


def test_put_overwrite():
    """--overwrite: what was there goes only once the new one is in its place, whatever step fails."""
    base = os.path.realpath(tempfile.mkdtemp(prefix="putover-", dir=TMP))
    count, left = iter(range(1000)), []

    def tree(root):
        return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f)).read()
                for d, _, fs in os.walk(root) for f in fs}

    def write(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def move(new, old, no=lambda what, a, b: False):
        """The VM's half, for an item `x` that's a folder ("dir") or a file: what it answers, and what's in the folder
        after it. no: which of its renames and deletes fail. (left: what it couldn't delete.)"""
        box = os.path.join(base, str(next(count)))
        tmp = os.path.join(box, ".mcomp-put.aaaaaa")
        for top, kind, text in ((box, old, "old"), (tmp, new, "new")):
            write(os.path.join(top, "x", "sub", "f") if kind == "dir" else os.path.join(top, "x"), text)
        ns = {}
        exec(guest_put.MOVE_SCRIPT.split('if __name__ == "__main__":')[0], ns)

        def step(what, real):
            def run(a, b, *rest):
                if no(what, os.path.relpath(a, box), os.path.relpath(b, box)):
                    raise OSError(5, "stopped here")
                return real(a, b, *rest)
            return run
        real_os = ns["os"]
        ns["os"] = types.SimpleNamespace(**{k: getattr(real_os, k) for k in dir(real_os)})
        ns["os"].rename = step("rename", real_os.rename)
        ns["os"].replace = step("rename", real_os.replace)
        if "rename_with" in ns:
            ns["rename_with"] = step("swap", ns["rename_with"])

        def unlink(a):
            if no("delete", os.path.relpath(a, box), ""):
                raise OSError(5, "stopped here")
            real_os.unlink(a)
        ns["os"].unlink = unlink
        left.clear()
        try:
            said = [i["dest"] for i in ns["put"](tmp, box, True, ["x"], None, left)]
        except OSError as e:
            said = str(e)
        return said, {k: v for k, v in tree(box).items() if not k.startswith(".mcomp-put.")}
    kinds = [(a, b) for a in ("dir", "file") for b in ("dir", "file")]

    def at(kind, text):
        return {"x/sub/f" if kind == "dir" else "x": text}
    got = {k: move(*k) for k in kinds}
    check("put --overwrite: a folder or a file takes the place of a folder or a file",
          all(isinstance(said, list) and there == at(k[0], "new") for k, (said, there) in got.items()), got)
    got = {k: move(*k, no=lambda what, a, b: what == "swap") for k in kinds}
    check("...also where the disk can't exchange two names in one step", all(
        isinstance(said, list) and there == at(k[0], "new") for k, (said, there) in got.items()), got)
    got = {k: move(*k, no=lambda what, a, b: what == "swap" or a.startswith(".mcomp-put.")) for k in kinds}
    check("...when the new one can't be put there, what was there stays, whole", all(
        "stopped here" in said and there == at(k[1], "old") for k, (said, there) in got.items()), got)
    said, there = move("dir", "dir", no=lambda what, a, b: what == "swap" or b == "x")
    kept = [k for k in there if there[k] == "old"]
    check("...and when it can't be put back either, the answer says where it is", len(kept) == 1
          and kept[0].split("/")[0] in said, (said, there))

    said, there = move("dir", "file", no=lambda what, a, b: what in ("swap", "delete"))
    kept = [k for k in there if there[k] == "old"]
    check("...and a file that can't be deleted then is named as left, with the new folder in its place", isinstance(said, list)
          and there.get("x/sub/f") == "new" and len(kept) == 1 and [os.path.basename(p) for p in left] == kept, (said, there, left))

    # A whole put, the VM a shell on this Mac.
    vm, new = os.path.join(base, "vm", "Inbox"), os.path.join(base, "mac", "x")
    write(os.path.join(new, "f"), "new")

    def whole(shell):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                said = [i["dest"] for i in guest_put.put(shell, [new], vm, True, "cua")[0]]
            except guest_put.PutError as e:
                said = str(e)
        return said, err.getvalue()
    write(os.path.join(vm, "x", "shut", "g"), "old")
    os.chmod(os.path.join(vm, "x", "shut"), 0o500)          # (what's in it can't be deleted)
    said, err = whole(["/bin/sh", "-c"])
    left = [d for d in os.listdir(vm) if d != "x"]
    check("put --overwrite over a folder that can't be deleted whole: the new one is in place, and what's left of the old is named",
          said == [os.path.join(vm, "x")] and tree(os.path.join(vm, "x")) == {"f": "new"} and len(left) == 1 and left[0] in err,
          (said, err, left))
    for d in left:
        os.chmod(os.path.join(vm, d, "x", "shut"), 0o700)
        shutil.rmtree(os.path.join(vm, d))
    # The connection ends as the move is asked for: this Mac can't know whether it was made, so it deletes nothing there.
    said, err = whole(["/bin/sh", "-c", 'case "$1" in *renameat2*) exit 255 ;; *) exec /bin/sh -c "$1" ;; esac', "sh"])
    left = [d for d in os.listdir(vm) if d != "x"]
    check("...an answer that's lost is said as that, with where the copy may still be, and nothing is deleted then",
          "no answer" in said and len(left) == 1 and left[0] in said and tree(os.path.join(vm, "x")) == {"f": "new"}, (said, left))


# --- fixes from the storage audit (local/audits/storage-2026-11-18) ---------------------------------
def test_case_aliases():
    """Audit F3: another spelling of a refused folder (case, the data volume's firmlinks) is the same folder."""
    home = os.path.expanduser("~")
    aliases = {"~/library (case)": home + "/library",
               "/USERS/<you>/LIBRARY (case)": "/USERS" + home[len("/Users"):] + "/LIBRARY",
               "/system/volumes/data/... /Documents (firmlink)": "/system/volumes/data" + home + "/Documents",
               "~/DOCUMENTS (case)": home + "/DOCUMENTS"}
    if os.path.isdir(home + "/.ssh"):
        aliases["~/.SSH (case)"] = home + "/.SSH"
    for what, p in aliases.items():
        if os.path.isdir(p):
            check(f"refused under another spelling: {what}", raises(storage.check_shareable, p) is not None)
    fh = os.path.join(TMP, "fs", "Users", "u")
    where = dict(home=fh, lab=os.path.join(fh, "lab"), ssh_dir=os.path.join(fh, "keys"),
                 data=os.path.join(fh, ".local", "share", "metacomputer"), state=os.path.join(TMP, "state"))
    if os.path.isdir(os.path.join(fh, "LIBRARY")):          # a case-insensitive volume
        check("refused (made-up home): LIBRARY", raises(storage.check_shareable, os.path.join(fh, "LIBRARY"), **where))
        check("refused (made-up home): PROJECT/SNEAKY (a link to .ssh, spelled in capitals)",
              raises(storage.check_shareable, os.path.join(fh, "PROJECT", "SNEAKY"), **where))
        real = storage.check_shareable(os.path.join(fh, "PROJECT"), **where)
        check("an allowed folder comes back in its real spelling", real.endswith("/project"), real)
        a = os.path.join(TMP, "lockcase.img")
        open(a, "w").close()
        it1 = {"kind": "disk", "name": "a", "path": a, "lock": storage.lock_key("disk", a)}
        it2 = {"kind": "disk", "name": "b", "path": a.upper(), "lock": storage.lock_key("disk", a.upper())}
        storage.acquire([it1], "vm-a", "/lab", os.getpid())
        e = raises(storage.acquire, [it2], "vm-b", "/lab", os.getpid())
        storage.release_locks("vm-a", "/lab")
        check("one image under two spellings is one lock", e is not None, e)


def test_refdisk_swap():
    """Audit F4: a file swapped for a link to a private file while the folder is being packed isn't packed."""
    src = os.path.join(TMP, "swapsrc")
    os.makedirs(src)
    secret = os.path.join(TMP, "private-secret.txt")
    open(secret, "w").write("SECRET-DO-NOT-PACK\n")
    open(os.path.join(src, "victim.txt"), "w").write("harmless\n")
    open(os.path.join(src, "other.txt"), "w").write("other\n")
    dst = os.path.join(TMP, "swapdst")
    os.makedirs(dst)
    real_lstat, real_stat = os.lstat, os.stat
    done = {"x": False}

    def swap_after(fn):
        def inner(path, *a, **k):
            r = fn(path, *a, **k)
            name = path if isinstance(path, str) else ""
            if not done["x"] and os.path.basename(name) == "victim.txt":
                done["x"] = True
                os.unlink(os.path.join(src, "victim.txt"))
                os.symlink(secret, os.path.join(src, "victim.txt"))
            return r
        return inner
    os.lstat, os.stat = swap_after(real_lstat), swap_after(real_stat)
    try:
        try:
            storage.stage_tree(src, dst)
        except Exception as e:  # noqa: BLE001
            print(f"  (stage_tree raised {e!r})")
    finally:
        os.lstat, os.stat = real_lstat, real_stat
    leaked = []
    for d, _, fs in os.walk(dst):
        for f in fs:
            if "SECRET-DO-NOT-PACK" in open(os.path.join(d, f), errors="replace").read():
                leaked.append(f)
    check("a file swapped for a link to a private file mid-pack isn't packed (the swap happened)",
          done["x"] and not leaked, leaked)


def test_bounded_replies():
    """Audit F6: what the VM sends back is read with a size cap and a deadline, not collected first."""
    big = [sys.executable, "-c", "import sys; sys.stdout.write('x' * (80 << 20))"]
    t0 = time.time()
    try:
        guest_put.remote(big, "true", timeout=30)
        ok = False
    except guest_put.PutError:
        ok = True
    except Exception as e:  # noqa: BLE001
        ok = f"raised {e!r}"
    check("put: a VM that floods its answer is cut off (not read in full)", ok is True, ok)
    hang = [sys.executable, "-c", "import time; time.sleep(60)"]
    t0 = time.time()
    try:
        guest_put.remote(hang, "true", timeout=2)
        ok = False
    except guest_put.PutError:
        ok = time.time() - t0 < 10
    except Exception as e:  # noqa: BLE001
        ok = f"raised {e!r}"
    check("put: a VM that never answers is given up on at the deadline", ok is True, ok)
    if not hasattr(storage, "guest_call"):
        check("storage attach reads the VM's answer bounded (guest_call)", False, "no guest_call")
        return
    fake = os.path.join(TMP, "fake-admin-ssh")
    for mode, body in (("flood", "import sys; sys.stdout.write('{' * (8 << 20))"),
                       ("hang", "import time; time.sleep(60)"),
                       ("ok", "import sys; print('1') if sys.argv[-1].endswith('version') else print('{\"ok\": true, \"items\": []}')")):
        open(fake, "w").write(f"#!{sys.executable}\n{body}\n")
        os.chmod(fake, 0o755)
        t0 = time.time()
        rc, out, why = storage.guest_call([fake], "version" if mode == "ok" else "attach", b"{}", timeout=3)
        if mode == "ok":
            check("storage attach: a normal answer comes through", rc == 0 and out.strip() == "1", (rc, out, why))
        else:
            check(f"storage attach: a VM that {'floods' if mode == 'flood' else 'stalls'} is refused, quickly",
                  rc != 0 and why and time.time() - t0 < 15, (rc, len(out), why))


def test_attach_takes_its_time():
    """Checking, growing or formatting a large volume's filesystem can take hours on a slow drive, and cut off half way it can be left
    damaged. In the VM nothing cuts it off; the Mac, which powers the VM off once it gives up, waits longer the larger the volumes are,
    and says what it's waiting for."""
    h, ran, uuid_ = helper(), [], "11111111-2222-3333-4444-555555555555"

    def program(cmd, timeout=0, **k):
        ran.append((cmd[0], timeout))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")
    h.subprocess = types.SimpleNamespace(run=program, DEVNULL=subprocess.DEVNULL)
    h.blank, h.put_mount = (lambda dev: True), (lambda fd, mount: None)
    h.open_mountpoint = lambda path, pw: os.open(os.devnull, os.O_RDONLY)
    for what, size, fs, want in (("a new volume is formatted", 1 << 30, None, ["mkfs.ext4"]),
                                 ("a volume is checked before it's mounted", 1 << 30, 1 << 30, ["e2fsck"]),
                                 ("a resized one is checked and grown", 2 << 30, 1 << 30, ["e2fsck", "resize2fs"])):
        ran.clear()
        h.dev_size, h.fs_bytes = (lambda dev: size), (lambda dev: fs)
        h.probe = lambda dev: {"TYPE": "ext4", "UUID": uuid_} if fs or ran else {}
        h.attach_disk("vdb", {"name": "big", "uuid": uuid_, "size": size, "mount": "/volume"},
                      types.SimpleNamespace(pw_uid=1000, pw_gid=1000), [])
        check(f"in the VM, {what}, with no limit on how long it takes", [c for c, _ in ran] == want and all(t is None for _, t in ran), ran)

    import boundedrun
    real, limits, err = boundedrun.run, {}, io.StringIO()
    say, storage.ATTACH_SAY = getattr(storage, "ATTACH_SAY", None), 0.01

    def guest(cmd, timeout=None, **k):
        verb = cmd[-1].split()[-1]
        limits[verb] = timeout
        if verb == "version":
            return 0, b"1\n", b""
        until(lambda: "volume" in err.getvalue(), 5)
        return 0, b'{"ok": false, "error": "that will do"}', b""
    boundedrun.run = guest
    try:
        for size in (1 << 30, 4 << 40):
            storage.atomic_json(storage.state_files()["plan"], {"version": 1, "refdisks": [], "folders": [], "disks": [
                {"name": "big", "uuid": uuid_, "size": size, "mount": "/volume"}]})
            err.seek(0)
            err.truncate()
            with contextlib.redirect_stderr(err):
                storage.cmd_attach(Args(transport=1, rest=["ssh"], running=False))
            limits[size] = limits["attach"]
    finally:
        boundedrun.run, storage.ATTACH_SAY = real, say
        os.unlink(storage.state_files()["plan"])
    check("the Mac waits longer for a larger volume (4 TB: hours), and gives up on a small one's VM in minutes",
          limits[4 << 40] >= 4 * 3600 and 600 < limits[1 << 30] <= 1200, limits)
    check("...and says meanwhile what it waits for, and not to cut it off", "still" in err.getvalue() and "Let it finish" in err.getvalue()
          and "damage" in err.getvalue(), err.getvalue())


def test_reservations():
    """Audit F12: checkpoint, restore, resize and delete hold the volume while they work."""
    os.environ["MCOMP_VOLUMES"] = "rv"
    rec = make_volume("rv")
    img = rec["path"]
    other = {"kind": "disk", "name": "rv", "path": img, "lock": storage.lock_key("disk", img)}
    seen = {}
    real = storage.clone_or_copy

    def probe(src, dst, **kw):
        e = raises(storage.acquire, [other], "intruder-vm", "/elsewhere", os.getpid())
        seen.setdefault("during", []).append(e)
        if e is None:
            storage.release_locks("intruder-vm", "/elsewhere")
        return real(src, dst, **kw)
    storage.clone_or_copy = probe
    try:
        quiet(checkpoint, Args(op="save", name="rc1"))
        quiet(checkpoint, Args(op="restore", name="rc1"))
    finally:
        storage.clone_or_copy = real
    check("while a checkpoint is saved or restored, no VM can attach the volume",
          len(seen.get("during", [])) == 2 and all(seen["during"]), seen)
    real_trunc = storage.os.ftruncate
    during = []

    def trunc(fd, n):
        during.append(raises(storage.acquire, [other], "intruder-vm", "/elsewhere", os.getpid()))
        storage.release_locks("intruder-vm", "/elsewhere")
        return real_trunc(fd, n)
    storage.os.ftruncate = trunc
    try:
        quiet(storage.cmd_volume_resize, Args(name="rv", size="32M"))
    finally:
        storage.os.ftruncate = real_trunc
    check("...nor while it's resized", during and all(during), during)
    check("...and the volume is free again afterwards", storage.holder_of(img, "disk") is None
          and raises(storage.acquire, [other], "next-vm", "/lab", os.getpid()) is None)
    storage.release_locks("next-vm", "/lab")
    checkpoint(Args(op="delete", name="rc1"))
    os.environ["MCOMP_VOLUMES"] = ""


def test_manifest_parsing():
    """Audit F13: the bounded manifest is read as YAML, not with patterns."""
    tricky = ("version: 3\nallow:\n  tools: [list_windows]\nresources:\n  files:\n    write:\n"
              "      - {dir: /data, recursive: false} # previously recursive: true\n  desktop:\n    display: true\n")
    read, write = storage.manifest_dirs(tricky)
    check("an inline comment isn't policy: recursive: false stays false", write == [("/data", False)], (read, write))
    elsewhere = ("version: 3\nnotes:\n  files:\n    write:\n      - {dir: /data, recursive: true}\nresources:\n"
                 "  desktop:\n    display: true\n")
    read, write = storage.manifest_dirs(elsewhere)
    check("a files: block outside resources grants nothing", read == [] and write == [], (read, write))
    for bad in ("resources:\n  files:\n    write:\n      - {dir: /data, recursive: yes}\n",
                "resources:\n  files:\n    write:\n      - &a {dir: /data, recursive: true}\n",
                "resources:\n  files:\n    write:\n      - {dir: /data, recursive: true}\n      - {dir: /data, recursive: true, dir: /x}\n"):
        try:
            r = storage.manifest_dirs(bad)
            ok = r == ([], [])
        except Exception:  # noqa: BLE001
            ok = True
        check(f"an unsupported or ambiguous manifest grants nothing: {bad.splitlines()[-1].strip()[:50]}", ok)
    import driver_profiles
    for prof in ("readonly", "desktop", "browser"):
        os.environ.update(MCOMP_DRIVER_PROFILE=prof, MCOMP_DRIVER_ORIGINS="https://example.com", MCOMP_BROWSERS="firefox chrome")
        read, write = storage.manifest_dirs(driver_profiles.render())
        want = (prof == "readonly" and read == [] and write == []) or \
            (prof != "readonly" and (H + "/metacomputer-runs", True) in read and (H + "/metacomputer-runs", True) in write)
        check(f"the shipped '{prof}' profile parses exactly (its task folders, or none)", want, (read, write))
    os.environ.update(MCOMP_DRIVER_PROFILE="desktop", MCOMP_DRIVER_ORIGINS="")


def test_folders():
    os.environ.update(MCOMP_VOLUMES="", MCOMP_REFDISKS="")
    base = os.path.join(TMP, "folders")
    plain = os.path.join(base, "plain")
    noidx = os.path.join(base, "share.noindex")
    inner = os.path.join(noidx, "inner")
    for d in (plain, inner, os.path.join(base, "has:colon")):
        os.makedirs(d, exist_ok=True)
    quiet(storage.cmd_volume_create, Args(name="fplain", folder=plain, size=None, dir=None))
    quiet(storage.cmd_volume_create, Args(name="fnoidx", folder=noidx, size=None, dir=None))
    quiet(storage.cmd_volume_create, Args(name="finner", folder=inner, size=None, dir=None))
    check("a folder volume records the real folder", storage.reg_load("volume", "fplain")["path"] == os.path.realpath(plain))
    check("a folder in a refused place is refused", raises(storage.cmd_volume_create, Args(
        name="fbad", folder=os.path.expanduser("~/Library"), size=None, dir=None)) is not None)
    check("a folder whose path has ':' is refused (the VM runner splits on it)", raises(storage.cmd_volume_create, Args(
        name="fcolon", folder=os.path.join(base, "has:colon"), size=None, dir=None)) is not None)
    check("--size makes no sense for a folder", raises(storage.cmd_volume_create, Args(
        name="fx", folder=plain, size="1G", dir=None)) is not None)
    os.environ["MCOMP_VOLUMES"] = "fplain, fnoidx:/data/shared:rw"
    items, problems, notes = storage.build_plan()
    check("folders plan read-only by default, rw when asked", not problems and [i["rw"] for i in items] == [False, True],
          (problems, items))
    check("...the read-write one takes an exclusive record, the read-only one a shared one",
          items[1]["exclusive"] is True and items[0]["exclusive"] is False and items[0]["lock"] and items[1]["lock"])
    args = storage.lume_args(items)
    check("run arguments: --shared-dir PATH:ro and PATH:rw", args == ["--shared-dir", os.path.realpath(plain) + ":ro",
                                                                      "--shared-dir", os.path.realpath(noidx) + ":rw"], args)
    plan = storage.guest_plan(items)
    check("the VM's plan names each folder's share", [f["share"] for f in plan["folders"]] == ["plain", "share.noindex"]
          and plan["folders"][1]["rw"] is True, plan["folders"])
    h = helper()
    try:
        h.check_plan(plan, H)
        ok = True
    except h.Refused as e:
        ok = str(e)
    check("...and the VM's helper accepts it", ok is True, ok)
    check("share names follow the VM runner: the last component, ' (2)' for a repeat",
          storage.share_names(["/a/data", "/b/data", "/c/x", "/d/data"]) == ["data", "data (2)", "x", "data (3)"])
    os.environ["MCOMP_VOLUMES"] = "fplain:rw"
    e = storage.build_plan()[1]
    check("read-write without .noindex is refused, saying how to fix it", any(".noindex" in p and "Spotlight" in p
                                                                             for p in e), e)
    os.environ["MCOMP_VOLUMES"] = "fnoidx:rw"
    items = storage.build_plan()[0]
    storage.acquire(items, "vm-a", "/lab", os.getpid())
    e = raises(storage.acquire, items, "vm-b", "/lab", os.getpid())
    check("a folder is read-write in one VM at a time", e and "vm-a" in e, e)
    os.environ["MCOMP_VOLUMES"] = "finner:rw"
    e = raises(storage.acquire, storage.build_plan()[0], "vm-b", "/lab", os.getpid())
    check("...and a folder inside it can't be read-write elsewhere either", e and "vm-a" in e, e)
    os.environ["MCOMP_VOLUMES"] = "finner"
    e = raises(storage.acquire, storage.build_plan()[0], "vm-b", "/lab", os.getpid())
    check("...nor read-only (vm-a could swap it for another folder)", e and "inside a folder shared read-write" in e, e)
    os.environ["MCOMP_VOLUMES"] = "fnoidx"
    check("...while the same folder read-only elsewhere is fine (vm-a can't replace the folder it was given)",
          raises(storage.acquire, storage.build_plan()[0], "vm-b", "/lab", os.getpid()) is None)
    storage.release_locks("vm-b", "/lab")
    storage.release_locks("vm-a", "/lab")
    os.environ["MCOMP_VOLUMES"] = ""


def gatekeeper(path):
    """Run a binary: 'ran' when it exits 0 or 3 (the test programs' codes), else 'refused' (killed, refused,
    or held by Gatekeeper past 20 s)."""
    try:
        r = subprocess.run([path], capture_output=True, timeout=20)
    except subprocess.TimeoutExpired:
        return "refused"
    return "ran" if r.returncode in (0, 3) else "refused"


def test_watcher():
    root = os.path.join(TMP, "watched.noindex")
    os.makedirs(os.path.join(root, "sub"))
    open(os.path.join(root, "before.txt"), "w").write("the Mac's own file")
    os.symlink("/etc", os.path.join(root, "mac-link"))          # the Mac's own link, there before the VM
    snap = storage.walk_sigs(root)
    ours, stats = set(), {"quarantined": 0, "restored": 0, "links_removed": 0, "special_removed": 0, "errors": 0}
    # what a VM would do through the share
    open(os.path.join(root, "new.txt"), "w").write("from the VM")
    os.makedirs(os.path.join(root, "made.app", "Contents"))
    os.symlink(os.path.expanduser("~/.ssh"), os.path.join(root, "escape-abs"))
    os.symlink("../../../..", os.path.join(root, "sub", "escape-rel"))
    os.symlink("new.txt", os.path.join(root, "inside-link"))
    os.mkfifo(os.path.join(root, "pipe"))
    tool = os.path.join(root, "tool")
    # An unsigned (ad-hoc signed) program, like one built in the VM; Apple's own binaries always run.
    src = os.path.join(TMP, "tool.c")
    open(src, "w").write("int main(void){return 0;}\n")
    # Running a quarantined binary can make Gatekeeper hold it for minutes or show a dialog on the Mac's screen,
    # so these checks run only with MCOMP_TEST_GATEKEEPER=1 (docs/storage.md has the results on macOS 27).
    gk = os.environ.get("MCOMP_TEST_GATEKEEPER") == "1"
    built = gk and shutil.which("cc") and subprocess.run(["cc", "-o", tool, src], capture_output=True).returncode == 0
    if not built:
        shutil.copy("/usr/bin/true", tool)
    os.chmod(tool, 0o4755)
    tool2 = os.path.join(root, "tool2")
    open(src, "w").write("int main(void){return 3;}\n")
    if not built or subprocess.run(["cc", "-o", tool2, src], capture_output=True).returncode != 0:
        shutil.copy("/usr/bin/true", tool2)
    cur, links, special = storage.protect(root, snap, ours, stats)
    q = lambda p: storage.get_xattr(os.path.join(root, p), storage.QUARANTINE)  # noqa: E731
    check("a file the VM wrote gets the quarantine attribute", q("new.txt") and storage.QUAR_OK.match(q("new.txt")),
          q("new.txt"))
    check("...and so does a folder (an app bundle is one)", q("made.app") is not None)
    check("the Mac's own file from before the VM booted is left alone", q("before.txt") is None)
    check("a link out of the folder (absolute) is replaced by a note",
          not os.path.lexists(os.path.join(root, "escape-abs")) and os.path.isfile(os.path.join(root, "escape-abs.link-removed.txt")))
    check("...and so is one that climbs out with ..", not os.path.lexists(os.path.join(root, "sub", "escape-rel")))
    check("a link that stays inside the folder is kept", os.path.islink(os.path.join(root, "inside-link")))
    check("the Mac's own link from before is left alone", os.path.islink(os.path.join(root, "mac-link")))
    check("a FIFO is removed", not os.path.lexists(os.path.join(root, "pipe")) and special == ["pipe"], special)
    check("set-id bits are removed", not os.stat(tool).st_mode & 0o6000, oct(os.stat(tool).st_mode))
    check("it reports what it did", stats["links_removed"] == 2 and stats["special_removed"] == 1 and
          stats["quarantined"] >= 4 and len(links) == 2, stats)
    if built:
        check("Gatekeeper refuses to run an unsigned binary the VM wrote (it carries our quarantine)",
              gatekeeper(tool) == "refused")
    else:
        print("SKIP running quarantined binaries (MCOMP_TEST_GATEKEEPER=1 runs them; needs a C compiler)")
    subprocess.run(["xattr", "-d", storage.QUARANTINE, os.path.join(root, "new.txt")], check=True)
    subprocess.run(["xattr", "-w", storage.QUARANTINE, "00c1;6745a1b2;Safari;", tool], check=True)
    subprocess.run(["xattr", "-w", storage.QUARANTINE, "00c1;6745a1b2;Safari;", tool2], check=True)
    if built:
        check("(a rewritten value with the 'user approved' flag would let it run: why it's enforced)",
              gatekeeper(tool) == "ran")
    cur, links, special = storage.protect(root, cur, ours, stats)
    check("a removed attribute is put back, and a rewritten one replaced", storage.QUAR_OK.match(q("new.txt") or b"")
          and storage.QUAR_OK.match(q("tool2") or b"") and stats["restored"] == 3, (q("new.txt"), q("tool2"), stats))
    # (tool ran while its value said "approved", and macOS remembers that: putting the attribute back doesn't
    # stop that same binary again. tool2 never ran, so the restored attribute holds.)
    if built:
        check("...so Gatekeeper refuses a binary whose attribute the VM rewrote, once it's put back",
              gatekeeper(tool2) == "refused")
    cur2, links, special = storage.protect(root, cur, ours, stats)
    check("a pass with nothing new changes nothing", stats["restored"] == 3 and not links and not special)


def protect_once(root, prev=None, ours=None, stats=None, **kw):
    """One watcher pass over root, whatever the watcher's internals: returns (picture, stats)."""
    stats = stats if stats is not None else {"quarantined": 0, "restored": 0, "links_removed": 0, "special_removed": 0,
                                             "errors": 0}
    ours = ours if ours is not None else set()
    if hasattr(storage, "protect_path"):
        cur = storage.protect_path(root, prev or {}, ours, stats, **kw)[0]
    else:
        cur = storage.protect(root, prev or {}, ours, stats)[0]
    return cur, stats


def test_watcher_ancestor_swap():
    """Audit F2: a folder swapped for a link to a private folder mid-pass: nothing outside is touched."""
    root = os.path.join(TMP, "swap.noindex")
    private = os.path.join(TMP, "private-dir")
    os.makedirs(os.path.join(root, "d"))
    os.makedirs(private)
    open(os.path.join(private, "config"), "w").write("the Mac's ssh config\n")
    open(os.path.join(private, "new.txt"), "w").write("private\n")
    os.mkfifo(os.path.join(root, "d", "config"))
    open(os.path.join(root, "d", "new.txt"), "w").write("from the VM\n")
    real_scandir = os.scandir
    done = {"x": False}

    def scandir(arg=None):
        it = real_scandir(arg) if arg is not None else real_scandir()
        entries = list(it)
        it.close()
        if not done["x"] and any(e.name == "config" for e in entries):
            done["x"] = True
            os.rename(os.path.join(root, "d"), os.path.join(root, "d-was"))
            os.symlink(private, os.path.join(root, "d"))

        class It(list):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def close(self):
                pass
        return It(entries)
    os.scandir = scandir
    try:
        try:
            protect_once(root)
        except Exception as e:  # noqa: BLE001
            print(f"  (the pass raised {e!r})")
    finally:
        os.scandir = real_scandir
    check("a folder swapped for a link mid-pass: the private file the FIFO's path now names isn't deleted",
          done["x"] and os.path.isfile(os.path.join(private, "config")))
    check("...and the private folder's files get no attribute through it",
          storage.get_xattr(os.path.join(private, "new.txt"), storage.QUARANTINE) is None)


def test_watcher_limits():
    """Audit F7: a folder the watcher can't cover completely is a protection failure, not silence."""
    root = os.path.join(TMP, "big.noindex")
    os.makedirs(root)
    for i in range(30):
        open(os.path.join(root, f"f{i}"), "w").close()
    real = storage.MAX_WATCH
    storage.MAX_WATCH = 10
    try:
        try:
            cur, st = protect_once(root)
            ok = False
        except getattr(storage, "ProtectionFailure", ()) or Exception:
            ok = hasattr(storage, "ProtectionFailure")
    finally:
        storage.MAX_WATCH = real
    check("past the watcher's limit, the pass fails loudly (ProtectionFailure)", ok)
    root2 = os.path.join(TMP, "locked.noindex")
    os.makedirs(os.path.join(root2, "hidden"))
    os.mkfifo(os.path.join(root2, "hidden", "pipe"))
    os.chmod(os.path.join(root2, "hidden"), 0)
    try:
        protect_once(root2)
    except Exception as e:  # noqa: BLE001
        print(f"  (the pass raised {e!r})")
    os.chmod(os.path.join(root2, "hidden"), 0o755)
    check("a folder the VM made unreadable is opened again and checked (its FIFO goes)",
          not os.path.lexists(os.path.join(root2, "hidden", "pipe")))


def test_watcher_entries_that_change():
    """An ordinary program in the VM removes and replaces files while a pass goes over the folder: what vanished or
    changed since it was listed is left to the next pass, the rest of the folder is handled in this one, and nothing the
    program put in its place is taken out."""
    names = ("readlink", "unlink", "open", "chmod")
    real = {n: getattr(os, n) for n in names}

    def link(p):
        os.symlink("/etc/hosts", p)

    def sock(p):
        s = socket.socket(socket.AF_UNIX)
        here = os.getcwd()
        os.chdir(os.path.dirname(p))                # (a socket's path is short)
        try:
            s.bind(os.path.basename(p))
        finally:
            os.chdir(here)
            s.close()

    def text(p, mode=0o644):
        with open(p, "w") as f:
            f.write("written by a program in the VM\n")
        real["chmod"](p, mode)

    def gone(p):
        real["unlink"](p)

    def swap(make):
        return lambda p: (real["unlink"](p), make(p))
    cases = (("a link removed before it's read", link, "readlink", "before", gone),
             ("a link replaced by a file before it's read", link, "readlink", "before", swap(text)),
             ("a link replaced by a file once it was read", link, "readlink", "after", swap(text)),
             ("a link replaced by a folder once it was read", link, "readlink", "after", swap(os.mkdir)),
             ("a link removed right before it's taken out", link, "unlink", "before", gone),
             ("a socket removed right before it's taken out", sock, "unlink", "before", gone),
             ("an unreadable file removed before its mode is put back", lambda p: text(p, 0), "chmod", "before", gone),
             ("...or right after", lambda p: text(p, 0), "chmod", "after", gone),
             ("a file replaced by a socket before it's opened", text, "open", "before", swap(sock)))
    for i, (what, make, call, when, change) in enumerate(cases):
        root = os.path.join(TMP, f"change{i}.noindex")
        os.makedirs(root)
        p = os.path.join(root, "m-entry")
        make(p)
        for n in ("a-pipe", "z-pipe"):
            os.mkfifo(os.path.join(root, n))
        done = []

        def meanwhile(name, *a, **k):
            mine = name == "m-entry" and not done
            if mine and when == "before":
                done.append(1)
                change(p)
            r = real[call](name, *a, **k)
            if mine and when == "after":
                done.append(1)
                change(p)
            return r
        setattr(os, call, meanwhile)
        try:
            cur, st = protect_once(root)
            err = ""
        except Exception as e:  # noqa: BLE001
            cur, st, err = {}, {}, repr(e)
        finally:
            setattr(os, call, real[call])
        put = os.path.lexists(p)
        rest = [n for n in ("a-pipe", "z-pipe") if os.path.lexists(os.path.join(root, n))]
        kept = put == (change is not gone)
        check(f"{what}: the pass goes on (the VM isn't stopped for it), the rest of the folder is handled, and what the "
              "program put there stays", done and not err and not rest and kept, (done, err, rest, put))
        if put and not err:
            protect_once(root, cur, stats=st, ours=set(cur))
            now_ = ("socket" if stat.S_ISSOCK(os.lstat(p).st_mode) else "quarantined"
                    if storage.get_xattr(p, storage.QUARANTINE) else "plain") if os.path.lexists(p) else "gone"
            check("...and the next pass takes that as it is: " + ("a socket goes" if make is text else "it's quarantined"),
                  now_ == ("gone" if make is text else "quarantined"), now_)

    # The same for real: a program that makes and removes lock links, sockets and scratch files as fast as it can.
    root = os.path.join(TMP, "churn.noindex")
    os.makedirs(root)
    churn = subprocess.Popen([sys.executable, "-c", """
import os, socket, sys
os.chdir(sys.argv[1])
def do(fn, *a, **k):
    try:
        return fn(*a, **k)
    except OSError:
        pass                      # (the watcher took it first, or left its note there)
def sock(p):
    s = socket.socket(socket.AF_UNIX); do(s.bind, p); s.close()
while True:
    for i in range(20):
        do(os.symlink, "host:1234", f"lock{i}")
        sock(f"sock{i}")
        fd = do(os.open, f"file{i}", os.O_CREAT | os.O_WRONLY, 0)
        if fd is not None:
            os.close(fd)
        do(os.mkdir, f"dir{i}"); do(os.symlink, "/nowhere", f"dir{i}/out")
    for i in range(20):
        for n in (f"lock{i}", f"sock{i}", f"file{i}", f"dir{i}/out", f"dir{i}/out.link-removed.txt"):
            do(os.unlink, n)
        do(os.rmdir, f"dir{i}")
""", root], stderr=subprocess.DEVNULL)
    passes, err, cur, st, end = 0, "", {}, None, time.monotonic() + 4
    try:
        while time.monotonic() < end and not err and churn.poll() is None:
            try:
                cur, st = protect_once(root, cur, stats=st)
                passes += 1
            except Exception as e:  # noqa: BLE001
                err = repr(e)
        ran = churn.poll() is None
    finally:
        churn.kill()
        churn.wait()
    check("passes over a folder where a program makes and removes links, sockets, files and folders all the time: none "
          "fails", ran and not err and passes > 3, (passes, err, ran))


def test_watcher_read_only_folder():
    """A folder the VM made read-only: its links out, FIFOs and sockets go like any other's, and the watcher goes on."""
    root = os.path.join(TMP, "readonly.noindex")
    sub = os.path.join(root, "sub")
    os.makedirs(sub)
    cur, st = protect_once(root)                    # (a folder the watcher has seen already)
    os.symlink("/etc/hosts", os.path.join(sub, "leak"))
    os.mkfifo(os.path.join(sub, "pipe"))
    os.chmod(sub, 0o555)
    try:
        protect_once(root, cur, stats=st, ours=set(cur))
        err = ""
    except Exception as e:  # noqa: BLE001
        err = repr(e)
    left = sorted(os.listdir(sub))
    os.chmod(sub, 0o755)
    check("a link out of the folder and a FIFO in a subfolder the VM made read-only are taken out, and the pass goes on",
          not err and left == ["leak.link-removed.txt"] and st["links_removed"] == 1 and st["special_removed"] == 1,
          (err, left, st))


def test_quarantine_race():
    """Audit F8: the attribute removed right after the watcher set it is put back on a later pass."""
    root = os.path.join(TMP, "race.noindex")
    os.makedirs(root)
    f = os.path.join(root, "vm.txt")
    open(f, "w").write("x")
    names = [n for n in ("fsetxattr_fd", "set_xattr") if hasattr(storage, n)]
    real = {n: getattr(storage, n) for n in names}

    def racing(name):
        def inner(*a, **k):
            r = real[name](*a, **k)
            subprocess.run(["xattr", "-d", storage.QUARANTINE, f], capture_output=True)   # the guest, right after
            return r
        return inner
    for n in names:
        setattr(storage, n, racing(n))
    try:
        cur, st = protect_once(root)
    finally:
        for n in names:
            setattr(storage, n, real[n])
    cur, st = protect_once(root, cur, stats=st, ours={"vm.txt"} | set())
    v = storage.get_xattr(f, storage.QUARANTINE)
    check("a quarantine the guest removed right after it was set is back after the next pass",
          v is not None and storage.QUAR_OK.match(v), v)


def test_low_space():
    """Audit F10 (folders): a read-write folder filling the Mac's disk stops protection, loudly."""
    root = os.path.join(TMP, "space.noindex")
    os.makedirs(root)
    if not hasattr(storage, "free_bytes_at"):
        check("the watcher checks the Mac's free space (free_bytes_at)", False)
        return
    real = storage.free_bytes_at
    storage.free_bytes_at = lambda fd: 1 << 20
    try:
        try:
            protect_once(root)
            ok = False
        except storage.ProtectionFailure as e:
            ok = "free" in str(e)
    finally:
        storage.free_bytes_at = real
    check("with less free space than IMPORT_MIN_FREE_GB, the pass fails (the VM is stopped)", ok)


def test_folder_binding():
    """Audit F5: what start attaches is what it checked, and no VM's read-write share can swap it."""
    base = os.path.join(TMP, "bind")
    parent = os.path.join(base, "parent.noindex")
    child = os.path.join(parent, "child")
    os.makedirs(child)
    for n, path in (("bparent", parent), ("bchild", child)):
        quiet(storage.cmd_volume_create, Args(name=n, folder=path, size=None, dir=None))
    os.environ["MCOMP_VOLUMES"] = "bparent:rw"
    storage.acquire(storage.build_plan()[0], "vm-a", "/lab", os.getpid())
    os.environ["MCOMP_VOLUMES"] = "bchild"
    items = storage.build_plan()[0]
    e = raises(storage.acquire, items, "vm-b", "/lab", os.getpid())
    check("a folder inside another VM's read-write share is refused, even read-only", e is not None, e)
    storage.release_locks("vm-a", "/lab")
    os.environ["MCOMP_VOLUMES"] = "bchild"
    storage.acquire(storage.build_plan()[0], "vm-b", "/lab", os.getpid())
    os.environ["MCOMP_VOLUMES"] = "bparent:rw"
    e = raises(storage.acquire, storage.build_plan()[0], "vm-a", "/lab", os.getpid())
    check("a read-write share holding another VM's folder is refused", e is not None, e)
    storage.release_locks("vm-b", "/lab")
    img = os.path.join(parent, "inner.img")
    with open(img, "wb") as f:
        f.truncate(16 << 20)
    storage.reg_save("volume", {"name": "binner", "kind": "disk", "path": img, "uuid": "11111111-2222-4333-8444-555555555555",
                                "created": "x"})
    os.environ["MCOMP_VOLUMES"] = "bparent:rw"
    items, problems, _ = storage.build_plan()
    check("a folder holding a disk image can't be shared at all (whatever holds what, and when)",
          not items and problems, (items, problems))
    storage.reg_delete("volume", "binner")
    os.environ["MCOMP_VOLUMES"] = "bchild"
    items = storage.build_plan()[0]
    os.rename(child, child + "-was")
    os.makedirs(child)
    changed = storage.changed_items(items)
    check("a folder replaced after it was checked is noticed (start stops the VM)", changed, changed)
    os.environ["MCOMP_VOLUMES"] = ""


def test_watcher_started_first():
    """Audit F6 (folders): the watcher starts with the VM, before the VM is asked anything, or the VM stops."""
    root = os.path.join(TMP, "first.noindex")
    os.makedirs(root)
    quiet(storage.cmd_volume_create, Args(name="wfirst", folder=root, size=None, dir=None))
    os.environ["MCOMP_VOLUMES"] = "wfirst:rw"
    with open(os.path.join(TMP, "ssh", "guest-features"), "w") as f:
        f.write("storage=1\n")
    vm = subprocess.Popen(["sleep", "60"])
    open(os.path.join(TMP, "run", "lume.pid"), "w").write(str(vm.pid))
    try:
        quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        real, said = storage.watcher_start, io.StringIO()
        storage.watcher_start = lambda: 0
        try:
            rc = quiet(storage.cmd_started, Args(pid=vm.pid, running=False))
            os.rename(root, root + ".was")
            os.makedirs(root)
            with contextlib.redirect_stderr(said):
                again = quiet(storage.cmd_started, Args(pid=vm.pid, running=False))
            os.rmdir(root)
            os.rename(root + ".was", root)
        finally:
            storage.watcher_start = real
        check("if the watcher can't start, start fails (and stops the VM)", rc != 0, rc)
        check("...and names a folder that was replaced since it was checked", again == rc and "'wfirst'" in said.getvalue()
              and "changed after it was checked" in said.getvalue(), (again, said.getvalue()))
        rc = quiet(storage.cmd_started, Args(pid=vm.pid, running=False))
        pid = storage.watcher_alive()
        check("the watcher starts when the VM's process does, before the VM is asked to mount anything",
              rc == 0 and pid, (rc, pid))
        open(os.path.join(root, "late"), "w").close()
        os.mkfifo(os.path.join(root, "pipe"))
        time.sleep(5)
        check("...and it works from then on (a FIFO goes)", not os.path.lexists(os.path.join(root, "pipe")))
        storage.MAX_WATCH_SAVED = storage.MAX_WATCH
        for i in range(12):
            os.mkfifo(os.path.join(root, f"p{i}"))
        vm.kill()
        vm.wait()
        storage.watcher_stop()
        check("the watcher stops when asked, the VM being gone", not storage.watcher_alive())
    finally:
        vm.kill()
        vm.wait()
        storage.release_locks(storage.vm_name(), storage.lab_root())
        storage.clear_state()
        os.environ["MCOMP_VOLUMES"] = ""


def test_watcher_failure_stops_vm():
    """Audit F6/F7: when protection can't run (here: over the watcher's limit), the watcher stops the VM."""
    if not hasattr(storage, "ProtectionFailure"):
        check("a protection failure stops the VM", False, "no ProtectionFailure")
        return
    root = os.path.join(TMP, "fail.noindex")
    os.makedirs(root)
    quiet(storage.cmd_volume_create, Args(name="wfail", folder=root, size=None, dir=None))
    os.environ["MCOMP_VOLUMES"] = "wfail:rw"
    vm = subprocess.Popen(["sleep", "60"])
    open(os.path.join(TMP, "run", "lume.pid"), "w").write(str(vm.pid))
    try:
        quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        for i in range(40):
            open(os.path.join(root, f"f{i}"), "w").close()
        env = dict(os.environ, MCOMP_WATCH_MAX="20")
        r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "storage.py"), "watch"], env=env,
                           capture_output=True, text=True, timeout=60)
        try:
            vm.wait(10)
            stopped = True
        except subprocess.TimeoutExpired:
            stopped = False
        check("a protection failure stops the VM (its process is ended) and says why", stopped and r.returncode != 0
              and "protection" in (r.stdout + r.stderr).lower(), (stopped, r.returncode, r.stderr[-300:]))
    finally:
        if vm.poll() is None:
            vm.kill()
        vm.wait()
        storage.release_locks(storage.vm_name(), storage.lab_root())
        storage.clear_state()
        os.environ["MCOMP_VOLUMES"] = ""


def test_vm_cant_be_told():
    """A look at the VM's process that fails is no answer, never "the VM is gone": the folder watcher keeps protecting,
    a failure still powers the VM off, and nothing starts watching, or keeps its locks, for a process it can't tell."""
    root = os.path.join(TMP, "untold.noindex")
    os.makedirs(root)
    vm = subprocess.Popen(["sleep", "300"])
    start, path, real = procinfo.start(vm.pid), os.environ["PATH"], procinfo.kernel_proc
    beat, passes = storage.beat, []

    def loop(vm_start):
        """The watcher's loop until it ends or has waited five times between passes; how many times it waited."""
        stop = {"now": False}
        passes.clear()
        storage.beat = lambda: passes.append(1) or (len(passes) >= 5 and stop.update(now=True))
        try:
            storage.watch_loop([], {}, {}, {}, {"folders": {}}, stop, vm.pid, vm_start)
        finally:
            storage.beat = beat
        return len(passes)
    try:
        os.environ["PATH"] = quiet_ps() + ":" + path
        waited = loop(start)
        check("where ps fails, the folder watcher goes on while the VM runs", waited >= 5, waited)
        procinfo.kernel_proc = lambda pid: None
        waited = loop(start)
        check("...and while the VM's process can't be told about at all", waited >= 5, waited)
        done = storage.stop_vm(vm.pid, start, grace=1)
        check("...and a protection failure still ends that process (protection that can't check fails closed)",
              done and vm_ends(vm, 5), done)
        got = {}
        os.makedirs(os.path.join(TMP, "run"), exist_ok=True)
        for name in ("another-vm", storage.vm_name()):
            run = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", "run", name])
            try:
                open(os.path.join(TMP, "run", "lume.pid"), "w").write(str(run.pid))
                quiet(storage.cmd_kill_vm, Args(grace=1))
                got[name] = vm_ends(run, 5 if name == storage.vm_name() else 0.5)
            finally:
                run.kill()
                run.wait()
        os.unlink(os.path.join(TMP, "run", "lume.pid"))
        check("...and so does a start that can't mount its storage, for this VM's run process alone (its own command line)",
              got == {"another-vm": False, storage.vm_name(): True}, got)
    finally:
        os.environ["PATH"], procinfo.kernel_proc = path, real
        vm.kill()
        vm.wait()
    check("(once the VM's process has ended, the watcher finishes at once)", loop(start) == 0, len(passes))
    other = subprocess.Popen(["sleep", "300"])
    try:
        check("another process that has the VM's pid by now is left alone",
              storage.stop_vm(other.pid, "1.000001", grace=1) is False and other.poll() is None)
        # A start that can't say which process the VM is: nothing watches, so the VM is stopped.
        root, vm = watcher_fixture("untold2")
        pidfile = os.path.join(TMP, "run", "lume.pid")
        try:
            for what, text in (("no pid file", None), ("a process that has ended", str(dead_pid()[0]))):
                os.unlink(pidfile) if text is None else open(pidfile, "w").write(text)
                try:
                    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "storage.py"), "watch"], env=dict(os.environ),
                                       capture_output=True, text=True, timeout=15)
                    got = (r.returncode != 0 and "process" in r.stderr and "Traceback" not in r.stderr, r.stderr[-300:])
                except subprocess.TimeoutExpired:
                    got = (False, "it went on watching")
                check(f"the watcher doesn't start watching without the VM's process ({what}), and says so", got[0], got[1])
            open(pidfile, "w").write(str(vm.pid))
            pid = dead_pid()[0]
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                rc = quiet(storage.cmd_started, Args(pid=pid, running=False))
            check("a start whose storage locks can't be moved to the VM's process fails (the VM is stopped): they'd soon "
                  "count as nobody's", rc != 0 and "lock" in out.getvalue(), (rc, out.getvalue()))
        finally:
            vm.kill()
            vm.wait()
            storage.watcher_stop()
            watcher_cleanup(vm)
    finally:
        other.kill()
        other.wait()

FAKE_SECURITY = """#!/bin/sh
printf '%s\\n' "$*" >> "$MCST_SEC_LOG"
case "$*" in *find-generic-password*access_key_id*-w*) echo "AKIDTESTVALUE0123456789" ;;
             *find-generic-password*secret_access_key*-w*) echo "SECRETTESTVALUE/abc+xyz0123456789" ;;
             *find-generic-password*) echo 'keychain: "x"' ;; *) ;; esac
"""
FAKE_RCLONE = """#!/bin/sh
printf '%s\\n' "$*" >> "$MCST_RC_ARGS"
env | sort >> "$MCST_RC_ENV"
case "$*" in *version*) echo "rclone v1.75.2" ;;
  *bisync*) echo "2026/01/01 NOTICE: - WARNING  New or changed in both paths       - notes.txt"
            echo "2026/01/01 NOTICE: - Path1    Renaming Path1 copy      - /x/notes.conflict1.txt"
            echo "2026/01/01 NOTICE: - WARNING  New or changed in both paths       - same.txt" ;; esac
exit 0
"""
KEY_ID, KEY_SECRET = "AKIDTESTVALUE0123456789", "SECRETTESTVALUE/abc+xyz0123456789"
FAKE_SEC_PATH = [None]


def test_s3():
    d = os.path.join(TMP, "s3fake")
    os.makedirs(d)
    sec, rcl = os.path.join(d, "security"), os.path.join(d, "rclone")
    FAKE_SEC_PATH[0] = sec
    logs = {"MCST_SEC_LOG": os.path.join(d, "sec.log"), "MCST_RC_ARGS": os.path.join(d, "rc-args.log"),
            "MCST_RC_ENV": os.path.join(d, "rc-env.log")}
    for path, text in ((sec, FAKE_SECURITY), (rcl, FAKE_RCLONE)):
        for k, v in logs.items():           # rclone runs with a clean environment: the paths go in the script
            text = text.replace(f'"${k}"', f'"{v}"')
        open(path, "w").write(text)
        os.chmod(path, 0o755)
    bad = {"a bucket name with capitals": dict(bucket="MyBucket"), "a bucket name too short": dict(bucket="ab"),
           "an endpoint that isn't a URL": dict(endpoint="s3.amazonaws.com"),
           "an endpoint with a path or query": dict(endpoint="https://x.example/?a=b"),
           "a prefix with ..": dict(prefix="a/../b"), "a bad region": dict(region="US EAST")}
    for what, over in bad.items():
        a = dict(name="s3x", s3=True, bucket="my-bucket", endpoint="https://s3.example.com", region=None, prefix=None,
                 dir=None, size=None, folder=None)
        a.update(over)
        check(f"S3 volume refused: {what}", raises(storage.cmd_volume_create, Args(**a)) is not None)
    quiet(storage.cmd_volume_create, Args(name="s3v", s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9000/",
                                          region="us-east-1", prefix="/team/work/", dir=None, size=None, folder=None))
    rec = storage.reg_load("volume", "s3v")
    check("an S3 volume: a local copy named .noindex in STORAGE_DIR, the bucket recorded, no keys in the registry",
          rec["path"].endswith("/volumes/s3v.noindex") and os.path.isdir(rec["path"]) and rec["s3"]["prefix"] == "team/work"
          and rec["s3"]["endpoint"] == "http://127.0.0.1:9000" and "key" not in json.dumps(rec).lower(), rec)
    os.environ["MCOMP_VOLUMES"] = "s3v:rw"
    items = storage.build_plan()[0]
    check("it attaches as a folder volume (its local copy), read-write when asked",
          items and items[0]["kind"] == "s3" and storage.lume_args(items) == ["--shared-dir", rec["path"] + ":rw"], items)
    os.environ["MCOMP_VOLUMES"] = ""
    open(os.path.join(rec["path"], "notes.txt"), "w").write("x")
    # unconfined here: this stand-in logs to a temporary folder, which the sandbox (checked in test_s3_sandbox) denies
    r = storage.s3_sync(rec, reason="manual", rclone=rcl, security=sec, resync=True, sandbox=False)
    check("a sync runs rclone bisync and reports the conflict it kept twice (not one that ended up identical)",
          r["ok"] and r["conflicts"] == ["notes.txt"], r)
    args = open(logs["MCST_RC_ARGS"]).read()
    renv = open(logs["MCST_RC_ENV"]).read()
    seclog = open(logs["MCST_SEC_LOG"]).read()
    check("bisync keeps both copies on a conflict (newer wins the name; the other gets a .conflictN name)",
          "--conflict-resolve newer --conflict-loser num --conflict-suffix conflict" in args and "--resync" in args, args)
    check("the keys are not in rclone's arguments", KEY_ID not in args and KEY_SECRET not in args)
    check("...nor in security's (it prints them; it isn't given them)", KEY_ID not in seclog and KEY_SECRET not in seclog)
    check("they reach rclone only in its environment, as an env-defined remote",
          f"RCLONE_CONFIG_MCS3_ACCESS_KEY_ID={KEY_ID}" in renv and f"RCLONE_CONFIG_MCS3_SECRET_ACCESS_KEY={KEY_SECRET}" in renv)
    check("rclone's environment holds nothing else of ours (no MCOMP_*, no inherited RCLONE_*)",
          "MCOMP_" not in renv and not any(l.startswith("RCLONE_") and not l.startswith(("RCLONE_CONFIG_MCS3_", "RCLONE_CONFIG="))
                                          for l in renv.splitlines()))
    conf = os.path.join(storage.state_home(), "s3", "rclone.conf")
    check("rclone.conf stays empty", os.path.getsize(conf) == 0)
    leaks = []
    for root in (storage.state_home(), os.environ["MCOMP_DATA_DUMMY"] if "MCOMP_DATA_DUMMY" in os.environ else storage.data_dir(),
                 os.environ["MCOMP_EVENTS_DIR"], os.environ["MCOMP_LOG_DIR"]):
        for dd, _, fs in os.walk(root):
            for f in fs:
                try:
                    t = open(os.path.join(dd, f), errors="replace").read()
                except OSError:
                    continue
                if KEY_ID in t or KEY_SECRET in t:
                    leaks.append(os.path.join(dd, f))
    check("no file in the registry, the data folder, the logs or the events holds a key", not leaks, leaks)
    check("rclone output is scrubbed of the keys before it's logged",
          storage.scrub(f"x {KEY_ID} y {KEY_SECRET}", (KEY_ID, KEY_SECRET)) == "x [key] y [key]")
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "storage.py"), "volume", "keys", "s3v"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True)
    check("volume keys refuses without a terminal (keys are typed at security's own prompt, never passed)",
          r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "storage.py"), "volume", "keys", "s3v", KEY_ID],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True)
    check("...and has no way to take a key on the command line", r.returncode != 0)
    test_rclone_pin()


def test_rclone_pin():
    ver = "9.9.9"
    cache = os.path.join(LAB, ".cache", f"rclone-v{ver}")
    shutil.rmtree(cache, ignore_errors=True)
    d = os.path.join(TMP, "pin")
    os.makedirs(os.path.join(d, "srv"))
    os.makedirs(os.path.join(d, "fake", f"rclone-v{ver}-osx-arm64"))
    fake = os.path.join(d, "fake", f"rclone-v{ver}-osx-arm64", "rclone")
    open(fake, "w").write(f"#!/bin/sh\necho 'rclone v{ver}'\n")
    os.chmod(fake, 0o755)
    zipname = f"rclone-v{ver}-osx-arm64.zip"
    subprocess.run(["zip", "-q", "-r", os.path.join(d, "srv", zipname), f"rclone-v{ver}-osx-arm64"], cwd=os.path.join(d, "fake"),
                   check=True)
    import hashlib
    digest = hashlib.sha256(open(os.path.join(d, "srv", zipname), "rb").read()).hexdigest()
    bin_digest = hashlib.sha256(open(fake, "rb").read()).hexdigest()       # the program inside, pinned too
    gh = tempfile.mkdtemp(prefix="mcst-g", dir="/tmp")
    try:
        def gpg(*a, **k):
            return subprocess.run(["gpg", "--batch", "--homedir", gh, *a], capture_output=True, text=True, **k)
        gpg("--passphrase", "", "--quick-gen-key", "metacomputer test signer", "ed25519", "sign", "never")
        gpg("--passphrase", "", "--quick-gen-key", "metacomputer other signer", "ed25519", "sign", "never")
        fprs = [l.split(":")[9] for l in gpg("--with-colons", "--list-keys").stdout.splitlines() if l.startswith("fpr:")]
        good, other = fprs[0], fprs[1]
        open(os.path.join(d, "sums.txt"), "w").write(f"{digest}  {zipname}\n{'0' * 64}  rclone-v{ver}-linux-arm64.zip\n")

        def sign(by, out):
            gpg("--yes", "--local-user", by, "--clearsign", "-o", out, os.path.join(d, "sums.txt"))

        def keys(fpr, out):
            open(out, "w").write(gpg("--armor", "--export", fpr).stdout)

        import http.server

        class H(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=os.path.join(d, "srv"), **k)

            def log_message(self, *_):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        def fetch(pinned_digest=digest, fpr=good, bin_pin=bin_digest):
            cfg = os.path.join(d, "pins.env")
            open(cfg, "w").write(f"RCLONE_VERSION={ver}\nRCLONE_BASE_URL={url}\nRCLONE_ZIP={zipname}\n"
                                 f"RCLONE_SHA256={pinned_digest}\nRCLONE_BIN_SHA256={bin_pin}\n"
                                 f"RCLONE_KEYS_URL={url}/KEYS\nRCLONE_SIGNING_KEY_FPR={fpr}\n"
                                 f"RUN_DIR={d}/run\nLOG_DIR={d}/logs\n")
            shutil.rmtree(cache, ignore_errors=True)
            return subprocess.run([os.path.join(LAB, "scripts", "fetch-artifacts.sh"), "rclone"], capture_output=True,
                                  text=True, env=dict(os.environ, MCOMP_CONFIG=cfg), timeout=120)

        sign(good, os.path.join(d, "srv", "SHA256SUMS"))
        keys(good, os.path.join(d, "srv", "KEYS"))
        r = fetch()
        b = os.path.join(cache, "rclone")
        check("fetch-artifacts.sh rclone installs a release signed by the pinned key with the pinned digests (zip "
              "and program), and writes no digest file beside the program", r.returncode == 0 and os.path.isfile(b)
              and not os.path.exists(b + ".sha256"), r.stdout[-300:] + r.stderr[-300:])
        if os.path.isfile(b):
            check("...and storage accepts it (against the pinned program digest)",
                  storage.verify_rclone(b, ver, bin_digest) == b)
            open(b, "a").write("# changed\n")
            check("a changed rclone binary is refused (its digest isn't the pinned one)",
                  raises(storage.verify_rclone, b, ver, bin_digest) is not None)
            check("so is one that reports another version", raises(storage.verify_rclone, b, "1.0.0") is not None)
        r = fetch(bin_pin="2" * 64)
        check("a zip whose program isn't the pinned one (RCLONE_BIN_SHA256) is refused, and nothing is installed",
              r.returncode != 0 and "RCLONE_BIN_SHA256" in (r.stdout + r.stderr) and not os.path.exists(b),
              r.stderr[-300:])
        r = fetch(pinned_digest="1" * 64)
        check("a pinned digest that differs from the signed SHA256SUMS is refused", r.returncode != 0
              and "differs" in (r.stdout + r.stderr) and not os.path.exists(b), r.stderr[-300:])
        sign(other, os.path.join(d, "srv", "SHA256SUMS"))
        keys(other, os.path.join(d, "srv", "KEYS"))
        r = fetch()
        check("SHA256SUMS signed by another key (and a key file without the pinned key) is refused",
              r.returncode != 0 and not os.path.exists(b), r.stderr[-300:])
        sign(good, os.path.join(d, "srv", "SHA256SUMS"))
        keys(good, os.path.join(d, "srv", "KEYS"))
        with open(os.path.join(d, "srv", zipname), "ab") as f:
            f.write(b"tampered")
        r = fetch()
        check("a zip that doesn't match its digest is refused", r.returncode != 0 and "mismatch" in (r.stdout + r.stderr)
              and not os.path.exists(b), r.stderr[-300:])
        srv.shutdown()
    finally:
        subprocess.run(["gpgconf", "--homedir", gh, "--kill", "all"], capture_output=True)
        shutil.rmtree(gh, ignore_errors=True)
        shutil.rmtree(cache, ignore_errors=True)


def s3_fixture(name, prefix="team"):
    quiet(storage.cmd_volume_create, Args(name=name, s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9",
                                          region=None, prefix=prefix, dir=None, size=None, folder=None))
    return storage.reg_load("volume", name)


def fake_rclone(name, script):
    """A stand-in rclone for one volume, logging to that volume's own state folder (the only place, with its
    local copy, a sandboxed rclone may write)."""
    d = storage.s3_dir(name)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(TMP, f"fake-rclone-{name}")
    log = os.path.join(d, "fake-args.log")
    open(path, "w").write("#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + log + "\n" + script)
    os.chmod(path, 0o755)
    return path, log


def test_s3_quarantine_failed_run():
    """Audit F9: what a failed run brought down reaches the shared copy too, and only with the quarantine
    attribute (the exchange marks it before it has its name there)."""
    rec, shared, sync = s3_stage("fq")
    r, _ = sync_with(rec, 'case "$1" in bisync) echo partial > "$2/partial.txt"\n'
                          '  echo "ERROR : other.bin: failed" >&2; exit 1 ;; esac\nexit 0\n')
    p = os.path.join(shared, "partial.txt")
    q = storage.get_xattr(p, storage.QUARANTINE) if os.path.exists(p) else None
    check("a file a failed sync brought down reaches the shared copy, with the quarantine attribute",
          not r["ok"] and q is not None and storage.QUAR_OK.match(q), (r.get("summary"), q))
    check("...and the failure names rclone's error line (not one character of it)", "other.bin" in r.get("error", ""),
          r.get("error"))


def test_s3_space():
    """Audit F10 (S3): no sync below the free-space reserve; transfers capped to what's above it; backups and
    entries bounded."""
    rec = s3_fixture("sp")
    rcl, log = fake_rclone("sp", "exit 0\n")
    if not hasattr(storage, "free_bytes_path"):
        check("S3 sync checks the Mac's free space (free_bytes_path)", False)
        return
    real = storage.free_bytes_path
    storage.free_bytes_path = lambda p: 1 << 20
    try:
        r = storage.s3_sync(rec, reason="manual", rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
    finally:
        storage.free_bytes_path = real
    ran = os.path.exists(log) and "bisync" in open(log).read()
    check("below the free-space reserve, the sync doesn't run, and says why", not r["ok"] and not ran
          and "free" in r.get("summary", ""), (r.get("summary"), ran))
    storage.free_bytes_path = lambda p: (12 << 30) + (5 << 20)
    try:
        r = storage.s3_sync(rec, reason="manual", rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
    finally:
        storage.free_bytes_path = real
    args = open(log).read() if os.path.exists(log) else ""
    check("above it, transfers are capped to this sync's claim: half the space above the reserve (--max-transfer)",
          f"--max-transfer {((2 << 30) + (5 << 20)) // 2}B" in args, args[-300:])
    bk = os.path.join(storage.s3_dir("sp"), "backup")
    os.makedirs(bk, exist_ok=True)
    for i in range(6):
        with open(os.path.join(bk, f"b{i}"), "wb") as f:
            f.write(b"x" * (1 << 20))
        os.utime(os.path.join(bk, f"b{i}"), (time.time() - 1000 + i, time.time() - 1000 + i))
    os.environ["MCOMP_S3_BACKUP_MAX_GB"] = str(3 / 1024)
    try:
        storage.s3_sync(rec, reason="manual", rclone=rcl, security=FAKE_SEC_PATH[0])
    finally:
        os.environ.pop("MCOMP_S3_BACKUP_MAX_GB", None)
    kept = sorted(os.listdir(bk))
    check("backups are pruned to S3_BACKUP_MAX_GB, newest kept", kept == ["b3", "b4", "b5"], kept)
    for i in range(15):
        open(os.path.join(rec["path"], f"many{i}"), "w").close()
    os.environ["MCOMP_WATCH_MAX"] = "10"
    try:
        r = storage.s3_sync(rec, reason="manual", rclone=rcl, security=FAKE_SEC_PATH[0])
    finally:
        os.environ.pop("MCOMP_WATCH_MAX", None)
    check("a local copy over the entry limit fails the sync, and says so", not r["ok"]
          and "files" in r.get("summary", ""), r.get("summary"))


def test_s3_no_auto_resync():
    """Audit F11: when rclone asks for a resync, it's never run on its own; the first sync of a copy that
    already holds files needs it asked for too."""
    rec = s3_fixture("rs")
    rcl, log = fake_rclone("rs", 'case "$*" in *--resync*|*" lsf "*) exit 0 ;; esac\n'
                                 'echo "ERROR : Bisync aborted. Must run --resync to recover." >&2\nexit 2\n')
    os.makedirs(os.path.join(storage.s3_dir("rs"), "bisync"), exist_ok=True)
    open(os.path.join(storage.s3_dir("rs"), "bisync", "x.path1.lst"), "w").close()   # not the first sync
    r = storage.s3_sync(rec, reason="interval", rclone=rcl, security=FAKE_SEC_PATH[0])
    runs = [l for l in open(log).read().splitlines() if "bisync" in l]
    check("rclone asking for a resync: no resync is run on its own", len(runs) == 1 and "--resync" not in runs[0], runs)
    check("...the sync fails and says how to resync when you choose to", not r["ok"]
          and "--resync" in r.get("summary", ""), r.get("summary"))
    rec2 = s3_fixture("fs")
    open(os.path.join(rec2["path"], "already-here.txt"), "w").write("x")
    rcl2, log2 = fake_rclone("fs", 'case "$*" in *" lsf "*) echo theirs.txt ;; esac\nexit 0\n')
    r = storage.s3_sync(rec2, reason="start", rclone=rcl2, security=FAKE_SEC_PATH[0])
    ran = os.path.exists(log2) and "--resync" in open(log2).read()
    check("the first sync of a local copy that already holds files, with files in the bucket too, waits to be asked (it could overwrite)",
          not r["ok"] and not ran and "--resync" in r.get("summary", ""), (r.get("summary"), ran))
    if "resync" in storage.s3_sync.__code__.co_varnames:
        r = storage.s3_sync(rec2, reason="manual", rclone=rcl2, security=FAKE_SEC_PATH[0], resync=True)
        args = open(log2).read()
        check("asked for, it runs with the bucket-side backup folder too", r["ok"] and "--resync" in args
              and "--backup-dir2" in args, args[-300:])


def test_s3_resync_said():
    """What asks for a resync says what becomes of the older copy: the Mac's goes to the backup folder; the bucket's does too for
    a volume with a prefix, and is lost for one on a whole bucket, unless versioning is on there."""
    for name, prefix in (("rsp", "team"), ("rsw", "")):
        rec = s3_fixture(name, prefix)
        open(os.path.join(rec["path"], "already-here.txt"), "w").write("x")
        r, log = sync_with(rec, 'case "$1" in lsf) echo theirs.txt ;; esac\nexit 0\n', resync=False)
        said = {"the first sync": r.get("summary", "")}
        _, log = sync_with(rec, 'case "$1" in bisync) : > "$5/x.path1.lst" ;; esac\nexit 0\n')
        kept = "--backup-dir2" in log
        r, _ = sync_with(rec, 'case "$1" in bisync) echo "ERROR : Bisync aborted. Must run --resync to recover." >&2; exit 2 ;; esac\n'
                              'exit 0\n', resync=False)
        said["one that rclone asks for"] = r.get("summary", "")
        told = "a prefix: the older copy is kept on either side" if prefix else \
            "a whole bucket: its older copies are lost without versioning, and it says so"
        for what, s in said.items():
            check(f"{what}, on {told}", kept == bool(prefix) and f"volume sync {name} --resync" in s and "backup folder" in s
                  and ("lost" in s and "versioning" in s and f"volume test {name}" in s) == (not prefix), (kept, s))


def test_s3_prepare_overflow():
    """Audit F7 (S3): a read-write S3 copy that the first sync grows past the watcher's limit refuses the start."""
    rec = s3_fixture("ov")
    os.environ["MCOMP_VOLUMES"] = "ov:rw"
    real_sync, real_kc = storage.s3_sync, storage.keychain_get

    def grow(rec_, **kw):
        for i in range(20):
            open(os.path.join(rec_["path"], f"dl{i}"), "w").close()
        return {"ok": True, "summary": "synced (stand-in)", "conflicts": []}
    storage.s3_sync, storage.keychain_get = grow, (lambda *a, **k: True)
    os.environ["MCOMP_WATCH_MAX"] = "10"
    try:
        e = raises(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
    finally:
        storage.s3_sync, storage.keychain_get = real_sync, real_kc
        os.environ.pop("MCOMP_WATCH_MAX", None)
        storage.release_locks(storage.vm_name(), storage.lab_root())
        storage.clear_state()
        os.environ["MCOMP_VOLUMES"] = ""
    check("an S3 copy the first sync grew past the watcher's limit refuses the start", e is not None, e)


# --- the recheck (round 2): each test fails against the code before it ---------------------------
def bound(rec):
    """A registry record with the identity of the file at its path, as `create` records it."""
    st = os.stat(rec["path"])
    return dict(rec, ident=[st.st_dev, st.st_ino])


def synth(kind, name, path, rw, exclusive=None):
    """An item as a plan makes it, without the plan's own checks (to test the lock rules alone)."""
    real = storage.canon_or_abs(path)
    lk = "folder" if kind in ("folder", "s3") else kind
    return {"kind": kind, "name": name, "path": real, "rw": rw, "lock": storage.lock_key(lk, real),
            "exclusive": rw if exclusive is None else exclusive}


def test_overlap_order():
    """Recheck P1 #3 (F5, F12): overlap decisions don't depend on order, cover a plan's own items, reference
    disks and running operations; a folder holding images can't be shared at all; an image is never reached
    through a link; a new image can't go into a folder volume."""
    pid = os.getpid()
    base = os.path.join(TMP, "order")
    parent = os.path.join(base, "parent.noindex")
    sub = os.path.join(parent, "sub")
    os.makedirs(sub)
    img = os.path.join(parent, "vol.img")
    with open(img, "wb") as f:
        f.truncate(16 << 20)
    rec = bound({"name": "ordvol", "kind": "disk", "path": img, "uuid": "11111111-2222-4333-8444-666666666666",
                 "created": "x"})
    storage.reg_save("volume", rec)
    W = synth("folder", "around", parent, True)
    with storage.reserved([rec], "checkpoint"):
        e = raises(storage.acquire, [W], "vm-late", "/lab", pid)
    storage.release_locks("vm-late", "/lab")
    check("while an operation holds a disk image, a read-write folder around it is refused (the order that "
          "lets the guest swap the image mid-checkpoint)", e is not None, e)
    got = storage.acquire([W], "vm-late", "/lab", pid)
    check("(without the reservation, the same item is taken: the refusal above was the reservation's)", bool(got), got)
    e = raises(storage.acquire, [synth("disk", "ordvol", img, True)], "vm-d", "/lab", pid)
    check("...and the disk inside it is refused while that folder is held", e is not None, e)
    storage.release_locks("vm-late", "/lab")
    storage.release_locks("vm-d", "/lab")
    inner = synth("folder", "inner", sub, False)
    for what, items in (("a read-write folder and a folder inside it", [W, inner]),
                        ("...listed the other way round", [inner, W]),
                        ("a read-write folder and a disk image inside it", [W, synth("disk", "ordvol", img, True)])):
        e = raises(storage.acquire, items, "vm-p", "/lab", pid)
        storage.release_locks("vm-p", "/lab")
        check(f"one start holding {what} is refused", e is not None, e)
    other1, other2 = os.path.join(base, "o1.noindex"), os.path.join(base, "o2")
    os.makedirs(other1)
    os.makedirs(other2)
    got = storage.acquire([synth("folder", "o1", other1, True), synth("folder", "o2", other2, False)], "vm-p2", "/lab", pid)
    storage.release_locks("vm-p2", "/lab")
    check("(a start of unrelated folders is taken)", len(got) == 2, got)
    refdir = os.path.join(base, "refs")
    os.makedirs(refdir)
    refimg = os.path.join(refdir, "r.iso")
    with open(refimg, "wb") as f:
        f.write(b"\0" * 65536)
    storage.reg_save("refdisk", bound({"name": "ordref", "kind": "refdisk", "path": refimg,
                                       "uuid": "11111111-2222-4333-8444-777777777777", "created": "x"}))
    os.environ.update(MCOMP_VOLUMES="", MCOMP_REFDISKS="ordref")
    try:
        items = storage.build_plan()[0]
        storage.acquire(items, "vm-r", "/lab", pid)
        recorded = any(r.get("kind") == "refdisk" and r.get("vm") == "vm-r" for r in storage.all_locks())
        check("a VM's reference disk gets a record of its own (shared)", recorded)
        e = raises(storage.acquire, [synth("folder", "around-ref", refdir, True)], "vm-s", "/lab", pid)
        check("...so a read-write folder around a reference disk a VM has is refused", e is not None, e)
        e2 = raises(storage.acquire, items, "vm-r2", "/lab", pid)
        check("(another VM can still attach the same reference disk)", e2 is None, e2)
    finally:
        for v in ("vm-r", "vm-r2", "vm-s"):
            storage.release_locks(v, "/lab")
        os.environ["MCOMP_REFDISKS"] = ""
    e = raises(storage.check_shareable_id, parent)
    check("a folder holding a registered disk image can't be shared at all (a VM writing there could swap it)",
          e is not None and "image" in e, e)
    check("...nor its parent", raises(storage.check_shareable_id, base) is not None)
    check("(a folder inside it, beside the image, still can)", raises(storage.check_shareable_id, sub) is None)
    private = os.path.join(base, "private.db")
    with open(private, "wb") as f:
        f.write(b"PRIVATE")
        f.truncate(16 << 20)
    os.rename(img, img + "-was")
    os.symlink(private, img)
    os.environ["MCOMP_VOLUMES"] = "ordvol"
    try:
        items, problems, _ = storage.build_plan()
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        os.unlink(img)
        os.rename(img + "-was", img)
    check("a disk image swapped for a link to another file isn't followed: that start is refused",
          problems and not any(storage.fold(it.get("path", "")) == storage.fold(storage.canon_or_abs(private))
                               for it in items), (items, problems))
    fv = os.path.join(base, "fv.noindex")
    os.makedirs(fv)
    quiet(storage.cmd_volume_create, Args(name="ordfv", folder=fv, size=None, dir=None))
    e = raises(storage.cmd_volume_create, Args(name="ordimg", size="16M", dir=fv, folder=None, s3=False))
    check("a new image can't go into a folder volume (--dir inside one)", e is not None
          and not os.path.exists(os.path.join(fv, "ordimg.img")), e)
    for n in ("ordvol", "ordfv"):
        storage.reg_delete("volume", n)
    storage.reg_delete("refdisk", "ordref")


def test_reservation_lifetimes():
    """Recheck #12 (F12): a delete holds its reservation until the registry entry is gone; checkpoint delete takes
    its turn with save and restore of the same checkpoint, and needs none of its volumes."""
    rec = make_volume("lifevol")
    seen = []
    real = storage.reg_delete

    def spy(kind, name):
        if name == "lifevol":
            seen.append(storage.holder_of(rec["path"], "disk") is not None)
        return real(kind, name)
    storage.reg_delete = spy
    try:
        quiet(storage.cmd_volume_delete, Args(name="lifevol", yes=True))
    finally:
        storage.reg_delete = real
    check("volume delete holds its reservation until the registry entry is gone", seen and all(seen), seen)
    rec = make_volume("ckvol")
    os.environ["MCOMP_VOLUMES"] = "ckvol"
    try:
        quiet(checkpoint, Args(op="save", name="lc1"))
        man = storage.ckpt_manifest(storage.vm_name(), "lc1")
        snap = snapshot_of("ckvol", "lc1")
        with storage.reserved([], "restore", [storage.ckpt_item(storage.vm_name(), "lc1")]):
            e = raises(checkpoint, Args(op="delete", name="lc1"))
        check("checkpoint delete is refused while a restore holds the checkpoint (it would pull the snapshot away)",
              e is not None and os.path.exists(man) and os.path.exists(snap), e)
        lock = {"kind": "disk", "name": "ckvol", "path": rec["path"], "lock": storage.lock_key("disk", rec["path"])}
        storage.acquire([lock], "testvm", "/lab", os.getpid())
        e = raises(checkpoint, Args(op="delete", name="lc1"))
        check("...and goes ahead while a VM runs with its volume: the snapshot and the list go, the volume and its lock stay",
              e is None and not os.path.exists(man) and not os.path.exists(snap) and os.path.exists(rec["path"])
              and (storage.holder_of(rec["path"], "disk") or {}).get("vm") == "testvm", e)
        storage.release_locks("testvm", "/lab")
        # Saved again without a volume it had, which another VM runs with: that one's snapshot goes, nothing else of it.
        make_volume("ckvol2")
        quiet(checkpoint, Args(op="save", name="lc2"))
        snap = snapshot_of("ckvol", "lc2")
        storage.acquire([lock], "another-vm", "/lab", os.getpid())
        os.environ["MCOMP_VOLUMES"] = "ckvol2"
        e = raises(quiet, lambda: checkpoint(Args(op="save", name="lc2")))
        check("...and so does a save that leaves out a volume another VM runs with", e is None and not os.path.exists(snap)
              and os.path.exists(snapshot_of("ckvol2", "lc2")), e)
        storage.release_locks("another-vm", "/lab")
        # One of two snapshots can't go: neither does, nor the list.
        os.environ["MCOMP_VOLUMES"] = "ckvol ckvol2"
        quiet(checkpoint, Args(op="save", name="lc2"))
        man, snaps = storage.ckpt_manifest(storage.vm_name(), "lc2"), [snapshot_of(v, "lc2") for v in ("ckvol", "ckvol2")]
        os.chflags(snaps[1], stat.UF_IMMUTABLE)
        e = raises(checkpoint, Args(op="delete", name="lc2"))
        check("...and one with a snapshot that can't be deleted is refused whole, naming it", e is not None and snaps[1] in e
              and all(map(os.path.exists, snaps + [man])), (e, [os.path.exists(p) for p in snaps + [man]]))
        os.chflags(snaps[1], 0)
        quiet(checkpoint, Args(op="delete", name="lc2"))
        check("(with nothing in its way, it deletes)", not any(map(os.path.exists, snaps + [man])))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""


def test_link_rules():
    """Recheck #4: a link is kept only when its text can't lead out of the folder, chains included."""
    root = os.path.join(TMP, "links.noindex")
    os.makedirs(os.path.join(root, "sub"))
    outside = os.path.join(TMP, "outside")
    os.makedirs(outside, exist_ok=True)
    open(os.path.join(outside, "secret"), "w").write("outside the share\n")
    open(os.path.join(root, "f"), "w").write("inside\n")
    open(os.path.join(root, "sub", "f"), "w").write("inside\n")
    links = {"a": ".", "leak": "a/../outside", "abs": root + "/../../private", "ok": "sub/f", "sub/up": "../f",
             "sub/up2": "../../outside/secret", "sub/dotted": "./../sub/f"}
    for rel, target in links.items():
        os.symlink(target, os.path.join(root, rel))
    check("(the chain really leads out: leak resolves outside the folder)",
          not storage.inside(os.path.realpath(os.path.join(root, "leak")), os.path.realpath(root)))
    try:
        protect_once(root)
    except Exception as e:  # noqa: BLE001
        print(f"  (the pass raised {e!r})")
    gone = {rel for rel in links if not os.path.lexists(os.path.join(root, rel))}
    check("a ..-step after a name (a -> ., leak -> a/../outside) is removed", "leak" in gone, gone)
    check("an absolute target is removed, even one spelled from the folder's own path (ROOT/../..)", "abs" in gone, gone)
    check("climbing above the folder from a subfolder is removed", "sub/up2" in gone, gone)
    check("links that can only stay inside are kept (a -> ., ok -> sub/f, sub/up -> ../f, ./../sub/f)",
          not gone & {"a", "ok", "sub/up", "sub/dotted"}, gone)


def test_quoted_keys():
    """Recheck #10 (F13): a quoted key is its exact text; one that differs from a known key by a space or an
    invisible character grants nothing."""
    m = 'resources:\n  "files ":\n    write:\n      - {dir: /data, recursive: true}\n'

    def grants(text):
        try:
            return storage.manifest_dirs(text)[1]
        except storage.ManifestError:
            return []
    check('the quoted key "files " grants nothing (it isn\'t files)', grants(m) == [], grants(m))
    check("(the same manifest with files: grants /data)", grants(m.replace('"files "', "files")) == [("/data", True)])
    check('("files" quoted exactly is files)', grants(m.replace('"files "', '"files"')) == [("/data", True)])
    for odd in ('" files"', "'files​'", '"fi\\\\les"', '"resources"'):
        text = m.replace('"files "', odd)
        check(f"an odd key ({odd}) grants nothing", grants(text) == [], grants(text))
    flow = 'resources:\n  files:\n    write:\n      - {"dir ": /data, recursive: true}\n'
    check('a flow mapping\'s "dir " key isn\'t dir', grants(flow) == [], grants(flow))


def test_copy_bounds():
    """Recheck #11: a copy that can't be a clone (another filesystem) stays sparse, stops at the size that was
    checked, and packing a reference disk is refused when its files, at full size, don't fit above the reserve."""
    dmg, mnt = os.path.join(TMP, "xdev.dmg"), os.path.join(TMP, "xdev-mnt")
    os.makedirs(mnt)
    r = subprocess.run(["hdiutil", "create", "-quiet", "-size", "64m", "-fs", "APFS", "-volname", "mcxdev", dmg],
                       capture_output=True, text=True)
    r2 = subprocess.run(["hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", mnt, dmg], capture_output=True,
                        text=True) if r.returncode == 0 else r
    if r2.returncode != 0:
        print(f"SKIP the cross-filesystem copy checks (hdiutil: {(r.stderr + r2.stderr).strip()[:200]})")
        return
    try:
        src = os.path.join(mnt, "sparse.bin")
        with open(src, "wb") as f:
            f.truncate(2 << 30)
            f.seek(1 << 30)
            f.write(b"D" * 4096)
        out = os.path.join(TMP, "xdev-out")
        os.makedirs(out)
        dfd = os.open(out, storage.DIR_NOFOLLOW)
        sfd = os.open(src, storage.FILE_NOFOLLOW)
        try:
            check("(the source and the copy are on different filesystems)",
                  os.fstat(sfd).st_dev != os.fstat(dfd).st_dev)
            storage.copy_from_fd(sfd, dfd, "copy.bin", os.fstat(sfd))
        finally:
            os.close(sfd)
        cst = os.stat(os.path.join(out, "copy.bin"))
        check("across filesystems, a sparse file's copy stays sparse (2 GiB long, a few KiB used)",
              cst.st_size == 2 << 30 and cst.st_blocks * 512 < 64 << 20, (cst.st_size, cst.st_blocks * 512))
        grow = os.path.join(mnt, "grow.bin")
        with open(grow, "wb") as f:
            f.write(b"a" * (1 << 20))
        sfd = os.open(grow, storage.FILE_NOFOLLOW)
        try:
            st = os.fstat(sfd)
            with open(grow, "ab") as f:
                f.write(b"b" * (1 << 20))              # the guest, between the check and the copy
            storage.copy_from_fd(sfd, dfd, "grow.bin", st)
        finally:
            os.close(sfd)
            os.close(dfd)
        check("...and copies no further than the size that was checked",
              os.path.getsize(os.path.join(out, "grow.bin")) == 1 << 20, os.path.getsize(os.path.join(out, "grow.bin")))
        pack = os.path.join(mnt, "pack")
        os.makedirs(pack)
        with open(os.path.join(pack, "huge.bin"), "wb") as f:
            f.truncate(2 << 30)
        free = storage.free_bytes_path(storage.data_dir() if os.path.isdir(storage.data_dir()) else TMP)
        os.environ["MCOMP_IMPORT_MIN_FREE_GB"] = str((free - (1 << 30)) / (1 << 30))
        try:
            e = raises(storage.cmd_refdisk_create, Args(name="xbig", src=pack, dir=None))
        finally:
            os.environ.pop("MCOMP_IMPORT_MIN_FREE_GB", None)
        iso = os.path.join(storage.data_dir(), "refdisks", "xbig.iso")
        check("a reference disk whose files (at full size) don't fit above the reserve is refused before packing",
              e is not None and not os.path.exists(iso), e)
        if os.path.exists(iso):
            os.chmod(iso, 0o600)
            os.unlink(iso)
            storage.reg_delete("refdisk", "xbig")
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", "-force", mnt], capture_output=True)


class _FakeEntry:
    def __init__(self, name):
        self.name = name


def test_watch_bounds():
    """Recheck #8 (F7): a folder is counted while it's listed, a pass is bounded in time, and the supervisor
    checks free space on its own."""
    yields = [0]

    class Endless:
        def __init__(self):
            self.i = 0

        def __iter__(self):
            return self

        def __next__(self):
            self.i += 1
            yields[0] += 1
            if self.i > 100000:
                raise StopIteration
            return _FakeEntry(f"e{self.i}")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def close(self):
            pass
    fd = os.open(TMP, os.O_RDONLY | os.O_DIRECTORY)
    real = os.scandir
    os.scandir = lambda arg=None: Endless()
    try:
        try:
            storage.walk_fd(fd, lambda *a: None, limit=10)
        except storage.ProtectionFailure:
            pass
    finally:
        os.scandir = real
    check("a huge folder fails at the limit while it's listed (not after all of it is read)", yields[0] <= 11, yields[0])
    try:
        storage.walk_fd(fd, lambda *a: None, deadline=time.monotonic() - 1)
        ok = False
    except storage.ProtectionFailure:
        ok = True
    except TypeError:
        ok = False
    check("a pass that runs past its time limit fails (the VM is stopped)", ok)
    if hasattr(storage, "supervise"):
        r, w = os.pipe()
        real_free = storage.free_bytes_at
        storage.free_bytes_at = lambda f: 1 << 20
        try:
            t0 = time.monotonic()
            why = storage.supervise(r, 0, "", [fd])
            took = time.monotonic() - t0
        finally:
            storage.free_bytes_at = real_free
            os.close(r)
            os.close(w)
        check("the supervisor checks free space on its own, twice a second, and stops the VM below the reserve",
              why and "free" in why and took < 3, (why, took))
    else:
        check("the supervisor checks free space on its own", False, "no supervisor")
    os.close(fd)


def watcher_fixture(name):
    root = os.path.join(TMP, f"{name}.noindex")
    os.makedirs(root)
    quiet(storage.cmd_volume_create, Args(name=name, folder=root, size=None, dir=None))
    os.environ["MCOMP_VOLUMES"] = f"{name}:rw"
    with open(os.path.join(TMP, "ssh", "guest-features"), "w") as f:
        f.write("storage=1\n")
    vm = subprocess.Popen(["sleep", "120"])
    open(os.path.join(TMP, "run", "lume.pid"), "w").write(str(vm.pid))
    quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
    return root, vm


def watcher_cleanup(vm, *procs):
    for p in procs:
        if p and p.poll() is None:
            try:
                p.send_signal(signal.SIGCONT)
            except OSError:
                pass
            p.kill()
            p.wait()
    if vm.poll() is None:
        vm.kill()
    vm.wait()
    storage.release_locks(storage.vm_name(), storage.lab_root())
    storage.clear_state()
    os.environ["MCOMP_VOLUMES"] = ""


def vm_ends(vm, seconds):
    try:
        vm.wait(seconds)
        return True
    except subprocess.TimeoutExpired:
        return False


def watching(**env_):
    """`storage.py watch` in a process of its own, once its first pass is done."""
    w = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "storage.py"), "watch"], env=dict(os.environ, **env_),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up = until(lambda: any(f.get("last_scan") for f in ((storage.read_json(storage.watch_stats_path()) or {}).get("folders") or
                                                        {}).values())
               and storage.read_json(storage.watch_stats_path()).get("pid") == w.pid)
    check("(the watcher is running)", up and w.poll() is None, up)
    return w


def quarantined(path):
    return bool(storage.QUAR_OK.match(storage.get_xattr(path, storage.QUARANTINE) or b""))


def test_watcher_told_to_end():
    """The folder watcher told to end (a kill, a cleanup) while the VM runs goes on: it ends when the VM does."""
    root, vm = watcher_fixture("wterm")
    w = None
    try:
        w = watching()
        for sig in (signal.SIGTERM, signal.SIGINT):
            w.send_signal(sig)
            new = os.path.join(root, f"after-{sig}")
            with open(new, "w") as f:
                f.write("written by the VM\n")
            check(f"the watcher told to end ({signal.Signals(sig).name}) while the VM runs: what the VM writes next is still "
                  "quarantined, and the VM runs on", until(lambda: quarantined(new)) and w.poll() is None and vm.poll() is None,
                  (w.poll(), vm.poll()))
        last = os.path.join(root, "last")
        with open(last, "w") as f:
            f.write("written right before the VM went\n")
        vm.kill()
        vm.wait()
        st = {}
        check("...and it ends by itself once the VM's process is gone, after a last pass, with no failure reported",
              vm_ends(w, 15) and w.returncode == 0 and quarantined(last)
              and "failed" not in (st := storage.read_json(storage.watch_stats_path())), (w.poll(), st))
    finally:
        watcher_cleanup(vm, w)


def test_start_after_crash():
    """The computer crashed and is started again at once, while the watcher of the run before still waits between two
    passes: that one makes its last pass first, and the new run gets a watcher of its own."""
    root, vm = watcher_fixture("wcrash")
    w = vm2 = other = None
    try:
        w = watching()
        with open(os.path.join(root, "last"), "w") as f:
            f.write("written right before the crash\n")
        vm.kill()
        vm.wait()
        quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        check("a start right after a crash: what the VM wrote last is checked before it counts as what was there",
              quarantined(os.path.join(root, "last")) and "last" in (storage.read_json(storage.snap_path("wcrash")) or {}),
              storage.read_json(storage.snap_path("wcrash")))
        vm2 = subprocess.Popen(["sleep", "120"])
        with open(os.path.join(TMP, "run", "lume.pid"), "w") as f:
            f.write(str(vm2.pid))
        rc = quiet(storage.cmd_started, Args(pid=vm2.pid, running=False))
        pid = storage.watcher_alive()
        check("...and the new run has a watcher of its own", rc == 0 and pid not in (0, w.pid), (rc, pid, w.pid))
        with open(os.path.join(root, "next"), "w") as f:
            f.write("written by the new run\n")
        check("...which goes on, and checks what it writes", until(lambda: quarantined(os.path.join(root, "next")), 20)
              and storage.watcher_alive() == pid, (pid, storage.watcher_alive()))
        check("start again finds that watcher, and starts no other", storage.watcher_start() == pid)
        vm3 = subprocess.Popen(["sleep", "120"])
        try:
            with open(os.path.join(TMP, "run", "lume.pid"), "w") as f:
                f.write(str(vm3.pid))
            pid3 = storage.watcher_start()
            check("a watcher that was there before this run's process isn't taken for this run's", pid3 not in (0, pid),
                  (pid, pid3))
            vm2.kill()
            vm2.wait()
            check("...and ending, it leaves the new one's pid file", until(
                lambda: "storage.py watch" not in storage.command_of(pid), 15) and storage.watcher_alive() == pid3,
                  storage.watcher_alive())
        finally:
            vm3.kill()
            vm3.wait()
        storage.watcher_stop()
        # The pid in the file is another computer's watcher by now.
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "storage.py watch"])
        with open(storage.watcher_pid_path(), "w") as f:
            f.write(str(other.pid))
        os.utime(storage.watcher_pid_path(), (time.time() - 3600,) * 2)
        until(lambda: "storage.py watch" in storage.command_of(other.pid))
        check("a pid file whose pid is another computer's watcher by now names none, and that one is left alone",
              storage.watcher_alive() == 0 and storage.watcher_stop() is not False and other.poll() is None, other.poll())
        os.unlink(storage.watcher_pid_path())
    finally:
        for p in (vm2, other):
            if p:
                p.kill()
                p.wait()
        storage.watcher_stop()
        watcher_cleanup(vm, w)


def test_last_pass_missing():
    """The watcher of a read-write folder ended without its last pass (killed, cut short, out of time): stop makes it late, or
    the next start with the folder does. Nothing that the VM wrote becomes the Mac's own by that, and nothing that the user
    made there meanwhile is deleted."""
    told = os.environ["MCOMP_LOG_DIR"]                  # (events.jsonl)

    def failures():
        out = 0
        for d, _, fs in os.walk(told):
            for f in fs:
                with open(os.path.join(d, f), errors="replace") as g:
                    out += g.read().count("storage_protection_failed")
        return out

    def write(root, name):
        with open(os.path.join(root, name), "w") as f:
            f.write("written by the VM\n")
        return os.path.join(root, name)

    def run(fn, *a, **k):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
            try:
                rc = fn(*a, **k)
            except storage.StorageError as e:
                return "refused", str(e)
        return rc, err.getvalue()

    def end(vm, w):
        """The VM goes, and its watcher and supervisor with it, before they've noticed."""
        kin = [int(x) for x in subprocess.run(["pgrep", "-P", str(w.pid)], capture_output=True, text=True).stdout.split()]
        w.send_signal(signal.SIGSTOP)
        vm.kill()
        vm.wait()
        for q in kin:
            os.kill(q, signal.SIGKILL)
        w.kill()
        w.wait()

    def release(quiet_=True):
        return run(storage.cmd_release, Args(quiet=quiet_))

    def prepare(volumes=None):
        """A start that attaches these VOLUMES (None: --no-volumes)."""
        os.environ["MCOMP_VOLUMES"] = volumes or ""
        got = run(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=volumes is None))
        storage.release_locks(storage.vm_name(), storage.lab_root())
        return got

    def notes():
        return [f for f in os.listdir(os.path.join(TMP, "run")) if f.startswith("storage-unchecked-")]

    def cut_off(name, *more):
        """A run whose watcher was gone before its last pass: what the Mac had there, what the VM wrote last."""
        root, vm = watcher_fixture(name)
        with open(os.path.join(root, "mine"), "w") as f:
            f.write("the Mac's own, there before\n")
        os.environ["MCOMP_VOLUMES"] = " ".join([f"{name}:rw", *(f"{m}:rw" for m in more)])
        quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        w = watching()
        w.send_signal(signal.SIGSTOP)
        new = write(root, "later")
        end(vm, w)
        return root, vm, w, new

    for by in ("stop", "start"):
        root, vm, w, new = cut_off(f"wmiss{by}")
        try:
            # What's there by now may be the user's, who has the folder to work in since the VM is gone.
            os.symlink("/etc/hosts", os.path.join(root, "out"))
            os.symlink("later", os.path.join(root, "within"))
            os.mkfifo(os.path.join(root, "pipe"))
            for name, mode in (("only-read", 0o444), ("no-access", 0)):
                os.chmod(write(root, name), mode)
            os.chflags(write(root, "held"), stat.UF_IMMUTABLE)
            rc, said = release() if by == "stop" else prepare(f"wmiss{by}:rw")
            os.chflags(os.path.join(root, "held"), 0)
            kept = (os.path.islink(os.path.join(root, "out")) and stat.S_ISFIFO(os.lstat(os.path.join(root, "pipe")).st_mode)
                    and [stat.S_IMODE(os.lstat(os.path.join(root, n)).st_mode) for n in ("only-read", "no-access")] == [0o444, 0]
                    and not [n for n in os.listdir(root) if n.endswith(".link-removed.txt")])
            os.chmod(os.path.join(root, "no-access"), 0o600)
            check(f"the watcher was gone before its last pass: {by} makes it late, and quarantines what's new or changed", rc == 0
                  and all(quarantined(p) for p in (new, *(os.path.join(root, n) for n in ("only-read", "no-access"))))
                  and not quarantined(os.path.join(root, "mine")) and notes() == [], (rc, said, notes()))
            check("...it deletes and changes nothing else, and names what leads out, isn't a file or couldn't be marked", kept
                  and all(x in said for x in ("out (a link to /etc/hosts)", "pipe (a socket, a FIFO", "held (it couldn't be")
                          ) and "within" not in said, (kept, said, os.listdir(root)))
        finally:
            watcher_cleanup(vm, w)

    # What can't be checked is said, waits for the start that attaches it read-write, and is checked by that one.
    os.makedirs(os.path.join(TMP, "wother.noindex"))
    quiet(storage.cmd_volume_create, Args(name="wother", folder=os.path.join(TMP, "wother.noindex"), size=None, dir=None))
    root, vm, w, new = cut_off("wwaits", "wother")
    other = write(os.path.join(TMP, "wother.noindex"), "from-the-vm")
    real = storage.MAX_WATCH
    try:
        for i in range(8):
            write(root, f"f{i}")
        storage.MAX_WATCH = 4
        rc, said = release()
        check("two folders, one of which can't be checked: that's said, naming it, and the other one is done", rc == 0
              and "'wwaits'" in said and root in said and not quarantined(new) and quarantined(other) and len(notes()) == 1
              and not any(storage.same_holder(r, storage.vm_name(), storage.lab_root()) for r in storage.all_locks()), (rc, said, notes()))
        mine = write(os.path.dirname(other), "of-the-mac")
        rc, said = prepare("wwaits:rw")
        check("...a start with it read-write refuses while it can't be", rc == "refused" and "'wwaits'" in said and "read-only" in said,
              (rc, said))
        storage.MAX_WATCH = real
        looked, walk = [], storage.walk_dir
        storage.walk_dir = lambda p, *a, **k: looked.append(p) or walk(p, *a, **k)
        try:
            got = [prepare(None), prepare(None)]
        finally:
            storage.walk_dir = walk
        check("...a start without it goes ahead, doesn't look at the folder, and it isn't forgotten", [g[0] for g in got] == [0, 0]
              and not looked and len(notes()) == 1 and not quarantined(new), (got, looked, notes()))
        rc, said = prepare("wwaits:rw wother:rw")
        check("...the next one with it read-write checks it, and leaves the one that was done alone", rc == 0 and quarantined(new)
              and not quarantined(mine) and notes() == [], (rc, said, notes()))
    finally:
        storage.MAX_WATCH = real
        watcher_cleanup(vm, w)

    root, vm, w, new = cut_off("wnosnap")
    try:
        os.unlink(storage.snap_path("wnosnap"))
        rc, said = prepare("wnosnap:rw")
        check("what was there before isn't known any more: all of it counts as new, and the start goes ahead", rc == 0 and quarantined(new)
              and quarantined(os.path.join(root, "mine")) and "isn't known" in said and notes() == [], (rc, said))
    finally:
        watcher_cleanup(vm, w)

    root, vm, w, new = cut_off("wtaken")
    try:
        it = storage.load_state()["items"][0]
        storage.release_locks(storage.vm_name(), storage.lab_root())
        storage.acquire([it], "another-vm", storage.lab_root(), os.getpid())
        rc, said = release()
        check("another VM has the folder by now: stop leaves it alone and says so", rc == 0 and "another-vm" in said and not quarantined(new)
              and len(notes()) == 1, (rc, said, notes()))
        storage.release_locks("another-vm", storage.lab_root())
        os.rename(root, root + ".away")
        os.mkdir(root)
        rc, said = prepare("wtaken:rw")
        check("another folder is at its place: that's named, not passed over", rc == 0 and "another folder is at" in said
              and root in said and len(notes()) == 1 and os.path.join(TMP, "run", notes()[0]) in said, (rc, said, notes()))
        os.unlink(os.path.join(TMP, "run", notes()[0]))
    finally:
        storage.release_locks("another-vm", storage.lab_root())
        watcher_cleanup(vm, w)

    # A last pass that takes longer than a pass may, over a folder whose drive is nearly full.
    before = failures()
    root, vm = watcher_fixture("wslow")
    slow = ("import os, sys, time\nsys.path.insert(0, %r)\nimport storage, procinfo\nreal = storage.protect_fd\n"
            "def slow(*a, **k):\n"
            "    if procinfo.whether(%d, %r) == procinfo.GONE:\n        time.sleep(3)\n"
            "    return real(*a, **k)\n"
            "storage.protect_fd = slow\nsys.exit(storage.main(['watch']))\n")
    w = None
    try:
        code = slow % (os.path.join(LAB, "lib"), vm.pid, procinfo.start(vm.pid))
        w = subprocess.Popen([sys.executable, "-c", code, "storage.py watch"], env=dict(os.environ, MCOMP_WATCH_PASS_MAX="2"),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until(lambda: (storage.read_json(storage.watch_stats_path()) or {"folders": {"wslow": {}}})["folders"]["wslow"].get("last_scan"))
        w.send_signal(signal.SIGSTOP)
        new = write(root, "last")
        vm.kill()
        vm.wait()
        w.send_signal(signal.SIGCONT)
        rc, said = run(storage.cmd_release, Args(quiet=False))
        check("the last pass takes longer than a pass may while the VM runs: it's made all the same, and no failure is reported",
              rc == 0 and quarantined(new) and failures() == before, (rc, said, failures(), before))
    finally:
        watcher_cleanup(vm, w)
    root, vm = watcher_fixture("wfullend")
    try:
        new = write(root, "last")
        fd, real_free = os.open(root, os.O_RDONLY), storage.free_bytes_at
        r, wr = os.pipe()
        vm_start = procinfo.start(vm.pid)
        vm.kill()
        vm.wait()
        storage.free_bytes_at = lambda f: 1 << 20
        os.close(wr)
        try:
            why = storage.supervise(r, vm.pid, vm_start, [fd])
            storage.watch_loop([{"name": "wfullend", "path": root}], {"wfullend": (fd, root)}, {"wfullend": {}}, {"wfullend": set()},
                               {"folders": {"wfullend": {"quarantined": 0, "restored": 0, "links_removed": 0, "special_removed": 0}}},
                               {"now": False}, vm.pid, vm_start)
        except storage.ProtectionFailure as e:
            why = str(e)
        finally:
            storage.free_bytes_at = real_free
            os.close(r)
            os.close(fd)
        check("once the VM is gone, a full drive or a watcher that's gone is no failure of its protection: nothing can fill it",
              why is None and quarantined(new), why)
    finally:
        watcher_cleanup(vm)

    # One that got stuck in its last pass (a drive that doesn't answer) is ended, and no failure of the VM's protection.
    before = failures()
    root, vm = watcher_fixture("wstucklast")
    w = None
    try:
        w = watching(MCOMP_WATCH_STALL_MAX="2")
        w.send_signal(signal.SIGSTOP)
        new = write(root, "last")
        vm.kill()
        vm.wait()
        rc, said = run(storage.cmd_release, Args(quiet=True))
        check("the watcher got stuck in its last pass: letting the storage go says that it wasn't made, doesn't get stuck like "
              "it, and nothing reports a failure", rc == 0 and "'wstucklast'" in said and "stuck" in said and not quarantined(new)
              and failures() == before, (rc, said, failures(), before))
        rc, said = run(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        check("...and the next start makes it", rc == 0 and quarantined(new), (rc, said))
    finally:
        watcher_cleanup(vm, w)
    root, vm = watcher_fixture("wstuckfirst")
    w = subprocess.Popen(["/bin/sh", "-c", "trap '' TERM; echo up; exec sleep 300"], stdout=subprocess.PIPE)
    w.stdout.readline()
    real, limit = storage.watcher_alive, storage.pass_limit
    try:
        new = write(root, "last")
        vm.kill()
        vm.wait()
        storage.watcher_alive, storage.pass_limit = (lambda: w.pid if w.poll() is None else 0), lambda: -14.5
        rc, said = release()
        check("...also when it got stuck before it had written anything down", rc == 0 and "stuck" in said and not quarantined(new)
              and len(notes()) == 1, (rc, said, notes()))
        storage.watcher_alive = real
        rc, said = prepare("wstuckfirst:rw")
        check("...and the next start makes that one too", rc == 0 and quarantined(new) and notes() == [], (rc, said))
    finally:
        storage.watcher_alive, storage.pass_limit = real, limit
        watcher_cleanup(vm, w)

    # A watcher that's in a long last pass is waited for, not killed.
    with tempfile.TemporaryDirectory(dir=TMP) as d:
        real = storage.watcher_alive, storage.time.sleep, storage.time.monotonic, storage.time.time
        clock, killed = [0.0], []
        real_kill = os.kill
        storage.watcher_alive = lambda: 4242 if clock[0] < 400 else 0
        storage.time.sleep = lambda s: clock.__setitem__(0, clock[0] + max(s, 1))
        storage.time.monotonic = storage.time.time = lambda: clock[0]
        os.kill = lambda pid, sig: killed.append(sig)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                storage.watcher_stop()
        finally:
            storage.watcher_alive, storage.time.sleep, storage.time.monotonic, storage.time.time = real
            os.kill = real_kill
    check("a stop waits for a last pass that takes minutes, and says what it waits for", signal.SIGKILL not in killed
          and "last pass" in err.getvalue(), (killed, err.getvalue()))


def test_fail_closed():
    """Recheck #5 and #8: the VM is stopped first, before reporting (a full disk can't skip it); a watcher that
    dies or gets stuck is caught by its supervisor, which stops the VM."""
    root, vm = watcher_fixture("wfull")
    try:
        for i in range(40):
            open(os.path.join(root, f"f{i}"), "w").close()
        wrapper = ("import errno, sys\nsys.path.insert(0, %r)\nimport storage\n"
                   "def full(*a, **k):\n    raise OSError(errno.ENOSPC, 'No space left on device')\n"
                   "storage.atomic_json = full\nstorage.emit = full\nsys.exit(storage.main(['watch']))\n"
                   % os.path.join(LAB, "lib"))
        r = subprocess.run([sys.executable, "-c", wrapper], env=dict(os.environ, MCOMP_WATCH_MAX="20"),
                           capture_output=True, text=True, timeout=60)
        check("with the Mac's disk full (writing the report fails), a protection failure still stops the VM",
              vm_ends(vm, 15), (r.returncode, r.stderr[-300:]))
    finally:
        watcher_cleanup(vm)
    for how in ("killed", "stuck"):
        root, vm = watcher_fixture(f"wsup{how}")
        w = None
        try:
            told = os.path.join(TMP, f"told-{how}")
            env = dict(os.environ, MCOMP_WATCH_STALL_MAX="2", MCOMP_EVENTS_DIR=told, MCOMP_LOG_DIR=told)
            with open(told + ".log", "w") as log:
                w = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "storage.py"), "watch"], env=env, stdout=log, stderr=log)
            up = until(lambda: (storage.read_json(storage.watch_stats_path()) or {}).get("pid") == w.pid)   # its first pass
            check(f"(the watcher is running before it's {how})", up and w.poll() is None, up)
            w.send_signal(signal.SIGKILL if how == "killed" else signal.SIGSTOP)
            check(f"a watcher that's {how} is caught by its supervisor, which stops the VM",
                  vm_ends(vm, 20))

            def reported():
                events = "".join(open(os.path.join(d, f), errors="replace").read() for d, _, fs in os.walk(told) for f in fs)
                return [bool((storage.read_json(storage.watch_stats_path()) or {}).get("failed")),
                        "storage protection failed" in open(told + ".log").read(), "storage_protection_failed" in events]
            until(lambda: all(reported()), 20)
            check("...and it's reported: in the watcher's state, its log and an event", all(reported()), reported())
        finally:
            watcher_cleanup(vm, w)


def test_sync_without_watcher():
    """An S3 volume attached read-only has the watcher for its sync alone: the VM can write to no folder. Where the watcher
    can't start or go on, that's said, and a computer that was running goes on. Attached read-write, the volume's copy is a
    folder like any other: no watcher, no VM."""
    s3_fixture("synced")
    with open(os.path.join(TMP, "ssh", "guest-features"), "w") as f:
        f.write("storage=1\n")

    def watch(how):
        """`storage.py watch` in a process of its own, with how in place of what it would do."""
        r = subprocess.run([sys.executable, "-c", f"import errno, sys\nsys.path.insert(0, {os.path.join(LAB, 'lib')!r})\n"
                            f"import storage\n{how}\nsys.exit(storage.main(['watch']))\n"],
                           env=dict(os.environ), capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, r.stderr

    def vm_up():
        p = subprocess.Popen(["sleep", "120"])
        with open(os.path.join(TMP, "run", "lume.pid"), "w") as f:
            f.write(str(p.pid))
        return p
    full = ("def full(*a, **k):\n    raise OSError(errno.ENOSPC, 'No space left on device')\n"
            "storage.atomic_json = storage.emit = full")
    fails = ("storage.watch_loop = lambda *a, **k: 1 / 0\n"
             "storage.emit = lambda family, kind, *a, **k: print('EVENT', family, kind, k.get('action'))")
    real = storage.keychain_get, storage.s3_sync, storage.watcher_start
    for rw in (False, True):
        how = "read-write" if rw else "read-only"
        vm = vm_up()
        os.environ["MCOMP_VOLUMES"] = "synced:rw" if rw else "synced"
        storage.keychain_get, storage.s3_sync = lambda *a, **k: "key", lambda *a, **k: {"ok": True, "summary": "synced"}
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                quiet(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
            items = (storage.load_state() or {}).get("items", [])
            check(f"(the S3 volume is attached {how} and kept in sync)", [(it["kind"], it["rw"], it.get("sync")) for it in items]
                  == [("s3", rw, True)], items)
            storage.watcher_start = lambda: 0
            for running in (True, False):
                said = io.StringIO()
                with contextlib.redirect_stderr(said):
                    rc = quiet(storage.cmd_started, Args(pid=vm.pid, running=running))
                said, what = said.getvalue(), "a computer that was running" if running else "one that was just started"
                if rw:
                    check(f"an S3 volume attached read-write, its watcher doesn't start: {what} is stopped, like for any "
                          "read-write folder", rc == 6 and "read-write folder would be unprotected" in said, (rc, said))
                else:
                    check(f"an S3 volume attached read-only, its watcher doesn't start: {what} is "
                          + ("left running" if running else "stopped again") + ", saying that it isn't kept in sync",
                          rc == (5 if running else 1) and "'synced'" in said and "in sync" in said and "read-write" not in said
                          and ("Stopping" in said) != running, (rc, said))
            storage.watcher_start = real[2]
            if not rw:
                rc, out, err = watch(fails)
                check("...and a watcher that fails while the VM runs leaves it running, and says so, with what starts it again",
                      rc != 0 and vm.poll() is None and "'synced'" in err and "in sync" in err and "was stopped" not in err
                      and out == "EVENT task s3_sync_failed metacomputer start\n", (rc, vm.poll(), out, err[-300:]))
                vm.kill()
                vm.wait()
                vm = vm_up()                        # (its own, whatever became of the last one)
            rc, out, err = watch(full)
            check("...and with the Mac's disk full, " + ("the VM is stopped" if rw else "it's left running too"),
                  rc != 0 and (vm_ends(vm, 15) if rw else vm.poll() is None), (rc, vm.poll(), err[-300:]))
        finally:
            storage.keychain_get, storage.s3_sync, storage.watcher_start = real
            watcher_cleanup(vm)
    storage.reg_delete("volume", "synced")


def detached(cmd):
    """Start cmd outside this process's children (so it's reaped as soon as it ends: a zombie would still look
    alive to kill -0); returns its pid."""
    out = subprocess.run(["bash", "-c", " ".join(f"'{c}'" for c in cmd) + " >/dev/null 2>&1 & echo $!"],
                         capture_output=True, text=True).stdout
    return int(out.strip())


def pid_gone(pid, seconds):
    end = time.time() + seconds
    while time.time() < end:
        try:
            os.kill(pid, 0)
        except OSError:
            return True
        time.sleep(0.2)
    return False


def test_host_side_stop():
    """Recheck #6 (F6): a storage-security failure powers the VM off from the Mac, never asking the guest; and an
    ordinary stop has a deadline whatever the guest does with its shutdown request."""
    d = os.path.join(TMP, "stop6")
    os.makedirs(os.path.join(d, "run"))
    os.makedirs(os.path.join(d, "logs"))
    cfg = os.path.join(d, "test.env")
    open(cfg, "w").write(f"RUN_DIR={d}/run\nLOG_DIR={d}/logs\nVM_NAME=stoptest\n")
    open(os.path.join(d, "run", "storage-state.json"), "w").write("{}")
    calls = os.path.join(d, "calls.log")
    for what in ("abort", "stop"):
        vmpid = detached([sys.executable, "-c", "import time; time.sleep(600)", "run", "stoptest"])
        open(os.path.join(d, "run", "lume.pid"), "w").write(str(vmpid))
        lume = os.path.join(d, "lume")
        open(lume, "w").write(f'#!/bin/sh\necho "lume $*" >> "{calls}"\n'
                              f'case "$1" in stop) kill {vmpid} ;; esac\nexit 0\n')
        os.chmod(lume, 0o755)
        act = "storage_abort" if what == "abort" else "MCOMP_STOP_DEADLINE=3 vm_stop stoptest"
        script = (f'. "{LAB}/scripts/lib.sh"\ndie() {{ exit 1; }}\nLUME="{lume}"\n'
                  f'vm_status() {{ if kill -0 {vmpid} 2>/dev/null; then echo running; else echo stopped; fi; }}\n'
                  f'gssh() {{ echo gssh >> "{calls}"; sleep 600; }}\nnetgw_stop() {{ :; }}\nstorage_release() {{ :; }}\n'
                  f'eval "$(sed -n \'/^storage_abort()/,/^}}/p\' "{LAB}/bin/metacomputer")"\n{act}\necho done >> "{calls}"\n')
        open(calls, "w").close()
        p = subprocess.Popen(["bash", "-c", script], env=dict(os.environ, MCOMP_CONFIG=cfg), stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        t0 = time.time()
        try:
            p.wait(45)
            finished = True
        except subprocess.TimeoutExpired:
            finished = False
        took = time.time() - t0
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        log = open(calls).read()
        stopped = pid_gone(vmpid, 5)
        if what == "abort":
            check("storage_abort powers the VM off from the Mac without asking the guest (a stalling guest can't keep it "
                  "running)", finished and stopped and "gssh" not in log, (finished, stopped, round(took), log))
        else:
            check("an ordinary stop gives up on a guest that never powers off, within its deadline", finished and stopped
                  and took < 30, (finished, stopped, round(took), log))
        try:
            os.kill(vmpid, signal.SIGKILL)
        except OSError:
            pass


# The guest over ssh, as its admin command answers in a VM built before today: its storage helper refuses to mount where
# something is mounted already. guest.json is what this boot of it mounted, `how` the way it misbehaves, `asked` the
# verbs it was given.
STAND_IN_GUEST = """import json, os, sys
D = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def rd(name, default):
    try:
        return open(os.path.join(D, name)).read()
    except OSError:
        return default
how, cmd = rd("how", ""), sys.argv[-1]
verb = cmd.split()[-1] if " storage " in cmd else "true"
with open(os.path.join(D, "asked"), "a") as f:
    f.write(verb + chr(10))
if how == "silent":
    sys.exit(255)
up = json.loads(rd("guest.json", '{"version": 1, "items": []}'))
if verb == "version":
    print(1)
elif verb == "status" and how == "noise":
    print("Welcome to Ubuntu")
elif verb == "status":
    for i, it in enumerate(up["items"]):
        it["mounted"] = not (how == "partly" and i == 0)
        if how == "another" and i == 0:
            it["name"] = "another"
    print(json.dumps(up))
elif verb == "attach":
    plan = json.loads(sys.stdin.read())
    items = [{"kind": kind[:-1], "name": it["name"], "mount": it["mount"], "rw": it.get("rw", kind == "disks"), "ok": True}
             for kind in ("disks", "refdisks", "folders") for it in plan[kind]]
    at = {it["mount"] for it in up["items"]}
    bad = [it for it in items if it["mount"] in at]
    if bad or how == "refuses":
        it = (bad or items)[0]
        print(json.dumps({"ok": False, "error": f"{it['name']}: something is already mounted at {it['mount']}"}))
        sys.exit(1)
    with open(os.path.join(D, "guest.json"), "w") as f:
        json.dump({"version": 1, "items": items}, f)
    print(json.dumps({"ok": True, "items": items}))
"""


class StartBox:
    """bin/metacomputer's own `start` and storage steps, run in a folder of their own, with stand-ins for the VM's run
    process and for the guest (STAND_IN_GUEST)."""
    STUBS = ("vm_lock_or_die expect_guard handoff_hold_unless_user mc_storage_need vm_exists netgw_stop vm_force_stop "
             "sync_guest_options wait_session mcp_probe emit_event events_watcher_start").split()

    def __init__(self, name, volumes):
        self.name, self.d = name, os.path.join(TMP, "start-" + name)
        for sub in ("run", "logs", "bin"):
            os.makedirs(os.path.join(self.d, sub))
        with open(os.path.join(TMP, "ssh", "guest-features"), "w") as f:
            f.write("storage=1\n")
        with open(os.path.join(self.d, "test.env"), "w") as f:
            f.write(f"RUN_DIR={self.d}/run\nLOG_DIR={self.d}/logs\nVM_NAME={name}\nSSH_DIR={TMP}/ssh\n"
                    f"STORAGE_DIR={TMP}/data\nVOLUMES=\"{volumes}\"\n")
        self.ssh = os.path.join(self.d, "bin", "ssh")
        with open(self.ssh, "w") as f:
            f.write(f"#!{sys.executable}\n{STAND_IN_GUEST}")
        os.chmod(self.ssh, 0o755)
        self.env = dict(os.environ, MCOMP_CONFIG=os.path.join(self.d, "test.env"), PATH=f"{self.d}/bin:{os.environ['PATH']}")

    def run(self, act="do_start", real=(), **env):
        """One command's worth of bin/metacomputer: (exit code, what it said). real: stand-ins left out, so the function
        itself runs."""
        stubs = " ".join(f for f in self.STUBS if f not in real)
        script = (f'. "{LAB}/scripts/lib.sh"\nfor f in {stubs}; do eval "$f() {{ :; }}"; done\n'
                  + ('' if "netgw_gone" in real else 'netgw_gone() { return 1; }\n') +
                  'vm_status() { if [ -s "$RUN_DIR/lume.pid" ] && kill -0 "$(cat "$RUN_DIR/lume.pid")" 2>/dev/null; then '
                  'echo running; else echo stopped; fi; }\n'
                  'vm_start() {\n  if [ -n "${ENDING:-}" ]; then kill "$(cat "$RUN_DIR/lume.pid")"; fi\n'
                  '  while [ -n "${ENDING:-}" ] && vm_running "$1"; do sleep 0.1; done\n'
                  '  vm_running "$1" && { ok "$1 already running"; return 0; }\n'
                  '  daemonize "$LOG_DIR/vm.log" "$PY" -c "import time; time.sleep(600)" run "$1" '
                  '${STORAGE_RUN_ARGS[@]+"${STORAGE_RUN_ARGS[@]}"}\n  echo "$!" > "$RUN_DIR/lume.pid"\n}\n'
                  'wait_ssh() { gssh "$1" true 2>/dev/null; }\n'
                  "eval \"$(sed -n -e '/^do_start()/,/^}/p' -e '/^# --- storage (lib/,/^# --- the event watcher/p' "
                  f'"{LAB}/bin/metacomputer")"\n{act}\n')
        r = subprocess.run(["bash", "-c", script], env=dict(self.env, **env), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=180)
        return r.returncode, r.stdout + r.stderr

    def write(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def asked(self):
        """What the guest was asked since the last look."""
        p = os.path.join(self.d, "asked")
        got = open(p).read().split() if os.path.exists(p) else []
        self.write("asked", "")
        return got

    def pid(self):
        """The VM's run process, 0 once it's gone."""
        try:
            pid = int(open(os.path.join(self.d, "run", "lume.pid")).read())
            os.kill(pid, 0)
            return pid
        except (OSError, ValueError):
            return 0

    def state(self):
        return storage.read_json(os.path.join(self.d, "run", "storage-state.json")) or {}

    def reboot_guest(self):
        """The VM's system starts again in the same run process: nothing is mounted in it."""
        if os.path.exists(os.path.join(self.d, "guest.json")):
            os.remove(os.path.join(self.d, "guest.json"))

    def up(self):
        """The VM running with its storage attached, started anew unless it is already."""
        self.write("how", "")
        if not (self.pid() and self.state().get("attached") and os.path.exists(os.path.join(self.d, "guest.json"))):
            self.off()
            rc, out = self.run()
            assert rc == 0, out
        self.asked()
        return self.pid()

    def off(self):
        self.run("vm_kill \"$VM_NAME\"; storage_release --quiet")
        self.reboot_guest()


def test_start_again():
    """`start` on a computer that's already running with its storage attached changes nothing; whatever else it finds
    there it refuses, and never powers the computer off for it. A start that boots the VM still stops it again."""
    root = os.path.join(TMP, "againf.noindex")
    os.makedirs(root)
    quiet(storage.cmd_volume_create, Args(name="againd", folder=None, size="64M", dir=None))
    quiet(storage.cmd_volume_create, Args(name="againf", folder=root, size=None, dir=None))
    image = storage.reg_load("volume", "againd")["path"]
    box = StartBox("startbox", "againd againf:rw")
    try:
        rc, out = box.run()
        pid, first = box.pid(), box.state().get("attached")
        check("the first start boots the VM and attaches its storage", rc == 0 and pid and first and "attach" in box.asked(),
              (rc, pid, first, out[-600:]))

        rc, out = box.run()
        check("start on a computer that's running with its storage attached: it goes on running, and start ends well",
              rc == 0 and pid and box.pid() == pid, (rc, pid, box.pid(), out[-600:]))
        check("...nothing is asked of the VM but what's mounted, and the record of the start stays as it was",
              "attach" not in box.asked() and box.state().get("attached") == first, (first, box.state().get("attached")))
        check("...it says both are attached", all(n in out for n in ("'againd'", "'againf'")) and "already" in out, out[-600:])

        for how, what in (("partly", "only part of its storage is mounted"), ("another", "something else is mounted there"),
                          ("noise", "the VM's answer can't be used"), ("silent", "the VM doesn't answer")):
            pid = box.up()
            box.write("how", how)
            rc, out = box.run()
            check(f"start on a running computer, where {what}: refused, and it's left running", rc not in (0, None)
                  and pid and box.pid() == pid, (rc, pid, box.pid(), out[-600:]))
            check(f"...it says so, and what to do ({how})", "left running" in out and "metacomputer restart" in out, out[-600:])
            check(f"...nothing is mounted over what's there, and its storage stays its own ({how})",
                  "attach" not in box.asked() and storage.not_held(box.state().get("items", []), box.name, storage.lab_root(), pid) == []
                  and box.state().get("items"), box.state())

        pid = box.up()
        os.rename(image, image + ".aside")
        shutil.copyfile(image + ".aside", image)
        rc, out = box.run()
        check("start on a running computer whose volume's image was replaced meanwhile: refused, and it's left running",
              rc != 0 and pid and box.pid() == pid and "againd" in out and "left running" in out, (rc, pid, box.pid(), out[-600:]))
        os.replace(image + ".aside", image)

        pid = box.up()
        box.reboot_guest()
        rc, out = box.run()
        check("start once the VM's system was restarted inside (nothing is mounted): the storage is attached again",
              rc == 0 and pid and box.pid() == pid and "attach" in box.asked(), (rc, pid, box.pid(), out[-600:]))

        # A folder the VM can write in is never left without its watcher, running or not.
        pid = box.up()
        for i in range(8):
            open(os.path.join(root, f"f{i}"), "w").close()
        w = int(open(os.path.join(box.d, "run", "storage-watcher.pid")).read())
        kin = [w] + [int(x) for x in subprocess.run(["pgrep", "-P", str(w)], capture_output=True, text=True).stdout.split()]
        for q in kin:
            os.kill(q, signal.SIGKILL)
        rc, out = box.run(MCOMP_WATCH_MAX="4")
        # (On a busy Mac the new watcher can find that, stop the VM and end before start looks for it: start says then that it
        # didn't start, and stops the VM too, which clears its record. Its log says what it found either way.)
        gone, seen, end = pid and pid_gone(pid, 15), "", time.time() + 10
        while "more than the watcher covers" not in seen and time.time() < end:
            with open(os.path.join(box.d, "logs", "storage-watcher.log"), encoding="utf-8") as f:
                seen = f.read()[-400:]
            time.sleep(0.1)
        check("start on a running computer whose folder watcher is gone: it's started again, and where it can't protect "
              "the folder the VM is stopped", gone and "more than the watcher covers" in seen
              and ("folder watcher running" in out or "the folder watcher didn't start" in out),
              (rc, pid, box.pid(), seen, out[-600:]))
        for i in range(8):
            os.unlink(os.path.join(root, f"f{i}"))

        for how, what in (("refuses", "the VM can't mount its storage"), ("silent", "the VM never answers")):
            box.off()
            box.write("how", how)
            rc, out = box.run()
            check(f"a start that boots the VM, where {what}: the VM is stopped again and its storage let go",
                  rc != 0 and box.pid() == 0 and not box.state(), (rc, box.pid(), box.state(), out[-600:]))

        pid = box.up()
        box.reboot_guest()
        box.write("how", "refuses")
        rc, out = box.run(ENDING="1")
        check("start as the computer's run was just ending: the run that follows it is a new one, stopped again when it "
              "doesn't have its storage", rc != 0 and pid and box.pid() == 0 and not box.state(), (rc, pid, box.pid(), out[-600:]))

        # What the record says once: storage_attached, when the VM first has it all.
        box.up()
        told, real, was = [], (storage.emit, storage.watcher_start), {k: os.environ[k] for k in ("MCOMP_RUN_DIR",
                                                                                                    "MCOMP_VM_NAME")}
        os.environ.update(MCOMP_RUN_DIR=os.path.join(box.d, "run"), MCOMP_VM_NAME=box.name)
        storage.emit, storage.watcher_start = (lambda family, type_, *a, **k: told.append(type_)), lambda: 0
        try:
            rc = [quiet(storage.cmd_started, Args(pid=box.pid(), running=r)) for r in (False, True)]
            check("...and a watcher that doesn't start at all stops it too, running already or not", rc == [6, 6], rc)
            rc = quiet(storage.cmd_attach, Args(transport=1, rest=[box.ssh], running=True))
            check("storage that's attached already isn't reported attached again", rc == 0 and told == [], (rc, told))
            st = dict(box.state(), attached=None)
            storage.atomic_json(storage.state_files()["state"], st)
            rc = quiet(storage.cmd_attach, Args(transport=1, rest=[box.ssh], running=True))
            check("...unless the start that mounted it was cut short before it was recorded", rc == 0
                  and told == ["storage_attached"] and box.state().get("attached"), (rc, told, box.state().get("attached")))
        finally:
            storage.emit, storage.watcher_start = real
            os.environ.update(was)
    finally:
        box.write("how", "")
        box.off()


def test_start_cant_look():
    """`start` on a running computer where the look at its storage itself fails, however it does: the computer is left
    running. One thing stops it: a read-write folder whose watcher can't run."""
    root = os.path.join(TMP, "lookf.noindex")
    os.makedirs(root)
    quiet(storage.cmd_volume_create, Args(name="lookd", folder=None, size="64M", dir=None))
    quiet(storage.cmd_volume_create, Args(name="lookf", folder=root, size=None, dir=None))
    box = StartBox("lookbox", "lookd lookf:rw")
    locks, run_d = os.path.join(storage.state_home(), "locks"), os.path.join(box.d, "run")
    real = 'eval "real_$(declare -f %s)"\n'

    def left(what, rc, out, pid, *said):
        check(f"start on a running computer, {what}: refused, and it's left running", rc not in (0, None) and pid
              and box.pid() == pid and "left running" in out and "metacomputer restart" in out and "Traceback" not in out
              and all(w in out for w in said), (rc, pid, box.pid(), out[-900:]))

    def watcher():
        return int(open(os.path.join(run_d, "storage-watcher.pid")).read())

    def end_watcher():
        w = watcher()
        os.kill(w, signal.SIGSTOP)              # (it and its supervisor each stop the VM when the other one ends)
        for q in subprocess.run(["pgrep", "-P", str(w)], capture_output=True, text=True).stdout.split():
            os.kill(int(q), signal.SIGKILL)
        os.kill(w, signal.SIGKILL)
        assert pid_gone(w, 10)
    try:
        act = real % "storage_py" + 'storage_py() { [ "$1" != started ] || return %d; real_storage_py "$@"; }\ndo_start'
        for code, what in ((1, "it refused"), (2, "it doesn't know the words"), (4, "the user has the computer"),
                           (127, "nothing to run it with"), (137, "it was killed")):
            pid = box.up()
            rc, out = box.run(act % code)
            left(f"the check of its storage ending with {code} ({what})", rc, out, pid)
        pid = box.up()
        rc, out = box.run(act % 6)
        check("...but for the one that says a read-write folder has no watcher: it's stopped", rc != 0 and pid
              and box.pid() == 0 and not box.state(), (rc, pid, box.pid(), out[-600:]))

        # Nothing can be written there (a full disk, say). What names the VM's process already needn't be.
        pid = box.up()
        os.chmod(locks, 0o500)
        try:
            rc, out = box.run()
        finally:
            os.chmod(locks, 0o700)
        check("start on a running computer whose locks name it already writes none of them: it ends well also where nothing "
              "can be written", rc == 0 and pid and box.pid() == pid, (rc, pid, box.pid(), out[-900:]))
        pid = box.up()
        rec = next(r for r in storage.all_locks() if r["name"] == "lookd")
        at = os.path.join(locks, rec.pop("_file"))
        storage.atomic_json(at, dict(rec, state="starting", pid=os.getpid()))
        os.chmod(locks, 0o500)
        try:
            rc, out = box.run()
        finally:
            os.chmod(locks, 0o700)
        left("one of its locks naming another process, where nothing can be written", rc, out, pid, "lookd",
             "couldn't be handed")
        storage.atomic_json(at, rec)

        # The locks can't even be opened, and the folder's watcher is gone: that's seen to first.
        pid = box.up()
        end_watcher()
        os.chmod(locks, 0)
        try:
            rc, out = box.run()
        finally:
            os.chmod(locks, 0o700)
        left("its locks can't be read", rc, out, pid)
        check("...with its folder watcher, which was gone, started again first", "folder watcher running" in out
              and not pid_gone(watcher(), 0.1), out[-600:])

        pid = box.up()
        end_watcher()
        log = os.path.join(box.d, "logs", "storage-watcher.log")
        os.rename(log, log + ".aside")
        os.mkdir(log)
        try:
            rc, out = box.run()
        finally:
            os.rmdir(log)
            os.rename(log + ".aside", log)
        check("start on a running computer whose folder watcher is gone and can't be started: it's stopped", rc != 0 and pid
              and box.pid() == 0 and "Traceback" not in out, (rc, pid, box.pid(), out[-900:]))

        # The gateway's process is there and ps fails: whether that's the gateway can't be told.
        pid = box.up()
        gw = detached([sys.executable, "-c", "import time; time.sleep(600)", "-config", os.path.join(run_d, "gw.json")])
        with open(os.path.join(run_d, "netgw.pid"), "w") as f:
            f.write(str(gw))
        ps = os.path.join(box.d, "bin", "ps")
        with open(ps, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(ps, 0o755)
        stop = ('vm_stop() { kill "$(cat "$RUN_DIR/lume.pid")"; while vm_running "$1"; do sleep 0.1; done\n'
                f'  rm -f "{box.d}/guest.json"; }}\ndo_start')          # (what was mounted ends with the VM)
        try:
            rc, out = box.run(stop, real=("netgw_gone",))
        finally:
            os.remove(ps)
        check("start on a running computer whose gateway is there but can't be told (ps fails): it's left running, and "
              "start goes on", rc == 0 and pid and box.pid() == pid, (rc, pid, box.pid(), out[-600:]))
        os.kill(gw, signal.SIGKILL)
        gone, pid = pid_gone(gw, 10), box.up()
        rc, out = box.run(stop, real=("netgw_gone",))
        check("...while one whose gateway is gone is started again with a new one, as before", gone and rc == 0
              and box.pid() not in (0, pid) and "without its gateway" in out, (gone, rc, pid, box.pid(), out[-600:]))

        # Its gateway is gone, it's told to stop, and then it's still running, or the runner has no answer about it.
        told, plan = os.path.join(run_d, "told"), os.path.join(run_d, "storage-plan.json")
        script = ('rm -f "$RUN_DIR/told"\nvm_lookup() { echo present; }\n' + real % "vm_status"
                  + 'vm_status() { [ -n "${ANSWERS:-}" ] || [ ! -e "$RUN_DIR/told" ] || return 0; real_vm_status "$@"; }\n'
                  + real % "vm_start" + 'vm_start() { echo "STARTING $1"; real_vm_start "$@"; }\n'
                  'vm_stop() { : > "$RUN_DIR/told"; }\ndo_start')
        for answers, what, says in (("1", "still runs once it's told to stop", "is still running"),
                                    ("", "can't be told about once it's told to stop",
                                     "can't tell whether the virtual computer lookbox is running")):
            pid = box.up()
            items, w = box.state().get("items"), watcher()
            rc, out = box.run(script, real=("netgw_gone",), ANSWERS=answers)
            check(f"start on a running computer whose gateway is gone, which {what}: refused, and nothing is started",
                  rc != 0 and pid and box.pid() == pid and os.path.exists(told) and "STARTING" not in out and says in out,
                  (rc, pid, box.pid(), out[-600:]))
            kept = {"locks": storage.not_held(items, box.name, storage.lab_root(), pid) == [],
                    "state": box.state().get("items") == items, "plan": os.path.exists(plan) and os.path.getsize(plan) > 0,
                    "watcher": not pid_gone(w, 0.1)}
            check("...and its storage stays its own: its locks, the record of it, its plan and its folder's watcher",
                  items and all(kept.values()), kept)

        # The VM runner says once that it's running, then nothing until the VM is about to be started.
        pid = box.up()
        rc, out = box.run(real % "vm_status" + real % "vm_start"
                          + 'vm_status() { if [ -e "$RUN_DIR/said" ] && [ ! -e "$RUN_DIR/starting" ]; then return 0; fi\n'
                          '  : > "$RUN_DIR/said"; real_vm_status "$@"; }\n'
                          'vm_start() { : > "$RUN_DIR/starting"; real_vm_start "$@"; }\ndo_start')
        check("start on a running computer, the VM runner giving no answer once it has said so: it's still the running one, "
              "its storage left as it is", rc == 0 and pid and box.pid() == pid and "attach" not in box.asked(),
              (rc, pid, box.pid(), out[-600:]))
    finally:
        os.chmod(locks, 0o700)
        box.write("how", "")
        box.off()


# --- S3, two stages ----------------------------------------------------------------------------------
def s3_stage(name):
    rec = s3_fixture(name)
    return rec, rec["path"], os.path.join(storage.s3_dir(name), "sync")


def sync_with(rec, script, **kw):
    """One s3_sync with a stand-in rclone running script ($1 is rclone's command, $2 its first path)."""
    rcl, log = fake_rclone(rec["name"], '[ "$1" = --color ] && shift 2\n' + script)
    kw.setdefault("resync", True)
    r = storage.s3_sync(rec, reason="manual", rclone=rcl, security=FAKE_SEC_PATH[0], **kw)
    return r, (open(log).read() if os.path.exists(log) else "")


def test_rclone_output_apart():
    """Each rclone run's output is its own, whatever else runs for the volume at the time (a `volume test` during a sync),
    and none of it, with a key rclone printed, stays on the disk."""
    print("\nwhat rclone prints")
    state, key = os.path.join(TMP, "rclone-out"), "KEY-that-rclone-printed"
    os.makedirs(state)
    old = os.path.join(state, "rclone-run.out")                         # what an earlier version left
    open(old, "w").write(f"{key}\n")
    rclone, _ = fake_rclone("apart", '[ "$1" = --color ] && shift 2\necho "$1 begins $RCLONE_CONFIG_MCS3_ACCESS_KEY_ID"\n'
                            'if [ "$1" = long ]; then : > began; while [ ! -e go ]; do sleep 0.05; done; fi\necho "$1 ends"\n')
    b = {"bucket": "my-bucket", "endpoint": "https://s3.example.com", "region": "", "prefix": "", "provider": "Other"}
    got = {}

    def run(what):
        got[what] = storage.run_rclone([what], b, (key, "the-other-key"), rclone, timeout=60, state=state, sandbox=False)

    def on_disk():
        return [f for f in os.listdir(state) if os.path.isfile(os.path.join(state, f)) and key in open(os.path.join(state, f)).read()]
    t = threading.Thread(target=run, args=("long",))
    t.start()
    try:
        until(lambda: os.path.exists(os.path.join(state, "began")), 30)
        during = on_disk()
        run("short")
    finally:
        open(os.path.join(state, "go"), "w").close()
        t.join(60)
    check("two runs at once: each one's output is whole and its own, with the key taken out",
          got.get("long") == (0, "long begins [key]\nlong ends\n") and got.get("short") == (0, "short begins [key]\nshort ends\n"), got)
    check("no file holds what rclone printed, while it runs or after, nor what an earlier version left", during == [] and on_disk() == [],
          (during, on_disk()))


def test_s3_deleted_whole():
    """An S3 volume's delete takes its private folder (the sync copy, what its syncs go by, the older versions they kept) and its
    keys, or says that it couldn't, and it's a volume still. What's left of one never becomes a new volume's."""
    names = ["mine.txt", "theirs.txt"]
    script = 'case "$1" in bisync) echo b > "$2/theirs.txt"; : > "$5/a.path1.lst"; : > "$5/a.path2.lst" ;; esac\nexit 0\n'

    def synced(name):
        """(its record, its two copies, its private folder) for a new one, after a sync that left both files in both copies"""
        rec, shared, sync = s3_stage(name)
        open(os.path.join(shared, "mine.txt"), "w").write("a\n")
        r, _ = sync_with(rec, script)
        check(f"({name} has synced: both copies have both files)", r["ok"] and sorted(os.listdir(sync)) == names
              == sorted(os.listdir(shared)), (r.get("summary"), os.listdir(sync), os.listdir(shared)))
        return rec, shared, sync, storage.s3_dir(name)

    def delete(name):
        return refusal(storage.cmd_volume_delete, Args(name=name, yes=True))
    s3_stage("sdelkeys")
    none, storage.SECURITY = storage.SECURITY, os.path.join(TMP, "security-closed")
    with open(storage.SECURITY, "w") as f:
        f.write("#!/bin/sh\nexit 36\n")                                 # (it can't be asked: locked, and nobody there)
    os.chmod(storage.SECURITY, 0o755)
    try:
        e, said = said_by(storage.cmd_volume_delete, Args(name="sdelkeys", yes=True))
    finally:
        storage.SECURITY = none
    check("volume delete of an S3 volume whose keys can't be taken out of the Keychain says so, and where they are",
          e is None and "couldn't be taken out of the Keychain (security exited 36)" in said and "are gone" not in said, (e, said))
    s3_stage("sdelnone")
    e, said = said_by(storage.cmd_volume_delete, Args(name="sdelnone", yes=True))
    check("...while with none there they're gone", e is None and "its keys are gone from the Keychain" in said, (e, said))

    rec, shared, sync, d = synced("sdel")
    entry = storage.reg_path("volume", "sdel")
    os.chflags(entry, stat.UF_IMMUTABLE)
    try:
        e = delete("sdel")
    finally:
        os.chflags(entry, 0)
    check("...one whose record is locked: refused, naming it, before anything goes", entry in str(e) and "it's locked" in str(e)
          and os.path.isdir(sync) and sorted(os.listdir(sync)) == names, (e, os.path.isdir(sync)))
    if not os.path.isdir(sync):
        rec, shared, sync, d = synced("sdel2")
    name = rec["name"]
    locked, other = (os.path.join(sync, n) for n in reversed(names))
    os.chflags(locked, stat.UF_IMMUTABLE)
    try:
        e = delete(name)
        check("...one whose private folder can't be deleted: refused, naming the folder, and it's a volume still",
              d in str(e) and "CRASH" not in str(e) and storage.reg_load("volume", name) and os.path.exists(locked), e)
        # Whatever else had gone by then: a sync before the next delete mustn't take it for deleted by someone.
        if os.path.exists(other):
            os.remove(other)
        r, _ = sync_with(rec, script)
        check("...and a sync after that takes none of its files for deleted", r["ok"] and sorted(os.listdir(shared)) == names,
              (r.get("summary"), os.listdir(shared)))
    finally:
        os.chflags(locked, 0)
    if storage.reg_load("volume", name):
        e = delete(name)
        check("...and once it can, the delete takes all of it, and leaves the local copy", e is None and not os.path.exists(d)
              and not storage.reg_load("volume", name) and sorted(os.listdir(shared)) == names, (e, os.path.exists(d)))

    # What an earlier version's delete left behind.
    d, local = storage.s3_dir("sdelleft"), os.path.join(os.path.dirname(shared), "sdelleft.noindex")
    kept = os.path.join(d, "backup", "good.txt")
    os.makedirs(os.path.dirname(kept))
    open(kept, "w").write("the only one\n")
    e = refusal(s3_fixture, "sdelleft")
    check("a new S3 volume by a name whose private folder is still there: refused, naming it, with nothing made or touched",
          d in str(e) and "CRASH" not in str(e) and not storage.reg_load("volume", "sdelleft") and not os.path.exists(local)
          and not os.path.exists(storage.stage_folder({"name": "sdelleft", "path": local})) and os.path.exists(kept), e)
    if os.path.exists(local):
        os.rmdir(local)
        storage.reg_delete("volume", "sdelleft")
        shutil.rmtree(storage.stage_folder({"name": "sdelleft", "path": local}))
    os.rename(d, d + ".aside")
    e = refusal(s3_fixture, "sdelleft")
    check("...and made once that's moved away", e is None and storage.reg_load("volume", "sdelleft"), e)
    delete("sdelleft")


def stop_with(rec):
    """A computer that keeps the S3 volume in sync stops. (whether it has let go of its storage, what it ended on if it didn't get
    that far)"""
    it = {"kind": "s3", "name": rec["name"], "path": rec["path"], "rw": True, "sync": True}
    held = storage.take_sync_lock(it, storage.vm_name(), storage.lab_root(), os.getpid())
    storage.atomic_json(storage.state_files()["state"], {"vm": storage.vm_name(), "items": [it]})
    e = refusal(storage.cmd_release, Args(quiet=False))
    return held and not storage.holder_of(rec["path"], "s3sync") and not storage.load_state(), e


def test_s3_turns_file():
    """An S3 volume's syncs and its delete take turns by a file in its private folder. Where that can't be opened (it's locked, or
    not there yet in a folder that is), each says so, and what unlocks it, and changes nothing, nor the older versions the syncs
    keep. A sync only fails then, and a computer that stops lets go of its storage all the same."""
    asked, none, emit = os.path.join(TMP, "security-asked"), storage.SECURITY, storage.emit
    for name, what in (("sturn", "is locked"), ("sturnnew", "isn't there yet, in a folder that's locked")):
        rec, shared, _ = s3_stage(name)
        d = locked = storage.s3_dir(name)
        open(os.path.join(shared, "mine.txt"), "w").write("a\n")
        if name == "sturn":
            r, _ = sync_with(rec, "exit 0\n")
            check("(the volume has synced)", r["ok"], r.get("summary"))
            locked = os.path.join(d, "sync.lock")
        rcl, _ = fake_rclone(name, "exit 0\n")
        old = os.path.join(d, "backup", "old.txt")
        os.makedirs(os.path.dirname(old))
        open(old, "w").write("before\n")
        there, told = sorted(os.listdir(d)), []
        os.environ["MCOMP_S3_BACKUP_MAX_GB"] = "0"              # (so any sync that has its turn deletes it)
        storage.SECURITY = os.path.join(TMP, "security-asks")
        with open(storage.SECURITY, "w") as f:
            f.write(f'#!/bin/sh\necho "$1" >> {asked}\nexit 44\n')
        os.chmod(storage.SECURITY, 0o755)
        storage.emit = lambda family, type_, *a, **k: told.append(type_)
        os.chflags(locked, stat.UF_IMMUTABLE)
        try:
            e = str(refusal(storage.cmd_volume_delete, Args(name=name, yes=True)))
            unlock = f"chflags -R nouchg {shlex.quote(d)}"
            check(f"volume delete of an S3 volume whose sync.lock {what}: refused, with what unlocks it, and nothing has gone",
                  "CRASH" not in e and unlock in e and storage.reg_load("volume", name) and not os.path.exists(asked)
                  and os.path.isdir(storage.stage_folder(rec)) and sorted(os.listdir(d)) == there, (e, os.path.exists(asked)))
            try:
                r = storage.s3_sync(rec, reason="stop", rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
            except Exception as x:      # noqa: BLE001  (it ended the stop there, and the watcher's syncs for good)
                r = {"ok": None, "summary": f"CRASH {type(x).__name__}"}
            check("...and a sync says the same, as one that failed", r["ok"] is False and unlock in r["summary"]
                  and told == ["s3_sync_failed"], (r.get("summary"), told))
            e = stop_with(rec)
            check("...and a computer that stops with the volume attached lets go of it", e == (True, None), e)
            check("...and an older version that's over the limit stays: a delete may be at work there", os.path.exists(old), old)
        finally:
            storage.SECURITY, storage.emit = none, emit
            os.chflags(locked, 0)
        os.chflags(locked, stat.UF_IMMUTABLE)
        subprocess.run(shlex.split(unlock), check=True)
        r, _ = sync_with(rec, "exit 0\n")
        kept = os.path.exists(old)
        e = refusal(storage.cmd_volume_delete, Args(name=name, yes=True))
        check("...and once that has run, it syncs, keeping to the limit again, and can be deleted", r["ok"] and not kept and e is None
              and not os.path.exists(d), (r.get("summary"), kept, e))
        os.environ.pop("MCOMP_S3_BACKUP_MAX_GB", None)


def test_s3_sync_meets_delete():
    """A sync of an S3 volume that was waiting for its turn, was about to ask for it, or comes in the middle of the volume's delete:
    it fails, and makes neither the volume nor its private folder again (which a new volume by that name would be refused for),
    and leaves a new volume by that name alone."""
    flock, turn, confirm, forget = storage.fcntl.flock, storage.take_turn, storage.confirm, storage.reg_delete
    told = []

    def left(rec):
        return [bool(storage.reg_load("volume", rec["name"])), os.path.lexists(storage.s3_dir(rec["name"])),
                os.path.lexists(storage.stage_folder(rec))]

    def back():
        storage.fcntl.flock, storage.take_turn, storage.confirm, storage.reg_delete = flock, turn, confirm, forget

    def deleted(name):
        back()
        told.append(refusal(storage.cmd_volume_delete, Args(name=name, yes=True)))
    for name, what in (("sdwait", "waits for its turn"), ("sdask", "is about to ask for its turn")):
        rec, _, _ = s3_stage(name)
        r, _ = sync_with(rec, "exit 0\n")
        d = storage.s3_dir(name)
        check("(the volume has synced)", r["ok"] and left(rec) == [True] * 3, r.get("summary"))
        rcl, log = fake_rclone(name, "exit 0\n")
        os.unlink(log)

        def waits(fd, how):
            if isinstance(fd, int) and os.path.samestat(os.fstat(fd), os.stat(os.path.join(d, "sync.lock"))):
                deleted(name)
            return flock(fd, how)

        def asks(v, wait=True):
            deleted(name)
            return turn(v, wait)
        if name == "sdwait":
            storage.fcntl.flock = waits
        else:
            storage.take_turn = asks
        del told[:]
        try:
            r = storage.s3_sync(rec, rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
        finally:
            back()
        check(f"an S3 volume is deleted while a sync of it {what}: the sync fails, saying so, and nothing of the volume comes back",
              told == [None] and r["ok"] is False and "was deleted meanwhile" in r["summary"] and left(rec) == [False] * 3,
              (told, r.get("summary"), left(rec)))

    def begun(rec, rcl):
        """A sync that begins now, by itself. (its thread, what it ends with)"""
        got = []
        t = threading.Thread(target=lambda: got.append(storage.s3_sync(rec, rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)),
                             daemon=True)
        t.start()
        t.join(0.7)
        return t, got
    # A volume that never synced has no private folder yet, and so nothing that a sync would wait at but what its delete makes.
    for name, what, where in (("sdnew", "asks whether to delete a volume that never synced", "confirm"),
                              ("sdend", "is about to take away the volume's record", "reg_delete")):
        rec, _, _ = s3_stage(name)
        rcl, log = fake_rclone(name, "exit 0\n")
        shutil.rmtree(storage.s3_dir(name))
        real, one = getattr(storage, where), []

        def meanwhile(*args):
            if not one:
                one.append(begun(rec, rcl))
                one.append(list(one[0][1]))            # (what it had ended with by now: nothing, while it waits)
            return real(*args)
        setattr(storage, where, meanwhile)
        try:
            e = refusal(storage.cmd_volume_delete, Args(name=name, yes=True))
        finally:
            back()
        one[0][0].join(20)
        r = (one[0][1] or [{}])[0]
        check(f"a sync of an S3 volume begins while volume delete {what}: it waits, then fails, and nothing of the volume comes back",
              e is None and one[1] == [] and r.get("ok") is False and "was deleted meanwhile" in r["summary"]
              and left(rec) == [False] * 3, (e, one[1:], r, left(rec)))

    # A new volume by the name, made while an earlier one's sync was on its way (its local copy had been moved aside).
    old, _, _ = s3_stage("sdagain")
    rcl, log = fake_rclone("sdagain", "exit 0\n")
    deleted("sdagain")
    os.rename(old["path"], old["path"] + ".aside")
    time.sleep(1.1)                                    # (a record says when it was made to the second)
    rec, _, _ = s3_stage("sdagain")
    r, _ = sync_with(rec, "exit 0\n")
    mine = os.path.join(storage.s3_dir("sdagain"), "last-sync.json")
    before = open(mine).read(), storage.reg_load("volume", "sdagain")
    r2 = storage.s3_sync(old, rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
    check("...and a new volume by the name is left alone by a sync of the old one", r["ok"] and rec["path"] == old["path"]
          and r2["ok"] is False and "was deleted meanwhile" in r2["summary"]
          and (open(mine).read(), storage.reg_load("volume", "sdagain")) == before, (r.get("summary"), r2.get("summary")))

    def cannot(v, wait=True):
        raise storage.StorageError("its lock can't be opened")
    write, sure = storage.atomic_json, []

    def writes(path, what):
        if path == mine:                               # (is the volume's delete kept waiting meanwhile?)
            with open(os.path.join(storage.state_home(), "locks", ".lock")) as f:
                try:
                    flock(f, storage.fcntl.LOCK_EX | storage.fcntl.LOCK_NB)
                    sure.append(False)
                except BlockingIOError:
                    sure.append(True)
        return write(path, what)
    storage.take_turn, storage.atomic_json = cannot, writes
    try:
        r3 = storage.s3_sync(old, rclone=rcl, security=FAKE_SEC_PATH[0])
        kept = (open(mine).read(), storage.reg_load("volume", "sdagain")) == before
        r4 = storage.s3_sync(rec, rclone=rcl, security=FAKE_SEC_PATH[0])
    finally:
        storage.atomic_json = write
        back()
    check("...also by one that couldn't take its turn at all; such a sync of the volume itself is in its record of the last one, "
          "written while the volume can't be deleted", kept and sure == [True] and r3["ok"] is r4["ok"] is False and json.load(open(mine))["summary"] == r4["summary"]
          == "not synced: its lock can't be opened", (kept, sure, r3.get("summary"), r4.get("summary")))

    # A folder shared by the name and at the path of an S3 volume that was deleted in the same second.
    old, _, _ = s3_stage("sdkind")
    rcl, log = fake_rclone("sdkind", "exit 0\n")
    deleted("sdkind")
    storage.reg_save("volume", {"name": "sdkind", "kind": "folder", "path": old["path"], "created": old["created"]})
    r = storage.s3_sync(old, rclone=rcl, security=FAKE_SEC_PATH[0], resync=True)
    check("...and so is one of another kind, though it was made in the same second", r["ok"] is False
          and "was deleted meanwhile" in r["summary"] and left(old) == [True, False, False], (r.get("summary"), left(old)))

    # A new volume made as soon as the old one is gone.
    rec, _, _ = s3_stage("sdnext")
    new = {"name": "sdnext", "kind": "folder", "path": rec["path"], "created": storage.now()}
    times = []

    def then_new(kind, name):
        forget(kind, name)
        if not times:
            storage.reg_save(kind, new)
        times.append(name)
    storage.reg_delete = then_new
    try:
        e = refusal(storage.cmd_volume_delete, Args(name="sdnext", yes=True))
    finally:
        back()
    check("a volume's delete takes its record away once: a new one made right after it stays", e is None
          and storage.reg_load("volume", "sdnext") == new, (e, times, storage.reg_load("volume", "sdnext")))

    # The private folder moved away, with a link in its place.
    rec, _, _ = s3_stage("sdlink")
    r, _ = sync_with(rec, "exit 0\n")
    d, there = storage.s3_dir("sdlink"), os.path.join(TMP, "sdlink-moved")
    os.rename(d, there)
    os.symlink(there, d)
    before = set(os.listdir(there))
    e = refusal(storage.cmd_volume_delete, Args(name="sdlink", yes=True))
    check("a private folder that is a link: the link goes, and nothing that it leads to but the lock file (a sync that waited at it "
          "finds it gone)", r["ok"] and e is None and left(rec) == [False] * 3 and {"sync", "bisync", "stage.json", "sync.lock"}
          <= before and before - set(os.listdir(there)) == {"sync.lock"}, (e, left(rec), sorted(before), sorted(os.listdir(there))))


def test_s3_backups_unread():
    """The folder of the older versions that an S3 volume's syncs keep can't be read, so they can't be kept to their limit: a sync
    that finds it so fails; one that finds it so at the end has gone through; and a computer that stops lets go of its storage."""
    rec, _, _ = s3_stage("sback")
    backup = os.path.join(storage.s3_dir("sback"), "backup")
    os.makedirs(backup)

    def synced(script):
        try:
            return sync_with(rec, script)[0]["ok"]
        except Exception as x:      # noqa: BLE001  (it ended the stop there, and the watcher's syncs for good)
            return f"CRASH {type(x).__name__}"
    try:
        late = synced(f'case "$1" in bisync) chmod 0 "{backup}" ;; esac\nexit 0\n'), stat.S_IMODE(os.stat(backup).st_mode)
        check("the older versions of an S3 volume can't be read once a sync is done: it went through", late == (True, 0), late)
        first = synced("exit 0\n"), stop_with(rec)
        check("...nor when the next one begins: it fails, and a computer that stops lets go of the volume", first == (False, (True, None)),
              first)
    finally:
        os.chmod(backup, 0o700)
    e = synced("exit 0\n"), refusal(storage.cmd_volume_delete, Args(name="sback", yes=True))
    check("...and once they can, it syncs again, and can be deleted", e == (True, None), e)


def test_s3_delete_asks():
    """An S3 volume's delete asks first, like a disk volume's: the older versions of files that its syncs kept go with it, and may
    be nowhere else. It says how many, before and after."""
    def there(rec):
        return [bool(storage.reg_load("volume", rec["name"])), os.path.isdir(storage.stage_folder(rec)),
                os.path.isdir(storage.s3_dir(rec["name"])), os.path.isdir(rec["path"])]

    def new(name):
        rec, _, sync = s3_stage(name)
        os.makedirs(sync)
        return rec
    rec = new("sask")
    e = refusal(storage.cmd_volume_delete, Args(name="sask", yes=False))
    check("volume delete of an S3 volume asks first (without a terminal it needs --yes), with all of it still there", e is not None
          and "Remove volume 'sask'" in e and "--yes" in e and "older version" not in e and there(rec) == [True] * 4, (e, there(rec)))
    rec = new("sask2")
    backup = os.path.join(storage.s3_dir("sask2"), "backup")
    os.makedirs(os.path.join(backup, "docs"))
    for n, text in (("good.txt", "x" * 1000), ("docs/plan.txt", "y" * 1048)):
        open(os.path.join(backup, n), "w").write(text)
    asked, real = [], storage.confirm

    def say_no(prompt, yes):
        asked.append((prompt, yes, there(rec)))
        raise storage.StorageError("cancelled")
    storage.confirm = say_no
    try:
        e = refusal(storage.cmd_volume_delete, Args(name="sask2", yes=False))
    finally:
        storage.confirm = real
    check("...naming the older versions its syncs kept (how many, how much, where), and what stays; a no leaves all of it",
          e == "cancelled" and len(asked) == 1 and all(w in asked[0][0] for w in ("2 older versions", "2.0 KiB", backup, rec["path"]))
          and asked[0][1:] == (False, [True] * 4) and there(rec) == [True] * 4, (e, asked, there(rec)))
    if not storage.reg_load("volume", "sask2"):
        rec = new("sask3")
        os.makedirs(os.path.join(storage.s3_dir("sask3"), "backup", "docs"))
        for n in ("good.txt", "docs/plan.txt"):
            open(os.path.join(storage.s3_dir("sask3"), "backup", n), "w").write("z")
    e, said = said_by(storage.cmd_volume_delete, Args(name=rec["name"], yes=True))
    check("...and it says what went, once it's gone", e is None and "2 older versions" in said and rec["path"] in said
          and there(rec) == [False, False, False, True], (e, said))


def test_s3_two_stages():
    """Recheck P1 #1 and #2 (F1, F9): rclone works only on a private sync copy; the shared copy is reached
    through its own checked descriptor, and what comes from the bucket is quarantined before it has its name
    there; a replaced copy (or a replaced parent) isn't synced, and nothing private is read, marked or sent."""
    rec, shared, sync = s3_stage("two")
    open(os.path.join(shared, "from-vm.txt"), "w").write("written in the VM\n")
    private = os.path.join(TMP, "private-two")
    os.makedirs(private)
    open(os.path.join(private, "secret.txt"), "w").write("PRIVATE-MAC-FILE\n")
    os.symlink(os.path.join(private, "secret.txt"), os.path.join(shared, "link-out"))
    check("(the VM's link in the shared copy leads to a private file)",
          open(os.path.join(shared, "link-out")).read().startswith("PRIVATE"))
    published = []
    real_rx = getattr(storage, "rename_excl", None)

    def watch_rename(fromfd, old, tofd, new):
        fd = os.open(old, storage.FILE_NOFOLLOW, dir_fd=fromfd)
        try:
            v = storage.fget_xattr(fd, storage.QUARANTINE)
            published.append((new, storage.fd_path(tofd), bool(v and storage.QUAR_OK.match(v))))
        finally:
            os.close(fd)
        return real_rx(fromfd, old, tofd, new)
    if real_rx:
        storage.rename_excl = watch_rename
    script = (f'S="$2"\ncase "$1" in bisync)\n'
              f'  test -f "$S/from-vm.txt" && echo SEEN-BEFORE >> "{storage.s3_dir("two")}/fake-args.log"\n'
              f'  echo "from the bucket" > "$S/from-bucket.txt" ;; esac\nexit 0\n')
    try:
        r, log = sync_with(rec, script)
    finally:
        if real_rx:
            storage.rename_excl = real_rx
    args = [l for l in log.splitlines() if " bisync " in f" {l} "]
    check("rclone is never given the shared copy (only the private sync copy)", args and all(
        shared not in a for a in args) and all(sync in a for a in args), args)
    check("the VM's new file is in the sync copy before rclone runs", "SEEN-BEFORE" in log, log[-300:])
    got = os.path.join(shared, "from-bucket.txt")
    v = storage.get_xattr(got, storage.QUARANTINE) if os.path.exists(got) else None
    check("a file from the bucket reaches the shared copy, with the quarantine attribute", r["ok"] and v is not None
          and storage.QUAR_OK.match(v), (r.get("summary"), v))
    into_shared = [p for p in published if storage.inside(p[1], storage.canon_or_abs(shared))]
    check("...which it had before it got its name there (never visible without it)", into_shared
          and all(q for _, _, q in into_shared), published)
    check("the VM's link out isn't followed: nothing private reaches the sync copy",
          not any("PRIVATE" in open(os.path.join(dp, f), errors="replace").read()
                  for dp, _, fs in os.walk(sync) for f in fs))
    # the copy replaced by a link to a private folder (another VM with its parent read-write, between syncs)
    runs = lambda text: text.count(" bisync ")  # noqa: E731
    before = runs(log)
    os.rename(shared, shared + "-was")
    os.symlink(private, shared)
    try:
        r, log = sync_with(rec, "exit 0\n")
    finally:
        os.unlink(shared)
        os.rename(shared + "-was", shared)
    check("a shared copy replaced by a link isn't synced (rclone isn't run)", not r["ok"] and runs(log) == before,
          r.get("summary"))
    check("...the private folder's files get no attribute", storage.get_xattr(os.path.join(private, "secret.txt"),
                                                                               storage.QUARANTINE) is None)
    check("...and nothing of it reaches the sync copy", not os.path.exists(os.path.join(sync, "secret.txt")))
    # a parent replaced: STORAGE_DIR/volumes moved away and a link put in its place, to a folder with the same name
    vols = os.path.dirname(shared)
    fake = os.path.join(TMP, "fake-vols")
    os.makedirs(os.path.join(fake, os.path.basename(shared)))
    open(os.path.join(fake, os.path.basename(shared), "planted.txt"), "w").write("PRIVATE elsewhere\n")
    os.rename(vols, vols + "-was")
    os.symlink(fake, vols)
    try:
        r, log = sync_with(rec, "exit 0\n")
    finally:
        os.unlink(vols)
        os.rename(vols + "-was", vols)
    check("a shared copy whose parent was replaced (same path, another folder) isn't synced", not r["ok"]
          and not os.path.exists(os.path.join(sync, "planted.txt")), r.get("summary"))
    # another VM holds a read-write folder around the copy: no sync until it's gone
    storage.acquire([synth("folder", "around", vols, True)], "vm-around", "/lab", os.getpid())
    try:
        r, log = sync_with(rec, "exit 0\n")
    finally:
        storage.release_locks("vm-around", "/lab")
    check("no sync while another VM has a read-write folder around the copy (it could swap the copy meanwhile)",
          not r["ok"], r.get("summary"))


def test_s3_exchange():
    """The two copies stay in step: deletions both ways, a conflict keeps both, and a bucket with more entries
    than the limit brings nothing in (whether the VM has the volume read-only or read-write)."""
    rec, shared, sync = s3_stage("xch")
    open(os.path.join(shared, "keep.txt"), "w").write("v1\n")
    open(os.path.join(shared, "gone-in-vm.txt"), "w").write("x\n")
    r, _ = sync_with(rec, f'case "$1" in bisync) echo bucket > "$2/gone-in-bucket.txt" ;; esac\nexit 0\n')
    r2, _ = sync_with(rec, 'exit 0\n')
    check("(both copies hold the files after a first sync)", r["ok"] and r2["ok"] and all(
        os.path.exists(os.path.join(p, n)) for p in (shared, sync) for n in ("keep.txt", "gone-in-vm.txt",
                                                                             "gone-in-bucket.txt")), (r, r2))
    open(os.path.join(storage.s3_dir("xch"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
    os.unlink(os.path.join(shared, "gone-in-vm.txt"))
    # While rclone runs, the bucket's side changes keep.txt (an older time) and the VM changes it too (newer).
    script = ('case "$1" in bisync)\n  rm -f "$2/gone-in-bucket.txt"\n'
              '  printf "changed in the bucket\\n" > "$2/keep.txt"; touch -t 200001010000 "$2/keep.txt" ;; esac\nexit 0\n')
    real_run = storage.run_rclone

    def run_and_vm_writes(*a, **k):
        out = real_run(*a, **k)
        with open(os.path.join(shared, "keep.txt"), "w") as f:
            f.write("changed in the VM\n")
        return out
    storage.run_rclone = run_and_vm_writes
    try:
        r, log = sync_with(rec, script, resync=False)
    finally:
        storage.run_rclone = real_run
    check("a file deleted in the VM is deleted from the sync copy", not os.path.exists(os.path.join(sync, "gone-in-vm.txt")))
    check("a file deleted in the bucket is deleted from the shared copy",
          not os.path.exists(os.path.join(shared, "gone-in-bucket.txt")))
    r2, _ = sync_with(rec, "exit 0\n", resync=False)
    names = sorted(os.listdir(shared))
    check("a file changed on both sides keeps both: the newer under its name, the other as NAME.conflict1.EXT, in both "
          "copies", open(os.path.join(shared, "keep.txt")).read() == "changed in the VM\n" and "keep.conflict1.txt" in names
          and os.path.exists(os.path.join(sync, "keep.conflict1.txt")) and "keep.txt" in r.get("conflicts", []),
          (names, r.get("conflicts"), r.get("summary")))
    rec2, shared2, sync2 = s3_stage("flood")
    os.environ["MCOMP_WATCH_MAX"] = "20"
    try:
        r, _ = sync_with(rec2, 'case "$1" in bisync) i=0; while [ $i -lt 40 ]; do : > "$2/f$i"; i=$((i+1)); done ;; esac\n'
                               'exit 0\n')
    finally:
        os.environ.pop("MCOMP_WATCH_MAX", None)
    inside_now = os.listdir(shared2)
    unq = [n for n in inside_now if storage.get_xattr(os.path.join(shared2, n), storage.QUARANTINE) is None]
    check("a bucket with more entries than the limit brings nothing in, and says so", not r["ok"] and not inside_now
          and "files" in r.get("summary", ""), (r.get("summary"), inside_now[:5]))
    check("...and nothing in the shared copy is left without the attribute", not unq, unq[:5])


def test_s3_replaced_while_read():
    """A folder or a file that a program in the VM swaps for another just as a sync reads the copy isn't deleted: the reading
    passes over it, and what the bucket has of it stays until the next sync. What's really gone goes."""
    rec, shared, sync = s3_stage("swap")
    files = {"build/a.txt": "a1\n", "build/sub/b.txt": "b1\n", "notes.txt": "n1\n", "gone.txt": "g\n", "old/gone.txt": "g\n"}
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(shared, rel)), exist_ok=True)
        open(os.path.join(shared, rel), "w").write(text)
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("swap"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
    os.unlink(os.path.join(shared, "gone.txt"))
    shutil.rmtree(os.path.join(shared, "old"))
    os.makedirs(os.path.join(shared, "build.new", "sub"))
    for rel, text in (("a.txt", "a2\n"), ("sub/b.txt", "b1\n")):
        open(os.path.join(shared, "build.new", rel), "w").write(text)
    real, did = storage._stat_at, []

    def swaps(dfd, name):                  # each once, in the middle of the first reading of the shared copy
        here = lambda n: os.path.join(shared, n)  # noqa: E731
        if name in did or name not in ("build", "notes.txt"):
            return real(dfd, name)
        did.append(name)
        if name == "build":
            st = real(dfd, name)
            os.rename(here("build"), here("build.old"))
            os.rename(here("build.new"), here("build"))
            return st
        os.rename(here(name), here("notes.new"))
        try:
            return real(dfd, name)
        finally:
            os.rename(here("notes.new"), here(name))
    seen = os.path.join(storage.s3_dir("swap"), "seen")
    storage._stat_at = swaps
    try:
        r, _ = sync_with(rec, f'find "$2" -type f > {seen}\nexit 0\n', resync=False)
    finally:
        storage._stat_at = real
    had = sorted(os.path.relpath(l, os.path.realpath(sync)) for l in open(seen).read().split())
    check("(a folder and a file were swapped while the sync read the copy)", sorted(did) == ["build", "notes.txt"] and r["ok"], (did, r))
    check("a folder that a program swaps for another while a sync reads it isn't deleted in the bucket",
          {"build/a.txt", "build/sub/b.txt"} <= set(had), had)
    check("...nor is a file that's replaced just then", "notes.txt" in had, had)
    check("...what's really gone goes", not [n for n in had if "gone.txt" in n], had)
    sync_with(rec, "exit 0\n", resync=False)
    now_ = {rel: open(os.path.join(sync, rel)).read() if os.path.exists(os.path.join(sync, rel)) else None for rel in files}
    check("...and the next sync takes what came in its place", now_ == {
        "build/a.txt": "a2\n", "build/sub/b.txt": "b1\n", "notes.txt": "n1\n", "gone.txt": None, "old/gone.txt": None}, now_)


def test_s3_renamed_by_case():
    """A name in other capitals is the same file to a Mac's disk. A rename like that, of a file or of a folder, goes across as one,
    from either side: neither copy is without the file meanwhile, and no second one is made of it."""
    def put(root, files):
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            open(os.path.join(root, rel), "w").write(text)

    def tree(root):
        return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f)).read() for d, _, fs in os.walk(root) for f in fs}

    def volume(name, files):
        rec, shared, sync = s3_stage(name)
        put(shared, files)
        r, _ = sync_with(rec, "exit 0\n")
        open(os.path.join(storage.s3_dir(name), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
        check(f"({name}: both copies hold the files)", r["ok"] and tree(shared) == tree(sync) == files, (r, tree(sync)))
        return rec, shared, sync, os.path.join(storage.s3_dir(name), "seen")

    def look(seen, sync):                  # what rclone found in the sync copy
        return {os.path.relpath(l, os.path.realpath(sync)) for l in open(seen).read().splitlines()}
    old = {"report.txt": "r\n", "docs/a.txt": "a\n", "docs/sub/b.txt": "b\n", "other.txt": "o\n"}
    new = {"Report.txt": "r\n", "Docs/a.txt": "a\n", "Docs/sub/b.txt": "b\n", "other.txt": "o\n"}
    rec, shared, sync, seen = volume("casevm", old)
    for a, b in (("report.txt", "Report.txt"), ("docs", "Docs")):
        os.rename(os.path.join(shared, a), os.path.join(shared, b))
    r, _ = sync_with(rec, f'find "$2" -type f > {seen}\nexit 0\n', resync=False)
    check("a file and a folder renamed by case in the VM: the bucket gets them under their new names in that sync, and loses none",
          r["ok"] and look(seen, sync) == set(new), (look(seen, sync), r))
    check("...and both copies are in step after it", tree(shared) == tree(sync) == new, (tree(shared), tree(sync)))
    rec, shared, sync, _ = volume("casebucket", old)
    r, _ = sync_with(rec, 'case "$1" in bisync) mv "$2/report.txt" "$2/Report.txt"; mv "$2/docs" "$2/Docs" ;; esac\nexit 0\n', resync=False)
    check("...renamed so in the bucket: the VM's copy has them under their new names after that sync, and loses none",
          r["ok"] and tree(shared) == tree(sync) == new, (tree(shared), tree(sync), r))
    rec, shared, sync, seen = volume("caseedit", {"notes.txt": "one\n", "docs/a.txt": "a\n"})
    os.rename(os.path.join(shared, "notes.txt"), os.path.join(shared, "Notes.txt"))
    put(shared, {"Notes.txt": "one, and more\n"})
    r, _ = sync_with(rec, f'case "$1" in bisync) mv "$2/docs/a.txt" "$2/docs/A.txt"; echo changed > "$2/docs/A.txt" ;; esac\n'
                          f'find "$2" -type f > {seen}\nexit 0\n', resync=False)
    want = {"Notes.txt": "one, and more\n", "docs/A.txt": "changed\n"}
    check("...renamed and changed at once, on either side: the change goes with it, and it's no conflict",
          r["ok"] and tree(shared) == tree(sync) == want and look(seen, sync) == set(want) and not r["conflicts"],
          (tree(shared), tree(sync), r))
    rec, shared, sync, _ = volume("casenew", {"keep.txt": "k\n"})
    real_run = storage.run_rclone

    def run_and_vm_writes(*a, **k):
        out = real_run(*a, **k)
        if a[0][0] != "bisync":
            return out
        put(shared, {"todo.txt": "the VM's\n", "same.txt": "same\n"})
        shutil.copystat(os.path.join(sync, "Same.txt"), os.path.join(shared, "same.txt"))
        return out
    storage.run_rclone = run_and_vm_writes
    try:
        r, _ = sync_with(rec, 'case "$1" in bisync) echo "the bucket" > "$2/TODO.txt"; echo same > "$2/Same.txt"\n'
                              'touch -t 200001010000 "$2/TODO.txt" ;; esac\nexit 0\n', resync=False)
    finally:
        storage.run_rclone = real_run
    check("(they came at the same time, and the conflict is said)", r["conflicts"] == ["TODO.txt"], r)
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    for what, root in (("the VM's", shared), ("the sync copy", sync)):
        got = {k.lower(): v for k, v in tree(root).items()}
        check(f"new files whose names differ only by case, one on each side ({what}): the same contents are one file, others a "
              "conflict that keeps both", got == {"keep.txt": "k\n", "same.txt": "same\n", "todo.txt": "the VM's\n",
                                                  "todo.conflict1.txt": "the bucket\n"}, tree(root))
    one, two = "caf\u00e9/r\u00e9sum\u00e9.txt", unicodedata.normalize("NFD", "caf\u00e9/r\u00e9sum\u00e9.txt")
    rec, shared, sync, seen = volume("caseaccent", {one: "cv\n"})
    for d in (os.path.dirname(one), one):
        os.rename(os.path.join(shared, d), os.path.join(shared, unicodedata.normalize("NFD", d)))
    os.utime(os.path.join(shared, two), (1e9, 1e9))
    r, _ = sync_with(rec, f'find "$2" -type f > {seen}\nexit 0\n', resync=False)
    check("...an accent that's written the other way isn't another name either", r["ok"] and look(seen, sync) == {one}
          and list(tree(shared).values()) == list(tree(sync).values()) == ["cv\n"] and not r["conflicts"], (look(seen, sync), tree(shared), r))
    done = [storage.s3_sync(rec, reason="manual", rclone="/usr/bin/false", security=FAKE_SEC_PATH[0], sandbox=False)["before"] for _ in "12"]
    check("...and is no change at the next sync", all(not d[k] for d in done for k in (
        "to_vm", "from_vm", "deleted_in_vm", "deleted_from_vm", "conflicts", "skipped")), done)
    real = getattr(storage.Exchange, "one_name", None)
    storage.Exchange.one_name = lambda self, side, *names: side == 2 and real(self, side, *names)
    try:
        r, _ = sync_with(rec, "exit 0\n", resync=False)
    finally:
        storage.Exchange.one_name = real
    check("...where the shared copy's disk keeps the two apart, the VM's file gets the bucket's spelling", r["ok"]
          and tree(shared) == tree(sync) == {one: "cv\n"}, (tree(shared), tree(sync), r))


def test_s3_renamed_on_both():
    """A file or a folder that both sides renamed by case is in step under its new name: the next exchange goes by that, and says of
    none that it wasn't synced. One renamed on one side and deleted on the other is there under its new name."""
    def put(root, files):
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            open(os.path.join(root, rel), "w").write(text)

    def tree(root):
        return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f)).read() for d, _, fs in os.walk(root) for f in fs}
    rec, shared, sync = s3_stage("both")
    old = {"report.txt": "r\n", "docs/a.txt": "a\n", "docs/sub/b.txt": "b\n", "kept.txt": "k\n", "gone.txt": "g\n", "away.txt": "w\n"}
    new = {"Report.txt": "r\n", "Docs/a.txt": "a\n", "Docs/sub/b.txt": "b\n", "Kept.txt": "k\n", "Gone.txt": "g\n"}
    put(shared, old)
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("both"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
    for root in (shared, sync):
        for a, b in (("report.txt", "Report.txt"), ("docs", "Docs")):
            os.rename(os.path.join(root, a), os.path.join(root, b))
        os.unlink(os.path.join(root, "away.txt"))
    os.rename(os.path.join(shared, "kept.txt"), os.path.join(shared, "Kept.txt"))        # renamed in the VM, deleted in the bucket
    os.unlink(os.path.join(sync, "kept.txt"))
    os.rename(os.path.join(sync, "gone.txt"), os.path.join(sync, "Gone.txt"))            # ...and the other way round
    os.unlink(os.path.join(shared, "gone.txt"))
    tries = [sync_with(rec, "exit 0\n", resync=False)[0] for _ in "12"]
    check("renamed by case on both sides: both keep the new names, and no sync says of one that it wasn't synced",
          tree(shared) == tree(sync) == new and all(r["ok"] and not r["skipped"] and not r["conflicts"] for r in tries),
          (tree(shared), tree(sync), tries))
    had = storage.read_json(storage.stage_base_path("both"))
    check("...and what the next one goes by has the new names, and only those", set(had["one"]) == set(had["two"]) == set(new), had)
    put(shared, {"Report.txt": "r, changed\n"})
    os.unlink(os.path.join(sync, "Docs", "a.txt"))
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    new["Report.txt"] = "r, changed\n"
    new.pop("Docs/a.txt")
    check("...so a change and a deletion go across under them", tree(shared) == tree(sync) == new and not r["conflicts"] and not r["skipped"],
          (tree(shared), tree(sync), r))


def test_s3_rename_not_made():
    """A rename by case that can't be made on the other side (the file is locked there, or its folder can't be written to) isn't taken
    for made: what it's about stays as it is on both sides, and every sync names it, until it can. The old name never goes back."""
    def tree(root):
        return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f)).read() for d, _, fs in os.walk(root) for f in fs}
    old = {"report.txt": "r\n", "box/docs/a.txt": "a\n", "box/docs/sub/b.txt": "b\n", "box/docs/gone.txt": "g\n", "other.txt": "o\n"}
    new = {"Report.txt": "r\n", "box/Docs/A.txt": "a, changed\n", "box/Docs/sub/b.txt": "b\n", "box/Docs/new.txt": "n\n", "other.txt": "o\n"}
    changes = ('mv "$D/report.txt" "$D/Report.txt"; D="$D/box/Docs"; mv "$D/../docs" "$D"; mv "$D/a.txt" "$D/A.txt"\n'
               'echo a, changed > "$D/A.txt"; echo n > "$D/new.txt"; rm "$D/gone.txt"')
    for name, where, other in (("stuckvm", "the bucket", "the VM's copy"), ("stucksync", "the VM", "the sync copy")):
        rec, shared, sync = s3_stage(name)
        for rel, text in old.items():
            os.makedirs(os.path.dirname(os.path.join(shared, rel)), exist_ok=True)
            open(os.path.join(shared, rel), "w").write(text)
        sync_with(rec, "exit 0\n")
        open(os.path.join(storage.s3_dir(name), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
        stuck, script = (shared, f'case "$1" in bisync) D="$2"; {changes} ;; esac\nexit 0\n') if where == "the bucket" else (sync, "exit 0\n")
        os.chflags(os.path.join(stuck, "report.txt"), stat.UF_IMMUTABLE)
        os.chmod(os.path.join(stuck, "box"), 0o555)
        try:
            if where == "the VM":
                subprocess.run(["/bin/sh", "-c", changes], env={**os.environ, "D": shared}, check=True)
            before, tries = tree(stuck), []
            for s in (script, "exit 0\n", "exit 0\n"):
                r, _ = sync_with(rec, s, resync=False)
                tries.append((tree(shared), tree(sync), r))
            both = (old, new) if stuck == shared else (new, old)
            check(f"renamed by case in {where}, where {other} is locked: both sides stay as they are, at every sync",
                  before == old and all((a, b) == both for a, b, _ in tries), [t[:2] for t in tries])
            want = {*both[0], "box/Docs/new.txt", "box/docs/gone.txt"} - {"other.txt"}       # (as the VM has them, if it does)
            check("...and each one names what isn't synced, a folder's files too",
                  all(r["ok"] and sorted(r.get("skipped", [])) == sorted(want) for _, _, r in tries), [r.get("skipped") for *_, r in tries])
        finally:
            os.chflags(os.path.join(stuck, "report.txt"), 0)
            os.chmod(os.path.join(stuck, "box"), 0o755)
        r, _ = sync_with(rec, "exit 0\n", resync=False)
        check("...once it isn't, the next sync takes the renames across, and what was changed under them",
              r["ok"] and tree(shared) == tree(sync) == new and not r["skipped"] and not r["conflicts"], (tree(shared), tree(sync), r))
    rec, shared, sync = s3_stage("stuckaway")
    box, away = os.path.join(shared, "box"), os.path.join(shared, "away")
    os.makedirs(box)
    open(os.path.join(box, "a.txt"), "w").write("a\n")
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("stuckaway"), "bisync", "x.path1.lst"), "w").close()
    real = storage.Exchange.respell

    def moved_away(*a):                    # what a program in the VM does just then, for a moment
        os.rename(box, away)
        try:
            return real(*a)
        finally:
            os.rename(away, box)
    storage.Exchange.respell = moved_away
    try:
        r, _ = sync_with(rec, 'case "$1" in bisync) mv "$2/box/a.txt" "$2/box/A.txt" ;; esac\nexit 0\n', resync=False)
    finally:
        storage.Exchange.respell = real
    check("...nor is it taken for made when the folder isn't there just then", r["skipped"] == ["box/a.txt"]
          and tree(shared) == {"box/a.txt": "a\n"} and tree(sync) == {"box/A.txt": "a\n"}, (tree(shared), tree(sync), r))
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    check("...and the next sync makes it", tree(shared) == tree(sync) == {"box/A.txt": "a\n"} and not r["skipped"],
          (tree(shared), tree(sync), r))


def test_s3_locked_files():
    """A locked file in the VM's copy goes up like any other. One that the bucket changed or deleted, or whose folder is locked,
    stays as it is and is named; everything else is synced, and that one too once it's unlocked."""
    print("\nlocked files in the VM's copy of an S3 volume")

    def tree(root):
        return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f)).read() for d, _, fs in os.walk(root) for f in fs}
    rec, shared, sync = s3_stage("locked")
    old = {n: "old\n" for n in ("changed.txt", "deleted.txt", "both.txt", "box/there.txt", "box/away.txt", "other.txt")}
    os.makedirs(os.path.join(shared, "box"))
    for n, text in old.items():
        open(os.path.join(shared, n), "w").write(text)
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("locked"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
    open(os.path.join(shared, "both.txt"), "w").write("the VM's\n")
    os.utime(os.path.join(shared, "both.txt"), (1, 1))                  # (the older one: it would be set aside)
    for n in ("new.txt", "appended.txt"):
        open(os.path.join(shared, n), "w").write("new\n")
    flags = {"changed.txt": stat.UF_IMMUTABLE, "deleted.txt": stat.UF_IMMUTABLE, "both.txt": stat.UF_IMMUTABLE,
             "new.txt": stat.UF_IMMUTABLE, "appended.txt": stat.UF_APPEND, "box": stat.UF_IMMUTABLE}
    bucket = ('case "$1" in bisync) D="$2"; echo "the bucket\'s" > "$D/changed.txt"; rm "$D/deleted.txt" "$D/box/away.txt"\n'
              'echo changed > "$D/other.txt"; echo new > "$D/box/in.txt"; mkdir "$D/box/sub"; echo new > "$D/box/sub/deep.txt"\n'
              'echo new > "$D/beside.txt" ;; esac\nexit 0\n')
    for n, fl in flags.items():
        os.chflags(os.path.join(shared, n), fl)
    try:
        # (both sides have changed it before the sync starts)
        open(os.path.join(sync, "both.txt"), "w").write("the bucket's\n")
        tries = [(sync_with(rec, s, resync=False)[0], tree(shared), tree(sync)) for s in (bucket, "exit 0\n")]
        kept = all(os.lstat(os.path.join(shared, n)).st_flags & fl for n, fl in flags.items())
        free = not any(os.lstat(os.path.join(sync, n)).st_flags & storage.LOCKED for n in tries[0][2])
    finally:
        for n in flags:
            os.chflags(os.path.join(shared, n), 0)
    vm = {**old, "both.txt": "the VM's\n", "new.txt": "new\n", "appended.txt": "new\n", "other.txt": "changed\n", "beside.txt": "new\n"}
    up = {**vm, "changed.txt": "the bucket's\n", "both.txt": "the bucket's\n", "box/in.txt": "new\n", "box/sub/deep.txt": "new\n"}
    del up["deleted.txt"], up["box/away.txt"]
    check("a new locked file goes up, and all that isn't locked is synced both ways", all(r["ok"] and b == up for r, _, b in tries),
          [(r.get("summary"), b) for r, _, b in tries])
    check("...what's locked in the VM's copy stays there as it is, locked, and its copy on the Mac isn't", kept and free
          and all(a == vm for _, a, _ in tries), (kept, free, [a for _, a, _ in tries]))
    left = ["both.txt", "box/away.txt", "box/in.txt", "box/sub/deep.txt", "changed.txt", "deleted.txt"]
    check("...and every sync names it", all(sorted(r.get("skipped", [])) == left and "6 file(s) not synced" in r["summary"]
                                           for r, *_ in tries), [(r.get("skipped"), r.get("summary")) for r, *_ in tries])
    tmp = [n for d in (storage.stage_folder(rec), sync, shared) for n in os.listdir(d) if n.startswith(storage.STAGE_TMP)]
    check("...with nothing half made left behind", tmp == [], tmp)
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    done = {**up, "both.conflict1.txt": "the VM's\n"}
    check("unlocked, the next sync takes them across, both versions kept where both sides had changed", r["ok"] and not r["skipped"]
          and tree(shared) == tree(sync) == done, (r.get("summary"), tree(shared), tree(sync)))


def test_s3_left_is_named():
    """What a sync leaves for the next one is counted and named: a file that's being written while it's read, also when that's over
    by the time the sync ends (the bucket hasn't got it), and one that can't be read."""
    rec, shared, sync = s3_stage("left")
    log, bucket = os.path.join(shared, "log.txt"), os.path.join(storage.s3_dir("left"), "bucket.txt")
    for n in ("log.txt", "other.txt"):
        open(os.path.join(shared, n), "w").write("one\n")
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("left"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
    real, scans = storage.stage_scan, []

    def tried(until_scan):
        """A sync while a program in the VM writes to its log after each of the first scans (there are two in each exchange): its
        result, and what the bucket has."""
        def scan(*a, **k):
            out = real(*a, **k)
            scans.append(1)
            if len(scans) <= until_scan:
                with open(log, "a") as f:
                    f.write("more\n")
            return out
        scans.clear()
        storage.stage_scan = scan
        try:
            r, _ = sync_with(rec, f'case "$1" in bisync) cp "$2/log.txt" "{bucket}" ;; esac\nexit 0\n', resync=False)
            return r, open(bucket).read()
        finally:
            storage.stage_scan = real
    for until_scan, what in ((4, "all the while a sync runs"), (2, "when a sync begins")):
        r, has = tried(until_scan)
        check(f"a file in the VM that's written to {what} isn't synced, and it's named", r["ok"] and has == "one\n"
              and r["skipped"] == ["log.txt"] and "1 file(s) not synced" in r["summary"], (r.get("skipped"), r["summary"], has))
    r, has = tried(0)
    check("...and the next sync takes it", r["ok"] and has == open(log).read() and not r["skipped"] and "not synced" not in r["summary"],
          (r.get("skipped"), r["summary"], has))

    shut = [f"shut{i:02}.txt" for i in range(25)]
    for n in shut:
        open(os.path.join(shared, n), "w").write("s\n")
        os.chmod(os.path.join(shared, n), 0)
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    check("files that can't be read: all counted, and the first of them named", r["ok"] and r["skipped"] == shut[:20]
          and "25 file(s) not synced" in r["summary"] and sorted(os.listdir(sync)) == ["log.txt", "other.txt"],
          (r.get("skipped"), r["summary"], os.listdir(sync)))
    for n in shut:
        os.chmod(os.path.join(shared, n), 0o644)
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    check("...until they can be", r["ok"] and not r["skipped"] and sorted(os.listdir(sync)) == ["log.txt", "other.txt", *shut],
          (r.get("skipped"), os.listdir(sync)))


def test_s3_two_names_in_bucket():
    """A bucket can hold two files whose names a Mac's disk takes for one. A sync that finds that stops before rclone changes anything,
    and names them: rclone would write one over the other, here and then in the bucket."""
    rec, shared, sync = s3_stage("twice")
    open(os.path.join(shared, "keep.txt"), "w").write("k\n")
    sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("twice"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now

    def tried(names, rc=0):
        """A sync of a bucket that lists names: (its result, whether rclone synced)."""
        ran = os.path.join(storage.s3_dir("twice"), "ran")
        if os.path.exists(ran):
            os.unlink(ran)
        r, _ = sync_with(rec, 'case "$1" in\n  lsf) ' + "".join(f"echo '{n}'; " for n in names) + f'exit {rc} ;;\n'
                              f'  bisync) echo ran > {ran} ;;\nesac\nexit 0\n', resync=False)
        return r, os.path.exists(ran)
    accent = "docs/caf\u00e9.txt"
    for what, one, two in (("two files whose names differ only by case", "docs/README.md", "docs/readme.md"),
                           ("two folders", "Docs/a.txt", "docs/b.txt"),
                           ("two files whose accents are encoded in two ways", accent, unicodedata.normalize("NFD", accent))):
        r, ran = tried(["keep.txt", one, "docs/other.md", two])
        parts = [os.path.dirname(n) if "folders" in what else n for n in (one, two)]
        check(f"{what} in the bucket: the sync stops before rclone changes anything, and names them", not r["ok"] and not ran
              and f"{parts[0]} and {parts[1]}" in r["summary"] and "volume sync twice" in r["summary"]
              and os.listdir(shared) == os.listdir(sync) == ["keep.txt"], (r.get("summary"), ran))
    r, ran = tried(["keep.txt", "docs/README.md", "docs/README.txt", "README.md", "a\u2028note.txt", "b\u2028Note.txt"])
    check("...names that differ otherwise are synced", r["ok"] and ran, r)
    r, ran = tried(["ERROR : no answer from the bucket"], rc=1)
    check("...and when the bucket can't be listed, rclone doesn't sync it either, and the reason is said", not r["ok"] and not ran
          and "no answer from the bucket" in r["summary"], (r, ran))
    r, ran = tried(["all files were changed.txt", "ERROR : no answer from the bucket"], rc=1)
    check("...whatever the names it had listed until then say", not r["ok"] and not ran and "--force" not in r["summary"], (r["summary"], ran))
    r, ran = tried(["New or changed in both paths - a.txt", "Renaming Path1 copy - a.conflict1.txt", "ERROR : no answer"], rc=1)
    check("...and none of them is taken for a file that was changed on both sides", not r["ok"] and not ran and r["conflicts"] == [],
          (r["summary"], r["conflicts"], ran))


def test_s3_nothing_yet():
    """A new volume on an empty bucket: its first sync finds nothing on either side, and rclone doesn't go on from a record of nothing.
    What comes after is a first sync still: files on one side only just go across; with files on both, it's asked for."""
    rec, shared, sync = s3_stage("fresh")

    def tried(bucket, record=()):
        """A sync with these files in the bucket, that records these: (its result, the arguments rclone synced with)."""
        head = "# bisync listing v1 from 2026-12-01T00:00:00.000000000+0000"
        lines = "".join(f"echo '{ln}' >> $l; " for ln in [head, *(f'-        2 - - 2026-12-01T00:00:00.000000000+0000 "{n}"' for n in record)])
        r, log = sync_with(rec, 'case "$1" in\n  lsf) ' + "".join(f"echo {n}; " for n in bucket) + "exit 0 ;;\nesac\n"
                                'case "$*" in *--resync*) ;; *) if ! grep -q "^-" "$5/x.path1.lst"; then\n'
                                'echo "ERROR : Bisync critical error: empty prior Path1 listing" >&2; exit 7; fi ;; esac\n'
                                f'for l in "$5/x.path1.lst" "$5/x.path2.lst"; do : > $l; {lines}done\nexit 0\n', resync=False)
        runs = [ln for ln in log.splitlines() if ln.startswith("--color NEVER bisync ")]
        os.unlink(os.path.join(storage.s3_dir("fresh"), "fake-args.log"))
        return r, runs[-1] if runs else ""
    r, _ = tried([])
    check("(a first sync with nothing on either side)", r["ok"] and os.listdir(shared) == [], r)
    open(os.path.join(shared, "mine.txt"), "w").write("m\n")
    r, args = tried([], record=["mine.txt"])
    check("a file made in the VM after a first sync that found nothing goes to the bucket, still empty, without a question",
          r["ok"] and "--resync" in args, (r.get("summary"), args))
    r, args = tried(["mine.txt"], record=["mine.txt"])
    check("...and once something is recorded, a sync isn't a first one any more", r["ok"] and args and "--resync" not in args,
          (r.get("summary"), args))
    for f in ("x.path1.lst", "x.path2.lst"):
        with open(os.path.join(storage.s3_dir("fresh"), "bisync", f), "r+") as fh:
            fh.readline()
            fh.truncate(fh.tell())
    r, args = tried(["mine.txt", "theirs.txt"])
    check("...with files on both sides since a first sync that found nothing, it says so and waits for --resync",
          not r["ok"] and not args and "already holds files" in r["summary"] and "volume sync fresh --resync" in r["summary"],
          (r.get("summary"), args))


def test_s3_real_nothing_yet():
    """With the real rclone: a new volume on an empty bucket syncs what's made in the VM first, and one whose bucket is filled
    first gets that."""
    for name, here in (("rfresh", True), ("rfilled", False)):
        with real_store(name) as store:
            if store is None:
                return
            sync, put, drop, held = store
            first = sync()
            if here:
                open(os.path.join(storage.reg_load("volume", name)["path"], "a.txt"), "w").write("a\n")
            else:
                put("a.txt", "a\n")
            r = sync()
            put("b.txt", "b\n")
            r2 = sync()
            check(f"the real rclone, a new volume on an empty bucket: a file made {'in the VM' if here else 'in the bucket'} crosses at "
                  "the next sync, and so does what comes later", first["ok"] and r["ok"] and r2["ok"]
                  and all(v == {"a.txt": "a\n", "b.txt": "b\n"} for v in held().values()), (held(), r["summary"], r2["summary"]))


def test_s3_names_apart():
    """A shared copy on a disk that keeps a.txt and A.txt apart, when the sync copy's doesn't: one of the two is synced, and the other
    is named, never written over or lost. Once only that one is left, it's the file. When both are on such a disk, they're two files."""
    base = os.path.join(TMP, "apart")
    mnt, dmg = os.path.join(base, "mnt"), os.path.join(base, "drive.dmg")
    os.makedirs(mnt)
    for args in (("create", "-quiet", "-size", "64m", "-fs", "Case-sensitive APFS", "-volname", "mcapart", dmg),
                 ("attach", "-quiet", "-nobrowse", "-mountpoint", mnt, dmg)):
        r = subprocess.run(["hdiutil", *args], capture_output=True, text=True)
        if r.returncode:
            print(f"SKIP a disk that keeps names apart by case (hdiutil: {r.stderr.strip()[:200]})")
            return
    os.environ["MCOMP_IMPORT_MIN_FREE_GB"] = "0.01"          # it's a small drive
    try:
        os.makedirs(os.path.join(mnt, "copies"))
        quiet(storage.cmd_volume_create, Args(name="twocases", s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9", region=None,
                                              prefix="team", dir=os.path.join(mnt, "copies"), size=None, folder=None))
        rec = storage.reg_load("volume", "twocases")
        shared, sync = rec["path"], os.path.join(storage.s3_dir("twocases"), "sync")

        def held(root):
            return {n: open(os.path.join(root, n)).read() for n in os.listdir(root)}
        open(os.path.join(shared, "a.txt"), "w").write("small\n")
        sync_with(rec, "exit 0\n")
        open(os.path.join(storage.s3_dir("twocases"), "bisync", "x.path1.lst"), "w").close()     # not a first sync now
        open(os.path.join(shared, "A.txt"), "w").write("capital\n")
        for _ in "12":
            r, _ = sync_with(rec, "exit 0\n", resync=False)
        check("two names that only the VM's disk keeps apart: neither file is written over or lost",
              held(shared) == {"a.txt": "small\n", "A.txt": "capital\n"} and held(sync) == {"a.txt": "small\n"}, (held(shared), held(sync), r))
        real = storage.s3_sync
        storage.s3_sync = lambda *a, **k: r
        try:
            _, said = said_by(storage.cmd_volume_sync, Args(name="twocases", force=False, resync=False))
        finally:
            storage.s3_sync = real
        check("...and volume sync names the one that isn't synced", r.get("skipped") == ["A.txt"] and "A.txt" in said
              and "1 file(s) not synced" in said, said)
        os.unlink(os.path.join(shared, "a.txt"))
        r, _ = sync_with(rec, "exit 0\n", resync=False)
        check("...once it's the only one, it's synced", held(shared) == held(sync) == {"A.txt": "capital\n"} and not r.get("skipped"),
              (held(shared), held(sync), r))
        # Both copies on such a disk: every name is its own there, on both sides.
        os.environ["MCOMP_STORAGE_HOME"] = os.path.join(mnt, "state")
        quiet(storage.cmd_volume_create, Args(name="twodisks", s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9", region=None,
                                              prefix="team", dir=os.path.join(mnt, "copies"), size=None, folder=None))
        rec = storage.reg_load("volume", "twodisks")
        shared, sync = rec["path"], os.path.join(storage.s3_dir("twodisks"), "sync")
        cafe = "caf\u00e9.txt"
        for n in (cafe, "old.txt"):
            open(os.path.join(shared, n), "w").write(f"{n[:3]}\n")
        sync_with(rec, "exit 0\n")
        open(os.path.join(storage.s3_dir("twodisks"), "bisync", "x.path1.lst"), "w").close()
        os.rename(os.path.join(shared, "old.txt"), os.path.join(shared, "Old.txt"))
        os.rename(os.path.join(shared, cafe), os.path.join(shared, unicodedata.normalize("NFD", cafe)))
        real_run = storage.run_rclone

        def run_and_vm_writes(*a, **k):        # what the VM makes while the bucket's files come down
            out = real_run(*a, **k)
            if a[0][0] == "bisync":
                for n, text in (("report.txt", "the VM's\n"), ("same.txt", "same\n")):
                    open(os.path.join(shared, n), "w").write(text)
                shutil.copystat(os.path.join(sync, "Same.txt"), os.path.join(shared, "same.txt"))
            return out
        storage.run_rclone = run_and_vm_writes
        try:
            sync_with(rec, 'case "$1" in bisync) echo "the bucket" > "$2/Report.txt"; echo same > "$2/Same.txt" ;; esac\nexit 0\n', resync=False)
        finally:
            storage.run_rclone = real_run
        r, _ = sync_with(rec, "exit 0\n", resync=False)
        want = {"report.txt": "the VM's\n", "Report.txt": "the bucket\n", "same.txt": "same\n", "Same.txt": "same\n", "Old.txt": "old\n",
                cafe: "caf\n"}
        got = [{unicodedata.normalize("NFC", n): text for n, text in held(d).items()} for d in (shared, sync)]
        check("two names on disks that both keep them apart, one made in the VM and one in the bucket, are two files on each side; a "
              "renamed one is renamed, and an accent written the other way is still one name", got == [want, want]
              and len(held(shared)) == len(held(sync)) == len(want) and not r["skipped"] and not r["conflicts"], (held(shared), held(sync), r))
    finally:
        os.environ["MCOMP_STORAGE_HOME"] = os.path.join(TMP, "state")
        os.environ.pop("MCOMP_IMPORT_MIN_FREE_GB", None)
        subprocess.run(["hdiutil", "detach", "-quiet", "-force", mnt], capture_output=True)


def test_s3_space_claims():
    """Recheck #9 (F10): concurrent operations can't spend the same free space; backups are pruned before rclone
    runs; rclone is stopped when the disk falls below the reserve during its run."""
    rec, shared, sync = s3_stage("claim")
    os.makedirs(sync, mode=0o700, exist_ok=True)
    real = storage.free_bytes_path
    storage.free_bytes_path = lambda p: (12 << 30)          # 2 GiB above the 10 GiB reserve
    try:
        with storage.space_claims([sync], "another-sync") as held:
            r, log = sync_with(rec, "exit 0\n")
    except AttributeError:
        held, r, log = {}, {"ok": False}, ""
    finally:
        storage.free_bytes_path = real
    caps = [int(x) for x in __import__("re").findall(r"--max-transfer (\d+)B", log)]
    check("with another sync's claim held, this one's transfers are capped to what's left of the space above the "
          "reserve (half of it), not all of it again", r["ok"] and caps and caps[-1] <= (2 << 30) - list(held.values())[0],
          (caps, held))
    bk = os.path.join(storage.s3_dir("claim"), "backup")
    os.makedirs(bk, exist_ok=True)
    for i in range(6):
        with open(os.path.join(bk, f"b{i}"), "wb") as f:
            f.write(b"x" * (1 << 20))
    marker = os.path.join(storage.s3_dir("claim"), "backup-size-at-run")
    os.environ["MCOMP_S3_BACKUP_MAX_GB"] = str(2 / 1024)
    try:
        r, log = sync_with(rec, f'case "$1" in bisync) ls "{bk}" | wc -l > "{marker}" ;; esac\nexit 0\n')
    finally:
        os.environ.pop("MCOMP_S3_BACKUP_MAX_GB", None)
    n = open(marker).read().strip() if os.path.exists(marker) else "?"
    check("backups are pruned to S3_BACKUP_MAX_GB before rclone runs (it may add more)", n == "2", n)
    flag = os.path.join(storage.s3_dir("claim"), "running")
    storage.free_bytes_path = lambda p: (1 << 20) if os.path.exists(flag) else (40 << 30)
    try:
        t0 = time.time()
        r, log = sync_with(rec, f'case "$1" in bisync) : > "{flag}"; sleep 15 ;; esac\nexit 0\n')
        took = time.time() - t0
    finally:
        storage.free_bytes_path = real
    check("rclone is stopped when the disk falls below the reserve while it runs", not r["ok"] and took < 12,
          (r.get("summary"), round(took)))


def test_rclone_planted():
    """A planted rclone with a matching rclone.sha256 beside it is refused, never run, and the program is unpacked
    again from the pinned zip (the one in this checkout's download, copied to a test folder)."""
    import hashlib
    ver = storage.env("RCLONE_VERSION", "")
    zipname = storage.env("RCLONE_ZIP", "")
    z = os.path.join(LAB, ".cache", f"rclone-v{ver}", zipname)
    if not os.path.isfile(z):
        print("SKIP the planted-rclone check (needs the pinned rclone's zip: scripts/fetch-artifacts.sh rclone)")
        return
    cache = os.path.join(TMP, "rcache")
    d = os.path.join(cache, f"rclone-v{ver}")
    os.makedirs(d)
    shutil.copy(z, d)
    marker = os.path.join(TMP, "planted-rclone-ran")
    planted = os.path.join(d, "rclone")
    open(planted, "w").write(f"#!/bin/sh\ntouch '{marker}'\necho 'rclone v{ver}'\n")
    os.chmod(planted, 0o755)
    open(os.path.join(d, "rclone.sha256"), "w").write(hashlib.sha256(open(planted, "rb").read()).hexdigest() + "\n")
    try:
        got = storage.rclone_bin(fetch=False, cache=cache)
    except TypeError:                                   # before the pin: the program and the file beside it
        got = storage.verify_rclone(planted, ver)
    except storage.StorageError as e:
        got = None
        print(f"  (refused: {e})")
    pin = storage.env("RCLONE_BIN_SHA256", "")
    check("a planted rclone with a matching rclone.sha256 beside it is refused, never run", not os.path.exists(marker))
    check("...and the program is unpacked again from the pinned zip (the pinned program digest)",
          got == planted and pin and storage.file_sha256(planted) == pin
          if hasattr(storage, "file_sha256") else False, got)
    check("(no digest file is left beside it to trust)", not os.path.exists(os.path.join(d, "rclone.sha256")))


def test_s3_real_rclone():
    """With the pinned rclone itself, sandboxed as every sync runs it, and a folder in the volume's state folder
    standing in for the bucket: every option a sync passes is accepted, and files go both ways through the two
    stages (a stand-in rclone can't catch an option rclone refuses)."""
    ver = storage.env("RCLONE_VERSION", "")
    rclone = os.path.join(LAB, ".cache", f"rclone-v{ver}", "rclone")
    if not os.path.isfile(rclone):
        print("SKIP the real rclone sync (needs the pinned rclone: scripts/fetch-artifacts.sh rclone)")
        return
    rec, shared, sync = s3_stage("real")
    rec["s3"]["prefix"] = ""
    storage.reg_save("volume", rec)                 # (a sync goes by the record: another one is another volume)
    bucket = os.path.join(storage.s3_dir("real"), "bucket-standin")
    os.makedirs(bucket)
    open(os.path.join(bucket, "from-bucket.txt"), "w").write("hello from the bucket\n")
    open(os.path.join(shared, "from-vm.txt"), "w").write("written in the VM\n")
    real_remote = storage.s3_remote
    storage.s3_remote = lambda b: bucket
    try:
        # rclone=None: the sync finds the program itself (rclone_bin: checked against its pinned digest)
        r = storage.s3_sync(rec, reason="manual", rclone=None, security=FAKE_SEC_PATH[0], resync=True)
        got = os.path.join(shared, "from-bucket.txt")
        v = storage.get_xattr(got, storage.QUARANTINE) if os.path.exists(got) else None
        check("the real rclone accepts a first sync's options and both files cross (the bucket's one quarantined)",
              r["ok"] and os.path.exists(os.path.join(bucket, "from-vm.txt")) and v is not None,
              (r.get("summary"), r.get("error")))
        open(os.path.join(shared, "from-vm.txt"), "w").write("changed in the VM\n")
        r = storage.s3_sync(rec, reason="manual", rclone=rclone, security=FAKE_SEC_PATH[0])
        p = os.path.join(bucket, "from-vm.txt")
        check("...and an ordinary sync's: the VM's change reaches the bucket",
              r["ok"] and os.path.exists(p) and open(p).read() == "changed in the VM\n", (r.get("summary"), r.get("error")))
    finally:
        storage.s3_remote = real_remote


@contextlib.contextmanager
def real_store(name):
    """The pinned rclone with its own S3 server on this Mac (127.0.0.1, in memory), a store that keeps names apart by case as buckets
    do and a Mac's disk doesn't: yields (sync, put, drop, held) for an S3 volume on it. None without the pinned rclone."""
    rclone = os.path.join(LAB, ".cache", f"rclone-v{storage.env('RCLONE_VERSION', '')}", "rclone")
    if not os.path.isfile(rclone):
        print("SKIP the real rclone with an S3 store (needs the pinned rclone: scripts/fetch-artifacts.sh rclone)")
        yield None
        return
    said = os.path.join(TMP, f"store-{name}.log")
    mine = {"PATH": "/usr/bin:/bin", "HOME": TMP, "RCLONE_CONFIG": "/dev/null", "RCLONE_CONFIG_B_TYPE": "s3", "RCLONE_CONFIG_B_PROVIDER": "Rclone",
            "RCLONE_CONFIG_B_ACCESS_KEY_ID": "k", "RCLONE_CONFIG_B_SECRET_ACCESS_KEY": "s"}
    with open(said, "w") as f:
        server = subprocess.Popen([rclone, "serve", "s3", "--addr", "127.0.0.1:0", "--vfs-case-insensitive=false", ":memory:"], env=mine,
                                  stdout=f, stderr=f)
    try:
        if not until(lambda: "http://127.0.0.1:" in open(said).read()):
            raise AssertionError(f"rclone's S3 server didn't start: {open(said).read()[-300:]}")
        mine["RCLONE_CONFIG_B_ENDPOINT"] = "http://127.0.0.1:" + open(said).read().split("http://127.0.0.1:")[1].split("/")[0]

        def bucket(*args, text=None):
            r = subprocess.run([rclone, *args], env=mine, input=text, capture_output=True, text=True, timeout=60)
            if r.returncode:
                raise AssertionError(f"{args}: {r.stderr[-300:]}")
            return r.stdout
        bucket("mkdir", "b:my-bucket")
        quiet(storage.cmd_volume_create, Args(name=name, s3=True, bucket="my-bucket", endpoint=mine["RCLONE_CONFIG_B_ENDPOINT"], region=None,
                                              prefix="team", dir=None, size=None, folder=None))
        rec = storage.reg_load("volume", name)
        copies = {"shared": rec["path"], "sync": os.path.join(storage.s3_dir(name), "sync")}

        def held():
            """{the shared copy, the sync copy, the bucket: {name: contents}}"""
            out = {k: {os.path.relpath(os.path.join(d, f), p): open(os.path.join(d, f)).read() for d, _, fs in os.walk(p) for f in fs}
                   for k, p in copies.items()}
            out["bucket"] = {n: bucket("cat", f"b:my-bucket/team/{n}") for n in bucket("lsf", "-R", "--files-only", "b:my-bucket/team").splitlines()}
            return out
        yield (lambda **kw: storage.s3_sync(rec, reason="manual", rclone=rclone, security=FAKE_SEC_PATH[0], **kw),
               lambda n, text: bucket("rcat", f"b:my-bucket/team/{n}", text=text), lambda n: bucket("deletefile", f"b:my-bucket/team/{n}"), held)
    finally:
        server.kill()
        server.wait()


def test_s3_real_renamed_by_case():
    """With the real rclone, a file and a folder renamed by case in the bucket, then in the VM, each time in one sync."""
    with real_store("rcase") as store:
        if store is None:
            return
        sync, put, drop, held = store
        rest = {f"other{n}.txt": "o\n" for n in range(4)}        # (rclone stops at a sync that would delete half of the files)
        for n, text in {"report.txt": "r\n", "docs/a.txt": "a\n", **rest}.items():
            put(n, text)

        def has(files):
            return all(v == {**files, **rest} for v in held().values())
        r = sync(resync=True)
        check("(the bucket's files are here after a first sync)", r["ok"] and has({"report.txt": "r\n", "docs/a.txt": "a\n"}), (held(), r))
        for old, new, text in (("report.txt", "Report.txt", "r\n"), ("docs/a.txt", "Docs/a.txt", "a\n")):
            put(new, text)
            drop(old)
        r = sync()
        check("the real rclone takes a file and a folder renamed by case in the bucket, and both copies have them so after it",
              r["ok"] and has({"Report.txt": "r\n", "Docs/a.txt": "a\n"}), (held(), r))
        shared = storage.reg_load("volume", "rcase")["path"]
        for old, new in (("Report.txt", "REPORT.txt"), ("Docs", "DOCS")):
            os.rename(os.path.join(shared, old), os.path.join(shared, new))
        r = sync()
        check("...and renamed so in the VM, the bucket has them so after one sync",
              r["ok"] and has({"REPORT.txt": "r\n", "DOCS/a.txt": "a\n"}), (held(), r))
        put("Report.txt", "r\n")
        drop("REPORT.txt")
        os.chflags(os.path.join(shared, "REPORT.txt"), stat.UF_IMMUTABLE)
        try:
            tries = [sync() for _ in "123"]
            got = held()
        finally:
            os.chflags(os.path.join(shared, "REPORT.txt"), 0)
        check("...renamed in the bucket while the VM's file is locked: the bucket keeps its new name, and each sync says it isn't synced",
              all(r["ok"] and r["skipped"] == ["REPORT.txt"] and "1 file(s) not synced" in r["summary"] for r in tries)
              and "Report.txt" in got["bucket"] and "REPORT.txt" in got["shared"], (got, [r["summary"] for r in tries]))
        r = sync()
        check("...until it's unlocked", r["ok"] and not r["skipped"] and has({"Report.txt": "r\n", "DOCS/a.txt": "a\n"}), (held(), r))


def test_s3_real_two_names():
    """With the real rclone: a bucket with two names that a Mac's disk takes for one keeps both files, however often it's synced."""
    with real_store("rtwice") as store:
        if store is None:
            return
        sync, put, drop, held = store
        files = {"readme.txt": "one\n", "README.txt": "two\n", **{f"other{n}.txt": "o\n" for n in range(4)}}
        for n, text in files.items():
            put(n, text)
        tries = [sync(resync=True), sync(), sync()]
        check("the real rclone with README.txt and readme.txt in the bucket: both are still there after three syncs, which say so",
              held()["bucket"] == files and all(not r["ok"] and "README.txt and readme.txt" in r["summary"] for r in tries),
              (held()["bucket"], [r["summary"] for r in tries]))
        if "readme.txt" in held()["bucket"]:
            drop("readme.txt")
        r = sync(resync=True)
        files.pop("readme.txt")
        check("...and once one of them is gone from there, it's synced", r["ok"] and all(v == files for v in held().values()), (held(), r))


def test_s3_sandbox():
    """Recheck P1 #1 (F1): the sandbox lets rclone write only in the volume's state folder, nowhere else, even
    where this user may write; and it reads nothing private."""
    ver = storage.env("RCLONE_VERSION", "")
    rclone = os.path.join(LAB, ".cache", f"rclone-v{ver}", "rclone")
    if not os.path.isfile(rclone):
        print("SKIP the rclone sandbox checks (needs the pinned rclone: scripts/fetch-artifacts.sh rclone)")
        return
    rec = s3_fixture("sbx")
    state = storage.s3_dir("sbx")
    os.makedirs(state, exist_ok=True)
    open(os.path.join(state, "in.txt"), "w").write("a file of the volume\n")
    outside = tempfile.mkdtemp(prefix="mcst-sb-", dir="/private/var/tmp")
    private = os.path.join(TMP, "private-sbx")
    os.makedirs(private)
    open(os.path.join(private, "secret.txt"), "w").write("PRIVATE-MAC-FILE\n")
    try:
        plain = subprocess.run([rclone, "--config", "/dev/null", "copyto", os.path.join(state, "in.txt"),
                                os.path.join(outside, "plain.txt")], capture_output=True, text=True)
        check("(unconfined, rclone can write there: this user may)", os.path.exists(os.path.join(outside, "plain.txt")),
              plain.stderr[-200:])
        kw = {"state": state}
        rc, out = storage.run_rclone(["copyto", os.path.join(state, "in.txt"), os.path.join(outside, "out.txt")],
                                     rec["s3"], ("k", "s"), rclone, timeout=60, **kw)
        check("confined, rclone can't write outside the volume's state folder, even where this user may",
              not os.path.exists(os.path.join(outside, "out.txt")), (rc, out[-300:]))
        rc, out = storage.run_rclone(["copyto", os.path.join(private, "secret.txt"), os.path.join(state, "got.txt")],
                                     rec["s3"], ("k", "s"), rclone, timeout=60, **kw)
        check("...nor read a private file", not os.path.exists(os.path.join(state, "got.txt")) and "PRIVATE" not in out,
              (rc, out[-300:]))
        rc, out = storage.run_rclone(["copyto", os.path.join(state, "in.txt"), os.path.join(state, "sync", "in.txt")],
                                     rec["s3"], ("k", "s"), rclone, timeout=60, **kw)
        check("...and it still works inside it (where the sync copy is)", rc == 0 and os.path.exists(
            os.path.join(state, "sync", "in.txt")), (rc, out[-300:]))
    finally:
        shutil.rmtree(outside, ignore_errors=True)



# --- recheck 2 (round 3): each test fails against bd8cc46 ------------------------------------------
def test_image_paths():
    """Recheck 2 N1 (P1), Codex's five steps: a default destination (STORAGE_DIR, no --dir) gets the same checks
    and reservation as --dir; an image path is walked without following any link and bound to the file made."""
    pid = os.getpid()
    base = os.path.join(TMP, "n1")
    P = os.path.join(base, "P.noindex")
    private = os.path.join(base, "lume-another-vm")
    src = os.path.join(base, "refsrc")
    for d in (P, private, src):
        os.makedirs(d)
    open(os.path.join(src, "f.txt"), "w").write("x\n")
    saved = os.environ["MCOMP_STORAGE_DIR"]
    # 1. VM A holds P.noindex read-write
    storage.acquire([synth("folder", "pshare", P, True)], "vm-a", "/lab", pid)
    try:
        os.environ["MCOMP_STORAGE_DIR"] = P
        # 2. another configuration sets STORAGE_DIR=P.noindex and creates a volume without --dir
        e = raises(storage.cmd_volume_create, Args(name="n1disk", size="16M", dir=None, folder=None, s3=False))
        check("step 2: with STORAGE_DIR inside a folder a VM has read-write, creating a volume (no --dir) is refused",
              e is not None and not os.path.exists(os.path.join(P, "volumes", "n1disk.img")), e)
        e = raises(storage.cmd_refdisk_create, Args(name="n1ref", src=src, dir=None))
        check("...and so is a reference disk there", e is not None and not os.path.exists(os.path.join(P, "refdisks",
                                                                                                        "n1ref.iso")), e)
        os.environ["MCOMP_STORAGE_DIR"] = saved
        e = raises(storage.cmd_volume_create, Args(name="n1disk", size="16M", dir=P, folder=None, s3=False))
        check("...and --dir there", e is not None, e)
    finally:
        os.environ["MCOMP_STORAGE_DIR"] = saved
        storage.release_locks("vm-a", "/lab")
    os.environ["MCOMP_STORAGE_DIR"] = P
    try:
        e = raises(storage.cmd_volume_create, Args(name="n1disk", size="16M", dir=None, folder=None, s3=False))
    finally:
        os.environ["MCOMP_STORAGE_DIR"] = saved
    check("(with no VM holding it, the same default destination works)", e is None, e)
    check("...after which P.noindex can't be shared at all (it holds an image)",
          raises(storage.check_shareable_id, P) is not None)
    rec = storage.reg_load("volume", "n1disk")
    vols = os.path.join(P, "volumes")
    with open(os.path.join(private, "n1disk.img"), "wb") as f:
        f.write(b"PRIVATE")
        f.truncate(16 << 20)
    # 3. the image's folder replaced by a link to another VM's folder holding an image of the same name
    os.rename(vols, vols + "-was")
    os.symlink(private, vols)
    os.environ["MCOMP_VOLUMES"] = "n1disk"
    try:
        items, problems, _ = storage.build_plan()     # 4.-5. the planner must not adopt the private image
        e = raises(storage.cmd_volume_delete, Args(name="n1disk", yes=True))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        os.unlink(vols)
        os.rename(vols + "-was", vols)
    check("steps 3-5: a folder in the image's path replaced by a link isn't followed: that start is refused",
          problems and not any(storage.inside(it.get("path", ""), storage.canon_or_abs(private)) for it in items),
          (items, problems))
    check("...and volume delete through it deletes nothing (the other VM's image stays)", e is not None
          and os.path.exists(os.path.join(private, "n1disk.img")) and storage.reg_load("volume", "n1disk"), e)
    img = rec["path"]
    os.rename(img, img + ".orig")
    with open(img, "wb") as f:
        f.truncate(16 << 20)
    os.environ["MCOMP_VOLUMES"] = "n1disk"
    try:
        items, problems, _ = storage.build_plan()
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        os.unlink(img)
        os.rename(img + ".orig", img)
    check("the image replaced at its own path (another file) is refused: images are bound to the file made",
          problems and not items, (items, problems))
    os.environ["MCOMP_VOLUMES"] = "n1disk"
    try:
        items, problems, _ = storage.build_plan()
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
    check("(the image itself, as made, still plans)", items and items[0]["path"] == rec["path"], (items, problems))
    raises(storage.cmd_volume_delete, Args(name="n1disk", yes=True))


def formatted(rec):
    """What a volume's first use in a VM leaves in its image, as far as the Mac looks: the ext4 superblock's magic number
    and the volume's own UUID."""
    with open(rec["path"], "r+b") as f:
        for at, what in ((1024 + 56, b"\x53\xef"), (1024 + 104, uuid.UUID(rec["uuid"]).bytes)):
            f.seek(at)
            f.write(what)


def as_recorded_before(kind, rec):
    """rec in the registry as earlier versions wrote it: the device number its drive had then, and nothing that names
    the drive."""
    old = {k: v for k, v in rec.items() if k != "drive"}
    storage.reg_save(kind, old)
    return old


def planned(volumes="", refdisks=""):
    """(items, problems) of a start with these VOLUMES and REFDISKS."""
    os.environ.update(MCOMP_VOLUMES=volumes, MCOMP_REFDISKS=refdisks)
    try:
        return storage.build_plan()[:2]
    finally:
        os.environ.update(MCOMP_VOLUMES="", MCOMP_REFDISKS="")


def numbers(path):
    st = os.stat(path)
    return [st.st_dev, st.st_ino]


def test_reconnected_drive():
    """macOS gives a drive another device number each time it's connected (and when the Mac restarts). What's on it is
    known by the drive's own UUID and the inode; what an earlier version recorded by device number, by what's in it."""
    base = os.path.join(TMP, "drive")
    mnt, other = os.path.join(base, "mnt"), os.path.join(base, "other")
    dmg = {at: at + ".dmg" for at in (mnt, other)}

    def hdiutil(*args):
        r = subprocess.run(["hdiutil", *args], capture_output=True, text=True)
        return r.stderr.strip()[:200] or f"exit {r.returncode}" if r.returncode else ""

    def connect(at):
        return hdiutil("attach", "-quiet", "-nobrowse", "-mountpoint", at, dmg[at])
    for at in (mnt, other):
        os.makedirs(at)
    bad = hdiutil("create", "-quiet", "-size", "400m", "-fs", "APFS", "-volname", "mcdrive", dmg[mnt]) \
        or hdiutil("create", "-quiet", "-size", "40m", "-fs", "APFS", "-volname", "mcother", dmg[other]) or connect(mnt)
    if bad:
        print(f"SKIP a drive connected again (hdiutil: {bad})")
        return
    os.environ["MCOMP_IMPORT_MIN_FREE_GB"] = "0.01"          # it's a small drive
    try:
        vols, copies, src = (os.path.join(mnt, d) for d in ("vols", "copies", "src"))
        for d in (vols, copies, src):
            os.makedirs(d)
        open(os.path.join(src, "f.txt"), "w").write("x\n")
        for n in ("rcnew", "rcdata", "rcblank"):
            quiet(storage.cmd_volume_create, Args(name=n, size="16M", dir=vols))
        for n in ("rcref", "rcoldref"):
            quiet(storage.cmd_refdisk_create, Args(name=n, src=src, dir=vols))
        for n in ("rcs3", "rcolds3", "rcnos3"):
            quiet(storage.cmd_volume_create, Args(name=n, s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9",
                                                  region=None, prefix="team", dir=copies, size=None, folder=None))
        vol = {n: storage.reg_load("volume", n) for n in ("rcnew", "rcdata", "rcblank", "rcs3", "rcolds3", "rcnos3")}
        ref = {n: storage.reg_load("refdisk", n) for n in ("rcref", "rcoldref")}
        formatted(vol["rcdata"])
        down = 'case "$1" in bisync) echo b > "$2/from-bucket.txt" ;; esac\nexit 0\n'
        for n in ("rcs3", "rcolds3"):
            r, _ = sync_with(vol[n], down)
            check(f"(the S3 volume {n} syncs before its drive is taken off)", r["ok"], r.get("summary"))
        for n in ("rcdata", "rcblank", "rcolds3", "rcnos3"):
            vol[n] = as_recorded_before("volume", storage.reg_load("volume", n))
        ref["rcoldref"] = as_recorded_before("refdisk", ref["rcoldref"])
        was = os.stat(mnt).st_dev
        bad = hdiutil("detach", "-quiet", "-force", mnt) or connect(other) or connect(mnt)
        if bad or os.stat(mnt).st_dev == was:
            print(f"SKIP a drive connected again ({bad or 'it kept its device number'})")
            return
        items, problems = planned("rcnew")
        check("a volume on a drive that was connected again still starts, bound to the file as it's numbered now",
              not problems and items and items[0]["ident"] == numbers(vol["rcnew"]["path"]), (items, problems))
        items, problems = planned("", "rcref")
        check("...and so does a reference disk", not problems and items
              and items[0]["ident"] == numbers(ref["rcref"]["path"]), (items, problems))
        items, problems = planned("rcs3")
        r, _ = sync_with(vol["rcs3"], "exit 0\n")
        check("...and an S3 volume's local copy, which still syncs", not problems and items and r["ok"],
              (problems, r.get("summary")))
        items, problems = planned("rcdata")
        check("a volume recorded by an earlier version is known by the filesystem on it (the volume's own UUID)",
              not problems and items, problems)
        items, problems = planned("", "rcoldref")
        check("...a reference disk by its label", not problems and items, problems)
        items, problems = planned("rcolds3")
        r, _ = sync_with(vol["rcolds3"], "exit 0\n")
        check("...and an S3 volume's local copy by the files its last sync left there", not problems and items and r["ok"],
              (problems, r.get("summary")))
        os.environ.update(MCOMP_VOLUMES="rcnew rcdata", MCOMP_REFDISKS="rcref rcoldref")
        try:
            e = raises(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        finally:
            storage.release_locks(storage.vm_name(), storage.lab_root())
            storage.clear_state()
            os.environ.update(MCOMP_VOLUMES="", MCOMP_REFDISKS="")
        got = [storage.reg_load("volume", n) for n in ("rcnew", "rcdata", "rcs3", "rcolds3")] \
            + [storage.reg_load("refdisk", n) for n in ("rcref", "rcoldref")]
        check("a start (for an S3 volume, a sync) brings each record up to date: the drive's UUID, and today's numbers",
              e is None and all(r.get("drive") == got[0].get("drive") and str(r["drive"]).startswith("uuid:")
                                and r["ident"] == numbers(r["path"]) for r in got), (e, got))
        rec = vol["rcblank"]
        items, problems = planned("rcblank")
        said = " ".join(problems)
        check("one recorded by an earlier version with nothing on it to know it by is refused, with what to do",
              not items and "can't be told" in said and "move" in said and "volume delete rcblank" in said
              and "volume create rcblank" in said, (items, problems))
        e = raises(storage.cmd_volume_delete, Args(name="rcblank", yes=True))
        check("...and its delete leaves that file alone, saying the same", e is not None and "move" in e
              and os.path.exists(rec["path"]) and storage.reg_load("volume", "rcblank"), e)
        os.rename(rec["path"], rec["path"] + ".aside")
        e = raises(quiet, lambda: storage.cmd_volume_delete(Args(name="rcblank", yes=True))) \
            or raises(quiet, lambda: storage.cmd_volume_create(Args(name="rcblank", size="16M", dir=vols)))
        check("...which works: the file moved away, the volume is deleted and made again", e is None
              and os.path.exists(rec["path"] + ".aside") and not planned("rcblank")[1], e)
        items, problems = planned("rcnos3")
        r, _ = sync_with(vol["rcnos3"], "exit 0\n")
        check("an S3 volume's copy no sync has filled can't be told either: not attached, not synced, with what to do",
              not items and "volume delete rcnos3" in " ".join(problems) and not r["ok"]
              and "volume delete rcnos3" in r.get("summary", ""), (problems, r.get("summary")))
        # The rest of what a volume goes through, each on a record from before the drive was connected again.
        full = storage.reg_load("volume", "rcdata")
        old = dict(full, ident=[was, full["ident"][1]])
        for what, op in (("grown", lambda: storage.cmd_volume_resize(Args(name="rcdata", size="24M"))),
                         ("checkpointed", lambda: checkpoint(Args(op="save", name="rc"))),
                         ("rolled back", lambda: checkpoint(Args(op="restore", name="rc")))):
            storage.reg_save("volume", dict(storage.reg_load("volume", "rcdata"), ident=old["ident"]))
            os.environ["MCOMP_VOLUMES"] = "rcdata"
            try:
                e = raises(quiet, op)
            finally:
                os.environ["MCOMP_VOLUMES"] = ""
            check(f"a volume on a drive that was connected again can be {what}", e is None and not planned("rcdata")[1],
                  (e, planned("rcdata")[1]))
        for kind, n, rec, drop in (("volume", "rcdata", full, storage.cmd_volume_delete),
                                   ("volume", "rcs3", vol["rcs3"], storage.cmd_volume_delete),
                                   ("refdisk", "rcref", ref["rcref"], storage.cmd_refdisk_delete)):
            now_ = storage.reg_load(kind, n)
            storage.reg_save(kind, dict(now_, ident=[was, now_["ident"][1]]))
            e = raises(quiet, lambda: drop(Args(name=n, yes=True)))
            left = storage.stage_folder(rec) if rec["kind"] == "s3" else rec["path"]
            check(f"...and deleted ({rec['kind']}: {'its staging folder' if rec['kind'] == 's3' else 'its image'} goes)",
                  e is None and not storage.reg_load(kind, n) and not os.path.lexists(left), (e, left))
    finally:
        os.environ.pop("MCOMP_IMPORT_MIN_FREE_GB", None)
        for n in ("rcnew", "rcdata", "rcblank", "rcs3", "rcolds3", "rcnos3"):
            storage.reg_delete("volume", n)
        for n in ("rcref", "rcoldref"):
            storage.reg_delete("refdisk", n)
        for at in (mnt, other):
            hdiutil("detach", "-quiet", "-force", at)


def test_drive_not_connected():
    """What's on a drive that isn't connected isn't taken for deleted: volumes, reference disks and checkpoints with a file on it
    stay, saying so, until it's connected again, or they're given up (--keep-image: the files stay there)."""
    base = os.path.join(TMP, "away")
    mnt, dmg = os.path.join(base, "mnt"), os.path.join(base, "drive.dmg")

    def hdiutil(*args):
        r = subprocess.run(["hdiutil", *args], capture_output=True, text=True)
        return r.stderr.strip()[:200] or f"exit {r.returncode}" if r.returncode else ""

    def connect():
        return hdiutil("attach", "-quiet", "-nobrowse", "-mountpoint", mnt, dmg)

    def take_off():
        return hdiutil("detach", "-quiet", "-force", mnt)

    def step(op, name="aw", volumes=""):
        os.environ["MCOMP_VOLUMES"] = volumes
        try:
            return said_by(checkpoint, Args(op=op, name=name))
        finally:
            os.environ["MCOMP_VOLUMES"] = ""

    def drop(kind, name, **more):
        return said_by(storage.cmd_volume_delete if kind == "volume" else storage.cmd_refdisk_delete, Args(name=name, yes=True, **more))

    def listed(c, which="volumes"):
        """{volume: its snapshot} of checkpoint c, by its list."""
        try:
            with open(storage.ckpt_manifest(storage.vm_name(), c)) as f:
                return {v["name"]: v["snapshot"] for v in json.load(f).get(which, [])}
        except FileNotFoundError:
            return {}

    def told(e, name, verb="volume"):
        return e is not None and "connected" in e and f"metacomputer {verb} delete {name} --keep-image" in e
    os.makedirs(mnt)
    bad = hdiutil("create", "-quiet", "-size", "400m", "-fs", "APFS", "-volname", "mcaway", dmg) or connect()
    if bad:
        print(f"SKIP a drive that isn't connected (hdiutil: {bad})")
        return
    os.environ["MCOMP_IMPORT_MIN_FREE_GB"] = "0.01"          # it's a small drive
    try:
        vols, copies, src = (os.path.join(mnt, d) for d in ("vols", "copies", "src"))
        for d in (vols, copies, src):
            os.makedirs(d)
        open(os.path.join(src, "f.txt"), "w").write("x\n")
        for n, d in (("awvol", vols), ("awroot", mnt), ("awlost", vols)):
            quiet(storage.cmd_volume_create, Args(name=n, size="16M", dir=d))
        for n in ("awref", "awlostref"):
            quiet(storage.cmd_refdisk_create, Args(name=n, src=src, dir=vols))
        quiet(storage.cmd_volume_create, Args(name="aws3", s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9", region=None,
                                              prefix="team", dir=copies, size=None, folder=None))
        here = make_volume("awhere")
        vol = {n: storage.reg_load("volume", n) for n in ("awvol", "awroot", "awlost", "aws3")}
        ref = {n: storage.reg_load("refdisk", n) for n in ("awref", "awlostref")}
        r, _ = sync_with(vol["aws3"], 'case "$1" in bisync) echo b > "$2/from-bucket.txt" ;; esac\nexit 0\n')
        stage = storage.stage_folder(vol["aws3"])
        check("(an S3 volume there has synced)", r["ok"] and os.path.isdir(stage), r.get("summary"))
        step("save", "aw", "awvol awhere")
        step("save", "awlost", "awlost awhere")
        saved = listed("aw")
        snap = {"awvol": saved["awvol"], "awlost": listed("awlost")["awlost"]}
        bad = take_off()
        if bad or os.path.exists(vols):
            print(f"SKIP a drive that isn't connected ({bad or 'it stayed'})")
            return

        for n, where in (("awvol", "in a folder on"), ("awroot", "right on")):
            e, _ = drop("volume", n)
            check(f"volume delete, its image {where} a drive that isn't connected: refused, saying so, and it's still a volume",
                  told(e, n) and storage.reg_load("volume", n) and listed("aw") == saved, e)
        e, _ = drop("refdisk", "awref")
        check("...and so is a reference disk's", told(e, "awref", "refdisk") and storage.reg_load("refdisk", "awref"), e)
        e, _ = step("delete")
        check("a checkpoint's delete, with a snapshot on it: refused, saying so, with all of the checkpoint still there",
              told(e, "awvol") and listed("aw") == saved and os.path.exists(saved["awhere"]), e)
        check("...and none of them makes a folder where the drive's was", os.listdir(mnt) == [], os.listdir(mnt))
        e, said = step("save", "aw", "awhere")
        check("one saved again, without that volume: it's saved, its old snapshot there stays listed, and it says so",
              e is None and snap["awvol"] in said and "connected" in said and listed("aw", "unfinished") == {"awvol": snap["awvol"]}
              and list(listed("aw")) == ["awhere"] and not os.path.exists(saved["awhere"]), (e, said))
        # Given up: a drive that's gone for good.
        e, said = drop("volume", "awlost", keep_image=True)
        check("--keep-image removes the volume alone, says what stays on its drive, and takes it out of the checkpoint",
              e is None and not storage.reg_load("volume", "awlost") and vol["awlost"]["path"] in said and "snapshot" in said
              and list(listed("awlost")) == ["awhere"], (e, said, listed("awlost")))
        e, _ = step("delete", "awlost")
        check("...which can be deleted then", e is None and not listed("awlost"), e)
        e, said = drop("refdisk", "awlostref", keep_image=True)
        check("...and so for a reference disk", e is None and not storage.reg_load("refdisk", "awlostref")
              and ref["awlostref"]["path"] in said, (e, said))
        e, said = drop("volume", "aws3")
        check("an S3 volume whose local copy is on it says that the folder beside the copy stays there too",
              e is None and stage in said and not storage.reg_load("volume", "aws3"), (e, said))
        bad = connect()
        there = [vol["awvol"]["path"], vol["awroot"]["path"], ref["awref"]["path"], snap["awvol"], vol["awlost"]["path"], snap["awlost"],
                 ref["awlostref"]["path"], stage]
        check("connected again, every file is still there", not bad and all(map(os.path.exists, there)),
              (bad, [p for p in there if not os.path.exists(p)]))
        got = [step("delete")[0], drop("volume", "awvol")[0], drop("volume", "awroot")[0], drop("refdisk", "awref")[0]]
        check("...and what wasn't given up is deleted now", got == [None] * 4 and not any(map(os.path.exists, there[:4])),
              (got, [p for p in there[:4] if os.path.exists(p)]))
        # A folder that someone deleted, on a drive that is there: nothing's left, and nothing keeps the volume from going.
        lone = os.path.join(TMP, "away-folder")
        os.makedirs(lone)
        for n in ("awgone", "awgone2"):
            quiet(storage.cmd_volume_create, Args(name=n, size="16M", dir=lone))
        as_recorded_before("volume", storage.reg_load("volume", "awgone2"))
        shutil.rmtree(lone)
        e, _ = drop("volume", "awgone")
        check("a volume whose folder was deleted from a drive that's there is deleted", e is None
              and not storage.reg_load("volume", "awgone"), e)
        e, _ = drop("volume", "awgone2")
        check("...one whose record (an earlier version's) doesn't name the drive can't be told: refused, with the way out",
              told(e, "awgone2") and drop("volume", "awgone2", keep_image=True)[0] is None
              and not storage.reg_load("volume", "awgone2"), e)
        storage.cmd_volume_delete(Args(name=here["name"], yes=True))
    finally:
        os.environ.pop("MCOMP_IMPORT_MIN_FREE_GB", None)
        for n in ("awvol", "awroot", "awlost", "aws3", "awhere", "awgone", "awgone2"):
            storage.reg_delete("volume", n)
        for n in ("awref", "awlostref"):
            storage.reg_delete("refdisk", n)
        take_off()


def test_delete_refused_whole():
    """A volume's delete that can't go through leaves all of it there, its checkpoint's snapshot included; an image its
    owner has no permission to read still goes."""
    def volume(name):
        rec = make_volume(name)
        os.environ["MCOMP_VOLUMES"] = name
        try:
            quiet(checkpoint, Args(op="save", name="dw"))
        finally:
            os.environ["MCOMP_VOLUMES"] = ""
        return rec, snapshot_of(name, "dw")

    def left(rec, snap):
        """What's still there: the image (or what's in its place), the snapshot, the record, the checkpoint's list."""
        return [os.path.lexists(rec["path"]), os.path.exists(snap), bool(storage.reg_load("volume", rec["name"])),
                [s for _, s in storage.snapshots_of(rec["name"])] == [snap]]

    def delete(rec, **more):
        return refusal(storage.cmd_volume_delete, Args(name=rec["name"], yes=True, **more))

    def refused(what, rec, snap, *said, **more):
        lists = {m: open(m).read() for m, _ in storage.snapshots_of(rec["name"])}
        e = delete(rec, **more)
        check(f"volume delete, {what}: refused, saying so, with all of it still there", e is not None and "CRASH" not in e
              and all(w in e for w in said) and all(left(rec, snap)) and lists
              and all(open(m).read() == was for m, was in lists.items()), (e, left(rec, snap)))

    rec, snap = volume("dwread")
    os.chmod(rec["path"], 0)
    e = delete(rec)
    check("volume delete: an image its owner has no permission to read goes, with its checkpoint's snapshot", e is None
          and not any(left(rec, snap)), (e, left(rec, snap)))

    rec, snap = volume("dwtold")
    formatted(rec)
    storage.reg_save("volume", dict(rec, drive="uuid:11111111-2222-4333-8444-555555555555"))
    os.chmod(rec["path"], 0)
    refused("an image only what's in it could tell, which can't be read", rec, snap, "chmod u+r")
    os.chmod(rec["path"], 0o400)
    e = delete(rec)
    check("...and once it can be read, the volume's own filesystem in it tells, and it goes", e is None
          and not any(left(rec, snap)), (e, left(rec, snap)))

    # Every file it deletes or rewrites, one at a time, locked before it begins.
    for name, what, path_of in (
            ("dwimage", "its image", lambda rec, snap: rec["path"]),
            ("dwsnap", "its checkpoint's snapshot", lambda rec, snap: snap),
            ("dwlock", "its lock file", lambda rec, snap: storage.sidecar_path(rec)),
            ("dwlist", "its checkpoint's list", lambda rec, snap: storage.snapshots_of(rec["name"])[0][0]),
            ("dwrecord", "its record", lambda rec, snap: storage.reg_path("volume", rec["name"]))):
        for keep in (False, True) if name != "dwimage" else (False,):          # (an image that's kept isn't touched)
            rec, snap = volume(name + "-kept" if keep else name)
            path = path_of(rec, snap)
            if name == "dwlock":                    # (left by a VM of this computer)
                storage.atomic_json(path, {"host": storage.hostname(), "vm": "gone", "since": "before"}, mode=0o644)
            os.chflags(path, stat.UF_IMMUTABLE)
            try:
                refused(f"{what} locked (Finder's Locked)" + (", the image to be kept" if keep else ""), rec, snap, path,
                        "it's locked", keep_image=keep)
            finally:
                if os.path.exists(path):
                    os.chflags(path, 0)
    rec, snap = volume("dwfolder")
    folder = os.path.dirname(rec["path"])
    mode = stat.S_IMODE(os.stat(folder).st_mode)
    os.chmod(folder, 0o500)
    try:
        refused("the folder its files are in can't be written to", rec, snap, "can't be written to")
    finally:
        os.chmod(folder, mode)

    # What happens to the image while the question is on the screen.
    other, real = os.path.join(TMP, "dw-other"), storage.confirm
    open(other, "w").write("mine\n")

    def swapped(*_):
        os.rename(rec["path"], rec["path"] + ".aside")
        os.symlink(other, rec["path"])
    try:
        rec, snap = volume("dwheld")
        storage.confirm = lambda *_: os.chflags(rec["path"], stat.UF_IMMUTABLE)
        refused("the image locked by the time it's answered", rec, snap, "couldn't be deleted")
        os.chflags(rec["path"], 0)
        rec, snap = volume("dwlink")
        storage.confirm = swapped
        refused("a link in the image's place by the time it's answered", rec, snap)
        check("...and what the link leads to is left alone", open(other).read() == "mine\n")
        os.replace(rec["path"] + ".aside", rec["path"])
        storage.confirm = lambda *_: os.remove(rec["path"])
        e = delete(rec)
        check("volume delete, the image gone by the time it's answered: the rest goes too", e is None
              and not any(left(rec, snap)), (e, left(rec, snap)))
    finally:
        storage.confirm = real

    # The file goes, or a link takes its place, between the first look at it and its opening.
    path, open_, drive_of = os.path.join(TMP, "dw-raced"), os.open, storage.drive_of
    was = {"name": "dwraced", "kind": "disk", "ident": [0, 0], "uuid": DISK_UUID}

    def linked():
        os.remove(path)
        os.symlink(other, path)
    for what, act in (("gone", lambda: os.remove(path)), ("a link", linked)):
        open(path, "w").write("x")

        def raced(name, *a, **k):
            if name == "dw-raced":
                act()
            return open_(name, *a, **k)
        os.open, storage.drive_of = raced, lambda fd: (None, False)
        try:
            e = refusal(storage.unlink_walked, path, was)
        finally:
            os.open, storage.drive_of = open_, drive_of
        check(f"an image that's {what} just as it's opened: " + ("nothing left to delete" if what == "gone" else "refused"),
              e is None if what == "gone" else e is not None and "CRASH" not in e and os.path.lexists(path), e)
    os.remove(path)


def test_told_by_drive():
    """Which file a record means, short of taking a drive off: a record from before the drive was kept, another drive at the
    same path, a network drive under another name, a copy in the image's place."""
    rec = make_volume("tbd")
    check("a new volume's record names its drive by the UUID the drive itself holds",
          str(rec.get("drive", "")).startswith("uuid:"), rec)
    as_recorded_before("volume", rec)
    os.environ["MCOMP_VOLUMES"] = "tbd"
    try:
        e = raises(storage.cmd_prepare, Args(pid=os.getpid(), no_volumes=False))
        got = storage.reg_load("volume", "tbd")
        storage.release_locks(storage.vm_name(), storage.lab_root())
        check("an earlier version's record (device and inode number, both still right) is read as before, and its first "
              "start adds the drive", e is None and got == rec, (e, got))
        # Another start's plan is made, and meanwhile the volume is rolled back: the newer record stays.
        storage.reg_save("volume", as_recorded_before("volume", rec))
        real, newer = storage.reg_load, dict(rec, ident=[1, 2])

        def raced(kind, name):
            if name == "tbd":
                storage.reg_save("volume", newer)
            return real(kind, name)
        fd = os.open(rec["path"], os.O_RDONLY)
        stale = {k: v for k, v in rec.items() if k != "drive"}
        storage.reg_load = raced
        try:
            storage.remember("volume", stale, fd)
        finally:
            storage.reg_load = real
            os.close(fd)
        check("...but never over a record that changed meanwhile", storage.reg_load("volume", "tbd") == newer,
              storage.reg_load("volume", "tbd"))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        storage.clear_state()
    elsewhere = dict(rec, drive="uuid:11111111-2222-4333-8444-555555555555")
    storage.reg_save("volume", elsewhere)
    items, problems = planned("tbd")
    check("a file with the right inode number on another drive isn't the volume's (every drive has such numbers)",
          not items and "can't be told" in " ".join(problems), (items, problems))
    formatted(rec)
    items, problems = planned("tbd")
    check("...unless it holds the volume's own filesystem (the drive reached under another name)",
          items and not problems, (items, problems))
    storage.reg_save("volume", rec)
    os.environ["MCOMP_VOLUMES"] = "tbd"
    try:
        e = raises(quiet, lambda: checkpoint(Args(op="save", name="tbd")))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
    snap = snapshot_of("tbd", "tbd")
    check("(the volume has a checkpoint)", e is None and os.path.exists(snap), e)
    os.rename(rec["path"], rec["path"] + ".orig")
    shutil.copyfile(rec["path"] + ".orig", rec["path"])
    items, problems = planned("tbd")
    said = " ".join(problems)
    check("a copy in the image's place is another file (it's bound to the one that was made), refused with what to do",
          not items and "another file is in its place" in said and "Put the original back" in said
          and "volume delete tbd" in said, (items, problems))
    e = raises(quiet, lambda: storage.cmd_volume_delete(Args(name="tbd", yes=True)))
    check("...its delete is refused before anything is touched, the checkpoint's snapshot included",
          e is not None and os.path.exists(rec["path"]) and os.path.exists(snap)
          and storage.snapshots_of("tbd"), e)
    # A drive whose files get new numbers when it's connected (some network drives): what's on the image tells.
    real = storage.drive_of
    storage.drive_of = lambda fd: (real(fd)[0], False)
    try:
        items, problems = planned("tbd")
        check("where files don't keep their numbers, the volume's own filesystem on the image tells it",
              items and not problems, (items, problems))
        with open(rec["path"], "r+b") as f:
            f.seek(1024)
            f.write(bytes(1024))
        items, problems = planned("tbd")
        check("...and without it, the image can't be told", not items and "can't be told" in " ".join(problems),
              (items, problems))
    finally:
        storage.drive_of = real
    os.replace(rec["path"] + ".orig", rec["path"])
    e = raises(quiet, lambda: storage.cmd_volume_delete(Args(name="tbd", yes=True)))
    check("(the original back in its place, the volume is deleted, its snapshot too)", e is None
          and not os.path.exists(rec["path"]) and not os.path.exists(snap), e)


def test_s3_staging():
    """Recheck 2 N2: files bound for the shared copy are made and quarantined in a staging folder no VM sees, on
    the same disk, and renamed into place; the staging folder can't be shared."""
    rec, shared, sync = s3_stage("stg")
    seen = []
    real = storage.copy_from_fd

    def spy(sfd, dfd, name, st, *a, **k):
        seen.append(storage.fd_path(dfd))
        return real(sfd, dfd, name, st, *a, **k)
    storage.copy_from_fd = spy
    try:
        r, _ = sync_with(rec, 'case "$1" in bisync) mkdir "$2/sub"; echo b > "$2/sub/from-bucket.txt" ;; esac\n'
                              'exit 0\n')
    finally:
        storage.copy_from_fd = real
    into = [p for p in seen if storage.inside(p, storage.canon_or_abs(shared))]
    check("files bound for the shared copy are made outside it (never under a temporary name in it)", r["ok"] and seen
          and not into and os.path.exists(os.path.join(shared, "sub", "from-bucket.txt")), (seen, r.get("summary")))
    stage = storage.stage_folder(rec) if hasattr(storage, "stage_folder") else ""
    ok = bool(stage) and os.path.isdir(stage) and os.stat(stage).st_dev == os.stat(shared).st_dev \
        and stat_mode(stage) == 0o700 and raises(storage.check_shareable_id, stage) is not None
    check("the staging folder is beside the copy (same disk), private, and can't be shared", ok, stage)
    v = storage.get_xattr(os.path.join(shared, "sub"), storage.QUARANTINE)
    check("a folder made in the shared copy carries the quarantine attribute", v is not None and storage.QUAR_OK.match(v))


def stat_mode(p):
    import stat as st_
    return st_.S_IMODE(os.stat(p).st_mode)


def test_checkpoint_order():
    """Recheck 2 N3: a checkpoint operation reads its manifest under the checkpoint's lock and reserves exactly
    the volumes it names; a volume delete takes the locks of the checkpoints that hold it."""
    pid = os.getpid()
    a = make_volume("cka")
    b = make_volume("ckb")
    vm = storage.vm_name()
    man_path = storage.ckpt_manifest(vm, "race")
    try:
        os.environ["MCOMP_VOLUMES"] = "ckb"
        quiet(checkpoint, Args(op="save", name="race"))
        man_b = open(man_path).read()                 # the manifest a concurrent save of [ckb] writes
        snap_b = snapshot_of("ckb", "race")
        shutil.copy2(snap_b, snap_b + ".keep")
        os.environ["MCOMP_VOLUMES"] = "cka"
        quiet(checkpoint, Args(op="save", name="race"))
        os.replace(snap_b + ".keep", snap_b)          # that save's snapshot of ckb, as it would be
        with open(b["path"], "r+b") as f:
            f.write(b"B-NOW!")
        storage.acquire([{"kind": "disk", "name": "ckb", "path": b["path"], "lock": storage.lock_key("disk", b["path"])}],
                        "vm-b", "/lab", pid)
        real = storage.acquire
        fired = []

        def racing(items, holder, lab, p):
            if holder.startswith("operation:restore") and not fired:
                fired.append(1)
                open(man_path, "w").write(man_b)      # the save lands between the read and the locks
            return real(items, holder, lab, p)
        storage.acquire = racing
        try:
            e = raises(checkpoint, Args(op="restore", name="race"))
        finally:
            storage.acquire = real
            storage.release_locks("vm-b", "/lab")
        check("a restore never rolls back a volume it didn't reserve (the manifest changed under it; a VM holds that "
              "volume)", open(b["path"], "rb").read(6) == b"B-NOW!", e)
        c = make_volume("ckc")
        os.environ["MCOMP_VOLUMES"] = "ckc"
        quiet(checkpoint, Args(op="save", name="race2"))
        with storage.reserved([], "other", [storage.ckpt_item(vm, "race2")]):
            e = raises(storage.cmd_volume_delete, Args(name="ckc", yes=True))
        check("a volume delete takes its turn with the checkpoints that hold it (refused while one is busy)",
              e is not None and storage.reg_load("volume", "ckc"), e)
        raises(storage.cmd_volume_delete, Args(name="ckc", yes=True))
        check("(and goes ahead once it's free)", not storage.reg_load("volume", "ckc"))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""


def test_checkpoint_list_damaged():
    """A checkpoint's list of volumes that's there and can't be read, or isn't one, is never taken for a checkpoint without
    volumes: every step that goes by it refuses, naming the file, and leaves the volume, its snapshot and the list alone."""
    def step(op, name):
        return refusal(checkpoint, Args(op=op, name=name))

    def saved(name):
        """A volume that says "now!", with a checkpoint (of the same name) of when it said "then": its record, the
        checkpoint's list and what's in that."""
        rec = make_volume(name)
        with open(rec["path"], "r+b") as f:
            f.write(b"then")
        os.environ["MCOMP_VOLUMES"] = name
        quiet(checkpoint, Args(op="save", name=name))
        with open(rec["path"], "r+b") as f:
            f.write(b"now!")
        man_path = storage.ckpt_manifest(storage.vm_name(), name)
        return rec, man_path, open(man_path).read()

    def holds(path):
        return open(path, "rb").read(4) if os.path.exists(path) else None
    try:
        for i, (what, text) in enumerate((
                ("cut short", lambda whole: whole[:len(whole) // 2]), ("emptied", lambda whole: ""), ("null", lambda whole: "null"),
                ("holding something else", lambda whole: "[]"), ("with no volumes in it", lambda whole: "{}"),
                ("that doesn't say where a snapshot is", lambda whole: whole.replace('"snapshot"', '"was"')),
                ("with something else for what a save left", lambda whole: json.dumps(dict(json.loads(whole), unfinished=[3]))),
                ("nobody may read", None))):
            name = f"ckdam{i}"
            rec, man_path, whole = saved(name)
            snap = json.loads(whole)["volumes"][0]["snapshot"]
            with open(man_path, "w") as f:
                f.write(text(whole) if text else whole)
            os.chmod(man_path, 0o600 if text else 0)
            said = {op: step(op, name) for op in ("list", "restore", "save", "delete")}
            said["volume delete"] = refusal(storage.cmd_volume_delete, Args(name=name, yes=True))
            if os.path.exists(man_path):
                os.chmod(man_path, 0o600)
            check(f"a checkpoint's list of volumes {what}: refused at each step that goes by it, naming the file, and nothing is "
                  "changed", all(e and "CRASH" not in e and man_path in e for e in said.values()) and os.path.exists(man_path)
                  and open(man_path).read() == (text(whole) if text else whole) and storage.reg_load("volume", name)
                  and [holds(snap), holds(rec["path"])] == [b"then", b"now!"], (said, holds(snap), holds(rec["path"])))
            with open(man_path, "w") as f:       # (put back: while it's damaged, no other volume can be deleted either)
                f.write(whole)
        rec, man_path, whole = saved("ckdam")
        os.rename(man_path, man_path + ".away")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = checkpoint(Args(op="list", name="ckdam"))
        check("no list at all is a checkpoint without volumes", rc == 0 and out.getvalue().strip() == "", (rc, out.getvalue()))
        e = step("restore", "ckdam")
        check("...and volumes asked to be rolled back with it all the same are refused, never passed over", e is not None
              and "CRASH" not in e, e)
        os.rename(man_path + ".away", man_path)
        e = step("restore", "ckdam")
        check("...while with its list it's rolled back", e is None and holds(rec["path"]) == b"then", (e, holds(rec["path"])))
    finally:
        os.environ["MCOMP_VOLUMES"] = ""


def test_checkpoint_all_volumes():
    """checkpoint --with-volumes holds every disk volume VOLUMES lists, or isn't saved: one it can't find or read, and a
    VOLUMES it can't make sense of, are refused by name before anything is copied."""
    a, b = make_volume("cwa"), make_volume("cwb")
    entry, man_path = storage.reg_path("volume", "cwb"), storage.ckpt_manifest(storage.vm_name(), "all")
    whole = open(entry).read()

    def save(volumes):
        os.environ["MCOMP_VOLUMES"] = volumes
        try:
            return refusal(checkpoint, Args(op="save", name="all"))
        finally:
            os.environ["MCOMP_VOLUMES"] = ""

    def made():
        return [f for f in os.listdir(os.path.dirname(a["path"])) if ".cwa." in f or ".cwb." in f] + [man_path] * os.path.exists(man_path)
    for what, volumes, text, says in (
            ("isn't there", "cwa cwb", None, "cwb"), ("is damaged", "cwa cwb", whole[:20], entry),
            ("is another volume's", "cwa cwb", json.dumps(a), entry)):
        os.remove(entry)
        if text is not None:
            with open(entry, "w") as f:
                f.write(text)
        e = save(volumes)
        check(f"checkpoint --with-volumes, where the record of one of them {what}: refused, saying which, with nothing copied",
              e is not None and "CRASH" not in e and says in e and not made(), (e, made()))
        with open(entry, "w") as f:
            f.write(whole)
    for volumes in ("cwa cwb:/etc", "cwa cwa", "cwa CWB"):
        e = save(volumes)
        check(f"...with VOLUMES={volumes!r}, which start refuses too: refused, saying what's wrong with it, not that it lists none",
              e is not None and "VOLUMES: " in e and "no disk volumes" not in e and not made(), (e, made()))
    e = save("cwa cwb")
    check("(with both there, both are saved)", e is None and [v["name"] for v in json.load(open(man_path))["volumes"]] == ["cwa", "cwb"], e)


def snapshots_beside(*recs):
    """The snapshots of these volumes there are, listed by a checkpoint or not: the hidden files beside their images."""
    return sorted(os.path.join(os.path.dirname(r["path"]), f) for r in recs for f in os.listdir(os.path.dirname(r["path"]))
                  if f.startswith("." + os.path.basename(r["path"]) + ".ckpt-"))


def test_checkpoint_snapshots_apart():
    """Each checkpoint keeps a volume's snapshot in a file of its own, also where two computers' names and labels read the
    same once a dash joins them (lab's a-b, lab-a's b). Of two that an earlier version kept in one file, the one saved last has
    it: the other isn't rolled back to it, and deleting or replacing the other leaves it there."""
    rec = make_volume("apt")

    def write(text):
        with open(rec["path"], "r+b") as f:
            f.write(text)

    def holds(path):
        return open(path, "rb").read(4) if os.path.exists(path) else None

    def step(vm, op, name):
        os.environ.update(MCOMP_VM_NAME=vm, MCOMP_VOLUMES="apt")
        try:
            return refusal(checkpoint, Args(op=op, name=name))
        finally:
            os.environ.update(MCOMP_VM_NAME="testvm", MCOMP_VOLUMES="")

    def saved():
        """lab's a-b of when the volume said "one.", lab-a's b of when it said "two.", and the volume says "now!"."""
        write(b"one.")
        first = step("lab", "save", "a-b")
        write(b"two.")
        second = step("lab-a", "save", "b")
        write(b"now!")
        return first, second

    def one_file():
        """The two as an earlier version left them: one file, named by both, that holds the one saved last."""
        saved()
        shared = os.path.join(os.path.dirname(rec["path"]), ".apt.img.ckpt-lab-a-b")
        for (vm, name), when in ((("lab", "a-b"), "2026-12-01T10:00:00-0500"), (("lab-a", "b"), "2026-12-01T09:00:00-0800")):
            path = storage.ckpt_manifest(vm, name)
            man = json.load(open(path))
            if man["volumes"][0]["snapshot"] != shared:
                os.replace(man["volumes"][0]["snapshot"], shared)
            man["volumes"][0]["snapshot"], man["saved"] = shared, when
            storage.atomic_json(path, man)
        write(b"now!")
        return shared
    e = saved()
    back = [(step(vm, "restore", name), holds(rec["path"])) for vm, name in (("lab", "a-b"), ("lab-a", "b"))]
    check("two computers' checkpoints whose names read the same once joined: each rolls the volume back to its own moment",
          e == (None, None) and back == [(None, b"one."), (None, b"two.")], (e, back))
    e = step("lab-a", "delete", "b")
    back = step("lab", "restore", "a-b"), holds(rec["path"])
    check("...and deleting one leaves the other's snapshot", e is None and back == (None, b"one."), (e, back))
    step("lab", "delete", "a-b")
    check("...(with both deleted, no snapshot is left)", snapshots_beside(rec) == [], snapshots_beside(rec))

    shared = one_file()
    e = step("lab", "restore", "a-b")
    man_path = storage.ckpt_manifest("lab", "a-b")
    check("two that an earlier version kept in one file: the one saved first is refused, saying which one has it and how to go "
          "back without its volumes, and nothing is rolled back", e is not None and "CRASH" not in e and "lab-a" in e
          and man_path in e and holds(rec["path"]) == b"now!", (e, holds(rec["path"])))
    e = step("lab-a", "restore", "b")
    check("...the one saved last is rolled back", e is None and holds(rec["path"]) == b"two.", (e, holds(rec["path"])))
    e = step("lab", "delete", "a-b")
    check("...deleting the one saved first leaves the file to the other", e is None and not os.path.exists(man_path)
          and holds(shared) == b"two.", (e, holds(shared)))
    step("lab-a", "delete", "b")
    check("...(and the other's delete takes it)", snapshots_beside(rec) == [], snapshots_beside(rec))
    shared = one_file()
    write(b"new!")
    e = step("lab", "save", "a-b")
    write(b"now!")
    back = [(step(vm, "restore", name), holds(rec["path"])) for vm, name in (("lab", "a-b"), ("lab-a", "b"))]
    check("...saving the first again leaves the file to the other too, and each goes back to its own moment", e is None
          and back == [(None, b"new!"), (None, b"two.")], (e, back))
    step("lab", "delete", "a-b")
    step("lab-a", "delete", "b")
    shared = one_file()
    e = step("lab-a", "delete", "b")
    after = step("lab", "restore", "a-b")
    check("...and when the one saved last is deleted, its file goes: the other has none, and says so", e is None
          and not os.path.exists(shared) and after is not None and "CRASH" not in after and "missing" in after, (e, after))
    step("lab", "delete", "a-b")


def test_checkpoint_save_whole():
    """Saving a checkpoint with its volumes again: whatever stops it, the one that was there stays whole, its list and its
    snapshots, and nothing is left that no list names. Its old snapshots go once the new ones are listed."""
    a, b = make_volume("swa"), make_volume("swb")
    man_path = storage.ckpt_manifest(storage.vm_name(), "whole")
    real_copy, real_json = storage.clone_or_copy, storage.atomic_json

    def write(text):
        for r in (a, b):
            with open(r["path"], "r+b") as f:
                f.write(text)

    def holds(paths):
        return [open(p, "rb").read(4) if os.path.exists(p) else None for p in paths]

    def step(op):
        """One step of the checkpoint: None, or what it said (or what ended it) when it didn't go through."""
        os.environ["MCOMP_VOLUMES"] = "swa swb"
        try:
            return refusal(checkpoint, Args(op=op, name="whole"))
        except KeyboardInterrupt:
            return "(stopped by its user)"
        finally:
            os.environ["MCOMP_VOLUMES"] = ""

    def listed():
        """The snapshots the checkpoint's list names, and what its volumes go back to."""
        return sorted(v["snapshot"] for v in json.load(open(man_path))["volumes"]) if os.path.exists(man_path) else []

    def second(error):
        """clone_or_copy, whose second copy ends with ERROR."""
        n = [0]

        def copy(*args, **kw):
            n[0] += 1
            if n[0] == 2:
                raise error
            return real_copy(*args, **kw)
        return copy

    def last_write(path, obj, *args, **kw):
        """atomic_json on a disk that's full once the list is to name the new snapshots."""
        if path == man_path and obj["volumes"] and holds([v["snapshot"] for v in obj["volumes"]]) == [b"now!", b"now!"]:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_json(path, obj, *args, **kw)
    ways = (("there's no room for the second copy", storage.StorageError("not enough free space for a copy of 20 GB")),
            ("the second copy fails on the disk", OSError(errno.EIO, "Input/output error")),
            ("its user stops it at the second copy", KeyboardInterrupt()), ("its list can't be written", None))
    for what, error in ways:
        for there in (True, False):
            if there:
                write(b"then")
                e = step("save")
                whole = listed()
            else:
                whole = []
            write(b"now!")
            storage.clone_or_copy, storage.atomic_json = (second(error), real_json) if error else (real_copy, last_write)
            try:
                e = step("save")
            finally:
                storage.clone_or_copy, storage.atomic_json = real_copy, real_json
            left = snapshots_beside(a, b)
            back = (step("restore"), holds([a["path"], b["path"]])) if there else None
            check(f"a save where {what}: " + ("the checkpoint there is stays whole, and goes back to its own moment" if there else
                                              "no checkpoint, and none of its snapshots stays"),
                  e is not None and "CRASH" not in e and left == whole and len(whole) == 2 * there
                  and (back == (None, [b"then", b"then"]) if there else not os.path.exists(man_path)), (e, whole, left, back))
            if os.path.exists(man_path):
                step("delete")
            for f in snapshots_beside(a, b):
                os.remove(f)

    killed = ("import os, signal, types\nreal, n = storage.clone_or_copy, [0]\ndef copy(*args, **kw):\n    n[0] += 1\n"
              "    if n[0] == 2:\n        os.kill(os.getpid(), signal.SIGKILL)\n    return real(*args, **kw)\n"
              "storage.clone_or_copy = copy\nstorage.cmd_checkpoint(types.SimpleNamespace(op='save', name='whole'))\nprint('SAVED')\n")
    write(b"then")
    step("save")
    whole = listed()
    write(b"now!")
    said = elsewhere(killed, MCOMP_VOLUMES="swa swb")
    left = [f for f in snapshots_beside(a, b) if f not in whole]
    back = step("restore"), holds([a["path"], b["path"]])
    check("a save killed at the second copy: the checkpoint there is stays whole", "SAVED" not in said and listed() == whole
          and holds(whole) == [b"then", b"then"] and back == (None, [b"then", b"then"]), (said, whole, back))
    check("...(it had made a snapshot)", len(left) == 1, left)
    e = step("save")
    check("...and the next save removes what it left", e is None and snapshots_beside(a, b) == listed() != whole
          and len(listed()) == 2, (e, snapshots_beside(a, b), listed()))
    step("delete")
    def names():
        """`storage.py checkpoints`: the checkpoints that something is listed of."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            storage.cmd_checkpoints(Args())
        return out.getvalue().split()
    none = names()
    for how in ("the checkpoint's delete", "the volume's delete"):
        said = elsewhere(killed, MCOMP_VOLUMES="swa swb")
        left, told = snapshots_beside(a, b), names()
        e = step("delete") if how.startswith("the checkpoint") else refusal(storage.cmd_volume_delete, Args(name="swa", yes=True))
        check(f"...what a first save left when it was killed is listed as something of that checkpoint, and goes with {how}",
              len(left) == 1 and set(told) - set(none) == {"whole"} and e is None and not os.path.exists(left[0]),
              (said, left, told, e, snapshots_beside(b)))
    a = make_volume("swa")
    step("delete")

    write(b"then")
    step("save")
    whole = listed()
    os.chflags(whole[0], stat.UF_IMMUTABLE)
    write(b"now!")
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        e = step("save")
    new = listed()
    check("an old snapshot that can't be deleted: the new checkpoint is saved all the same, and it says what's left", e is None
          and len(new) == 2 and not set(new) & set(whole) and holds(new) == [b"now!", b"now!"] and whole[0] in err.getvalue()
          and not os.path.exists(whole[1]), (e, whole, new, err.getvalue()))
    os.chflags(whole[0], 0)
    e = step("delete")
    check("...and the checkpoint's delete takes it too, once it can", e is None and snapshots_beside(a, b) == [],
          (e, snapshots_beside(a, b)))


def test_checkpoint_not_whole():
    """From the moment a checkpoint's snapshots change until its VM's copy has too, its list says that it isn't whole: `list` does
    (3), with what to do, and no volume is rolled back to it. Another save, or its delete, goes ahead. A checkpoint that nothing
    of this happened to is whole, one without volumes included."""
    rec = make_volume("hlf")
    man_path = storage.ckpt_manifest(storage.vm_name(), "half")

    def write(text):
        with open(rec["path"], "r+b") as f:
            f.write(text)

    def step(op, error=None):
        """One step of the checkpoint, as lib/storage.py's own command: None, or what it said when it didn't go through. ERROR: what
        the copy of the volume ends with."""
        real = storage.clone_or_copy
        os.environ["MCOMP_VOLUMES"] = "hlf"
        if error:
            storage.clone_or_copy = lambda *a, **kw: (_ for _ in ()).throw(error)
        try:
            return refusal(storage.cmd_checkpoint, Args(op=op, name="half"))
        finally:
            os.environ["MCOMP_VOLUMES"], storage.clone_or_copy = "", real

    def told():
        """`checkpoint list`: its exit code, the volumes it names, and whether it says what to do about one that isn't whole."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = storage.cmd_checkpoint(Args(op="list", name="half"))
        said = err.getvalue()
        return rc, out.getvalue().strip(), ("isn't whole" in said and "checkpoint half --replace" in said
                                            and "checkpoint --delete half" in said) if said else None

    def back():
        """A restore of it: what it said, and what the volume holds after it (it held "last")."""
        write(b"last")
        said = step("restore")
        with open(rec["path"], "rb") as f:
            return ("not whole" if "isn't whole" in (said or "") else said), f.read(4)
    whole, half = (0, "hlf", None), (3, "hlf", True)
    write(b"one.")
    first = step("save"), told(), back()
    done = step("saved"), told(), back()
    check("a save of the volumes: the checkpoint isn't whole, and isn't rolled back to, until its VM's copy is there too",
          first == (None, half, ("not whole", b"last")) and done == (None, whole, (None, b"one.")), (first, done))
    write(b"two.")
    e = step("save", storage.StorageError("not enough free space for a copy of 20 GB"))
    check("...a save over it that doesn't get to its snapshots leaves it whole", e is not None and told() == whole
          and back() == (None, b"one."), (e, told()))
    write(b"two.")
    again = step("save"), told(), back()
    check("...one that does, whose VM's copy isn't there yet, doesn't: the old copy isn't taken for the new one's",
          again == (None, half, ("not whole", b"last")), again)
    e = step("save", storage.StorageError("not enough free space for a copy of 20 GB"))
    check("...nor is it whole again after a save that didn't get far", e is not None and told() == half, (e, told()))
    write(b"tri.")
    e = step("save"), step("saved")
    check("...and is once one has gone through", e == (None, None) and told() == whole and back() == (None, b"tri."), (e, told()))

    clear = step("clear"), told(), snapshots_beside(rec), back()
    check("its snapshots taken away, for a save without volumes or its delete: it isn't whole while its VM's copy is there",
          clear == (None, (3, "", True), [], ("not whole", b"last")), clear)
    e = step("delete"), told(), os.path.exists(man_path)
    check("...and once the new copy is, it's a checkpoint without volumes, with no list", e == (None, (0, "", None), False), e)
    e = step("clear"), step("delete"), os.path.exists(man_path)
    check("...as one that never had any stays", e == (None, None, False), e)
    write(b"for.")
    e = step("save"), step("clear"), step("delete"), snapshots_beside(rec), os.path.exists(man_path)
    check("one that isn't whole can be deleted", e == (None, None, None, [], False), e)

    step("save")
    step("saved")
    snap = storage.ckpt_read(man_path)["volumes"][0]["snapshot"]
    os.chflags(snap, stat.UF_IMMUTABLE)
    try:
        e = step("clear")
        after = told(), snapshots_beside(rec)
    finally:
        os.chflags(snap, 0)
    check("a snapshot that can't be taken away: refused, naming it, and the checkpoint is as whole as it was", e is not None
          and snap in e and after == (whole, [snap]) and back() == (None, b"for."), (e, after))
    real = storage.atomic_json

    def full(path, *args, **kw):
        if path == man_path:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, *args, **kw)
    storage.atomic_json = full
    try:
        e = step("clear"), snapshots_beside(rec), step("restore")
    finally:
        storage.atomic_json = real
    check("...on a disk too full for its list to say so, the snapshots go all the same (that makes room), and it isn't rolled back to",
          e[:2] == (None, []) and e[2] is not None and "CRASH" not in e[2] and snap in e[2], e)
    e = step("delete"), os.path.exists(man_path)
    check("...and its list goes all the same, with its VM's copy or once that's a new one without volumes", e == (None, False), e)
    e = step("save"), refusal(storage.cmd_volume_delete, Args(name="hlf", yes=True)), step("saved"), told(), os.path.exists(man_path)
    check("a volume that's deleted while the VM is copied: the checkpoint is one without it, and has no list if that was all",
          e == (None, None, None, (0, "", None), False), e)


def test_checkpoint_restore_whole():
    """Restoring a checkpoint with two volumes: while either can't be rolled back, neither is, nothing of it stays beside their
    images, and both can still be used. Where that can only be seen half way, it says which one was."""
    a, b = make_volume("rwa"), make_volume("rwb")
    both, copies = [a["path"], b["path"]], [r["path"] + ".restoring" for r in (a, b)]
    real_copy, real_rename = storage.clone_or_copy, os.rename

    def write(text):
        for p in both:
            with open(p, "r+b") as f:
                f.write(text)

    def holds():
        return [open(p, "rb").read(4) if os.path.exists(p) else None for p in both]

    def step(op):
        os.environ["MCOMP_VOLUMES"] = "rwa rwb"
        try:
            return refusal(checkpoint, Args(op=op, name="back"))
        except KeyboardInterrupt:
            return "(stopped by its user)"
        finally:
            os.environ["MCOMP_VOLUMES"] = ""

    def usable():
        """What each volume says when it's opened as a start, a checkpoint or a resize opens it."""
        return [refusal(lambda n=n: os.close(storage.open_image(storage.reg_load("volume", n)))) for n in ("rwa", "rwb")]

    def second(error):
        n = [0]

        def copy(*args, **kw):
            n[0] += 1
            if n[0] == 2:
                raise error
            return real_copy(*args, **kw)
        return copy
    write(b"then")
    step("save")
    for what, error in (("there's no room for the second copy", storage.StorageError("not enough free space for a copy of 20 GB")),
                        ("the second copy fails on the disk", OSError(errno.EIO, "Input/output error")),
                        ("its user stops it at the second copy", KeyboardInterrupt())):
        write(b"now!")
        storage.clone_or_copy = second(error)
        try:
            e = step("restore")
        finally:
            storage.clone_or_copy = real_copy
        check(f"a restore where {what}: neither volume is rolled back, no copy stays, and both can be used", e is not None
              and "CRASH" not in e and holds() == [b"now!", b"now!"] and not any(map(os.path.exists, copies))
              and usable() == [None, None], (e, holds(), copies, usable()))
    write(b"now!")
    os.chflags(b["path"], stat.UF_IMMUTABLE)
    e = step("restore")
    os.chflags(b["path"], 0)
    check("a restore where the second image is locked: refused before the first is rolled back, naming it", e is not None
          and "CRASH" not in e and b["path"] in e and holds() == [b"now!", b"now!"] and not any(map(os.path.exists, copies)),
          (e, holds()))
    write(b"now!")

    def rename(src, dst, *args, **kw):
        if os.path.basename(dst) == "rwb.img":
            raise OSError(errno.EIO, "Input/output error")
        return real_rename(src, dst, *args, **kw)
    os.rename = rename
    try:
        e = step("restore")
    finally:
        os.rename = real_rename
    check("a restore whose second image can't be put in its place: it says which one was rolled back and which wasn't, and to run "
          "it again; both can be used", e is not None and "CRASH" not in e and "'rwa'" in e and "'rwb'" in e and "again" in e
          and holds() == [b"then", b"now!"] and not any(map(os.path.exists, copies)) and usable() == [None, None],
          (e, holds(), usable()))
    e = step("restore")
    check("...and run again, it rolls both back", e is None and holds() == [b"then", b"then"] and usable() == [None, None],
          (e, holds(), usable()))
    for n, after, says in ((1, [b"then", b"now!"], ("'rwa'", "'rwb'")), (2, [b"then", b"then"], ("the VM isn't",))):
        write(b"now!")
        seen = [0]

        def stopped(src, dst, *args, **kw):
            real_rename(src, dst, *args, **kw)
            seen[0] += dst in ("rwa.img", "rwb.img")
            if seen[0] == n:
                seen[0] += 1
                raise KeyboardInterrupt
        os.rename = stopped
        try:
            e = step("restore")
        finally:
            os.rename = real_rename
        check(f"a restore that its user stops right after it put image {n} of 2 in its place: it says what's rolled back and to run it "
              "again; both can be used", e is not None and "CRASH" not in e and all(w in e for w in says) and "again" in e
              and holds() == after and not any(map(os.path.exists, copies)) and usable() == [None, None], (e, holds(), usable()))
    killed = ("import os, signal, types\nreal, n = storage.clone_or_copy, [0]\ndef copy(*args, **kw):\n    n[0] += 1\n"
              "    if n[0] == 2:\n        os.kill(os.getpid(), signal.SIGKILL)\n    return real(*args, **kw)\n"
              "storage.clone_or_copy = copy\nstorage.cmd_checkpoint(types.SimpleNamespace(op='restore', name='back'))\nprint('DONE')\n")
    write(b"now!")
    said = elsewhere(killed)
    left = [p for p in copies if os.path.exists(p)]
    check("a restore killed at the second copy: neither volume is rolled back, and both can be used", "DONE" not in said
          and holds() == [b"now!", b"now!"] and usable() == [None, None] and left == copies[:1], (said, holds(), left, usable()))
    e = step("restore")
    check("...and the next one goes through, with no copy left", e is None and holds() == [b"then", b"then"]
          and not any(map(os.path.exists, copies)), (e, holds()))
    elsewhere(killed)
    left = os.path.exists(copies[0])
    e = refusal(storage.cmd_volume_delete, Args(name="rwa", yes=True))
    check("...or the volume's delete takes what it left", left and e is None and not os.path.exists(copies[0])
          and not os.path.exists(a["path"]), (left, e))
    step("delete")


def test_checkpoint_restore_recorded():
    """A volume can be used after a restore however that ended: its record says which file is to be its image before that one is
    put in place, so one killed between the two, or whose last write to the record fails, leaves nothing to put right."""
    rec = make_volume("rrec")
    entry, copy = storage.reg_path("volume", "rrec"), rec["path"] + ".restoring"
    real_json, real_rename = storage.atomic_json, os.rename

    def write(text):
        with open(rec["path"], "r+b") as f:
            f.write(text)

    def holds():
        return open(rec["path"], "rb").read(4)

    def step(op):
        os.environ["MCOMP_VOLUMES"] = "rrec"
        try:
            return refusal(checkpoint, Args(op=op, name="rec"))
        except KeyboardInterrupt:
            return "(stopped by its user)"
        finally:
            os.environ["MCOMP_VOLUMES"] = ""

    def usable():
        """What the volume says when it's opened for a start and, held, for a checkpoint or a resize: each None, and its record
        names the file there is, that one alone."""
        out = [refusal(lambda: os.close(storage.open_image(storage.reg_load("volume", "rrec"), held=h))) for h in (False, True)]
        now = json.load(open(entry))
        return out + [now["ident"] == numbers(rec["path"]) and not set(now) - set(rec)]
    fine = [None, None, True]
    write(b"then")
    step("save")
    for what, full, after in (
            ("whose record can't be written", lambda: True, b"now!"),
            ("whose record can't be written any more once the image is in place", lambda: holds() == b"then", b"then")):
        write(b"now!")

        def on_full_disk(path, obj, *args, **kw):
            if path == entry and full():
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_json(path, obj, *args, **kw)
        storage.atomic_json = on_full_disk
        try:
            e = step("restore")
        finally:
            storage.atomic_json = real_json
        now = holds()
        check(f"a restore of a volume {what}: " + ("it isn't rolled back" if after == b"now!" else "it's rolled back")
              + ", and can be used", (e is None) == (after == b"then") and "CRASH" not in str(e) and now == after
              and not os.path.exists(copy) and usable() == fine, (e, now, usable()))
    killed = ("import os, signal, types\nreal = os.rename\ndef rename(src, dst, *args, **kw):\n    if dst == 'rrec.img':\n"
              "        if sys.argv[1] == 'after':\n            real(src, dst, *args, **kw)\n        os.kill(os.getpid(), signal.SIGKILL)\n"
              "    return real(src, dst, *args, **kw)\nos.rename = rename\n"
              "storage.cmd_checkpoint(types.SimpleNamespace(op='restore', name='rec'))\nprint('DONE')\n")
    for when, after in (("before", b"now!"), ("after", b"then")):
        write(b"now!")
        said = [elsewhere(killed, when) for _ in range(2)]        # (twice: a second one doesn't undo what the first recorded)
        now = holds()
        check(f"a restore killed right {when} the image is put in place, twice: the volume can be used", "DONE" not in "".join(said)
              and now == after and usable() == fine, (said, now, usable()))
    # The same by its user (Ctrl-C), with the program still there to tidy up: what it goes by is the file that's there.
    def stopped(src, dst, *args, **kw):
        if when == "after":
            real_rename(src, dst, *args, **kw)
        raise KeyboardInterrupt
    for known in (True, False):
        for when, after in (("before", b"now!"), ("after", b"then")):
            write(b"now!")
            if not known:
                os.remove(entry)
            os.rename = stopped
            try:
                e = step("restore")
            finally:
                os.rename = real_rename
            there = usable() if os.path.exists(entry) else None
            check(f"a restore stopped by its user right {when} the image is put in place" + ("" if known else ", its record moved away")
                  + (": there's still no record" if not known and when == "before" else ": the volume can be used"),
                  e is not None and "CRASH" not in e and holds() == after and not os.path.exists(copy)
                  and there == (fine if known or when == "after" else None), (e, holds(), there))
            if not there:
                storage.reg_save("volume", rec)
    write(b"now!")
    e = step("restore")
    check("...and a restore after that goes through", e is None and holds() == b"then" and not os.path.exists(copy)
          and usable() == fine, (e, holds(), usable()))
    # After the drive was connected again, the numbers alone don't tell the file that a killed restore put there from the one
    # that was there before: the volume's own filesystem on it does.
    formatted(rec)
    step("save")
    elsewhere(killed, "after")
    found, drive = json.load(open(entry)), storage.drive_of
    storage.reg_save("volume", {k: ({**x, "ident": [x["ident"][0] + 1, x["ident"][1]], "drive": None} if k == "next" else
                                    [x[0] + 1, x[1]] if k == "ident" else None if k == "drive" else x)
                                for k, x in found.items()})
    storage.drive_of = lambda fd: (None, True)
    try:
        e = refusal(lambda: os.close(storage.open_image(storage.reg_load("volume", "rrec"))))
    finally:
        storage.drive_of = drive
    check("...a volume whose restore was killed, on a drive that was connected again since: known by what's on it",
          "next" in found and e is None, (e, found))
    storage.reg_save("volume", found)
    step("restore")
    # A record that's there and can't be read may be another volume's by now: it isn't written over, nor its image.
    write(b"now!")
    whole = open(entry).read()
    with open(entry, "w") as f:
        f.write(whole[:20])
    e = step("restore")
    check("a restore of a volume whose record is damaged: refused, naming it, with nothing rolled back", e is not None
          and "CRASH" not in e and entry in e and holds() == b"now!" and open(entry).read() == whole[:20], (e, holds()))
    os.remove(entry)
    e = step("restore")
    check("...while with none (moved away, as that says) it's rolled back, and registered again", e is None and holds() == b"then"
          and usable() == fine, (e, holds()))
    # One of two that can't be put in place: neither is rolled back, and the registry is as it was, for both.
    other = make_volume("rrec2")
    os.environ["MCOMP_VOLUMES"] = "rrec rrec2"
    quiet(checkpoint, Args(op="save", name="rec"))
    write(b"now!")
    whole = open(entry).read()
    os.remove(storage.reg_path("volume", "rrec2"))
    real = os.rename

    def refused(src, dst, *args, **kw):
        if dst in ("rrec.img", "rrec2.img"):
            raise OSError(errno.EIO, "Input/output error")
        return real(src, dst, *args, **kw)
    os.rename = refused
    try:
        e = step("restore")
    finally:
        os.rename = real
    left = [open(entry).read() == whole, os.path.exists(storage.reg_path("volume", "rrec2")), holds(),
            [os.path.exists(r["path"] + ".restoring") for r in (rec, other)]]
    check("a restore that can put no volume in place says so, and leaves the registry as it was", "none of them was" in str(e)
          and left == [True, False, b"now!", [False, False]], (e, left))
    step("delete")


def test_space_pools():
    """Recheck 2 N4: APFS volumes in one container share one claim; a long copy re-checks free space."""
    a, b = TMP, "/System/Volumes/VM"          # the Data volume and the VM volume: one container, two devices

    def container(p):
        import plistlib
        dev = subprocess.run(["df", p], capture_output=True, text=True).stdout.splitlines()[-1].split()[0]
        out = subprocess.run(["diskutil", "info", "-plist", dev], capture_output=True).stdout
        return plistlib.loads(out).get("APFSContainerReference") if out else None
    if os.stat(a).st_dev == os.stat(b).st_dev or not container(a) or container(a) != container(b):
        print("SKIP the APFS container check (the two folders aren't separate volumes of one container here)")
    else:
        files = []
        try:
            with storage.space_claims([a, b], "pooltest") as g:
                files = [f for f in os.listdir(storage.space_dir()) if f.startswith("pooltest-")]
        except StorageErrorOrNone:
            g = {}
        check("two APFS volumes of one container (different device numbers) share one claim, not two",
              len(files) == 1 and g.get(a) == g.get(b), (files, g))
    src = os.path.join(TMP, "big.bin")
    with open(src, "wb") as f:
        for _ in range(13):
            f.write(os.urandom(1 << 20) * 10)
    out = os.path.join(TMP, "big-out")
    os.makedirs(out)
    calls = [0]
    real = storage.free_bytes_at

    def falling(fd):
        calls[0] += 1
        return (1 << 40) if calls[0] == 1 else (1 << 20)
    sfd = os.open(src, storage.FILE_NOFOLLOW)
    dfd = os.open(out, storage.DIR_NOFOLLOW)
    storage.free_bytes_at = falling
    try:
        e = raises(storage.copy_from_fd, sfd, dfd, "big-copy.bin", os.fstat(sfd), None, False)
    finally:
        storage.free_bytes_at = real
        os.close(sfd)
        os.close(dfd)
    check("a long copy re-checks the disk's free space as it goes and stops below the reserve",
          e is not None and not os.path.exists(os.path.join(out, "big-copy.bin")), (e, calls[0]))
    os.unlink(src)


StorageErrorOrNone = storage.StorageError


def test_s3_same_size_time():
    """Recheck 2 N5: both copies changed to different contents with the same size and time: compared, kept both."""
    rec, shared, sync = s3_stage("smt")
    open(os.path.join(shared, "same.txt"), "w").write("base\n")
    r, _ = sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("smt"), "bisync", "x.path1.lst"), "w").close()
    t = time.time() - 100
    for p, text in ((os.path.join(shared, "same.txt"), "AAAA\n"), (os.path.join(sync, "same.txt"), "BBBB\n")):
        open(p, "w").write(text)
        os.utime(p, (t, t))
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    a_, b_ = open(os.path.join(shared, "same.txt")).read(), open(os.path.join(sync, "same.txt")).read()
    kept = os.path.exists(os.path.join(sync, "same.conflict1.txt")) or os.path.exists(os.path.join(shared,
                                                                                                    "same.conflict1.txt"))
    check("same size and time but different contents: a conflict, both kept (not recorded as in step)",
          "same.txt" in r.get("conflicts", []) and kept and a_ == b_, (r.get("conflicts"), a_, b_))
    t2 = time.time() - 50
    for p in (os.path.join(shared, "same.txt"), os.path.join(sync, "same.txt")):
        open(p, "w").write("CCCC\n")
        os.utime(p, (t2, t2))
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    check("(the same contents with the same size and time are recorded as in step, no conflict)",
          r["ok"] and "same.txt" not in r.get("conflicts", []), r.get("conflicts"))


def test_s3_copy_destination():
    """Recheck 2 N6: an S3 local copy may go inside a registered folder (it's meant to be shared), not inside one a
    VM has read-write now."""
    fv = os.path.join(TMP, "n6", "folder.noindex")
    os.makedirs(fv)
    quiet(storage.cmd_volume_create, Args(name="n6fv", folder=fv, size=None, dir=None))
    args = dict(s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9", region=None, prefix=None, dir=fv, size=None,
                folder=None)
    e = raises(storage.cmd_volume_create, Args(name="n6s3", **args))
    check("an S3 local copy may go inside a registered folder volume no VM has read-write", e is None
          and storage.reg_load("volume", "n6s3"), e)
    storage.acquire([synth("folder", "n6fv", fv, True)], "vm-n6", "/lab", os.getpid())
    try:
        e = raises(storage.cmd_volume_create, Args(name="n6s3b", **args))
    finally:
        storage.release_locks("vm-n6", "/lab")
    check("...but not inside one a VM has read-write right now", e is not None and not storage.reg_load("volume", "n6s3b"),
          e)


def run_main(*args):
    try:
        return quiet(storage.main, list(args))
    except SystemExit as x:
        return x.code


def kernel_path(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        return storage.fd_path(fd)
    finally:
        os.close(fd)


def test_registered_spellings():
    """Recheck 3 P1 and #4: there's no adopting an item in place; one registered without its identity, or under
    another spelling of its path (a firmlink alias of the same folder), is refused with what to do (and what
    happens to the data); every registration is the kernel's own spelling."""
    check("there's no `volume adopt` (nothing is re-bound in place: an unknown command)",
          run_main("volume", "adopt", "x") == 2)
    check("...nor `refdisk adopt`", run_main("refdisk", "adopt", "x") == 2)
    rec = make_volume("spl")
    check("a new volume is registered under the kernel's own spelling of its image's path",
          rec["path"] == kernel_path(rec["path"]), rec["path"])
    alias = "/System/Volumes/Data" + rec["path"]
    if not os.path.exists(alias) or os.stat(alias).st_ino != os.stat(rec["path"]).st_ino:
        print("SKIP the firmlink alias check (no /System/Volumes/Data spelling of the test folder here)")
    else:
        storage.reg_save("volume", dict(rec, path=alias))
        os.environ["MCOMP_VOLUMES"] = "spl"
        try:
            items, problems, _ = storage.build_plan()
        finally:
            os.environ["MCOMP_VOLUMES"] = ""
            storage.reg_save("volume", rec)
        check("a volume recorded under a firmlink alias of its path (/System/Volumes/Data/...) is refused, not used "
              "(overlap checks compare one spelling)", problems and not any(it.get("path") == alias for it in items),
              (items, problems))
    storage.reg_save("volume", {k: v for k, v in rec.items() if k != "ident"})
    os.environ["MCOMP_VOLUMES"] = "spl"
    try:
        problems = storage.build_plan()[1]
    finally:
        os.environ["MCOMP_VOLUMES"] = ""
        storage.reg_save("volume", rec)
    msg = " ".join(problems)
    check("a volume registered without its identity is refused: delete and create again, saying what happens to the "
          "data", "volume delete spl" in msg and "copy out" in msg and "--keep-image" in msg and "adopt" not in msg, msg)
    rc = quiet(storage.cmd_volume_delete, Args(name="spl", yes=True, keep_image=True))
    check("volume delete --keep-image unregisters it and leaves the image file where it was",
          rc == 0 and not storage.reg_load("volume", "spl") and os.path.exists(rec["path"]))
    s3 = s3_fixture("spls3")
    storage.reg_save("volume", {k: v for k, v in s3.items() if k != "ident"})
    r, _ = sync_with(storage.reg_load("volume", "spls3"), "exit 0\n")
    check("an S3 volume without its identity isn't synced: delete and create again (keys and sync state go, the bucket "
          "and the local copy stay)", not r["ok"] and "volume delete spls3" in r.get("summary", "")
          and "local copy" in r.get("summary", "") and "adopt" not in r.get("summary", ""), r.get("summary"))


def test_stage_exclusion():
    """Recheck 3 #2: a staging folder may be seen by no VM: an S3 volume isn't made where a VM already sees the folder
    its staging folder goes in, and a sync is refused while any VM has a folder holding it, or it."""
    pid = os.getpid()
    parent = os.path.join(TMP, "stx", "parent")
    os.makedirs(parent)
    args = dict(s3=True, bucket="my-bucket", endpoint="http://127.0.0.1:9", region=None, prefix="team", dir=parent,
                size=None, folder=None)
    storage.acquire([synth("folder", "stxp", parent, False)], "vm-ro", "/lab", pid)
    try:
        e = raises(storage.cmd_volume_create, Args(name="stx", **args))
    finally:
        storage.release_locks("vm-ro", "/lab")
    check("an S3 volume isn't made where a VM already has the folder its staging folder would go in (read-only too)",
          e is not None and not storage.reg_load("volume", "stx")
          and not os.path.exists(os.path.join(parent, ".stx.mcstage.noindex")), e)
    e = raises(storage.cmd_volume_create, Args(name="stx", **args))
    check("(with no VM there, it's made, its staging folder with it)", e is None, e)
    rec = storage.reg_load("volume", "stx")
    storage.acquire([synth("folder", "stxp2", parent, False)], "vm-ro2", "/lab", pid)
    try:
        r, _ = sync_with(rec, "exit 0\n")
    finally:
        storage.release_locks("vm-ro2", "/lab")
    check("a sync is refused while a VM has a folder holding the staging folder (attached before; read-only too)",
          not r["ok"], r.get("summary"))
    stage = os.path.join(parent, ".stx.mcstage.noindex")
    storage.acquire([synth("folder", "stxs", stage, True)], "vm-rw", "/lab", pid)
    try:
        r, _ = sync_with(rec, "exit 0\n")
    finally:
        storage.release_locks("vm-rw", "/lab")
    check("...and while a VM has the staging folder itself", not r["ok"], r.get("summary"))
    r, _ = sync_with(rec, "exit 0\n")
    check("(with neither, it syncs)", r["ok"], r.get("summary"))


def test_stage_cleanup():
    """Recheck 3 #3: cleanup removes only what this program made (a recorded session's names), never anything else in
    the staging folder or the shared copy; a staging folder that isn't the one made is refused, untouched."""
    rec, shared, sync = s3_stage("scl")
    r, _ = sync_with(rec, "exit 0\n")
    open(os.path.join(storage.s3_dir("scl"), "bisync", "x.path1.lst"), "w").close()
    stage = os.path.join(os.path.dirname(shared), ".scl.mcstage.noindex")
    check("(the staging folder is there after a sync)", os.path.isdir(stage))
    keep, unrelated = os.path.join(stage, "keep.txt"), os.path.join(stage, ".metacomputer-tmp-unrelated")
    vmfile = os.path.join(shared, ".metacomputer-tmp-vm-notes")
    session = "0123456789abcdef"
    leftover = os.path.join(stage, f".metacomputer-tmp-{session}-x")
    for p in (keep, unrelated, vmfile, leftover):
        open(p, "w").write("x\n")
    storage.atomic_json(os.path.join(storage.s3_dir("scl"), "stage-sessions.json"), {"sessions": [session]})
    r, _ = sync_with(rec, "exit 0\n", resync=False)
    check("a sync removes from the staging folder only what an interrupted sync of its own left (a recorded session)",
          not os.path.exists(leftover) and os.path.exists(keep) and os.path.exists(unrelated), r.get("summary"))
    check("...and never a file of the VM's in the shared copy, whatever its name", os.path.exists(vmfile))
    os.rename(stage, stage + "-was")
    os.mkdir(stage, 0o700)
    precious = os.path.join(stage, "precious.txt")
    open(precious, "w").write("x\n")
    try:
        r, _ = sync_with(rec, "exit 0\n", resync=False)
        kept = os.path.exists(precious)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        os.rename(stage + "-was", stage)
    check("a staging folder replaced by another folder is refused, and nothing in it is touched",
          not r["ok"] and kept, r.get("summary"))


def test_status_untrusted_guest():
    """What the VM reports for storage (guest-status) can't break `status`: a non-object, or items that aren't a
    list of objects, are ignored (the host's own view is shown)."""
    host = {"configured": True, "guest_features": True, "items": [
        {"kind": "folder", "name": "f", "mount": "/mnt/f", "rw": False, "path": "/x"}]}
    bad = []
    for guest in ("junk", [1, 2], {"items": "x"}, {"items": [1, "a", None]}, {"supported": True, "items": [[]]}, 7,
                  {"supported": True, "items": [{"kind": [], "name": "x"}]},
                  {"supported": True, "items": [{"kind": "folder", "name": {"a": 1}, "mounted": True}]}):
        try:
            storage.describe_status(host, guest, True)
        except Exception as e:  # noqa: BLE001
            bad.append((guest, repr(e)))
    check("odd storage reports from the VM never break `status`", not bad, bad)


def test_host_read_only_told():
    """In the VM: the Mac holds a folder read-only only when it's that which keeps a file from being made in it. A full disk,
    an error, or the folder's own mode keeps one out too, of a share the VM could write to later or further down."""
    h, d = helper(), os.path.join(TMP, "ro-told")
    os.makedirs(os.path.join(d, "sub"))
    real = os.open, os.fchmod

    def told(create=None, mode=None):
        """host_holds_read_only with the errors given for the file's creation and for a change of the folder's mode."""
        def fails(call, err):
            def f(p, *a, **k):
                if err and (call is real[1] or str(p).startswith(".metacomputer-ro-check-")):
                    raise OSError(err, os.strerror(err))
                return call(p, *a, **k)
            return f
        fd = real[0](d, os.O_RDONLY)
        os.open, os.fchmod = fails(real[0], create), fails(real[1], mode)
        try:
            return h.host_holds_read_only(fd)
        except h.Refused as e:
            return "refused: " + str(e)
        finally:
            os.open, os.fchmod = real
            os.close(fd)
    check("a share that takes a file isn't read-only, and the file is taken out again", told() is False and os.listdir(d) == ["sub"])
    check("one that says it's a read-only file system is", told(errno.EROFS) is True)
    check("one that denies the file and any change of the folder is too", told(errno.EACCES, errno.EPERM) is True
          and told(errno.EPERM, errno.EROFS) is True)
    for e in (errno.ENOSPC, errno.EIO, errno.EMFILE, errno.EDQUOT):
        got = told(e)
        check(f"a file that can't be made for another reason ({errno.errorcode[e]}) tells nothing: refused, naming it",
              str(got).startswith("refused: ") and os.strerror(e) in got, got)
    os.chmod(d, 0o555)
    try:
        got = told()
    finally:
        os.chmod(d, 0o755)
    check("a folder of mode 0555 in a share the VM can write to isn't read-only (its subfolders can be written)", got is False, got)
    h2, k, box, home = guest_box("ro-told")
    h2.host_holds_read_only, h.Refused = h.host_holds_read_only, h2.Refused      # (the helper's own, on this stand-in)
    plan = guest_plan_of(home, "b/x", "a/x")
    os.open, was = (lambda p, *a, **k_: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left on device"))
                    if str(p).startswith(".metacomputer-ro-check-") else real[0](p, *a, **k_)), os.open
    try:
        h2.attach(plan)
        got = ""
    except h2.Refused as e:
        got = str(e)
    finally:
        os.open = was
    check("...and an attach where it can't be told is refused whole, naming the volume, nothing left mounted",
          got.startswith("docs: ") and "read-only" in got and not k.on, (got, k.on))


def main():
    try:
        test_parsing()
        test_refusals()
        test_runner_storage()
        test_computers_folders_refused()
        test_registry_unread()
        test_locks()
        test_told_apart()
        test_held_strictly()
        test_network()
        test_plan()
        test_sizes_names()
        test_names_to_the_end()
        test_copies_and_checkpoints()
        test_put()
        test_put_names()
        test_put_overwrite()
        test_case_aliases()
        test_refdisk_swap()
        test_bounded_replies()
        test_attach_takes_its_time()
        test_reservations()
        test_manifest_parsing()
        test_folders()
        test_watcher()
        test_watcher_ancestor_swap()
        test_watcher_limits()
        test_watcher_entries_that_change()
        test_watcher_read_only_folder()
        test_quarantine_race()
        test_low_space()
        test_folder_binding()
        test_watcher_started_first()
        test_watcher_failure_stops_vm()
        test_vm_cant_be_told()
        test_s3()
        test_webdav_standin()
        test_s3_sandbox()
        test_s3_quarantine_failed_run()
        test_s3_space()
        test_s3_no_auto_resync()
        test_s3_resync_said()
        test_s3_prepare_overflow()
        test_overlap_order()
        test_reservation_lifetimes()
        test_link_rules()
        test_quoted_keys()
        test_copy_bounds()
        test_watch_bounds()
        test_watcher_told_to_end()
        test_start_after_crash()
        test_last_pass_missing()
        test_fail_closed()
        test_sync_without_watcher()
        test_host_side_stop()
        test_start_again()
        test_start_cant_look()
        test_guest_mounts()
        test_host_read_only_told()
        test_rclone_output_apart()
        test_s3_deleted_whole()
        test_s3_turns_file()
        test_s3_sync_meets_delete()
        test_s3_backups_unread()
        test_s3_delete_asks()
        test_s3_two_stages()
        test_s3_exchange()
        test_s3_replaced_while_read()
        test_s3_renamed_by_case()
        test_s3_renamed_on_both()
        test_s3_rename_not_made()
        test_s3_locked_files()
        test_s3_left_is_named()
        test_s3_two_names_in_bucket()
        test_s3_nothing_yet()
        test_s3_names_apart()
        test_s3_space_claims()
        test_rclone_planted()
        test_s3_real_rclone()
        test_s3_real_renamed_by_case()
        test_s3_real_two_names()
        test_s3_real_nothing_yet()
        test_image_paths()
        test_reconnected_drive()
        test_drive_not_connected()
        test_told_by_drive()
        test_delete_refused_whole()
        test_s3_staging()
        test_checkpoint_order()
        test_checkpoint_list_damaged()
        test_checkpoint_all_volumes()
        test_checkpoint_snapshots_apart()
        test_checkpoint_save_whole()
        test_checkpoint_not_whole()
        test_checkpoint_restore_whole()
        test_checkpoint_restore_recorded()
        test_space_pools()
        test_s3_same_size_time()
        test_s3_copy_destination()
        test_registered_spellings()
        test_stage_exclusion()
        test_stage_cleanup()
        test_status_untrusted_guest()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
