#!/usr/bin/env python3
"""Shared and persistent storage for the virtual computer, on the Mac's side (docs/storage.md).

  disk volumes    ext4 disk images on the Mac, attached read-write to one VM at a time
                  (`lume run --disk`); formatted inside the VM on first use, only when blank
  folder volumes  a Mac folder shared over virtiofs (`--shared-dir`), read-only unless rw is
                  asked for; while a VM has one read-write, a watcher on the Mac quarantines what
                  the VM writes, removes links out of the folder and special files
  S3 volumes      a folder volume whose folder is a local copy of an S3 bucket (AWS S3, R2,
                  MinIO, any S3-compatible store), kept in step through a private sync copy that
                  `rclone bisync` (pinned; scripts/fetch-artifacts.sh rclone) syncs with the bucket,
                  at start, every S3_SYNC_INTERVAL while the VM runs, and at stop; keys from the
                  macOS Keychain, to rclone only by environment
  reference disks read-only ISO/UDF images packed from a Mac folder; any number of VMs
                  (`--mount` for the first, `--usb-storage` for the rest, both read-only)

Everything lives outside the VM, so it survives `reset`, `restore` and `build --replace`.

The registry (one JSON file per item) and the locks are on this Mac's internal disk, in
~/.local/share/metacomputer/storage/ ($MCOMP_STORAGE_HOME); the images go wherever
STORAGE_DIR (default ~/.local/share/metacomputer) or a per-item --dir says: an external
drive, a NAS mount, anything this user can reach.

  storage.py volume create NAME --size 20G [--dir PATH] | create NAME --folder PATH
             | create NAME --s3 --bucket B --endpoint URL [--region R] [--prefix P] [--dir PATH]
             | list [--json] | delete NAME [--yes] | resize NAME --size 40G
             | keys NAME | test NAME | sync NAME [--force]
  storage.py refdisk create NAME --from FOLDER [--dir PATH] | list [--json] | delete NAME [--yes]
  storage.py prepare --pid PID [--no-volumes]   before `lume run`: check, lock, write the run arguments
  storage.py started --pid PID [--running]      after `lume run`: the VM's process holds the locks
  storage.py attach [--running] --transport N SSH...   mount it in the VM (--running, here and above: a VM that was
                                                running already, which is never stopped for it but by `started`'s exit 6)
  storage.py attached                           the guest's answer (stdin): report, record, event
  storage.py release                            after the VM stopped: let go of everything
  storage.py watch                              the folder watcher, with its supervisor (started by `started`)
  storage.py kill-vm [--grace S]                power this VM off from the Mac now (storage_abort)
  storage.py checkpoint save|clear|saved|restore|delete|list NAME   volume snapshots for --with-volumes
  storage.py checkpoints                        the checkpoints that have a list of volumes, with a VM or not
  storage.py status [--json]
Settings come from bin/metacomputer's environment (MCOMP_*), else the config files.
"""
import argparse
import ctypes
import datetime
import errno
import fcntl
import json
import os
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import uuid
from contextlib import contextmanager, nullcontext

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labconfig  # noqa: E402
import safedelete  # noqa: E402  (every recursive delete: never a folder a VM uses)
import vms  # noqa: E402  (the identity rule's reading of a folder: absolute, no .., links followed, physical)
from termsafe import escape_for_terminal as esc  # noqa: E402

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.expanduser("~")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}\Z")
COMP_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
GUEST_ROOTS = ("/volume", "/mnt", "/data", "/srv", "/workspace")
MIB = 1 << 20
MIN_SIZE = 16 * MIB
MAX_SIZE = 64 << 40
PROTOCOL = 1
NETWORK_FS = ("smbfs", "nfs", "afpfs", "webdav", "cifs", "ftp", "cddafs", "osxfuse", "macfuse", "fusefs")
MNT_LOCAL = 0x00001000


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


class StorageError(Exception):
    """A refusal, with the message for the person."""


# --- settings ---------------------------------------------------------------------
def env(name, default=""):
    v = os.environ.get("MCOMP_" + name)
    return v if v is not None else labconfig.CONFIG.get(name, default)


def data_dir():
    """STORAGE_DIR: where new images go (each item records its own path)."""
    d = env("STORAGE_DIR") or os.path.join(HOME, ".local", "share", "metacomputer")
    return os.path.abspath(os.path.expanduser(d))


def state_home():
    """The registry and the locks: always on this Mac, whatever STORAGE_DIR says."""
    return os.path.abspath(os.environ.get("MCOMP_STORAGE_HOME")
                           or os.path.join(HOME, ".local", "share", "metacomputer", "storage"))


def vm_name():
    return env("VM_NAME", labconfig.DEFAULT_VM_NAME) or labconfig.DEFAULT_VM_NAME


def run_dir():
    """This VM's run folder: MCOMP_RUN_DIR (bin/metacomputer passes it), else the one its settings give the VM this
    works on (vm_name(): a config/vms/ computer's is fixed by its name), so the folder and the name are one computer's
    (main()'s handoff gate refuses when they aren't)."""
    given = os.environ.get("MCOMP_RUN_DIR")
    if given:
        return given
    try:
        comps = labconfig.computers()
    except Exception as e:      # noqa: BLE001  (settings that can't be read: which folder can't be told)
        import handoff_gate
        handoff_gate.refuse(f"couldn't read this checkout's settings ({e}), so {vm_name()}'s run folder can't be told; "
                            "nothing was done")
    mine = next((c["run_dir"] for c in comps if c["name"] == vm_name() and c["run_dir"]), None)
    return mine or os.path.join(LAB, ".run")


def guest_home():
    return "/home/" + (env("GUEST_USER", "cua") or "cua")


def lab_root():
    return os.path.realpath(LAB)


def hostname():
    return socket.gethostname().split(".")[0]


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


# --- small helpers ------------------------------------------------------------------
def check_name(name, what="volume"):
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise StorageError(f"{what} names: lowercase letters, digits and dashes, starting with a letter or digit "
                           f"(at most 40): {name!r}")
    return name


def parse_size(text):
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?\s*", str(text), re.I)
    if not m:
        raise StorageError(f"size {text!r}: use a number with K, M, G or T (binary units), e.g. 20G")
    n = float(m.group(1)) * (1 << (10 * " KMGT".index(m.group(2).upper() or " ")))
    n = int(-(-n // MIB) * MIB)                    # whole MiB, rounded up
    if n < MIN_SIZE or n > MAX_SIZE:
        raise StorageError(f"size {text!r}: between 16M and 64T")
    return n


def check_host_path(p, what):
    if CTRL_RE.search(p):
        raise StorageError(f"{what}: control characters in the path")
    return p


def atomic_json(path, obj, mode=0o600):
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def confirm(prompt, yes):
    if yes:
        return
    if not sys.stdin.isatty():
        raise StorageError(f"{prompt} — refusing without a terminal; re-run with --yes")
    sys.stdout.write(prompt + " [y/N] ")
    sys.stdout.flush()
    if sys.stdin.readline().strip() not in ("y", "Y"):
        raise StorageError("cancelled")


# --- the registry -------------------------------------------------------------------
KINDS = {"volume": "volumes", "refdisk": "refdisks"}


def reg_path(kind, name):
    return os.path.join(state_home(), "registry", KINDS[kind], name + ".json")


def reg_load(kind, name, strict=False):
    """A volume's or reference disk's record; None when there's none. One that's there and can't be read is None too,
    unless STRICT: then it's a StorageError (for what may only go ahead when it's known)."""
    path = reg_path(kind, name)
    if not strict:
        rec = read_json(path)
        return rec if isinstance(rec, dict) and rec.get("name") == name else None
    try:
        rec = read_json_strictly(path, follow=True)
        if rec is ABSENT:
            if not os.path.islink(path):
                return None
            raise ValueError("it's a link to a file that isn't there")
        if not isinstance(rec, dict) or rec.get("name") != name or not isinstance(rec.get("path"), str) \
                or not rec["path"].startswith("/"):
            raise ValueError("it isn't the record of one by that name")
    except OSError as e:
        raise reg_unknown(path, e.strerror) from None
    except json.JSONDecodeError:
        raise reg_unknown(path, "it's damaged") from None
    except UnicodeDecodeError:
        raise reg_unknown(path, "it's damaged") from None
    except ValueError as e:
        raise reg_unknown(path, e) from None
    return rec


def reg_unknown(path, why):
    return StorageError(f"{path} can't be read ({why}), so where that volume or reference disk is isn't known; nothing was "
                        "changed. If it's only its permissions, chmod 600 that file (chmod 700 for a folder). If it's "
                        "damaged, move it out of that folder: the volume's own files stay where they are, and "
                        "metacomputer no longer knows them, so don't share a folder that holds them")


def reg_all(kind, strict=False):
    """Every volume's or reference disk's record. One that can't be read is left out, or, when STRICT, a StorageError
    (as is a folder of them that can't be listed): for the refusals that need every one."""
    d = os.path.join(state_home(), "registry", KINDS[kind])
    if strict:
        try:
            names = sorted(os.listdir(d))
        except FileNotFoundError:
            return []
        except OSError as e:
            raise reg_unknown(d, e.strerror) from None
        recs = [reg_load(kind, f[:-5], strict=True) for f in names if f.endswith(".json") and not f.startswith(".")]
        return [r for r in recs if r]
    out = []
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return out
    for f in names:
        if f.endswith(".json") and NAME_RE.match(f[:-5]):
            rec = reg_load(kind, f[:-5])
            if rec:
                out.append(rec)
    return out


def reg_save(kind, rec):
    atomic_json(reg_path(kind, rec["name"]), rec)


def reg_delete(kind, name):
    try:
        os.unlink(reg_path(kind, name))
    except FileNotFoundError:
        pass


# --- where things are: network filesystems, refused folders -------------------------
class _StatFS(ctypes.Structure):
    # struct statfs on macOS (64-bit inodes, the only layout on Apple silicon)
    _fields_ = [("f_bsize", ctypes.c_uint32), ("f_iosize", ctypes.c_int32), ("f_blocks", ctypes.c_uint64),
                ("f_bfree", ctypes.c_uint64), ("f_bavail", ctypes.c_uint64), ("f_files", ctypes.c_uint64),
                ("f_ffree", ctypes.c_uint64), ("f_fsid", ctypes.c_int32 * 2), ("f_owner", ctypes.c_uint32),
                ("f_type", ctypes.c_uint32), ("f_flags", ctypes.c_uint32), ("f_fssubtype", ctypes.c_uint32),
                ("f_fstypename", ctypes.c_char * 16), ("f_mntonname", ctypes.c_char * 1024),
                ("f_mntfromname", ctypes.c_char * 1024), ("f_flags_ext", ctypes.c_uint32),
                ("f_reserved", ctypes.c_uint32 * 7)]


def fs_info(path):
    """(filesystem type name, mount point, local?) for the filesystem holding path (statfs(2))."""
    if sys.platform != "darwin":
        return ("unknown", "/", True)
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    buf = _StatFS()
    p = path
    while not os.path.exists(p) and p != os.path.dirname(p):
        p = os.path.dirname(p)
    if libc.statfs(p.encode(), ctypes.byref(buf)) != 0:
        return ("unknown", "/", True)
    return (buf.f_fstypename.decode(errors="replace"), buf.f_mntonname.decode(errors="replace"),
            bool(buf.f_flags & MNT_LOCAL))


def statfs_names(path):
    """(filesystem type, what it's mounted from) for the filesystem holding path (statfs(2))."""
    if sys.platform != "darwin":
        return ("unknown", str(os.stat(path).st_dev))
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    buf = _StatFS()
    if libc.statfs(path.encode(), ctypes.byref(buf)) != 0:
        return ("unknown", str(os.stat(path).st_dev))
    return (buf.f_fstypename.decode(errors="replace"), buf.f_mntfromname.decode(errors="replace"))


ATTR_VOL_INFO, ATTR_VOL_UUID, ATTR_VOL_CAPABILITIES = 0x80000000, 0x00040000, 0x00020000     # getattrlist(2)
PERSISTENT_IDS = 1                 # VOL_CAP_FMT_PERSISTENTOBJECTIDS: a file keeps its number, and no other gets it


def drive_of(fd):
    """(name, keeps) of the drive (the filesystem) an open file is on. name stays the same however often the drive is
    connected or the Mac restarts, as its device number (st_dev) doesn't: the UUID the filesystem holds, or, for a
    network drive without one, its type and what it's mounted from; None when it has neither. keeps: whether it's a
    filesystem where a file keeps its inode number for good (APFS, HFS+), so another number is another file."""
    if sys.platform != "darwin":
        return None, False
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    fs = _StatFS()
    if libc.fstatfs(fd, ctypes.byref(fs)) != 0:
        return None, False

    def attr(what, size):
        want = struct.pack("HHIIIII", 5, 0, 0, ATTR_VOL_INFO | what, 0, 0, 0)
        for ask, at in ((libc.fgetattrlist, fd), (libc.getattrlist, fs.f_mntonname)):
            # Promised for a drive's mount point only (getattrlist(2)), so that's asked when the file itself won't say.
            got = ctypes.create_string_buffer(4 + size)          # how long the answer is, then the answer
            if ask(at, want, got, ctypes.c_size_t(len(got)), ctypes.c_uint(0)) == 0 \
                    and int.from_bytes(got.raw[:4], sys.byteorder) == 4 + size:
                return got.raw[4:]
        return bytes(size)
    made = attr(ATTR_VOL_UUID, 16)
    can = struct.unpack("8I", attr(ATTR_VOL_CAPABILITIES, 32))        # four words of what it can do, four of which are known
    kind = fs.f_fstypename.decode(errors="replace")
    name = None
    if any(made):
        name = f"uuid:{uuid.UUID(bytes=made)}"
    elif is_network(kind, bool(fs.f_flags & MNT_LOCAL)):
        name = f"{kind}:{fs.f_mntfromname.decode(errors='replace')}"
    return name, bool(can[0] & can[4] & PERSISTENT_IDS)


_POOLS = {}


def space_pool(path):
    """The pool a path's free space comes from. APFS volumes in one container share its free space whatever their
    device numbers, so for APFS it's the container (diskutil's APFSContainerReference for the volume statfs names,
    else the whole-disk part of its name: disk3s5 -> disk3); otherwise the filesystem itself."""
    t, src = statfs_names(path)
    if t.lower() != "apfs" or not src.startswith("/dev/disk"):
        return f"{t}:{src}"
    if src not in _POOLS:
        pool = None
        try:
            import plistlib
            out = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", src], capture_output=True, timeout=30).stdout
            pool = plistlib.loads(out).get("APFSContainerReference") if out else None
        except Exception:  # noqa: BLE001 - the name below is the fallback
            pool = None
        if not isinstance(pool, str) or not pool:
            m = re.match(r"^/dev/(disk[0-9]+)", src)
            pool = m.group(1) if m else src
        _POOLS[src] = "apfs:" + pool
    return _POOLS[src]


def is_network(fstype, local):
    return fstype.lower() in NETWORK_FS or not local


def network_fs(path):
    t, mnt, local = fs_info(path)
    return (t, mnt) if is_network(t, local) else None


def _real(p):
    try:
        return os.path.realpath(p)
    except OSError:
        return os.path.abspath(p)


def fold(p):
    """How APFS compares names by default: case-insensitive, normalization-insensitive. Comparing folded
    spellings refuses a little more on a case-sensitive volume, never less."""
    return unicodedata.normalize("NFD", p).casefold()


def inside(child, parent):
    """child is parent or below it, compared as the filesystem compares names."""
    c, p = fold(child), fold(parent).rstrip("/")
    return c == p or c.startswith(p + "/")


F_GETPATH = 50                     # fcntl: the path the kernel knows an open file by


def canon(path, directory=False):
    """(canonical spelling, (device, inode)) of an existing file or folder, links resolved. The spelling is
    the one the kernel gives the opened file (F_GETPATH): its real case, firmlinks into the data volume
    mapped back (/system/volumes/data/Users/x/LIBRARY is /Users/x/Library). OSError if it can't be opened."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if sys.platform == "darwin":
            raw = fcntl.fcntl(fd, F_GETPATH, b"\0" * 1024)   # MAXPATHLEN; Python before 3.10 takes at most 1024 bytes
            spelled = raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        else:
            spelled = os.path.realpath(path)
        return spelled, (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


# --- walking a path without following links ------------------------------------------------------
# A registered path is never handed to open() whole: it's walked from / one component at a time, each opened
# O_NOFOLLOW | O_DIRECTORY relative to the one before (an openat chain), so a folder anywhere in it that was
# replaced by a link stops the walk (ELOOP / ENOTDIR) instead of leading somewhere else. Registered paths are
# recorded as the kernel spells them (no links in them), so a walk that meets one means something changed.
def _components(path):
    if not isinstance(path, str) or not path.startswith("/"):
        raise OSError(errno.EINVAL, "not an absolute path", path)
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise OSError(errno.EINVAL, "a . or .. in the path", path)
    return parts


def walk_dir(path, create=False, mode=0o700):
    """The descriptor of the folder at path, reached from / through an openat chain of O_NOFOLLOW | O_DIRECTORY
    opens (a link anywhere in the path: OSError ELOOP or ENOTDIR). create: missing folders are made (mode)."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for c in _components(path):
            try:
                nfd = os.open(c, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(c, mode, dir_fd=fd)
                except FileExistsError:
                    pass
                nfd = os.open(c, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nfd
        out, fd = fd, None
        return out
    finally:
        if fd is not None:
            os.close(fd)


def walk_parent(path, create=False):
    """(the descriptor of the folder holding path, through walk_dir; path's last component)."""
    parent, leaf = os.path.split(path.rstrip("/"))
    if not leaf or leaf in (".", ".."):
        raise OSError(errno.EINVAL, "no file name", path)
    return walk_dir(parent or "/", create=create), leaf


def walk_file(path, flags=os.O_RDONLY):
    """The file at path: its folder through walk_parent, then the file itself opened O_NOFOLLOW."""
    dfd, leaf = walk_parent(path)
    try:
        return os.open(leaf, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    finally:
        os.close(dfd)


def ident_at(path, folder):
    """[device, inode] of what path leads to through a walk (walk_dir / walk_file); OSError otherwise."""
    fd = walk_dir(path) if folder else walk_file(path)
    try:
        st = os.fstat(fd)
        return [st.st_dev, st.st_ino]
    finally:
        os.close(fd)


def made_at(fd):
    """What a record keeps to know its file (or folder) by: where it is under today's mount (device and inode number), and
    the drive it's on (drive_of)."""
    st = os.fstat(fd)
    name = drive_of(fd)[0]
    return {"ident": [st.st_dev, st.st_ino], **({"drive": name} if name else {})}


def by_numbers(rec, st, drive):
    """is_made as far as the numbers say, a file's (st, its stat) and its drive's (drive_of): True, False, or None when
    they can't. They take no permission to read the file. A restore that was stopped leaves two files that it may be: the
    one there was, and the copy that was to take its place ("next", expect_image)."""
    if rec.get("next"):
        either = [by_numbers(r, st, drive) for r in (dict(rec, next=None), rec["next"])]
        return True if True in either else None if None in either else False
    dev, ino = (list(rec["ident"]) + [None, None])[:2]
    here, keeps = drive
    if st.st_ino == ino and (here == rec["drive"] if rec.get("drive") else st.st_dev == dev):
        return True
    return False if st.st_ino != ino and keeps else None


def is_made(rec, fd):
    """Whether the open file (or folder) fd is the one rec was made with: True, False (another one is in its place), or
    None (it can't be told). It is when its drive and its inode number are the recorded ones; for a record of an earlier
    version, which names no drive, when the device number still is too. That number changes each time the drive is
    connected, and some drives give their files new numbers as well: then what it holds has to say so (says_whose)."""
    made = by_numbers(rec, os.fstat(fd), drive_of(fd))
    return made if made is not None else says_whose(rec, fd) or None


def says_whose(rec, fd):
    """Whether what fd holds says it's rec's: a disk volume, by the UUID of the filesystem on it (chosen here when it was
    created; the VM formats it with that one); a reference disk, by its label; an S3 volume's local copy, by a file that's
    just as the last sync left it (name, size, time and inode number)."""
    try:
        if rec.get("kind") == "disk":
            sb = os.pread(fd, 1024, 1024)                        # the ext4 superblock: its magic number, its UUID
            return sb[56:58] == b"\x53\xef" and sb[104:120] == uuid.UUID(rec["uuid"]).bytes
        if rec.get("kind") == "refdisk":
            head = os.pread(fd, 2048, 16 * 2048)                 # ISO 9660's first descriptor: its type, its label
            return head[:6] == b"\x01CD001" and head[40:72].rstrip(b"\0 ") == label_for(rec).encode()
        known = (read_json(stage_base_path(rec["name"])) or {}).get("one") or {}
        for rel, sig in known.items():
            *folders, name = rel.split("/")
            d = _dir_at(fd, folders)
            if d is not None:
                try:
                    if _lstat_sig(d, name) == sig:
                        return True
                finally:
                    os.close(d)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return False


def remember(kind, rec, fd, **more):
    """rec's item is held and fd is it (is_made): rec gets where it is under today's mount and its drive, and more, and so
    does the registry, unless it has another record by now. One that can't be written waits for the next time."""
    new = {**{k: v for k, v in rec.items() if k not in ("drive", "next")}, **made_at(fd), **more}
    if new == rec:
        return
    try:
        with GlobalLock():
            if reg_load(kind, rec["name"]) == rec:
                reg_save(kind, new)
    except OSError:
        pass
    rec.clear()
    rec.update(new)


def recreate_hint(kind, name, path):
    """What to do with an item an earlier build registered without its identity: there's no adopting one in place
    (its path could be any spelling), only deleting it and creating it again. Says what happens to the data."""
    if kind == "refdisk":
        return (f"delete it and create it again: `metacomputer refdisk delete {name}` deletes the image {path} (the "
                f"folder it was packed from stays), then `metacomputer refdisk create {name} --from FOLDER`")
    if kind == "s3":
        return (f"delete it and create it again: `metacomputer volume delete {name}` removes its keys and sync state; "
                f"the bucket and the local copy {path} stay. Move the local copy aside, then `metacomputer volume "
                f"create {name} --s3 ...` and `metacomputer volume keys {name}`: the first sync brings the bucket's "
                f"files back; copy in anything from the old local copy that hadn't reached the bucket")
    return (f"delete it and create it again: `metacomputer volume delete {name}` deletes the image {path} and its "
            f"checkpoint snapshots, and the files on it with them, so copy out what you need first (or add "
            f"--keep-image: the image file stays where it is, no longer a volume and no longer protected); then "
            f"`metacomputer volume create {name} --size N` makes a new, blank image")


def copy_msg(name, path, made):
    """What a person can do about an S3 volume's local copy that isn't the folder that was created (made False), or can't
    be told to be (None)."""
    if made is None:
        return (f"the local copy {path} can't be told to be the folder that was created (its drive isn't the one it was "
                "made on, or has been connected again since, and no file in it is as the last sync left it). Connect the "
                f"drive it was made on; if this is that drive, {recreate_hint('s3', name, path)}")
    return (f"the local copy {path} isn't the folder that was created (replaced, or reached through a link now). Put the "
            f"original back; or {recreate_hint('s3', name, path)}")


def legacy_msg(what, kind, name, path):
    return (f"{what} '{name}' was registered by an earlier build, before metacomputer recorded which "
            f"{'folder' if kind == 's3' else 'file'} it is; {recreate_hint(kind, name, path)}")


def not_made_msg(kind, name, path, made, but="not using it"):
    """What a person can do about an image that isn't the one its record was made with, or can't be told to be."""
    what, verb = ("reference disk", "refdisk") if kind == "refdisk" else ("volume", "volume")
    new = f"create {name} --from FOLDER" if kind == "refdisk" else f"create {name} --size N"
    again = f"move this file away, then `metacomputer {verb} delete {name}` and `metacomputer {verb} {new}`"
    if made is None:
        return (f"{what} '{name}': {path} can't be told to be the image that was created (its drive isn't the one it was "
                f"made on, or has been connected again since, and the file holds nothing of this {what}'s); {but}. "
                f"Connect the drive it was made on. If this is that drive, nothing was saved in it yet: {again}")
    return (f"{what} '{name}': {path} isn't the image that was created (another file is in its place); {but}. Put the "
            f"original back, or start over: {again}")


def open_image(rec, flags=os.O_RDONLY, kind="volume", held=False):
    """The registered image (disk volume or reference disk) as a descriptor: its recorded path walked without
    following any link, and the file there checked to be the one that was created (is_made). StorageError otherwise: a
    folder in the path replaced by a link, or the image itself replaced. held: the caller holds the item, so its record
    is brought up to date (remember)."""
    what = "reference disk" if kind == "refdisk" else "volume"
    name, path = rec.get("name", "?"), rec.get("path", "")
    if not rec.get("ident"):
        raise StorageError(legacy_msg(what, kind, name, path))
    try:
        fd = walk_file(path, flags)
    except FileNotFoundError:
        raise StorageError(f"{what} '{name}': {path} is missing (is its drive connected?)")
    except OSError as e:
        raise StorageError(f"{what} '{name}': {path} can't be reached without following a link ({e.strerror}): a "
                           "folder in its path was replaced; not using it")
    made = is_made(rec, fd) if stat.S_ISREG(os.fstat(fd).st_mode) else False
    if not made:
        os.close(fd)
        raise StorageError(not_made_msg(kind, name, path, made))
    spelled = fd_path(fd)
    if spelled != path:
        # Registered paths are the kernel's own spelling (firmlinks mapped, its case and normalization), so every
        # comparison with another item's path sees the same names; any other form is refused, never used.
        os.close(fd)
        raise StorageError(f"{what} '{name}': {path} isn't recorded as the kernel names it ({spelled}); "
                           f"{recreate_hint(kind, name, path)}")
    if held:
        remember(kind, rec, fd)
    return fd


LOCKED = stat.UF_IMMUTABLE | stat.UF_APPEND | stat.SF_IMMUTABLE | stat.SF_APPEND      # flags that keep a file from going


def stays_put(st, dfd):
    """What shows, before it's tried, that a file (st, its stat) in the folder dfd can't be deleted; "" when nothing does."""
    if getattr(st, "st_flags", 0) & LOCKED:
        return "it's locked. Unlock it (Get Info in the Finder, or chflags nouchg)"
    if getattr(os.fstat(dfd), "st_flags", 0) & LOCKED or not os.access(".", os.W_OK | os.X_OK, dir_fd=dfd):
        return "the folder it's in can't be written to. Make it writable again"
    return ""


class Away(StorageError):
    """What was to be deleted may still be on a drive that isn't connected."""


def look_away(path, item, kind="volume"):
    """For a file that isn't at path. It's gone when the drive it was on is there: the nearest folder on the way to it that
    exists is on that drive (item, the record of what it belongs to, names it), or, where no name is recorded, the folder it
    was in exists. Otherwise Away: most likely that drive isn't connected, and the file still is on it."""
    folder, drive = os.path.dirname(path), item.get("drive")
    while True:
        try:
            fd = walk_dir(folder)
        except FileNotFoundError:
            if not drive:
                break
            folder = os.path.dirname(folder)
            continue
        except OSError:                             # (changed just now)
            break
        try:
            if not drive or drive_of(fd)[0] == drive:
                return
            break
        finally:
            os.close(fd)
    what, verb = ("reference disk", "refdisk") if kind == "refdisk" else ("volume", "volume")
    name = f"{what} '{item['name']}': " if item.get("name") else ""
    forget = (f" If it's gone for good: `metacomputer {verb} delete {item['name']} --keep-image` forgets the {what}, and deletes "
              "nothing on that drive") if item.get("kind") else ""
    raise Away(f"{name}{path} isn't there, and its drive doesn't seem to be connected, so it may still be on it; it wasn't "
               f"deleted. Connect the drive, then run this again.{forget}")


def unlink_walked(path, rec=None, kind="volume", look=False, of=None):
    """Remove the file at path, its folder reached by walk_parent; with rec, only when it's the image rec was made with
    (is_made). One that's gone, at any moment, is fine, but not one that may be on a drive that isn't connected (look_away;
    of: the record of the volume it belongs to, for a file that isn't its image). StorageError, and it's still there, when the
    path can't be walked, the file isn't that one or can't be told to be, or it can't be removed. look: only check, also what
    shows that it couldn't be (stays_put)."""
    item = rec or of or {}
    try:
        dfd, leaf = walk_parent(path)
    except FileNotFoundError:
        return look_away(path, item, kind)
    except OSError as e:
        raise StorageError(f"{path} can't be reached without following a link ({e.strerror}); not deleting through it")
    try:
        st = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
        if rec and rec.get("ident"):
            made = by_numbers(rec, st, drive_of(dfd)) if stat.S_ISREG(st.st_mode) else False      # (its folder's drive)
            if made is None:
                try:
                    fd = os.open(leaf, FILE_NOFOLLOW, dir_fd=dfd)
                except PermissionError:
                    raise StorageError(f"{path} can't be read, so whether it's the image that was created can't be told; not "
                                       "deleting it. Give yourself permission to read it (chmod u+r), then run this again")
                try:
                    made = os.path.samestat(os.fstat(fd), st) and is_made(rec, fd)
                finally:
                    os.close(fd)
            if not made:
                raise StorageError(not_made_msg(kind, rec["name"], path, made, "not deleting it"))
        if look:
            why = stays_put(st, dfd)
            if why:
                raise StorageError(f"{path} can't be changed or deleted: {why}, then run this again")
            return
        if stat.S_ISREG(st.st_mode) and not st.st_mode & stat.S_IWUSR:
            os.chmod(leaf, 0o600, dir_fd=dfd, follow_symlinks=False)
        os.unlink(leaf, dir_fd=dfd)
    except FileNotFoundError:
        return look_away(path, item, kind)
    except OSError as e:
        raise StorageError(f"{path} couldn't be deleted ({e.strerror}); it's still there") from None
    finally:
        os.close(dfd)


def canon_file(path):
    """canon() of a file that must be the file at path itself: a link there (to anything) is refused
    (OSError ELOOP), so a swapped image can't lead the VM runner to another file."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a plain file", path)
        return fd_path(fd), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def fd_path(fd):
    """The path the kernel knows an open file by (F_GETPATH)."""
    if sys.platform != "darwin":
        return os.readlink(f"/proc/self/fd/{fd}")
    raw = fcntl.fcntl(fd, F_GETPATH, b"\0" * 1024)   # MAXPATHLEN; Python before 3.10 takes at most 1024 bytes
    return raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")


def canon_or_abs(path):
    try:
        return canon(path)[0]
    except OSError:
        return os.path.abspath(path)


def image_dirs():
    """The folders holding a registered disk volume's or reference disk's image (and its checkpoint
    snapshots, which sit beside it). StorageError when a record can't be read: its image's folder isn't known."""
    out = []
    for kind in KINDS:
        for rec in reg_all(kind, strict=True):
            if rec.get("kind", kind) in ("disk", "refdisk") and rec.get("path"):
                out.append(os.path.dirname(rec["path"]))
    return out


# The runner's path, as runner_bin takes it: absolute, plain path characters only (no $, backquote, backslash, quote,
# space or control character), and no .. step.
RUNNER_PATH = re.compile(r"/[A-Za-z0-9_./:@%+,=-]*")


def runner_bin():
    """The VM runner (LUME): MCOMP_LUME (scripts/lib.sh exports the LUME it read), else the settings' LUME read
    strictly (labconfig.strict_setting: the file this process acts on and the defaults, plain assignments only; $HOME,
    $LAB_ROOT and ~ put in as bash would, any other variable refused); "" when neither sets one (scripts/lib.sh's
    default then). Either way it must be an absolute path of plain path characters with no .. step (RUNNER_PATH): a
    value with anything else (${VAR:-x}, $(...), a backquote, $1, $$, a backslash) is never taken as a path.
    StorageError otherwise, so no folder goes into a VM while which runner it is can't be told."""
    v = os.environ.get("MCOMP_LUME") or ""
    if not v:
        try:
            v = labconfig.strict_setting("LUME")
        except (OSError, labconfig.Unclear, labconfig.Refused) as e:
            raise StorageError(f"the VM runner the settings name (LUME) can't be told ({e}), so where it keeps VMs "
                               "can't be either, and no folder of this Mac's goes into a VM") from None
        if not v:
            return ""
    if not RUNNER_PATH.fullmatch(v) or ".." in v.split("/"):
        raise StorageError(f"the VM runner the settings name (LUME={v}) isn't a plain absolute path, so where it keeps "
                           "VMs can't be told, and no folder of this Mac's goes into a VM")
    return v


def runner_storage():
    """Every folder the VM runner keeps VMs in, as scripts/lib.sh's mc_place_records reads them (Lume's own ~/.lume,
    each storage location its `config get` lists, through mc_lume_locations, and those in Lume's settings file): every
    VM_STORAGE's location among them, wherever a VM's disks, baseline and checkpoints are, read by this program's own
    scripts/lib.sh (whatever checkout is being protected), as written (protected_paths reads each strictly). The
    runner is runner_bin's, else lib.sh's default. Fails closed: StorageError when they can't be known (no runner,
    `config get` failing or listing none, a settings file of Lume's that can't be read), so no folder is shared into
    a VM on a guess."""
    env_ = dict(os.environ)
    env_.pop("LUME", None)                  # never a LUME from the environment: the settings' (runner_bin), or none
    lume = runner_bin()
    if lume:
        env_["LUME"] = lume
    try:
        p = subprocess.run(["/bin/bash", "-c", 'MC_LIB_DEFS_ONLY=1 . "$1/scripts/lib.sh" && mc_place_records', "storage",
                            lab_root()], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, env=env_)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise StorageError(f"where the VM runner keeps VMs can't be told ({e}), so no folder of this Mac's goes into a VM")
    data = p.stdout.decode("utf-8", "surrogateescape").split("\0")
    recs = [tuple(data[i:i + 3]) for i in range(0, len(data) - 2, 3)]
    errors = [v for o, k, v in recs if o == "@runner" and k == "ERROR"]
    paths = [v for o, k, v in recs if o == "@runner" and k == "PATH"]
    if p.returncode != 0 or errors or not paths:
        why = errors[0] if errors else (p.stderr.decode("utf-8", "replace").strip()[:200] or "no answer")
        raise StorageError(f"where the VM runner keeps VMs can't be told ({why}), so no folder of this Mac's goes into a "
                           "VM: the runner's storage holds VMs' disks")
    return paths


def computers_folders():
    """[(what, path)]: every folder a computer of this checkout keeps something private in (lib/vms.py FOLDER_KEYS: its
    SSH keys, vault, event spool, logs and running state), wherever its settings put them, from the same records every
    delete is checked against (safedelete.records), and this process's own. Fails closed: StorageError when they can't
    all be known, so no folder goes into a VM that might hold one."""
    try:
        owners = safedelete.records(lab_root())
    except safedelete.Refused:
        raise StorageError("the folders of this checkout's computers can't be read, so no folder of this Mac's goes into "
                           "a VM: it could hold their keys or a vault. Check config/local.env and config/vms/") from None
    # This process's own, as scripts/lib.sh handed them on: never a settings file's text, where $HOME isn't put in yet.
    out = [(f"this computer's {k.replace('VM_', '')}", os.environ["MCOMP_" + k]) for k in
           ("SSH_DIR", "RUN_DIR", "LOG_DIR", "VM_VAULT_DIR", "VM_EVENTS_SPOOL") if os.environ.get("MCOMP_" + k)]
    for owner, ids in owners.items():
        if ids.get("UNREADABLE"):
            raise StorageError(f"{owner} can't be read, so where that computer keeps its keys and its vault isn't known and "
                               "no folder of this Mac's goes into a VM. Fix it first (or delete that settings file if "
                               "you don't need it)")
        out += [(f"{owner}'s {vms.shown(k)}", v) for k in vms.FOLDER_KEYS for v in ids.get(k, [])]
    return out


def runner_dir(path):
    """(spelling, identity or None) of one of the runner's storage folders (strict_dir)."""
    return strict_dir(path, "a storage location of the VM runner's", "where the VM runner keeps VMs can't be told")


def strict_dir(path, what, unknown):
    """(spelling, identity or None) of a folder nothing may be shared from (what it is, and what isn't known when it
    can't be read), read strictly, by the identity rule's own reading (lib/vms.py absolute() and physical(), called, not
    copied): absolute (~ is the account's home), no .., every link at every level followed, anything that can't
    be read refused. Then the nearest folder of it that exists, as the kernel spells it (canon), plus the part that
    doesn't exist yet: a location not made yet, under a linked parent, is judged where it really is. StorageError
    otherwise: these folders are listed so this fails closed, never a guessed spelling."""
    acct = safedelete.account_home()
    try:
        p = vms.absolute(path, acct, what)
        vms.physical(p, acct, what)
    except vms.Refused as e:
        raise StorageError(f"{e}: {unknown} for certain, so no folder of this Mac's goes into a VM") from None
    parts = [x for x in os.path.realpath(p).split("/") if x]
    for k in range(len(parts), -1, -1):
        try:
            spelled, ident = canon("/" + "/".join(parts[:k]), directory=True)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as e:
            raise StorageError(f"{what} ({path}) can't be read ({e.strerror}): {unknown} for certain, so no folder of "
                               "this Mac's goes into a VM") from None
        rest = parts[k:]
        return (os.path.join(spelled, *rest), None) if rest else (spelled, ident)
    raise StorageError(f"{what} ({path}) can't be read: no folder of this Mac's goes into a VM")


def protected_paths(home=None, lab=None, ssh_dir=None, data=None, state=None, images=None, runner=None):
    """(home, data, exact, trees): folders that may not be shared, and folders nothing inside may be shared
    from, each as (canonical spelling, identity or None). Their parents are refused as well (sharing a
    parent shares them). The folders holding images are among them: a VM that could write there could swap
    an image (or a snapshot) for a link to any file, whatever the locks say at that moment. So is every folder the
    VM runner keeps VMs in (runner_storage, or `runner`, a list of them: every storage location, the ones VM_STORAGE
    names among them), where a VM's disks, its baseline and other VMs' are, each read strictly (runner_dir); failing
    closed when they can't be known, or one isn't absolute, has .. in it or can't be read. The same goes for every
    folder this checkout's computers keep their keys, vault, spool, logs and running state in (computers_folders)."""
    def c(p):
        try:
            return canon(p, directory=True)
        except OSError:
            return (os.path.abspath(p), None)
    home = c(home or HOME)[0]
    lab = lab or lab_root()
    ssh_dir = ssh_dir or env("SSH_DIR") or os.path.join(HOME, ".ssh", "metacomputer")
    data = c(data or data_dir())[0]
    state = state or state_home()
    j = os.path.join
    exact = [c(p) for p in (home, j(home, "Documents"), j(home, "Desktop"), j(home, "Downloads"), j(home, "Pictures"),
                            j(home, "Movies"), j(home, "Music"), j(home, "Public"), "/", "/Users", "/Volumes", "/tmp",
                            data, j(data, "volumes"), j(data, "refdisks"))]
    exact += [c(p) for p in (image_dirs() if images is None else images)]
    trees = [c(p) for p in (j(home, "Library"), j(home, ".ssh"), ssh_dir, lab, j(home, ".lume"), state, "/System",
                            "/Library", "/Applications", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/var",
                            "/private/var", "/dev", "/cores", "/opt/homebrew")]
    trees += [runner_dir(p) for p in (runner_storage() if runner is None else runner)]
    trees += [strict_dir(p, what, "where this checkout's computers keep their keys and vaults can't be told")
              for what, p in computers_folders()]
    # S3 staging folders (stage_folder), where files bound for a shared copy are made before they're quarantined
    trees += [c(stage_folder(r)) for r in reg_all("volume", strict=True) if r.get("kind") == "s3" and r.get("path")]
    return home, data, exact, trees


def check_shareable(path, **where):
    """The canonical path of a Mac folder that may go into the VM (shared or packed into a reference
    disk), or StorageError."""
    return check_shareable_id(path, **where)[0]


def check_shareable_id(path, **where):
    """(canonical path, (device, inode)) of a folder that may go into the VM, or StorageError. The folder is
    opened, links resolved, and judged by the spelling the kernel gives it and by its identity, so another
    spelling (case, Unicode normalization, the data volume's firmlinks) or a link to a refused folder is
    refused like the folder itself."""
    check_host_path(path, "folder")
    if not os.path.isdir(path):
        raise StorageError(f"{path}: no such folder")
    try:
        real, ident = canon(path, directory=True)
    except OSError as e:
        raise StorageError(f"{path}: can't open it ({e.strerror})")
    home, data, exact, trees = protected_paths(**where)
    why = None
    for p, pid in exact + trees:
        if pid == ident or inside(p, real):      # the folder itself, or one of its parents
            why = p
            break
    if why is None:
        for t, _ in trees:
            if inside(real, t):
                why = t
                break
    if why is None and inside(real, home) and fold(real) != fold(home):
        first = real[len(home.rstrip("/")) + 1:].split("/")[0]
        if first.startswith(".") and not inside(real, os.path.join(data, "volumes")) \
                and not inside(real, os.path.join(data, "refdisks")):
            why = os.path.join(home, first)
    tmp = canon_or_abs("/tmp")
    if why is None and inside(real, tmp) and fold(real) != fold(tmp):
        first = real[len(tmp.rstrip("/")) + 1:].split("/")[0]
        if fold(first).startswith("mcomp-"):
            why = os.path.join(tmp, first)     # the gateway's and the hub's sockets
    if why is not None:
        shown = path if real == path else f"{path} (that is {real})"
        raise StorageError(f"{shown} can't go into the VM: it is or holds {why}, which stays private "
                           "(personal folders, Library, keys, this checkout, system folders, the folders holding "
                           "volume images, the VM runner's storage locations, the folders this checkout's computers "
                           "keep their keys, vault, events, logs and running state in). Use a folder of its own.")
    return real, ident


# --- mount points in the VM, and the VOLUMES / REFDISKS settings ----------------------
def valid_mountpoint(p, home=None):
    home = home or guest_home()
    if not isinstance(p, str) or not p.startswith("/") or len(p) > 255 or p != os.path.normpath(p):
        return False
    parts = p.strip("/").split("/")
    if len(parts) > 16 or not all(COMP_RE.match(c) for c in parts):
        return False
    if any(p == r or p.startswith(r + "/") for r in GUEST_ROOTS):
        return True
    return p.startswith(home + "/") and not p[len(home) + 1:].startswith(".")


def expand_guest(p, home=None):
    home = home or guest_home()
    if p == "~":
        return home
    return home + p[1:] if p.startswith("~/") else p


def parse_list(text, kind, home=None):
    """VOLUMES / REFDISKS: name[:mountpoint][:ro|rw], separated by commas or spaces."""
    home = home or guest_home()
    out, names = [], set()
    setting = "VOLUMES" if kind == "volume" else "REFDISKS"
    for raw in [t for t in re.split(r"[,\s]+", text or "") if t]:
        parts = raw.split(":")
        name, mount, mode = parts[0], None, None
        if not NAME_RE.match(name):
            raise StorageError(f"{setting}: {name!r} isn't a {kind} name")
        if name in names:
            raise StorageError(f"{setting}: {name} is listed twice")
        names.add(name)
        for p in parts[1:]:
            if p in ("ro", "rw"):
                if mode:
                    raise StorageError(f"{setting}: {raw}: one ro or rw")
                mode = p
            elif p.startswith(("/", "~")):
                if mount:
                    raise StorageError(f"{setting}: {raw}: one mount point")
                mount = p
            else:
                raise StorageError(f"{setting}: {raw}: {p!r} is neither a mount point (/..., ~/...) nor ro/rw")
        mount = expand_guest(mount or (("~/data/" if kind == "volume" else "~/ref/") + name), home)
        if not valid_mountpoint(mount, home):
            raise StorageError(f"{setting}: {raw}: the mount point {mount} isn't allowed in the VM. Use /volume, /mnt, "
                               f"/data, /srv, /workspace (or a folder in them), or a folder in {home} (not a dot-folder)")
        out.append({"name": name, "mount": mount, "mode": mode})
    return out


def guest_kind(kind):
    """The kind the VM's helper reports: an S3 volume is a folder to the VM."""
    return "folder" if kind == "s3" else kind


def overlapping(a, b):
    """Two mount points in the VM (Linux paths: compared as they are)."""
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def host_overlapping(a, b):
    """Two folders on the Mac, compared as the filesystem compares names."""
    return inside(a, b) or inside(b, a)


# --- locks ------------------------------------------------------------------------------
def locks_dir():
    d = os.path.join(state_home(), "locks")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


class HoldersUnknown(StorageError):
    """Whether something is held can't be told: the locks folder, a holder record or a disk's lock file that's there but
    can't be read or parsed (the strict reads: all_locks(strict=True), holder_of(strict=True), acquire), or the users
    of a volume changed during a manual sync. A refusal like any other (exit 1); where a handoff gate decides from it (a
    manual volume sync: which computers to check), exit 4."""


def locks_folder_unknown(d, why):
    return HoldersUnknown(f"the storage locks folder {d} can't be read ({why}), so whether anything is held can't be "
                          f"told; nothing was changed. Make it readable again (it should be yours: chmod 700 {d}), "
                          "never by deleting it, and run this again")


def record_unknown(path, why):
    return HoldersUnknown(f"the storage lock record {path} can't be read ({why}), so whether what it holds is in "
                          "use can't be told; nothing was changed. If it's stale (no VM on this Mac is running with "
                          "volumes or reference disks, and no volume, refdisk or checkpoint command is still working: "
                          "metacomputer list), delete that one file (or, if it's yours and only unreadable, chmod 600 "
                          "it) and run this again")


ABSENT = object()       # read_json_strictly's answer for no file: never a value a file can hold (JSON null is None)


def read_json_strictly(path, follow=False):
    """The JSON a file holds; ABSENT when there's no file (a file holding null is None, a value like any other). One
    that's there and isn't a plain file, can't be read, is larger than 1 MiB or isn't JSON raises OSError or
    ValueError. Never through a link unless FOLLOW, and never waiting on a FIFO."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW))
    except FileNotFoundError:
        return ABSENT
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError("it isn't a file")
        data = fh.read(MIB + 1)
        if len(data) > MIB:
            raise ValueError("it's larger than 1 MiB")
        return json.loads(data)


def read_record(path, strict=True):
    """One holder record: the object it holds; None when it isn't there (let go of meanwhile); never through a link.
    One that's there and can't be read, is larger than 1 MiB, isn't JSON, or isn't a holder record (an object whose vm
    and path are text: JSON null, a list or a string isn't) raises HoldersUnknown when STRICT, never read as none; not
    strict (shown only, or a holder's own), it's None."""
    if not strict:
        try:
            return read_record(path)
        except HoldersUnknown:
            return None
    try:
        rec = read_json_strictly(path)
    except OSError as e:
        raise record_unknown(path, e.strerror or e) from None
    except ValueError as e:
        raise record_unknown(path, e) from None
    if rec is ABSENT:
        return None
    if not isinstance(rec, dict) or not isinstance(rec.get("vm"), str) or not isinstance(rec.get("path"), str):
        raise record_unknown(path, "it isn't a holder record")
    return rec


class GlobalLock:
    """One process at a time changes the locks (an flock on locks/.lock). A locks folder that can't be used refuses
    (HoldersUnknown)."""

    def __enter__(self):
        try:
            self.f = open(os.path.join(locks_dir(), ".lock"), "a")
        except OSError as e:
            raise locks_folder_unknown(os.path.join(state_home(), "locks"), e.strerror or e) from None
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def proc_start(pid):
    """When the process started, as the kernel has it ("" when there's no such process, or it can't be told): with the
    pid it names one process, even after the pid is reused (lib/procinfo.py start)."""
    import procinfo
    return procinfo.start(pid) or ""


def process_mark(pid):
    """What a lock or a claim keeps of its process: its pid; when the kernel says it started (kernel_start), which
    holder_state goes by; and the same moment in ps's words (pstart), which is what older versions compare, and other
    checkouts on this Mac may run one: they share these records. None when its start can't be told."""
    start = proc_start(pid)
    if not start:
        return None
    import procinfo
    words = (procinfo.field(pid, "lstart", ps="ps") or "").strip()
    if not words and not start.startswith("jiffies"):
        words = procinfo.lstart_of(int(start.split(".")[0]), {})
    return {"pid": int(pid), "kernel_start": start, "pstart": words or start}


def own_mark():
    """process_mark of this process, for a space claim: its pid alone when its start can't be told (then the claim
    counts while that pid is there)."""
    return process_mark(os.getpid()) or {"pid": os.getpid()}


def lock_key(kind, path):
    """A lock's file name: the item's canonical spelling, folded, so every spelling of one file or folder
    (case, firmlinks, links) is one lock."""
    import hashlib
    return f"{kind}-" + hashlib.sha256(fold(canon_or_abs(path)).encode()).hexdigest()[:24]


def holder_state(rec):
    """Whether a holder record's process is "alive", "dead" or "unknown", by the kernel's start time (procinfo.whether).
    Dead only when that's certain: its pid names no process, or one that started at another time (the pid reused).
    Unknown: the record has no valid pid or start time, the process is there and when it started can't be told, or an
    older version's record (ps's words only) was written in another language or time zone. Never taken for dead."""
    import procinfo
    state = procinfo.whether(rec.get("pid"), rec.get("kernel_start", rec.get("pstart")))
    return {procinfo.SAME: "alive", procinfo.GONE: "dead"}.get(state, "unknown")


def same_holder(rec, vm, lab):
    return bool(rec) and rec.get("vm") == vm and rec.get("lab") == lab


def all_locks(strict=True):
    """Every holder record in the locks folder, each with its file name (_file). strict (the default), for every
    decision whether something is held (acquire's conflict check, which every start, reservation and sync takes;
    volume_users): a missing folder is none and a record let go of meanwhile is gone, but a folder or a record that's
    there and can't be read or parsed raises HoldersUnknown, never read as none. Not strict, where a holder acts only
    on its own records (update_holder, release_locks): those are left out, untouched, and still refuse every strict
    read."""
    d = os.path.join(state_home(), "locks")
    try:
        names = sorted(os.listdir(d))
    except FileNotFoundError:
        return []
    except OSError as e:
        if not strict:
            return []
        raise locks_folder_unknown(d, e.strerror or e) from None
    out = []
    for f in names:
        if not f.endswith(".json"):
            continue
        rec = read_record(os.path.join(d, f), strict)
        if rec is not None:
            rec["_file"] = f
            out.append(rec)
    return out


OPERATION = "operation:"


def describe_holder(rec):
    vm = rec.get("vm", "?")
    if vm.startswith(OPERATION):
        return f"a metacomputer command still working on it ({vm[len(OPERATION):]}, pid {rec.get('pid')})"
    where = "" if rec.get("lab") == lab_root() else f" (from {rec.get('lab')})"
    return f"VM '{vm}'{where}, since {rec.get('since', '?')}"


def sidecar_path(item):
    return item["path"] + ".lock"


def strictly_inside(child, parent):
    return inside(child, parent) and fold(child.rstrip("/")) != fold(parent.rstrip("/"))


FOLDERISH = ("folder", "s3")
HELD_FILES = ("disk", "refdisk")


def writable_folder(x):
    return x.get("kind") in FOLDERISH and bool(x.get("rw"))


def _lock_of(x):
    """The lock an item or a live record names (records written before "lock" was kept: their file name)."""
    if x.get("lock"):
        return x["lock"]
    f = x.get("_file", "")
    return f[:-5] if f.endswith(".json") and x.get("exclusive", True) else ""


def pair_conflict(a, b):
    """Why a and b (planned items or live records) can't be held at once, said of a, or None. The rules are
    symmetric, so the answer never depends on which was taken first:
    - one lock, both exclusive (one VM per disk volume, per read-write folder);
    - a read-write folder and anything inside it that another holder relies on: another read-write folder
      overlapping it either way, a read-only folder below it (the writer could swap it for another), a
      disk image or reference disk anywhere in it (the writer could swap the image)."""
    la, lb = _lock_of(a), _lock_of(b)
    if la and la == lb and a.get("exclusive", True) and b.get("exclusive", True):
        return "is in use by"
    for x, y, x_is_a in ((a, b, True), (b, a, False)):
        # An S3 staging folder may be seen by no VM at all: no folder shared with any VM, read-only or read-write,
        # may hold it or sit inside it while a sync or a create uses it (and the refusals keep it out otherwise).
        if x.get("kind") == "stage" and y.get("kind") in FOLDERISH and host_overlapping(x.get("path", ""),
                                                                                         y.get("path", "")):
            return ("is an S3 staging folder no VM may see, overlapping a folder shared with" if x_is_a else
                    f"holds or is inside an S3 staging folder ({x.get('path')}), in use by")
    for x, y, x_is_a in ((a, b, True), (b, a, False)):
        if not writable_folder(x):
            continue
        xp, yp = x.get("path", ""), y.get("path", "")
        if writable_folder(y):
            hit = host_overlapping(xp, yp)
        elif y.get("kind") in FOLDERISH:
            hit = strictly_inside(yp, xp)
        else:
            hit = y.get("kind") in HELD_FILES and inside(yp, xp)
        if hit:
            if writable_folder(y):
                return "overlaps a folder shared read-write with"
            if x_is_a:
                return f"holds {y.get('kind')} '{y.get('name', '?')}' (inside it), held by"
            return "is inside a folder shared read-write with"
    return None


def item_conflicts(it, others):
    """Why item it can't be taken while the live records others (other VMs, other operations) exist."""
    out = []
    for rec in others:
        why = pair_conflict(it, rec)
        if why:
            out.append(f"{it['kind']} '{it['name']}' {why} {describe_holder(rec)}")
    return out


def plan_conflicts(items):
    """The same rules between the items of one plan (one start, one operation), each pair once."""
    out = []
    for i, a in enumerate(items):
        for b in items[i + 1:]:
            why = pair_conflict(a, b)
            if why:
                out.append(f"{a['kind']} '{a['name']}' and {b['kind']} '{b['name']}' can't be attached together: "
                           + ("they're the same file or folder" if why == "is in use by" else
                              "one is a read-write folder that holds or overlaps the other"))
    return out


def record_name(it, vm, lab):
    """An exclusive item's record is one file for everyone; a shared one's is one per holder."""
    if it.get("exclusive", True):
        return it["lock"]
    import hashlib
    return it["lock"] + "-ro-" + hashlib.sha256(f"{vm}|{lab}".encode()).hexdigest()[:12]


def acquire(items, vm, lab, pid):
    """Take this VM's records for its items, or none: exclusive ones for what it writes (disk volumes,
    read-write folders), shared ones for read-only folders and reference disks. Every item is checked
    against the live records of other holders (item_conflicts) and against the plan's other items
    (plan_conflicts), by rules that don't depend on order. Returns the record names written; raises
    StorageError naming each conflict."""
    if not items:
        return []
    mark = process_mark(pid)
    if not mark:
        # Every holder record names its process by pid and start time; one without could be read as nobody's.
        raise StorageError(f"can't tell when process {pid} (the holder) started, so its storage can't be locked")
    host = hostname()
    if not host and any(it["kind"] == "disk" and it.get("lock") for it in items):
        # A disk's lock file names this computer, and one whose host is empty refuses every start (read_sidecar).
        raise StorageError("can't tell this computer's name (its hostname is empty), so a disk's lock file couldn't "
                           "say which computer has it; nothing was locked")
    with GlobalLock():
        # A holder counts until its process is certainly gone (holder_state): one that can't be told about still holds.
        # Records are read strictly: one that's there and can't be read or parsed refuses (HoldersUnknown), as does a
        # disk's lock file that can't be.
        others = [r for r in all_locks(strict=True) if not same_holder(r, vm, lab) and holder_state(r) != "dead"]
        conflicts = plan_conflicts(items)
        for it in items:
            conflicts += item_conflicts(it, others)
            if it["kind"] == "disk" and it.get("lock"):
                side = read_sidecar(sidecar_path(it))
                if side.get("host") and side.get("host") != host:
                    conflicts.append(f"disk '{it['name']}': its lock file says computer '{side['host']}' has it "
                                     f"(VM '{side.get('vm', '?')}', since {side.get('since', '?')}). If that computer "
                                     f"isn't using it, delete {sidecar_path(it)}")
        if conflicts:
            raise StorageError("; ".join(conflicts) + ". Stop that VM first, or start this one with --no-volumes")
        written = []
        for it in items:
            if not it.get("lock"):
                continue
            rec = {"kind": it["kind"], "name": it["name"], "path": it["path"], "vm": vm, "lab": lab,
                   **mark, "host": host, "since": now(), "state": "starting",
                   "rw": bool(it.get("rw", True)), "exclusive": bool(it.get("exclusive", True)), "lock": it["lock"]}
            name = record_name(it, vm, lab)
            atomic_json(os.path.join(locks_dir(), name + ".json"), rec)
            written.append(name)
            # (Only where its folder is: atomic_json would make the one of a drive that isn't connected.)
            if it["kind"] == "disk" and os.path.isdir(os.path.dirname(it["path"])):
                try:
                    atomic_json(sidecar_path(it), {"host": host, "vm": vm, "since": rec["since"]}, mode=0o644)
                except OSError:
                    pass
        return written


def update_holder(vm, lab, pid):
    """This VM's records name the process pid from now on (its `lume run`: the command that took them is about to end);
    one that names it already isn't written again. Returns how many; 0, and nothing changed, when that process has ended
    or can't be told apart."""
    mark = process_mark(pid)
    if not mark:
        return 0
    n = 0
    with GlobalLock():
        for rec in all_locks(strict=False):         # its own records only
            if same_holder(rec, vm, lab) and LOCK_NAME.fullmatch(rec["_file"]):
                f = rec.pop("_file")
                if any(rec.get(k) != v for k, v in dict(mark, state="running").items() if k != "pstart"):
                    atomic_json(os.path.join(locks_dir(), f), dict(rec, **mark, state="running"))
                n += 1
    return n


def not_held(items, vm, lab, pid):
    """The items of this VM's whose lock record isn't there naming the process pid."""
    ours = {rec["_file"] for rec in all_locks(strict=False) if same_holder(rec, vm, lab) and rec.get("pid") == int(pid)}
    want = [(it, record_name(it, vm, lab)) for it in items if it.get("lock")]
    want += [(it, lock_key("s3sync", it["path"])) for it in items if it["kind"] == "s3" and it.get("sync")]
    return [it for it, name in want if name + ".json" not in ours]


LOCK_NAME = re.compile(r"[a-z0-9]+-[0-9a-f]{24}(-ro-[0-9a-f]{12})?\.json")     # record_name's: lock_key, a shared holder's


def release_locks(vm, lab):
    """This VM's locks go: only lock files of ours (LOCK_NAME) that name this VM and checkout, through
    lib/safedelete.py (the locks folder may not be a link, nor be, hold or reach a folder some VM uses), and the
    disk sidecars they name, when those say this computer and VM."""
    host = hostname()
    with GlobalLock():
        mine = [rec for rec in all_locks(strict=False)          # its own records only
                if same_holder(rec, vm, lab) and LOCK_NAME.fullmatch(rec["_file"])]
        try:
            n = safedelete.remove_records(locks_dir(), [rec["_file"] for rec in mine], LOCK_NAME)
        except (safedelete.Refused, OSError) as e:
            print(f"storage: this VM's locks were kept: {esc(str(e))}", file=sys.stderr)
            return 0
        for rec in mine:
            if rec.get("kind") == "disk":
                drop_sidecar(rec["path"] + ".lock", host, vm)
    return n


def read_sidecar(path):
    """A disk's lock file (beside the disk: which computer has it), read strictly: {} when there's none; one that's
    there and can't be read, is larger than 1 MiB, or isn't one (an object whose host is text that isn't empty, as
    acquire writes it) raises HoldersUnknown."""
    try:
        side = read_json_strictly(path, follow=True)
    except (OSError, ValueError) as e:
        why = e.strerror if isinstance(e, OSError) and e.strerror else e
        side = None
    else:
        if side is ABSENT:
            return {}
        why = "it isn't a disk's lock file"
    if not isinstance(side, dict) or not isinstance(side.get("host"), str) or not side["host"]:
        raise HoldersUnknown(f"the disk's lock file {path} can't be read ({why}), so whether another computer has the "
                             "disk can't be told; nothing was changed. If no computer is using that disk, delete that "
                             "file and run this again")
    return side


def drop_sidecar(path, host, vm):
    """A disk's sidecar lock (one named file beside the disk), when it says this computer and VM."""
    side = read_json(path)
    if isinstance(side, dict) and side.get("host") == host and side.get("vm") == vm:
        try:
            os.unlink(path)
        except OSError:
            pass


@contextmanager
def reserved(recs, op, extra=()):
    """Hold disk volumes (and extra items: a checkpoint, an S3 volume's local copy) for the length of an
    operation (checkpoint, restore, resize, delete, sync): taken before anything is checked or changed, through
    the same locks and rules a VM's start takes, so no VM can attach one, or a read-write folder around one,
    until every change the operation makes is done; refused while a VM (or another operation) holds one."""
    items = [{"kind": "disk", "name": r["name"], "path": r["path"], "lock": lock_key("disk", r["path"])} for r in recs]
    items += list(extra)
    holder = f"{OPERATION}{op}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
    acquire(items, holder, lab_root(), os.getpid())
    try:
        yield
    finally:
        release_locks(holder, lab_root())


def holder_of(path, kind, strict=True):
    """The live lock on an item (its holder counts until its process is certainly gone), or None. strict (the
    default), where it decides (a delete): a record that's there and can't be read or parsed raises HoldersUnknown.
    Not strict (volume list's state, shown only): it reads as none."""
    rec = read_record(os.path.join(state_home(), "locks", lock_key(kind, path) + ".json"), strict)
    return rec if rec is not None and holder_state(rec) != "dead" else None


# --- the plan for one start ------------------------------------------------------------
def guest_features():
    p = os.path.join(env("SSH_DIR") or os.path.join(HOME, ".ssh", "metacomputer"), "guest-features")
    try:
        return dict(l.strip().split("=", 1) for l in open(p) if "=" in l)
    except OSError:
        return {}


REBUILD = ("VM '{vm}' was built before storage support, so it can't mount volumes or reference disks. "
           "Rebuild it ({cmd} build --replace: the VM and its baseline are rebuilt; volumes, reference "
           "disks and their files are kept), or start without storage: {cmd} start --no-volumes")


def cli_words():
    """The command to type for this VM, in what's said here: a bare `metacomputer` can reach another one."""
    import handoff
    return handoff.cli_words()


def label_for(rec):
    return "MC" + rec["uuid"].replace("-", "")[:16].upper()


def build_plan(no_volumes=False):
    """Everything this start would attach: (items, problems, notes). Nothing is changed."""
    items, problems, notes = [], [], []
    if no_volumes:
        return items, problems, notes
    home = guest_home()
    try:
        vols = parse_list(env("VOLUMES"), "volume", home)
        refs = parse_list(env("REFDISKS"), "refdisk", home)
    except StorageError as e:
        return items, [str(e)], notes
    for v in vols:
        rec = reg_load("volume", v["name"])
        if not rec:
            problems.append(f"VOLUMES: there's no volume named {v['name']} (metacomputer volume list)")
            continue
        it = plan_volume(rec, v, problems, notes)
        if it:
            items.append(it)
    for r in refs:
        rec = reg_load("refdisk", r["name"])
        if not rec:
            problems.append(f"REFDISKS: there's no reference disk named {r['name']} (metacomputer refdisk list)")
            continue
        if r["mode"] == "rw":
            problems.append(f"REFDISKS: {r['name']}: reference disks are read-only")
            continue
        path = rec.get("path", "")
        try:
            fd = open_image(rec, kind="refdisk")          # walked without links, and the image that was made
        except StorageError as e:
            problems.append(str(e))
            continue
        ident = made_at(fd)["ident"]
        os.close(fd)
        # A shared record (any number of VMs), so a read-write folder around the image is refused while one
        # has it, whichever comes first.
        items.append({"kind": "refdisk", "name": r["name"], "path": path, "ident": ident, "mount": r["mount"],
                      "rw": False, "label": label_for(rec), "lock": lock_key("refdisk", path), "exclusive": False})
    mounts = []
    for it in items:
        for m in mounts:
            if overlapping(m, it["mount"]):
                problems.append(f"{it['kind']} '{it['name']}': its mount point {it['mount']} overlaps {m}")
        mounts.append(it["mount"])
    items, skipped = bounded_filter(items)
    for it in skipped:
        notes.append(f"bounded mode: {it['kind']} '{it['name']}' isn't attached: the driver's manifest doesn't list "
                     f"{it['mount']} ({'write' if it['rw'] else 'read'})")
    if items and guest_features().get("storage") != "1":
        problems.append(REBUILD.format(vm=vm_name(), cmd=cli_words()))
    return items, problems, notes


def plan_volume(rec, v, problems, notes):
    name, kind, path = rec["name"], rec.get("kind"), rec.get("path", "")
    if kind == "disk":
        if v["mode"] == "ro":
            problems.append(f"VOLUMES: {name}: disk volumes attach read-write to one VM; for a read-only copy "
                            "that several VMs share, use a reference disk")
            return None
        try:
            fd = open_image(rec)                      # walked without links, and the image that was made
        except StorageError as e:
            problems.append(str(e))
            return None
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        ident, size = [st.st_dev, st.st_ino], st.st_size
        if size % 512 or size < MIN_SIZE:
            problems.append(f"volume '{name}': {path} isn't a disk image metacomputer made")
            return None
        net = network_fs(path)
        if net:
            notes.append(f"volume '{name}' is on a network filesystem ({net[0]} at {net[1]}): if the connection drops "
                         "while the VM writes, the volume can be damaged, and locks don't hold across computers")
        return {"kind": "disk", "name": name, "path": path, "ident": ident, "mount": v["mount"], "rw": True,
                "size": size, "uuid": rec["uuid"], "lock": lock_key("disk", path)}
    if kind in FOLDER_KINDS:
        return plan_folder(rec, v, problems, notes)
    problems.append(f"volume '{name}': unknown kind {kind!r}")
    return None


FOLDER_KINDS = ("folder", "s3")
MAX_WATCH = 500_000          # entries a read-write folder may hold (the watcher keeps one record each)


def has_noindex(real):
    """Spotlight leaves out any folder whose name ends in .noindex, and everything in it (measured on
    macOS 27: .metadata_never_index files no longer keep a folder out)."""
    return any(c.endswith(".noindex") for c in real.split("/"))


def plan_folder(rec, v, problems, notes):
    name, path = rec["name"], rec.get("path", "")
    if not os.path.isdir(path):
        problems.append(f"volume '{name}': the folder {path} is missing (is its drive connected?)")
        return None
    try:
        real, ident = check_shareable_id(path)
    except StorageError as e:
        problems.append(f"volume '{name}': {e}")
        return None
    made = True
    try:
        fd = walk_dir(path)                             # the registered path itself, no link followed
        try:
            walked = made_at(fd)["ident"]
            if rec.get("kind") == "s3" and rec.get("ident"):
                made = is_made(rec, fd)
        finally:
            os.close(fd)
    except OSError as e:
        problems.append(f"volume '{name}': {path} can't be reached without following a link ({e.strerror}): a folder "
                        "in its path was replaced")
        return None
    if walked != list(ident) or real.rstrip("/") != path.rstrip("/"):
        problems.append(f"volume '{name}': {path} now leads to another folder, or isn't recorded as the kernel names "
                        f"it ({real}); not sharing it")
        return None
    if ":" in real:
        problems.append(f"volume '{name}': {real} has a ':' in its path, which the VM runner can't share")
        return None
    if rec.get("kind") == "s3" and (not rec.get("ident") or not made or fold(real) != fold(path)):
        problems.append(f"volume '{name}': {copy_msg(name, path, made)}" if rec.get("ident") else
                        legacy_msg("volume", "s3", name, path))
        return None
    rw = v["mode"] == "rw"
    if rw and not has_noindex(real):
        problems.append(f"volume '{name}': a folder shared read-write must be kept out of Spotlight, so its name (or a "
                        f"parent's) must end in .noindex: rename {os.path.basename(real)} to "
                        f"{os.path.basename(real)}.noindex (Finder shows it like that) and run `metacomputer volume "
                        f"create {name} --folder NEWPATH` again after `volume delete {name}`; or attach it read-only")
        return None
    if rw:
        net = network_fs(real)
        if net:
            notes.append(f"volume '{name}' is on a network filesystem ({net[0]} at {net[1]}): locks don't hold across "
                         "computers, so another computer could write it at the same time")
    # Every folder takes a record: read-write ones exclusive, read-only ones shared, so a later start
    # can see what another VM has and refuse an overlap that would let one VM swap another's folder.
    return {"kind": rec["kind"], "name": name, "path": real, "ident": list(ident), "mount": v["mount"], "rw": rw,
            "lock": lock_key("folder", real), "exclusive": rw}


def share_names(paths):
    """The subfolder each shared folder gets in the VM's virtiofs share: the VM runner names them by
    their last path component, adding " (2)", " (3)" for repeats, in the order given."""
    taken, out = set(), []
    for p in paths:
        base = os.path.basename(p.rstrip("/")) or "Shared Folder"
        name, n = base, 2
        while name in taken:
            name = f"{base} ({n})"
            n += 1
        taken.add(name)
        out.append(name)
    return out


def bounded_filter(items):
    """DRIVER_MODE=bounded: only what the manifest's files section lists is attached."""
    if env("DRIVER_MODE", "standard") != "bounded" or not items:
        return items, []
    try:
        import driver_profiles
        read, write = manifest_dirs(driver_profiles.render())
    except Exception:  # noqa: BLE001 - a manifest that can't be read exactly grants nothing
        read, write = [], []
    keep, skipped = [], []
    for it in items:
        allowed = write if it["rw"] else read + write
        if any(covered(it["mount"], d, rec) for d, rec in allowed):
            keep.append(it)
        else:
            skipped.append(it)
    return keep, skipped


def covered(mount, d, recursive):
    return mount == d or (recursive and mount.startswith(d.rstrip("/") + "/"))


class ManifestError(ValueError):
    pass


def yaml_subset(text):
    """Parse the YAML subset capability manifests use: block mappings and sequences by indentation, flow
    mappings {k: v} and sequences [a, b], plain and quoted scalars, comments. Anything else (anchors,
    aliases, tags, block scalars, several documents, tabs, duplicate keys) is a ManifestError: storage
    permissions are derived only from a manifest read exactly."""
    lines = []
    for n, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raise ManifestError(f"line {n}: a tab in the indentation")
        body = _strip_comment(raw, n).rstrip()
        if not body.strip():
            continue
        if body.strip() in ("---", "..."):
            if lines:
                raise ManifestError(f"line {n}: more than one document")
            continue
        lines.append((len(body) - len(body.lstrip()), body.strip(), n))
    if not lines:
        return None
    val, i = _block(lines, 0, lines[0][0])
    if i != len(lines):
        raise ManifestError(f"line {lines[i][2]}: unexpected indentation")
    return val


def _strip_comment(line, n):
    out, q = [], None
    for k, ch in enumerate(line):
        if q:
            out.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "'\"":
            q = ch
        elif ch == "#" and (k == 0 or line[k - 1] in " \t"):
            break
        out.append(ch)
    if q:
        raise ManifestError(f"line {n}: an unterminated quote")
    return "".join(out)


def _block(lines, i, indent):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        out = []
        while i < len(lines) and lines[i][0] == indent and (lines[i][1].startswith("- ") or lines[i][1] == "-"):
            rest, n = lines[i][1][1:].lstrip(), lines[i][2]
            if not rest:
                if i + 1 >= len(lines) or lines[i + 1][0] <= indent:
                    raise ManifestError(f"line {n}: an empty list item")
                v, i = _block(lines, i + 1, lines[i + 1][0])
                out.append(v)
                continue
            if _is_key(rest):
                # "- key: value" starts a mapping whose other keys sit under the key
                sub = [(indent + 2 + (len(lines[i][1]) - len(lines[i][1][1:].lstrip()) - 1), rest, n)]
                j = i + 1
                while j < len(lines) and lines[j][0] > indent:
                    sub.append(lines[j])
                    j += 1
                v, k = _block(sub, 0, sub[0][0])
                if k != len(sub):
                    raise ManifestError(f"line {sub[k][2]}: unexpected indentation")
                out.append(v)
                i = j
                continue
            out.append(_scalar_or_flow(rest, n))
            i += 1
        return out, i
    out = {}
    while i < len(lines) and lines[i][0] == indent:
        body, n = lines[i][1], lines[i][2]
        if body.startswith("- "):
            raise ManifestError(f"line {n}: a list item where a key was expected")
        key, rest = _split_key(body, n)
        if key in out:
            raise ManifestError(f"line {n}: the key {key!r} twice")
        if rest:
            out[key] = _scalar_or_flow(rest, n)
            i += 1
        elif i + 1 < len(lines) and lines[i + 1][0] > indent:
            out[key], i = _block(lines, i + 1, lines[i + 1][0])
        elif i + 1 < len(lines) and lines[i + 1][0] == indent and lines[i + 1][1].startswith("- "):
            out[key], i = _block(lines, i + 1, indent)
        else:
            out[key] = None
            i += 1
    if i < len(lines) and lines[i][0] > indent:
        raise ManifestError(f"line {lines[i][2]}: unexpected indentation")
    return out, i


def _is_key(text):
    try:
        _split_key(text, 0)
        return True
    except ManifestError:
        return False


def _split_key(text, n):
    """(key, rest) of "key: rest". A quoted key is its exact text between the quotes (YAML keeps every space of
    it), with no escapes; then any key that isn't plain printable text without spaces at either end is refused
    rather than read as something near it ("files " is not files)."""
    if text[:1] in "'\"":
        q = text[0]
        end = text.find(q, 1)
        if end < 0 or text[end + 1:end + 2] != ":":
            raise ManifestError(f"line {n}: not a key")
        key, rest = text[1:end], text[end + 2:]
        if "\\" in key:
            raise ManifestError(f"line {n}: an escape in a quoted key")
        if rest and not rest.startswith(" "):
            raise ManifestError(f"line {n}: not a key: value")
        _check_key(key, n)
        return key, rest.strip()
    else:
        k = text.find(": ")
        if text.endswith(":") and (k < 0 or k > len(text) - 2):
            k = len(text) - 1
        if k <= 0:
            raise ManifestError(f"line {n}: not a key: value")
        key, rest = text[:k], text[k + 1:]
        if any(c in key for c in "{}[],&*!|>%@`"):
            raise ManifestError(f"line {n}: an unsupported key {key!r}")
    if rest and not rest.startswith(" "):
        raise ManifestError(f"line {n}: not a key: value")
    key = key.rstrip(" ")                       # a plain key ends at its last non-space character
    _check_key(key, n)
    return key, rest.strip()


def _check_key(key, n):
    if not key or key != key.strip() or any(ord(c) < 32 or ord(c) == 127 for c in key) \
            or any(unicodedata.category(c) in ("Zs", "Cf") for c in key):
        raise ManifestError(f"line {n}: an unusual key {key!r} (spaces at an end, control or invisible characters)")


def _scalar_or_flow(text, n):
    if text[0] in "{[":
        v, k = _flow(text, 0, n)
        if text[k:].strip():
            raise ManifestError(f"line {n}: text after a closing bracket")
        return v
    return _scalar(text, n)


def _scalar(text, n):
    text = text.strip()
    if not text:
        raise ManifestError(f"line {n}: an empty value")
    if text[0] in "&*!|>%@`":
        raise ManifestError(f"line {n}: unsupported YAML ({text[0]})")
    if text[0] in "'\"":
        q = text[0]
        if len(text) < 2 or text[-1] != q or q in text[1:-1].replace("\\\\", "").replace('\\"', ""):
            raise ManifestError(f"line {n}: a bad quoted string")
        inner = text[1:-1]
        if q == '"':
            if "\\" in inner.replace("\\\\", "").replace('\\"', ""):
                raise ManifestError(f"line {n}: an unsupported escape")
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text in ("null", "Null", "NULL", "~"):
        return None
    if ": " in text or text.endswith(":"):
        raise ManifestError(f"line {n}: a mapping where a value was expected")
    return text


def _flow(text, k, n):
    """A flow mapping or sequence starting at text[k]; returns (value, index after it)."""
    opener = text[k]
    closer = "}" if opener == "{" else "]"
    k += 1
    out = {} if opener == "{" else []
    while True:
        while k < len(text) and text[k] == " ":
            k += 1
        if k >= len(text):
            raise ManifestError(f"line {n}: an unclosed {opener}")
        if text[k] == closer:
            return out, k + 1
        if text[k] in "{[":
            if opener == "{":
                raise ManifestError(f"line {n}: a nested key in a flow mapping")
            v, k = _flow(text, k, n)
            out.append(v)
        else:
            depth, q, j = 0, None, k
            while j < len(text):
                c = text[j]
                if q:
                    if c == q:
                        q = None
                elif c in "'\"":
                    q = c
                elif c in "{[":
                    depth += 1
                elif c in "}]":
                    if depth == 0:
                        break
                    depth -= 1
                elif c == "," and depth == 0:
                    break
                j += 1
            item = text[k:j].strip()
            if opener == "{":
                key, rest = _split_key(item, n) if ": " in item else (None, None)
                if key is None:
                    raise ManifestError(f"line {n}: {item!r} isn't key: value")
                if key in out:
                    raise ManifestError(f"line {n}: the key {key!r} twice")
                out[key] = _scalar_or_flow(rest, n) if rest else None
            else:
                out.append(_scalar_or_flow(item, n))
            k = j
        while k < len(text) and text[k] == " ":
            k += 1
        if k < len(text) and text[k] == ",":
            k += 1
        elif k < len(text) and text[k] != closer:
            raise ManifestError(f"line {n}: expected , or {closer}")


def manifest_dirs(text):
    """The read and write folders of a Cua capability manifest, exactly from resources.files.read and
    .write: lists of {dir: ABSOLUTE PATH, recursive: true|false}. A manifest that isn't in that form grants
    nothing (ManifestError)."""
    doc = yaml_subset(text)
    if not isinstance(doc, dict):
        raise ManifestError("the manifest isn't a mapping")
    res = doc.get("resources")
    if res is None:
        return [], []
    if not isinstance(res, dict):
        raise ManifestError("resources isn't a mapping")
    files = res.get("files")
    if files is None:
        return [], []
    if not isinstance(files, dict) or set(files) - {"read", "write"}:
        raise ManifestError("resources.files has keys other than read and write")
    out = []
    for section in ("read", "write"):
        entries = files.get(section) or []
        if not isinstance(entries, list):
            raise ManifestError(f"resources.files.{section} isn't a list")
        got = []
        for e in entries:
            if not isinstance(e, dict) or set(e) - {"dir", "recursive"} or not isinstance(e.get("dir"), str):
                raise ManifestError(f"resources.files.{section}: an entry that isn't {{dir: PATH, recursive: BOOL}}")
            rec = e.get("recursive", False)
            if not isinstance(rec, bool):
                raise ManifestError(f"resources.files.{section}: recursive must be true or false")
            d = e["dir"]
            if not d.startswith("/") or os.path.normpath(d) != d.rstrip("/") and d != "/":
                raise ManifestError(f"resources.files.{section}: {d!r} isn't an absolute, normal path")
            got.append((d.rstrip("/") or "/", rec))
        out.append(got)
    return out[0], out[1]


def lume_args(items):
    args, refs = [], 0
    for it in items:
        if it["kind"] == "disk":
            args += ["--disk", it["path"]]
    for it in items:
        if it["kind"] == "refdisk":
            args += ["--mount" if refs == 0 else "--usb-storage", it["path"]]
            refs += 1
    for it in items:
        if it["kind"] in FOLDER_KINDS:
            args += ["--shared-dir", f"{it['path']}:{'rw' if it['rw'] else 'ro'}"]
    return args


def guest_plan(items):
    plan = {"version": PROTOCOL, "disks": [], "refdisks": [], "folders": []}
    for it in items:
        if it["kind"] == "disk":
            plan["disks"].append({"name": it["name"], "uuid": it["uuid"], "size": it["size"], "mount": it["mount"]})
        elif it["kind"] == "refdisk":
            plan["refdisks"].append({"name": it["name"], "label": it["label"], "mount": it["mount"]})
    folders = [it for it in items if it["kind"] in FOLDER_KINDS]
    for it, share in zip(folders, share_names([it["path"] for it in folders])):
        plan["folders"].append({"name": it["name"], "share": share, "mount": it["mount"], "rw": it["rw"]})
    return plan


def state_files():
    d = run_dir()
    return {"state": os.path.join(d, "storage-state.json"), "args": os.path.join(d, "storage-args"),
            "plan": os.path.join(d, "storage-plan.json")}


def clear_state():
    for p in state_files().values():
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    try:
        for f in os.listdir(run_dir()):
            if f.startswith("storage-snap-") or f == "storage-watch.json":
                os.unlink(os.path.join(run_dir(), f))
    except OSError:
        pass


def snap_path(name):
    return os.path.join(run_dir(), f"storage-snap-{name}.json")


def cmd_prepare(a):
    # The watcher of a run that crashed may still wait between two passes: its last one comes before what's in the folders
    # counts as what was there, and it's never taken for the new run's. A folder it didn't get to is noted, and checked
    # once a start attaches it read-write (below).
    st = load_state()
    try:
        note_unchecked(late_folders(st, watcher_stop()))
    except OSError as e:
        raise StorageError(f"not starting: which folders are still to be checked couldn't be written down ({e.strerror})")
    clear_state()
    items, problems, notes = build_plan(a.no_volumes)
    for n in notes:
        print(f"  ! {esc(n)}", file=sys.stderr)
    if problems:
        raise StorageError("not starting: " + "\n  ".join(problems)
                           + "\n  (to start without any storage: metacomputer start --no-volumes)")
    if not items:
        return 0
    vm, lab = vm_name(), lab_root()
    snaps = {}
    acquire(items, vm, lab, a.pid)
    for it in items:                    # (under its lock: no other VM writes there meanwhile)
        if writable_folder(it):
            try:
                check_late(it)
                snaps[it["name"]] = snapshot(it["path"], it.get("ident"))
            except (OSError, ProtectionFailure) as e:
                release_locks(vm, lab)
                raise StorageError(f"not starting: volume '{it['name']}': {getattr(e, 'strerror', None) or e}; attach it "
                                   "read-only, or share a smaller folder")
    for it in items:                    # held from here on: what an earlier version recorded, or under another mount
        kind = "refdisk" if it["kind"] == "refdisk" else "volume"
        rec = reg_load(kind, it["name"]) if it["kind"] in ("disk", "refdisk") else None
        if rec:
            try:
                os.close(open_image(rec, kind=kind, held=True))
            except StorageError as e:
                release_locks(vm, lab)
                raise StorageError(f"not starting: {e}")
    for it in items:
        if it["kind"] == "s3":
            it["sync"] = take_sync_lock(it, vm, lab, a.pid)
            if not it["sync"]:
                print(f"  ! volume '{it['name']}': another VM keeps it in sync with its bucket; this one won't sync it",
                      file=sys.stderr)
            elif not keychain_get(it["name"], "access_key_id", probe=True):
                print(f"  ! volume '{it['name']}' has no keys yet (in your own terminal: metacomputer volume keys "
                      f"{it['name']}); it's attached as it is, without syncing", file=sys.stderr)
                it["sync"] = False
            else:
                r = s3_sync(reg_load("volume", it["name"]), reason="start")
                print(f"  {'✓' if r['ok'] else '!'} volume '{it['name']}': {esc(r['summary'])}", file=sys.stderr)
            if it["rw"]:
                try:
                    snaps[it["name"]] = snapshot(it["path"], it.get("ident"))
                except ProtectionFailure as e:
                    release_locks(vm, lab)
                    raise StorageError(f"not starting: volume '{it['name']}': {e}; attach it read-only, or sync it "
                                       "to a smaller prefix")
    for name, sigs in snaps.items():
        atomic_json(snap_path(name), {k: list(v) for k, v in sigs.items()})
    f = state_files()
    atomic_json(f["plan"], guest_plan(items))
    atomic_json(f["state"], {"vm": vm, "lab": lab, "prepared": now(), "items": items, "attached": None})
    with open(f["args"], "w") as out:
        out.write("".join(x + "\n" for x in lume_args(items)))
    return 0


NO_WATCHER = 6                 # started's exit code: a folder the VM can write to is without its watcher


def cmd_started(a):
    """The VM's process holds its storage's locks from now on, its folders have their watcher, and every path still leads
    to what was checked. NO_WATCHER: a read-write folder's watcher can't run, and no VM runs like that; it's the one exit
    code bin/metacomputer powers a computer off for that was running already (--running). What's wrong with the locks or
    the paths, or an S3 volume attached read-only that nothing keeps in sync, is only said for that one (exit 5), and stops
    one that was just started (exit 1)."""
    st = load_state()
    if not st:
        return 0
    items, wrong = st.get("items", []), []
    if needs_watcher(items):
        # First, so nothing that fails below leaves a folder without it. Protection starts with the VM, before the VM is
        # asked anything: a read-write folder is writable from the moment it boots. No watcher, no VM.
        pid, why = 0, ""
        try:
            pid = watcher_start()
            why = "" if pid else "; ".join(changed_items(items))
        except Exception as e:  # noqa: BLE001 - whatever kept it from starting, there's none
            why = getattr(e, "strerror", None) or type(e).__name__
        missing = f"the folder watcher didn't start ({why or 'see storage-watcher.log'})"
        guards = any(map(writable_folder, items))
        if pid:
            does = ("what the VM writes is quarantined, links out of a folder are removed" if guards
                    else f"{synced_volumes(items)} kept in sync")
            print(f"  ✓ folder watcher running (pid {pid}): {does}")
        elif guards:
            print(f"metacomputer: {missing}, so a read-write folder would be unprotected. Stopping the VM.",
                  file=sys.stderr)
            return NO_WATCHER
        else:
            wrong.append(f"{missing}, so nothing keeps {synced_volumes(items)} in sync")
    why = ""
    try:
        update_holder(vm_name(), lab_root(), a.pid)
    except OSError as e:                   # (a full disk, say: the records that name its process are looked for below)
        why = f": {e.strerror}" if e.strerror else ""
    lost = not_held(items, vm_name(), lab_root(), a.pid)
    if lost:
        # The records still name the command that took them, which ends soon: another VM could then attach the same disk.
        wrong.append("the locks on its storage couldn't be handed to its process ("
                     + ", ".join(f"{it['kind']} '{it['name']}'" for it in lost) + why + ")")
    else:
        changed = changed_items(items)
        if changed:
            wrong.append("; ".join(changed) + ": it's no longer what was checked")
    if wrong and not a.running:
        print(f"metacomputer: the VM was started, but {'; '.join(wrong)}. Stopping it.", file=sys.stderr)
        return 1
    if wrong:
        print(f"metacomputer: {'; '.join(wrong)}", file=sys.stderr)
        return 5
    return 0


def needs_watcher(items):
    """The watcher protects each folder the VM can write to (writable_folder: an S3 volume's copy too), and keeps the S3
    volumes in sync, read-only ones as well."""
    return any(writable_folder(it) for it in items) or bool(synced_volumes(items))


def synced_volumes(items):
    """The S3 volumes this VM keeps in sync, as a message names them; "" for none."""
    names = [f"'{it['name']}'" for it in items if it["kind"] == "s3" and it.get("sync")]
    return f"S3 volume{'s' if len(names) > 1 else ''} {', '.join(names)}" if names else ""


def changed_items(items):
    """Items whose path no longer leads to the file or folder that was checked (same device and inode)."""
    out = []
    for it in items:
        want = it.get("ident")
        if not want:
            continue
        try:
            got = ident_at(it["path"], folder=it["kind"] in FOLDER_KINDS)    # walked: no link followed
        except OSError:
            got = None
        if got != list(want):
            out.append(f"{it['kind']} '{it['name']}' at {it['path']} changed after it was checked")
    return out


def load_state():
    st = read_json(state_files()["state"])
    return st if isinstance(st, dict) else None


GUEST_REPLY_MAX = 64 * 1024
ADMIN = "sudo -n /usr/local/sbin/metacomputer-admin storage "


def guest_call(ssh, verb, stdin=b"", timeout=900, max_out=GUEST_REPLY_MAX):
    """Run `metacomputer-admin storage VERB` in the VM over the given ssh command. Its answer is untrusted:
    read as it comes, at most max_out bytes, within timeout seconds; past either the ssh is ended.
    Returns (exit code, stdout text, why it was cut short or "")."""
    import boundedrun
    try:
        rc, out, err = boundedrun.run(list(ssh) + [ADMIN + verb], stdin=stdin, max_out=max_out, max_err=16384,
                                      timeout=timeout)
    except boundedrun.Overflow:
        return 1, "", f"the VM's answer was over {max_out} bytes"
    except boundedrun.Timeout:
        return 1, "", f"the VM didn't answer within {timeout} s"
    return rc, out.decode("utf-8", "replace"), ""


ATTACH_RATE = 64 << 20         # bytes a second: what a slow drive reads
ATTACH_SAY = 60                # seconds until a start says what it's waiting for


def attach_seconds(disks):
    """How long the VM gets to mount its storage: 15 minutes, and as long as a slow drive takes to read all of these volumes.
    The VM checks a volume first, and enlarges a resized one's filesystem. When its time is up it's powered off, and in
    the middle of that a volume can be left damaged."""
    return 900 + sum(d["size"] for d in disks) // ATTACH_RATE


def cmd_attach(a):
    """Mount this start's storage in the VM (bin/metacomputer gives the admin ssh command). Exit 3 when the VM
    can't (built before storage support), 1 when it didn't mount it all. --running: the VM was running already, so
    what it has mounted is asked first (mounted_already)."""
    plan = state_files()["plan"]
    if not os.path.exists(plan):
        return 0
    n = a.transport
    ssh = a.rest[:n]
    rc, out, why = guest_call(ssh, "version", timeout=60, max_out=4096)
    if rc != 0 or out.strip().splitlines()[-1:] != [str(PROTOCOL)]:
        if why:
            print(f"metacomputer: {why}", file=sys.stderr)
        return 3
    if a.running:
        rc = mounted_already(ssh)
        if rc is not None:
            return rc
    disks = (read_json(plan) or {}).get("disks", [])
    slow = threading.Timer(ATTACH_SAY, print, ["metacomputer: the VM is still checking a volume, or enlarging one. That can take "
                                               "hours for a large volume on a slow drive. Let it finish: stopped half way, it "
                                               "can leave the volume damaged."], {"file": sys.stderr, "flush": True})
    slow.daemon = True
    if disks:
        slow.start()
    try:
        rc, out, why = guest_call(ssh, "attach", stdin=open(plan, "rb").read(), timeout=attach_seconds(disks))
    finally:
        slow.cancel()
    if why:
        print(f"metacomputer: the VM didn't mount its storage: {why}", file=sys.stderr)
        return 1
    return attached(out)


def cmd_attached(a):
    """The guest's answer to `storage attach`, on stdin (as cmd_attach reads it)."""
    return attached(sys.stdin.read(GUEST_REPLY_MAX + 1))


def guest_json(data):
    """The JSON object on the last line of the guest's answer, None when there's none."""
    data = data[:GUEST_REPLY_MAX + 1]
    try:
        res = json.loads(data.strip().splitlines()[-1]) if data.strip() else None
    except (ValueError, IndexError):
        res = None
    return res if isinstance(res, dict) else None


def mounted_already(ssh):
    """What a VM that was running already has of its storage, by its own word (untrusted: checked, bounded, escaped).
    0: all of it, mounted as this start's plan has it, so there's nothing to do. None: none of it (its system was
    restarted inside, or the start that booted it was cut short), so it's to be mounted. 1: anything else, said here;
    nothing is mounted over what's there."""
    st = load_state() or {}
    rc, out, why = guest_call(ssh, "status", timeout=60)
    res = guest_json(out) if rc == 0 and not why else None
    if res is None or not isinstance(res.get("items"), list) or not st.get("items"):
        print("metacomputer: the VM didn't say what it has mounted" + (f": {why}" if why else ""), file=sys.stderr)
        return 1
    there = [g for g in res["items"][:64] if not (isinstance(g, dict) and g.get("mounted") is False)]
    if not there:
        return None
    want = {(guest_kind(it["kind"]), it["name"], it["mount"], bool(it["rw"])): it for it in st["items"]}
    got = {(str(g.get("kind")), str(g.get("name")), str(g.get("mount")), g.get("rw") is True)
           for g in there if isinstance(g, dict) and g.get("mounted") is True}
    if got != set(want) or len(there) != len(want):
        missing = [it for key, it in want.items() if key not in got]
        print("metacomputer: the VM doesn't have its storage mounted as it was set up"
              + (": not " + ", ".join(f"{it['kind']} '{it['name']}'" for it in missing) if missing else ""),
              file=sys.stderr)
        return 1
    if not st.get("attached"):          # mounted, but the start that did it was cut short before it was recorded
        return mark_attached(st, {key: {} for key in want}, want)
    for it in want.values():
        print(f"  ✓ {it['kind']} '{it['name']}' at {it['mount']} ({'rw' if it['rw'] else 'ro'}), attached already")
    return 0


def attached(data):
    """The guest's answer to `storage attach` (untrusted: checked, bounded, escaped)."""
    st = load_state()
    res = guest_json(data)
    if not isinstance(res, dict) or res.get("ok") is not True or not isinstance(res.get("items"), list):
        why = res.get("error") if isinstance(res, dict) and isinstance(res.get("error"), str) else "no usable answer"
        print(f"metacomputer: the VM didn't mount its storage: {esc(why[:500])}", file=sys.stderr)
        return 1
    want = {(guest_kind(it["kind"]), it["name"]): it for it in (st or {}).get("items", [])}
    got = {}
    for g in res["items"][:64]:
        if isinstance(g, dict) and g.get("ok") is True:
            got[(str(g.get("kind")), str(g.get("name")))] = g
    missing = [k for k in want if k not in got]
    if missing:
        print("metacomputer: the VM didn't report mounting: " + ", ".join(f"{k} '{n}'" for k, n in missing),
              file=sys.stderr)
        return 1
    return mark_attached(st, got, want)


def mark_attached(st, got, want):
    """Say, record and report that the VM has its storage: want's items, got's answers for them."""
    for key, it in want.items():
        g = got[key]
        extra = []
        if g.get("formatted") is True:
            extra.append("formatted (first use)")
        if g.get("grown") is True:
            extra.append("grown to its new size")
        mode = "rw" if it["rw"] else "ro"
        print(f"  ✓ {it['kind']} '{it['name']}' at {it['mount']} ({mode})" + (f", {', '.join(extra)}" if extra else ""))
    st["attached"] = now()
    atomic_json(state_files()["state"], st)

    emit("lifecycle", "storage_attached",
         f"Storage attached to {vm_name()}: " + ", ".join(f"{it['kind']} {it['name']} ({'rw' if it['rw'] else 'ro'})"
                                                         for it in want.values()),
         data={"items": [{"kind": it["kind"], "name": it["name"], "mount": it["mount"], "rw": it["rw"],
                          "path": it["path"]} for it in want.values()]})
    return 0


def cmd_release(a):
    st = load_state()
    stats = watcher_stop()
    late, why = late_folders(st, stats), ""
    try:
        note_unchecked(late)
    except OSError as e:               # (a full disk: the run's own records stay, and the next start notes it)
        why = f"it couldn't be written down ({e.strerror})"
    if stats and not a.quiet:
        for name, s_ in stats.get("folders", {}).items():
            print(f"  ✓ folder '{name}': {s_.get('quarantined', 0)} item(s) quarantined, {s_.get('links_removed', 0)} "
                  f"link(s) and {s_.get('special_removed', 0)} special file(s) removed, quarantine restored "
                  f"{s_.get('restored', 0)} time(s)")
    for it in (st or {}).get("items", []):
        if it.get("kind") == "s3" and it.get("sync"):
            rec = reg_load("volume", it["name"])
            if rec:
                r = s3_sync(rec, reason="stop")
                if not a.quiet or not r["ok"]:
                    print(f"  {'✓' if r['ok'] else '!'} volume '{it['name']}': {esc(r['summary'])}")
    n = release_locks(vm_name(), lab_root())
    if not why:
        clear_state()
    for it in late:                    # (its lock is another's by now, perhaps: then that's said, and it waits)
        said = why or ("the folder watcher got stuck there" if (stats or {}).get("stuck") else "")
        if not said:
            try:
                with reserved([], "check", [it]):
                    check_late(it)
            except (OSError, StorageError, ProtectionFailure) as e:
                said = getattr(e, "strerror", None) or str(e)
        if said:
            print(f"  ! what the VM wrote last in volume '{it['name']}' ({esc(it['path'])}) wasn't checked: {esc(said)}. The next "
                  "start with it read-write checks it first; until then, treat what's new there like a download", file=sys.stderr)
    if st and st.get("items") and not a.quiet:
        print(f"  ✓ storage released ({n} lock{'s' if n != 1 else ''})")
    return 0


def emit(family, type_, message, severity=None, data=None, action=None, origin="cli"):
    try:
        import events
        events.emit(family, type_, message, severity, action, data, origin=origin)
    except Exception:  # noqa: BLE001 - events never fail a command
        pass


# --- disk volumes ------------------------------------------------------------------------
def canon_dir_path(p):
    """p as the kernel spells it (F_GETPATH of its deepest existing folder, then the missing names)."""
    p = os.path.abspath(p)
    rest = []
    while not os.path.isdir(p) and p != os.path.dirname(p):
        p, leaf = os.path.split(p)
        rest.insert(0, leaf)
    try:
        spelled = canon(p, directory=True)[0]
    except OSError:
        spelled = p
    return os.path.join(spelled, *rest) if rest else spelled


def destination(sub, given, what):
    """(canonical folder, whether it may be made) for a new item: what is "image" (a disk volume's or reference
    disk's) or "copy" (an S3 volume's local copy). The base the user named (--dir, else STORAGE_DIR) is resolved
    once, as the kernel spells it (links in it are the user's own choice); STORAGE_DIR/sub may be made. Nothing is
    made here. The same rules apply to --dir and to STORAGE_DIR: an image may not go inside a registered folder
    volume; and the caller reserves the new item (reserved(): refused when a folder any VM has read-write holds
    it, whichever came first) before open_destination() walks to the folder, making what's missing."""
    if given:
        base = os.path.abspath(os.path.expanduser(check_host_path(given, "--dir")))
        if not os.path.isdir(base):
            raise StorageError(f"--dir {base}: no such folder (is the drive connected?)")
        target, create = canon_dir_path(base), False
    else:
        if not os.path.isdir(os.path.dirname(data_dir())) and env("STORAGE_DIR"):
            raise StorageError(f"STORAGE_DIR {data_dir()}: its parent folder doesn't exist (is the drive connected?)")
        target, create = canon_dir_path(os.path.join(data_dir(), sub)), True
    if what == "image":
        for rec in reg_all("volume", strict=True):
            if rec.get("kind") in FOLDER_KINDS and rec.get("path") and inside(target, rec["path"]):
                raise StorageError(f"{target} is inside volume '{rec['name']}' ({rec['path']}), a folder a VM can be "
                                   "given; images go where no VM can reach")
    return target, create


def open_destination(target, create):
    """The destination folder's descriptor, reached by walk_dir (no link followed; missing folders made 0700 when
    create), once the new item is reserved. It must be the folder destination() named."""
    try:
        fd = walk_dir(target, create=create)
    except OSError as e:
        raise StorageError(f"{target} can't be reached without following a link ({e.strerror}); nothing was created")
    if fold(fd_path(fd)) != fold(target):
        os.close(fd)
        raise StorageError(f"{target} isn't where it was when it was checked; nothing was created")
    return fd


def cmd_volume_create(a):
    check_name(a.name)
    if reg_load("volume", a.name, strict=True):
        raise StorageError(f"there's already a volume named {a.name} (metacomputer volume list)")
    if getattr(a, "folder", None):
        return create_folder(a)
    if getattr(a, "s3", False):
        return create_s3(a)
    if not a.size:
        raise StorageError("usage: metacomputer volume create NAME --size 20G [--dir PATH]")
    size = parse_size(a.size)
    d, create = destination("volumes", a.dir, "image")
    dfd = None
    try:
        leaf = a.name + ".img"
        path = os.path.join(d, leaf)
        rec = {"name": a.name, "kind": "disk", "path": path, "uuid": str(uuid.uuid4()), "created": now()}
        with reserved([rec], "create"):              # no VM may have a read-write folder around it, from now on
            dfd = open_destination(d, create)
            d = fd_path(dfd)                          # registered as the kernel names it (firmlinks, case)
            path = rec["path"] = os.path.join(d, leaf)
            try:
                fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=dfd)
            except FileExistsError:
                raise StorageError(f"{path} already exists; not touching it")
            try:
                os.ftruncate(fd, size)
                rec.update(made_at(fd))                 # every later use checks it's still this file
            finally:
                os.close(fd)
            reg_save("volume", rec)
        free = free_bytes_at(dfd)
    finally:
        if dfd is not None:
            os.close(dfd)
    print(f"volume '{a.name}': {human(size)} disk image at {esc(path)} (grows as it fills; {human(free)} free there)")
    net = network_fs(path)
    if net:
        print(f"  ! it's on a network filesystem ({net[0]} at {esc(net[1])}): if the connection drops while the VM "
              "writes, the volume can be damaged, and locks don't hold across computers")
    print(f"Attach it: VOLUMES={a.name} in config/local.env (in the VM at ~/data/{a.name}; "
          f"VOLUMES={a.name}:/volume for another place). It's formatted inside the VM on first use.")
    note_rebuild()
    return 0


def create_folder(a):
    if a.size or a.dir:
        raise StorageError("a folder volume is the folder itself: no --size or --dir")
    path = os.path.abspath(os.path.expanduser(check_host_path(a.folder, "--folder")))
    if not os.path.isdir(path):
        if not os.path.isdir(os.path.dirname(path)):
            raise StorageError(f"{os.path.dirname(path)}: no such folder (is the drive connected?)")
        os.mkdir(path, 0o755)
    real = check_shareable(path)
    if ":" in real:
        raise StorageError(f"{real} has a ':' in its path, which the VM runner can't share")
    reg_save("volume", {"name": a.name, "kind": "folder", "path": real, "created": now()})
    print(f"volume '{a.name}': the Mac folder {esc(real)}, shared into the VM (it stays visible in Finder)")
    print(f"Attach it read-only: VOLUMES={a.name} (in the VM at ~/data/{a.name}), or read-write: "
          f"VOLUMES={a.name}:rw (one VM at a time; what the VM writes is quarantined)")
    if not has_noindex(real):
        print(f"  ! read-write needs it kept out of Spotlight: its name (or a parent's) must end in .noindex. "
              f"Read-only works as it is.")
    net = network_fs(real)
    if net:
        print(f"  ! it's on a network filesystem ({net[0]} at {esc(net[1])}): locks don't hold across computers")
    note_rebuild()
    return 0


def note_rebuild():
    if guest_features().get("storage") != "1":
        print(f"  ! {REBUILD.format(vm=vm_name(), cmd='').split('. Rebuild')[0]}: rebuild it before attaching "
              f"({cli_words()} build --replace)")


def volume_state(rec):
    path = rec.get("path", "")
    if rec.get("kind") == "disk":
        if not os.path.isfile(path):
            return "missing (is its drive connected?)"
        h = holder_of(path, "disk", strict=False)
        return f"in use by {describe_holder(h)}" if h else "free"
    if rec.get("kind") in FOLDER_KINDS:
        if not os.path.isdir(path):
            return "missing (is its drive connected?)"
        h = holder_of(path, "folder", strict=False)
        return (f"read-write in {describe_holder(h)}" if h else "free") + ("" if has_noindex(_real(path))
                                                                           else "; read-only only (no .noindex)")
    return "?"


def cmd_volume_list(a):
    vols = reg_all("volume")
    rows = []
    for rec in vols:
        row = {"name": rec["name"], "kind": rec.get("kind"), "path": rec.get("path"), "state": volume_state(rec)}
        if rec.get("kind") == "s3":
            row["s3"] = dict(rec.get("s3") or {}, keys=bool(keychain_get(rec["name"], "access_key_id", probe=True)))
            row["last_sync"] = (read_json(os.path.join(s3_dir(rec["name"]), "last-sync.json")) or {})
        if rec.get("kind") == "disk" and os.path.isfile(rec.get("path", "")):
            st = os.stat(rec["path"])
            row.update(size=st.st_size, used=st.st_blocks * 512)
        rows.append(row)
    if a.json:
        print(json.dumps({"volumes": rows, "storage_dir": data_dir(), "configured": env("VOLUMES")}, indent=2))
        return 0
    if not rows:
        print("no volumes (metacomputer volume create NAME --size 20G)")
        return 0
    configured = {e["name"]: e for e in safe_parse(env("VOLUMES"), "volume")}
    for r in rows:
        size = f"{human(r['size'])} ({human(r['used'])} used)" if "size" in r else "-"
        att = f"  attached here at {configured[r['name']]['mount']}" if r["name"] in configured else ""
        print(f"{r['name']:<16} {r['kind']:<7} {size:<26} {esc(r['state'])}{att}")
        print(f"{'':<16} {esc(r['path'] or '')}")
        if r.get("s3"):
            b = r["s3"]
            ls = r.get("last_sync") or {}
            print(f"{'':<16} s3://{esc(b.get('bucket'))}/{esc(b.get('prefix') or '')} at {esc(b.get('endpoint'))}; keys "
                  f"{'in the Keychain' if b.get('keys') else 'not set (metacomputer volume keys ' + r['name'] + ')'}; last sync "
                  f"{ls.get('at', 'never')}{'' if ls.get('ok', True) else ' (failed: ' + esc(str(ls.get('error', ''))[:120]) + ')'}")
    return 0


def safe_parse(text, kind):
    try:
        return parse_list(text, kind)
    except StorageError:
        return []


def snapshots_of(name):
    """(checkpoint manifest path, snapshot file) for every checkpoint that holds this volume. Refused (ckpt_read) while one
    of the manifests, or a folder of them, can't be read: it may hold it too."""
    def unread(e):
        if not isinstance(e, FileNotFoundError):       # (no checkpoints yet, or one that goes just now)
            raise ckpt_unknown(e.filename, e.strerror)
    out = []
    root = os.path.join(state_home(), "checkpoints")
    for d, _, fs in os.walk(root, onerror=unread):
        for f in fs:
            if f.endswith(".json"):
                man = ckpt_read(os.path.join(d, f))
                for v in ckpt_volumes(man) + ckpt_unfinished(man):
                    if v["name"] == name:
                        out.append((os.path.join(d, f), v["snapshot"]))
    return out


def checkpoint_vms(snaps):
    """The VMs whose checkpoints hold a volume's snapshots (snapshots_of): a manifest's folder is its VM's name."""
    return {os.path.basename(os.path.dirname(m)) for m, _ in snaps}


def kept_versions(name):
    """The older versions of files that an S3 volume's syncs kept (its backup folder), in words; "" for none."""
    n = size = 0
    for d, _, files in os.walk(os.path.join(s3_dir(name), "backup")):
        for f in files:
            try:
                size += os.lstat(os.path.join(d, f)).st_size
            except OSError:                         # (gone just now)
                continue
            n += 1
    return f"{n} older version{'' if n == 1 else 's'} of files that its syncs kept ({human(size)})" if n else ""


class VolumeGone(StorageError):
    """An S3 volume was deleted after a sync, or another delete, of it had begun."""


def same_volume(rec):
    """Whether the volume of this record is still there: not deleted, and no other made by its name since."""
    cur = reg_load("volume", rec["name"])
    return bool(cur) and all(cur.get(k) == rec.get(k) for k in ("kind", "path", "created", "s3"))


def take_turn(rec, wait=True):
    """An S3 volume's syncs and its delete go one at a time: the sync.lock in its private folder, open and locked (closing it ends
    the turn), or None when wait is False and another has it. A volume that never synced gets the folder here. A delete takes the
    folder and the volume's record away in one step, under the GlobalLock that this looks and opens under. So one that waited
    here finds the file deleted, and one that comes later no record, or that of a new volume by the name: VolumeGone, and
    nothing is made."""
    name, d = rec["name"], s3_dir(rec["name"])
    gone = VolumeGone(f"volume '{name}' was deleted meanwhile")
    with GlobalLock():
        if not same_volume(rec):
            raise gone
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            fd = os.open(os.path.join(d, "sync.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as e:
            raise StorageError(f"the sync.lock in its private folder {d} can't be opened ({e.strerror}). If that file or the folder "
                               f"is locked, this unlocks them: chflags -R nouchg {shlex.quote(d)}. Then try again") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        if os.fstat(fd).st_nlink == 0:
            raise gone
    except BaseException as e:
        os.close(fd)
        if isinstance(e, BlockingIOError):
            return None
        raise
    return fd


def cmd_volume_delete(a):
    rec = reg_load("volume", check_name(a.name))
    if not rec:
        raise StorageError(f"no volume named {a.name} (metacomputer volume list)")
    # A disk volume's delete deletes the snapshots of it that computers' checkpoints keep, and rewrites those
    # checkpoints: each such computer waits during its handoff, before anything (one that has it attached refuses the
    # delete anyway: reserved(), the holder checks below).
    gated = checkpoint_vms(snapshots_of(a.name))
    if gated:
        gate_computers({(vm, "") for vm in gated})
    if rec.get("kind") == "disk":
        with reserved([rec], "delete"):          # held until the registry entry is gone too
            # While the volume is held, no checkpoint can gain it (a save needs it too); the checkpoints that
            # have it are held as well, so their manifests are rewritten one operation at a time.
            snaps = snapshots_of(a.name)
            if checkpoint_vms(snaps) - gated:
                raise StorageError(f"volume '{a.name}' gained a checkpoint while this was checking; nothing was "
                                   "deleted. Run this again")
            with reserved([], "delete-checkpoints", [ckpt_item_at(m) for m in sorted({m for m, _ in snaps})]):
                delete_disk(a, rec, snaps)
                reg_delete("volume", a.name)
    else:
        unlink_walked(os.path.realpath(reg_path("volume", a.name)), look=True)      # (its record goes last)
        if rec.get("kind") in FOLDER_KINDS:
            h = holder_of(rec.get("path", ""), "folder", strict=True)
            if h:
                raise StorageError(f"volume '{a.name}' is shared read-write with {describe_holder(h)}; stop that VM first")
        if rec.get("kind") == "s3":
            h = holder_of(rec.get("path", ""), "s3sync", strict=True)
            if h:
                raise StorageError(f"volume '{a.name}' is kept in sync by {describe_holder(h)}; stop that VM first")
            d = s3_dir(a.name)
            # Its state folder goes through lib/safedelete.py: never one that is, or holds, a folder a VM uses (a VM's
            # vault reached through a link into it, say). Checked before anything else is changed, and as it's deleted.
            if os.path.lexists(d):
                try:
                    safedelete.check(d, safedelete.protected())
                except safedelete.Refused as e:
                    raise StorageError(f"not deleting volume '{a.name}': {e}")
            keys_kept = 0
            try:
                turn = take_turn(rec, wait=False)
            except (VolumeGone, HoldersUnknown):
                raise
            except StorageError as e:
                raise StorageError(f"not deleting volume '{a.name}': {e}") from None
            if turn is None:
                raise StorageError(f"volume '{a.name}' is syncing right now; try again when it's done")
            try:
                kept = kept_versions(a.name)
                confirm(f"Remove volume '{a.name}'? "
                        + (f"Gone with it for good: {kept}, in {os.path.join(d, 'backup')}, which may be nowhere else. " if kept else "")
                        + f"Its keys go too; the bucket and the local copy ({rec.get('path', '')}) stay", a.yes)
                remove_stage(rec)
                for what in ("access_key_id", "secret_access_key"):
                    rc = subprocess.run([SECURITY, "delete-generic-password", "-s", keychain_service(a.name), "-a", what],
                                        capture_output=True).returncode
                    if rc not in (0, NO_SUCH_ITEM):
                        keys_kept = rc
                # What its syncs go by goes first: with the rest gone in part, and that still there, the next one would
                # take the files that are missing in the sync copy for deleted, and delete them everywhere. The folder and
                # the volume's record go last, in one step for a sync that comes now (take_turn).
                # (Someone may have put a link in the folder's place: the link goes, and nothing that it leads to but the lock.)
                try:
                    if not os.path.islink(d):
                        safedelete.rmtree(stage_base_path(a.name), os.path.join(d, "bisync"),
                                          *(os.path.join(d, n) for n in os.listdir(d) if n != "sync.lock"))
                    with GlobalLock():
                        safedelete.rmtree(os.path.join(d, "sync.lock"), d)
                        reg_delete("volume", a.name)
                except safedelete.Refused as e:
                    raise StorageError(f"volume '{a.name}': its state folder was kept: {e}")
                except OSError as e:
                    raise StorageError(f"volume '{a.name}' is still there: its private folder {d} couldn't be deleted "
                                       f"({e.strerror}), or only in part. If something in it is locked, this unlocks it: chflags -R "
                                       f"nouchg {shlex.quote(d)}. Then run this again") from None
            finally:
                os.close(turn)
        else:
            reg_delete("volume", a.name)
    if rec.get("kind") == "s3":
        print("  " + (f"! its keys couldn't be taken out of the Keychain (security exited {keys_kept}): delete the items named "
                      f"\"metacomputer S3 volume {a.name}\" in Keychain Access" if keys_kept else "its keys are gone from the Keychain")
              + (f"; gone with its private folder: {kept}" if kept else "")
              + f"; the bucket and the local copy ({esc(rec.get('path', ''))}) are untouched")
    if rec.get("kind") in FOLDER_KINDS:
        print(f"volume '{a.name}' removed; the folder {esc(rec.get('path', ''))} and its files are untouched")
    elif getattr(a, "keep_image", False):
        print(f"volume '{a.name}' removed; its image stays at {esc(rec.get('path', ''))} (no longer a volume: nothing "
              "protects it now)")
    else:
        print(f"volume '{a.name}' deleted")
    if a.name in {e["name"] for e in safe_parse(env("VOLUMES"), "volume")}:
        print(f"  ! VOLUMES in your config still lists {a.name}: remove it, or start refuses")
    return 0


def volume_of(v):
    """The record of the volume that v (a manifest's entry, or a record) is of, naming the drive its image is on now, where that's
    there: what's beside the image is on that one. v itself when there's no record."""
    rec = reg_load("volume", v["name"])
    if not rec or fold(rec.get("path", "")) != fold(v["path"]):
        return v
    try:
        fd = open_image(rec)
    except StorageError:
        return rec
    try:
        return dict(rec, drive=drive_of(fd)[0])
    finally:
        os.close(fd)


def delete_disk(a, rec, snaps):
    """With the volume and its checkpoints held (reserved). Everything is removed through walks (no link
    followed), the image only while it's still the file that was made. Each file it deletes or rewrites is looked at before
    anything is asked, and one that shows it can't go refuses it whole; the image goes first, so while it can't, nothing
    does. Stopped after that, running it again finishes it (a missing image is fine). With --keep-image, what's on a drive
    that isn't connected stays there too."""
    keep, away, here = bool(getattr(a, "keep_image", False)), set(), volume_of(rec)
    if not keep:
        unlink_walked(rec["path"], rec, look=True)
    for path in sorted({s for _, s in snaps if s}) + [restoring_path(rec["path"]), sidecar_path(rec)]:
        try:
            unlink_walked(path, of=here, look=True)
        except Away:
            if not keep:
                raise
            away.add(path)
    # The checkpoints' lists and the volume's record are rewritten or removed too (a link may lead to their folder).
    for path in sorted({m for m, _ in snaps}) + [reg_path("volume", a.name)]:
        unlink_walked(os.path.realpath(path), look=True)
    mans = {m: ckpt_read(m) for m in sorted({m for m, _ in snaps})}
    stay = sum(s in away for _, s in snaps)
    extra = f" and its {len(snaps) - stay} checkpoint snapshot(s)" if len(snaps) > stay else ""
    if keep:
        confirm(f"Remove volume '{a.name}'{extra}, keeping its image file {rec['path']}"
                + (f" and {stay} checkpoint snapshot(s) of it, on a drive that isn't connected" if stay else "")
                + " (no longer a volume, no longer protected)?", a.yes)
    else:
        confirm(f"Delete volume '{a.name}' ({rec['path']}){extra}? Its files are gone for good", a.yes)
        unlink_walked(rec["path"], rec)
    for m, man in mans.items():
        for v in ckpt_volumes(man) + ckpt_unfinished(man):
            if v["name"] == a.name and v["snapshot"] not in away:
                unlink_walked(v["snapshot"], of=here)
        atomic_json(m, dict(man, **{k: [v for v in man[k] if v["name"] != a.name] for k in CKPT_LISTS if k in man}))
    for path in (restoring_path(rec["path"]), sidecar_path(rec)):       # (the first: what a restore that was killed left)
        if path not in away:
            unlink_walked(path, of=here)
    if stay:
        print(f"  ! {stay} checkpoint snapshot(s) of it stay on the drive that isn't connected, beside the image (hidden files, with "
              ".ckpt- in the name)")


def cmd_volume_resize(a):
    rec = reg_load("volume", check_name(a.name))
    if not rec:
        raise StorageError(f"no volume named {a.name} (metacomputer volume list)")
    if rec.get("kind") != "disk":
        raise StorageError(f"volume '{a.name}' isn't a disk volume; only disk volumes have a size")
    if not a.size:
        raise StorageError("usage: metacomputer volume resize NAME --size 40G")
    size = parse_size(a.size)
    with reserved([rec], "resize"):
        return resize_volume(a, rec, size)


def resize_volume(a, rec, size):
    """With the volume held (reserved); the image reached by open_image (no link followed, the file made)."""
    fd = open_image(rec, os.O_RDWR, held=True)
    try:
        cur = os.fstat(fd).st_size
        if size < cur:
            raise StorageError(f"volume '{a.name}' is {human(cur)}; volumes only grow (shrinking could lose files)")
        if size == cur:
            print(f"volume '{a.name}' is already {human(cur)}")
            return 0
        os.ftruncate(fd, size)
    finally:
        os.close(fd)
    print(f"volume '{a.name}': {human(cur)} -> {human(size)}; its filesystem grows inside the VM at the next start")
    return 0


# --- reference disks -----------------------------------------------------------------------
def clone_or_copy(src, dst, expect=None):
    """dst (a new file) becomes a copy of the file at src. Both are reached through walks (no link anywhere in
    either path is followed); src must be a plain file, and expect's [device, inode] when given; only then is it
    cloned (fclonefileat: APFS, same volume) or copied from that descriptor, sparse-aware, bounded to the size it
    had and to the space above the reserve. Returns "clone" or "copy"."""
    try:
        sfd = walk_file(src)
    except OSError as e:
        raise StorageError(f"{src}: can't open it ({e.strerror}; no link in its path is followed)")
    try:
        st = os.fstat(sfd)
        if not stat.S_ISREG(st.st_mode):
            raise StorageError(f"{src} isn't a plain file")
        if expect and [st.st_dev, st.st_ino] != list(expect):
            raise StorageError(f"{src} was replaced while it was being checked; not copying it")
        try:
            dfd, leaf = walk_parent(dst)
        except OSError as e:
            raise StorageError(f"{dst}: its folder can't be reached without following a link ({e.strerror})")
        try:
            how, _ = copy_from_fd(sfd, dfd, leaf, st)
        finally:
            os.close(dfd)
    finally:
        os.close(sfd)
    return how


def data_ranges(fd, size):
    """(start, end) of the parts of the first size bytes of a file that hold data (SEEK_DATA/SEEK_HOLE), one at
    a time; the whole of it where the filesystem can't tell."""
    sd, sh = getattr(os, "SEEK_DATA", None), getattr(os, "SEEK_HOLE", None)
    if sd is None:
        yield 0, size
        return
    pos = 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, sd)
        except OSError as e:
            if e.errno != errno.ENXIO:           # ENXIO: nothing but a hole from here
                yield pos, size
            return
        if start >= size:
            return
        end = min(os.lseek(fd, start, sh), size)
        yield start, end
        pos = end


def write_all(fd, data, offset):
    """pwrite until every byte is written (a short write isn't an error)."""
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, offset)
        if n <= 0:
            raise OSError(errno.EIO, "a write wrote nothing")
        view, offset = view[n:], offset + n


RECHECK_EVERY = 64 * MIB      # a long copy checks the destination's real free space this often


def sparse_copy_fd(sfd, out, size, budget=None):
    """The first size bytes of sfd into out: its data parts only (holes stay holes), then out is exactly size
    long. A file that grew since size was read isn't copied past it; one that shrank ends early. At most budget
    bytes are written (StorageError past it), and every RECHECK_EVERY bytes the destination's real free space is
    checked against the reserve (something else may be filling the same disk). Returns the bytes written."""
    written, since = 0, 0
    for start, end in data_ranges(sfd, size):
        pos = start
        while pos < end:
            chunk = os.pread(sfd, min(8 * MIB, end - pos), pos)
            if not chunk:
                break
            if budget is not None and written + len(chunk) > budget:
                raise StorageError(f"copying it would write more than the {human(budget)} it may use")
            if since >= RECHECK_EVERY:
                since = 0
                if free_bytes_at(out) < reserve_bytes():
                    raise StorageError(f"the disk fell below the free-space reserve of {human(reserve_bytes())} "
                                       "(IMPORT_MIN_FREE_GB) during the copy; stopped")
            write_all(out, chunk, pos)
            pos += len(chunk)
            written += len(chunk)
            since += len(chunk)
    os.ftruncate(out, size)
    return written


def _fclone(sfd, dfd, name):
    """fclonefileat(2): an APFS clone of the open file sfd as name in the folder dfd. False where the filesystem
    can't (another volume, not APFS)."""
    if sys.platform != "darwin":
        return False
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    if libc.fclonefileat(sfd, dfd, name.encode("utf-8", "surrogateescape"), 0) == 0:
        return True
    e = ctypes.get_errno()
    if e in (errno.ENOTSUP, errno.EXDEV, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
        return False
    raise OSError(e, os.strerror(e), name)


def sparse_copy(src, dst):
    """A sparse-aware copy by path, for files this program made (tests, fixtures)."""
    sfd = os.open(src, FILE_NOFOLLOW)
    try:
        out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            sparse_copy_fd(sfd, out, os.fstat(sfd).st_size)
        finally:
            os.close(out)
    finally:
        os.close(sfd)


DIR_NOFOLLOW = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
STAGE_MAX_DEPTH = 64


def copy_from_fd(sfd, dfd, name, st, budget=None, clone=True):
    """Copy the open file sfd to a new file name in the folder dfd: an APFS clone of the descriptor when it can
    (fclonefileat), else its data parts (sparse-aware), no more than the size st gave, only when the space it
    takes (its allocated blocks) leaves the reserve free there, and at most budget bytes. The source is never
    looked up by path again. A clone of a locked file is locked too, and could neither be finished nor put in place, so
    that one's data is copied. Returns ("clone" or "copy", bytes written)."""
    if clone and not getattr(st, "st_flags", 0) & LOCKED and _fclone(sfd, dfd, name):
        return "clone", 0
    need = min(st.st_blocks * 512, st.st_size)
    room = free_bytes_at(dfd) - reserve_bytes()
    if need > room:
        raise StorageError(f"not enough free space for a copy of {human(st.st_size)} ({human(max(room, 0))} above "
                           "the reserve, IMPORT_MIN_FREE_GB)")
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        n = sparse_copy_fd(sfd, out, st.st_size, room if budget is None else min(budget, room))
    except BaseException:
        os.close(out)
        try:
            os.unlink(name, dir_fd=dfd)
        except OSError:
            pass
        raise
    os.close(out)
    return "copy", n


def stage_tree(src, dst, ident=None):
    """Copy a folder's plain files and folders into dst, leaving out links and special files; returns
    (files, bytes, left_out). Everything is reached through descriptors, from the folder's own (checked
    against ident when given) down: each entry is opened without following links and must still be the
    file or folder that was listed, so a file swapped for a link mid-copy is left out, not followed."""
    files = size = 0
    left = []
    sroot = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    droot = walk_dir(dst)
    # The staged copies, and then the image packed from them at full size (ISO/UDF keeps no holes), must
    # leave the reserve free: a sparse file the VM made huge for nothing is refused, not expanded.
    room = free_bytes_at(droot) - reserve_bytes()
    spent = [0]

    def walk(sfd, dfd, rel, depth):
        nonlocal files, size
        if depth > STAGE_MAX_DEPTH:
            left.append(rel)
            return
        with os.scandir(sfd) as it:
            names = [e.name for e in it]
        for n in names:
            r = f"{rel}/{n}" if rel else n
            if n == ".DS_Store":
                continue
            try:
                st = os.stat(n, dir_fd=sfd, follow_symlinks=False)
            except OSError:
                left.append(r)
                continue
            if stat.S_ISDIR(st.st_mode):
                try:
                    cfd = os.open(n, DIR_NOFOLLOW, dir_fd=sfd)
                except OSError:                       # replaced by a link (ELOOP), or gone
                    left.append(r)
                    continue
                try:
                    cst = os.fstat(cfd)
                    if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                        left.append(r)
                        continue
                    os.mkdir(n, 0o755, dir_fd=dfd)
                    nfd = os.open(n, DIR_NOFOLLOW, dir_fd=dfd)
                    try:
                        walk(cfd, nfd, r, depth + 1)
                    finally:
                        os.close(nfd)
                finally:
                    os.close(cfd)
            elif stat.S_ISREG(st.st_mode):
                try:
                    ffd = os.open(n, FILE_NOFOLLOW, dir_fd=sfd)
                except OSError:
                    left.append(r)
                    continue
                try:
                    fst = os.fstat(ffd)
                    if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                        left.append(r)
                        continue
                    if size + fst.st_size + spent[0] + min(fst.st_blocks * 512, fst.st_size) > room:
                        raise StorageError(f"packing {src} needs more than the {human(max(room, 0))} free above the "
                                           "reserve (IMPORT_MIN_FREE_GB): its files count at full size, as the image "
                                           "holds them; nothing was packed")
                    how, wrote = copy_from_fd(ffd, dfd, n, fst, budget=room - spent[0] - size - fst.st_size)
                    spent[0] += wrote
                    os.chmod(n, stat.S_IMODE(fst.st_mode) & 0o777, dir_fd=dfd, follow_symlinks=False)
                    files += 1
                    size += fst.st_size
                finally:
                    os.close(ffd)
            else:
                left.append(r)
    try:
        if ident is not None:
            rst = os.fstat(sroot)
            if (rst.st_dev, rst.st_ino) != tuple(ident):
                raise StorageError(f"{src} changed after it was checked; nothing was packed")
        walk(sroot, droot, "", 0)
    finally:
        os.close(sroot)
        os.close(droot)
    return files, size, left


def cmd_refdisk_create(a):
    check_name(a.name, "reference disk")
    if reg_load("refdisk", a.name, strict=True):
        raise StorageError(f"there's already a reference disk named {a.name} (metacomputer refdisk list)")
    if not a.src:
        raise StorageError("usage: metacomputer refdisk create NAME --from FOLDER [--dir PATH]")
    src, src_ident = check_shareable_id(os.path.abspath(os.path.expanduser(a.src)))
    d, create = destination("refdisks", a.dir, "image")
    dfd = None
    out = os.path.join(d, a.name + ".iso")
    rec = {"name": a.name, "kind": "refdisk", "path": out, "uuid": str(uuid.uuid4()), "source": src,
           "created": now()}
    label = label_for(rec)
    item = {"kind": "refdisk", "name": a.name, "path": out, "lock": lock_key("refdisk", out), "exclusive": True}
    stage_name = f".{a.name}.staging-{uuid.uuid4().hex[:8]}"
    tmp_name = f".{a.name}.{uuid.uuid4().hex[:8]}.iso"
    stage, tmp = os.path.join(d, stage_name), os.path.join(d, tmp_name)
    made = False
    try:
        with reserved([], "refdisk-create", [item]):  # no VM may have a read-write folder around it, from now on
            dfd = open_destination(d, create)
            d = fd_path(dfd)                          # registered as the kernel names it (firmlinks, case)
            out = rec["path"] = os.path.join(d, a.name + ".iso")
            try:
                os.stat(a.name + ".iso", dir_fd=dfd, follow_symlinks=False)
                raise StorageError(f"{out} already exists; not touching it")
            except FileNotFoundError:
                pass
            os.mkdir(stage_name, 0o700, dir_fd=dfd)
            made = True
            files, size, left = stage_tree(src, stage, src_ident)
            r = subprocess.run(["hdiutil", "makehybrid", "-quiet", "-o", tmp, stage, "-iso", "-joliet", "-udf",
                                "-udf-version", "1.50", "-default-volume-name", label, "-iso-volume-name", label,
                                "-joliet-volume-name", label, "-udf-volume-name", label],
                               capture_output=True, text=True)
            try:
                tfd = os.open(tmp_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                raise StorageError(f"hdiutil makehybrid failed: {esc(r.stderr.strip()[:300])}")
            try:
                if r.returncode != 0 or not stat.S_ISREG(os.fstat(tfd).st_mode):
                    raise StorageError(f"hdiutil makehybrid failed: {esc(r.stderr.strip()[:300])}")
                os.fchmod(tfd, 0o444)
                rename_excl(dfd, tmp_name, dfd, a.name + ".iso")
                rec.update(made_at(tfd), files=files, bytes=size, left_out=len(left))
            finally:
                os.close(tfd)
            reg_save("refdisk", rec)
    finally:
        if made:
            safedelete.rmtree(stage, quiet=True)
        if dfd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
            os.close(dfd)
    print(f"reference disk '{a.name}': {files} files, {human(size)}, packed from {esc(src)} into {esc(out)} (read-only)")
    if left:
        print(f"  ! left out {len(left)} link(s) or special file(s): " + ", ".join(esc(x) for x in left[:5])
              + (" ..." if len(left) > 5 else ""))
    print(f"Attach it: REFDISKS={a.name} in config/local.env (in the VM at ~/ref/{a.name}; "
          f"REFDISKS={a.name}:/mnt/{a.name} for another place). Any number of VMs can attach it.")
    note_rebuild()
    return 0


def cmd_refdisk_list(a):
    refs = reg_all("refdisk")
    if a.json:
        print(json.dumps({"refdisks": [dict(r, present=os.path.isfile(r.get("path", ""))) for r in refs],
                          "configured": env("REFDISKS")}, indent=2))
        return 0
    if not refs:
        print("no reference disks (metacomputer refdisk create NAME --from FOLDER)")
        return 0
    configured = {e["name"]: e for e in safe_parse(env("REFDISKS"), "refdisk")}
    for r in refs:
        present = os.path.isfile(r.get("path", ""))
        att = f"  attached here at {configured[r['name']]['mount']}" if r["name"] in configured else ""
        print(f"{r['name']:<16} {r.get('files', '?')} files, {human(r.get('bytes', 0)):<10} "
              f"{'' if present else 'missing (is its drive connected?)'}{att}")
        print(f"{'':<16} {esc(r.get('path', ''))}  (from {esc(r.get('source', '?'))})")
    return 0


def cmd_refdisk_delete(a):
    rec = reg_load("refdisk", check_name(a.name, "reference disk"))
    if not rec:
        raise StorageError(f"no reference disk named {a.name} (metacomputer refdisk list)")
    keep = bool(getattr(a, "keep_image", False))
    if keep:
        confirm(f"Remove reference disk '{a.name}', keeping its image file {rec['path']} (no longer a reference disk)?", a.yes)
    else:
        unlink_walked(rec["path"], rec, kind="refdisk", look=True)      # never through a link, never another file
        confirm(f"Delete reference disk '{a.name}' ({rec['path']})? A VM using it keeps it until it stops", a.yes)
        unlink_walked(rec["path"], rec, kind="refdisk")
    with GlobalLock():                                # a start may be bringing its record up to date (remember)
        reg_delete("refdisk", a.name)
    if keep:
        print(f"reference disk '{a.name}' removed; its image stays at {esc(rec['path'])}")
    else:
        print(f"reference disk '{a.name}' deleted (the folder it was packed from is untouched)")
    return 0


# --- checkpoints with volumes ----------------------------------------------------------------
def ckpt_manifest(vm, name):
    return os.path.join(state_home(), "checkpoints", vm, name + ".json")


def snapshot_path(vol_path, vm, name):
    """A new file beside the image, for a snapshot of it. The random end makes it this checkpoint's alone: both names may
    have dashes in them, so without it lab's checkpoint a-b and lab-a's b would share one."""
    d, base = os.path.split(vol_path)
    return os.path.join(d, f".{base}.ckpt-{vm}-{name}-{uuid.uuid4().hex[:8]}")


def ckpt_item(vm, name):
    """The lock on one checkpoint: save, restore and delete of it, and volume deletes that edit it, take turns."""
    return ckpt_item_at(ckpt_manifest(vm, name))


def ckpt_item_at(man):
    name = os.path.basename(os.path.dirname(man)) + "/" + os.path.basename(man)[:-5]
    return {"kind": "checkpoint", "name": name, "path": man, "lock": lock_key("checkpoint", man)}


CKPT_LISTS = ("volumes", "unfinished")      # what a manifest lists: each a volume (name, path) and a snapshot of it
NOT_WHOLE = 3               # what `checkpoint list` ends with for a checkpoint that isn't whole (ckpt_half)


def ckpt_volumes(man):
    return man.get("volumes", [])


def ckpt_unfinished(man):
    """The snapshots that a save was making, or was about to remove, when it ended: part of no checkpoint, and still to go."""
    return man.get("unfinished", [])


def ckpt_half(man, name):
    """Why a checkpoint isn't to be restored while a save or delete of it hasn't finished; None for a whole one. Its manifest says so
    ("half") from the moment its snapshots change until the VM's copy has too (cmd_checkpoint's `saved`; `delete` for one
    without volumes): the copy that's there till then, if any, is of an earlier save, or part of one."""
    if not man.get("half"):
        return None
    return (f"checkpoint '{name}' isn't whole: a save or delete of it hasn't finished, so its VM and its volumes' snapshots aren't one "
            f"saved state. Save it again ({cli_words()} checkpoint {name} --replace, with --with-volumes for its volumes), or delete "
            f"it ({cli_words()} checkpoint --delete {name})")


def ckpt_unknown(path, why):
    return StorageError(f"which volumes a checkpoint holds can't be told: {path} can't be read ({why}); nothing was changed. "
                        "Make it readable again (chmod u+rwX), or put it back from a backup. If it's lost, move it away: that "
                        "checkpoint is one without volumes then, and their snapshots stay beside their images (hidden files, "
                        "with .ckpt- in the name)")


def ckpt_read(path):
    """A checkpoint's manifest: the volumes it holds and where their snapshots are; {} for a checkpoint without one. One
    that's there and can't be read, or isn't one, is refused, never taken for none: a restore would leave its volumes as
    they are, and a delete their snapshots."""
    try:
        man, why = read_json_strictly(path, follow=True), "it isn't a checkpoint's list of volumes"
    except (OSError, ValueError) as e:
        man, why = None, getattr(e, "strerror", None) or "it's damaged"
    if man is ABSENT:
        return {}
    lists = [man.get("volumes"), man.get("unfinished", [])] if isinstance(man, dict) else [None]
    if not all(isinstance(vols, list) and all(isinstance(v, dict) and all(isinstance(v.get(k), str) and v[k] for k in
                                                                          ("name", "path", "snapshot")) for v in vols)
               for vols in lists):
        raise ckpt_unknown(path, why)
    return man


def saved_at(man):
    """When a checkpoint was saved (seconds since 1970); None when its manifest doesn't say."""
    try:
        return datetime.datetime.strptime(man.get("saved"), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (TypeError, ValueError):
        return None


def taken_over(man_path, man, v):
    """The manifest of the other checkpoint that v's snapshot (one of man's) belongs to now, or None: earlier versions named
    the file by the two names alone (snapshot_path), and where two checkpoints share one it holds what was saved last. When
    that can't be told, it's the other's."""
    vm, name = os.path.basename(os.path.dirname(man_path)), os.path.basename(man_path)[:-len(".json")]
    both = f"{vm}-{name}"
    if os.path.basename(v["snapshot"]) != f".{os.path.basename(v['path'])}.ckpt-{both}":
        return None
    for i in range(1, len(both) - 1):
        path = ckpt_manifest(both[:i], both[i + 1:])
        if both[i] != "-" or path == man_path:
            continue
        other = ckpt_read(path)
        if v["snapshot"] in [o["snapshot"] for o in ckpt_volumes(other)]:
            mine, its = saved_at(man), saved_at(other)
            if mine is None or its is None or its >= mine:
                return path
    return None


def own_snapshots(man_path, man):
    """The snapshots that go when a checkpoint is deleted or replaced, as its manifest lists them: its volumes', but one
    that's another's (taken_over), and what a save left."""
    return [v for v in ckpt_volumes(man) if not taken_over(man_path, man, v)] + ckpt_unfinished(man)


def settle(man_path, man, gone):
    """The snapshots GONE (entries of a manifest) are removed, and MAN is the checkpoint's manifest from now on ({}: there's
    none). One that can't be removed stays listed in it as unfinished. Returns what was said about those."""
    said, left = [], []
    for v in gone:
        try:
            unlink_walked(v["snapshot"], of=volume_of(v))
        except StorageError as e:
            said.append(str(e))
            left.append(v)
    try:
        if left:
            atomic_json(man_path, {"volumes": [], **man, "unfinished": left})
        elif man:
            atomic_json(man_path, man)
        else:
            os.unlink(man_path)
    except OSError:
        pass            # (the manifest that's there goes on listing them, or there's none)
    return said


def cmd_checkpoints(a):
    """The names of this VM's checkpoints that have a manifest here, whatever is in it and whether the runner has their VM or not."""
    d = os.path.dirname(ckpt_manifest(vm_name(), "x"))
    try:
        names = [f[:-len(".json")] for f in os.listdir(d) if f.endswith(".json")]
    except FileNotFoundError:
        names = []
    except OSError as e:
        raise ckpt_unknown(d, e.strerror)
    print(" ".join(sorted(n for n in names if NAME_RE.fullmatch(n))))
    return 0


def cmd_checkpoint(a):
    vm = vm_name()
    man_path = ckpt_manifest(vm, a.name)
    if a.op == "list":
        man = ckpt_read(man_path)
        print(" ".join(v["name"] for v in ckpt_volumes(man)))
        why = ckpt_half(man, a.name)
        if why:
            print(f"metacomputer: {esc(why)}", file=sys.stderr)
        return NOT_WHOLE if why else 0
    # Every operation takes the checkpoint's lock first, then reads its manifest (which nothing else can change
    # now). A save and a restore then reserve exactly the volumes they copy or replace, and check them, before changing
    # anything. Snapshots go without that: no VM ever has one, so one that runs with the volume keeps nothing from going.
    if a.op in ("clear", "delete"):
        if not ckpt_read(man_path):                 # a checkpoint without volumes: nothing of it is kept here
            return 0
        with reserved([], "checkpoint-delete", [ckpt_item(vm, a.name)]):
            snaps = own_snapshots(man_path, ckpt_read(man_path))
            for v in snaps:                                         # all of it can go, or nothing does
                unlink_walked(v["snapshot"], of=volume_of(v), look=True)
            unlink_walked(os.path.realpath(man_path), look=True)
            if a.op == "clear":                     # the VM's copy is still there: without the list it'd be one without volumes
                clear_checkpoint(man_path, {"vm": vm, "checkpoint": a.name, "volumes": [], "half": True}, snaps)
                return 0
            for v in snaps:
                unlink_walked(v["snapshot"], of=volume_of(v))
            try:
                os.unlink(man_path)
            except FileNotFoundError:
                pass
        return 0
    if a.op == "saved":                             # the VM's copy is made: it and the snapshots are one saved state now
        with reserved([], "checkpoint-saved", [ckpt_item(vm, a.name)]):
            man = {k: v for k, v in ckpt_read(man_path).items() if k != "half"}
            try:
                if any(man.get(k) for k in CKPT_LISTS):
                    atomic_json(man_path, man)
                elif man:
                    os.unlink(man_path)
            except OSError as e:
                raise StorageError(f"{man_path} couldn't be changed ({e.strerror})") from None
        return 0
    if a.op == "save":
        vols = []
        for e in parse_list(env("VOLUMES"), "volume"):       # all of them, or it isn't saved: a restore rolls back what it has
            rec = reg_load("volume", e["name"])
            if not rec:
                raise StorageError(f"--with-volumes: VOLUMES lists {e['name']}, and there's no volume by that name, or its "
                                   f"record can't be read ({reg_path('volume', e['name'])}); nothing was saved. If it's gone, "
                                   "take it out of VOLUMES (metacomputer volume list shows the ones there are)")
            if rec.get("kind") == "disk":
                vols.append(rec)
            else:
                print(f"  ! volume '{e['name']}' is a {rec.get('kind')} volume: checkpoints hold disk volumes only",
                      file=sys.stderr)
        if not vols:
            raise StorageError("--with-volumes: VOLUMES lists no disk volumes for this VM")
        with reserved([], "checkpoint", [ckpt_item(vm, a.name)]):
            old = ckpt_read(man_path)
            with reserved(vols, "checkpoint-volumes"):
                return save_checkpoint(vols, vm, a.name, man_path, old)
    if a.op == "restore":
        with reserved([], "restore", [ckpt_item(vm, a.name)]):
            man = ckpt_read(man_path)
            if not man:      # (bin/metacomputer asks for a restore only of the volumes it found listed)
                raise StorageError(f"checkpoint '{a.name}' has no list of volumes, so none was rolled back")
            why = ckpt_half(man, a.name)
            if why:
                raise StorageError(why)
            with reserved(ckpt_volumes(man), "restore-volumes"):
                return restore_checkpoint(man_path, man)
    raise StorageError("usage: storage.py checkpoint save|clear|saved|restore|delete|list NAME")


def clear_checkpoint(man_path, man, snaps):
    """The snapshots SNAPS of a checkpoint go, and its manifest is MAN from now on, which says that it isn't whole."""
    try:
        atomic_json(man_path, dict(man, unfinished=snaps))
    except OSError:
        pass            # (a full disk, which this makes room on: the one that's there names snapshots that are gone then)
    said = settle(man_path, man, snaps)
    if said:
        raise StorageError(said[0])


def save_checkpoint(vols, vm, name, man_path, old):
    """With the checkpoint and the volumes it's to hold held: no VM can attach one until it's done. The new snapshots are
    made beside the old ones, which go only once the new manifest is there, so whatever stops a save leaves the checkpoint
    that was there whole. The new one isn't whole until the VM is copied too (ckpt_half). A snapshot is listed (unfinished)
    from before it's made until it's gone: what a save that was killed left goes with the next save or delete of the
    checkpoint, or the volume's delete."""
    for rec in vols:                                # each reachable without links, and the image that was made
        os.close(open_image(rec, held=True))        # ...its record says which file that is now
    new = [{"name": rec["name"], "uuid": rec["uuid"], "path": rec["path"], "snapshot": snapshot_path(rec["path"], vm, name)}
           for rec in vols]
    man = {"vm": vm, "checkpoint": name, "saved": now(), "volumes": new, "half": True}
    gone, left = own_snapshots(man_path, old), ckpt_unfinished(old)
    try:
        atomic_json(man_path, dict(old or {"vm": vm, "checkpoint": name, "volumes": []}, unfinished=left + new))
        for rec, v in zip(vols, new):
            v["how"] = clone_or_copy(rec["path"], v["snapshot"], expect=rec["ident"])
            print(f"  ✓ volume '{rec['name']}' {'cloned' if v['how'] == 'clone' else 'copied'} with the checkpoint")
        atomic_json(man_path, dict(man, unfinished=gone))
    except BaseException as e:
        settle(man_path, {k: v for k, v in old.items() if k != "unfinished"}, left + new)
        if isinstance(e, OSError):
            raise StorageError(f"checkpoint '{name}': its volumes' snapshots couldn't be written ({e.strerror}); none was "
                               "kept") from None
        raise
    for said in settle(man_path, man, gone):
        print(f"  ! {esc(said)}. It's a snapshot that this save replaced, and goes with the checkpoint's next save or delete",
              file=sys.stderr)
    return 0


def restoring_path(path):
    """The copy of a snapshot that a restore makes beside the image at path, to put in its place."""
    return path + ".restoring"


def restore_checkpoint(man_path, man):
    """With the checkpoint and exactly the volumes its manifest names held. Checked before anything changes: each
    snapshot is this checkpoint's and is there (reached without links), a volume registered under a name the manifest
    uses is the same volume (same image path and UUID), and its image can be replaced. Then every snapshot is copied, and
    only when all the copies are there, and the registry names them (expect_image), does each go in its image's place
    (swap_image): while one can't be made, no volume is rolled back. Whenever it ends, each volume can be used."""
    vols, recs = ckpt_volumes(man), []
    for v in vols:
        other = taken_over(man_path, man, v)
        if other:
            raise StorageError(f"volume '{v['name']}': its snapshot in this checkpoint is another one's now, saved later ("
                               f"{ckpt_item_at(other)['name']}): an earlier version kept both in one file. Nothing was rolled "
                               f"back. To go back to this checkpoint without its volumes, move {man_path} away and run this "
                               "again")
        try:
            os.close(walk_file(v["snapshot"]))
        except OSError:
            raise StorageError(f"volume '{v['name']}': its snapshot {v['snapshot']} is missing or can't be reached "
                               "without following a link")
        rec, entry = reg_load("volume", v["name"]), reg_path("volume", v["name"])
        if not rec and os.path.lexists(entry):
            raise StorageError(f"volume '{v['name']}': its record can't be read ({entry}), so whether it's still the one in this "
                               "checkpoint can't be told; nothing was rolled back. Make it readable again (chmod u+rw), or put "
                               "it back from a backup. If it's lost, move it away: the restore makes another")
        if rec and (rec.get("kind") != "disk" or fold(rec.get("path", "")) != fold(v["path"])
                    or rec.get("uuid") != v.get("uuid")):
            raise StorageError(f"volume '{v['name']}' is now another volume than the one in this checkpoint; nothing "
                               "was rolled back")
        unlink_walked(v["path"], look=True)
        recs.append(settled(rec) if rec else {})
    copies, placing = [restoring_path(v["path"]) for v in vols], False
    try:
        for v, copy in zip(vols, copies):
            unlink_walked(copy)                     # (what a restore that was killed left)
            clone_or_copy(v["snapshot"], copy)
        for v, rec, copy in zip(vols, recs, copies):
            expect_image(v, rec, copy)
        placing = True                              # (all the copies are there: one that isn't any more is an image now)
        for v, copy in zip(vols, copies):
            swap_image(v, copy)
        for v in vols:
            settled(reg_load("volume", v["name"]) or {})
            print(f"  ✓ volume '{v['name']}' rolled back with the checkpoint")
    except BaseException as e:
        # The files tell which are in place, since a stop can come before that could be noted. Those keep their record, which
        # names both files that may be there (expect_image); the others get theirs back.
        done = [v["name"] for v, copy in zip(vols, copies) if placing and not os.path.lexists(copy)]
        for v, rec, copy in zip(vols, recs, copies):
            if v["name"] in done:
                continue
            try:
                unlink_walked(copy)
            except StorageError:
                pass                                # (the next restore removes it, or the volume's delete)
            try:
                if rec:
                    reg_save("volume", rec)
                else:
                    reg_delete("volume", v["name"])
            except OSError:
                pass                                # (it names a copy that never came, until the volume's next use)
        why, left = f" ({e.strerror})" if isinstance(e, OSError) else "", [v["name"] for v in vols if v["name"] not in done]
        if done and left:
            raise StorageError(f"volume {', '.join(map(repr, left))} couldn't be rolled back{why}, and {', '.join(map(repr, done))} "
                               "already is, so they no longer belong together. Run the restore again") from None
        if done:
            raise StorageError(f"this was stopped{why} when {', '.join(map(repr, done))} had been rolled back, and the VM isn't yet. Run "
                               "the restore again") from None
        if isinstance(e, OSError):
            raise StorageError(f"the volumes couldn't be rolled back{why}; none of them was") from None
        raise
    return 0


def settled(rec):
    """The record of a volume that's held, brought up to date when the file there is its image (open_image): one that a
    restore left with two files that may be (expect_image) names the one that is."""
    try:
        os.close(open_image(rec, held=True))
    except StorageError:
        pass
    return rec


def expect_image(v, rec, copy):
    """The registry's record of a volume (rec; {} when it has none) says that the file at copy may be its image from now on
    ("next", by_numbers takes either), before it takes the image's place (swap_image)."""
    fd = walk_file(copy)
    try:
        os.fchmod(fd, 0o600)
        made = made_at(fd)
    finally:
        os.close(fd)
    new = rec or {"name": v["name"], "kind": "disk", "path": v["path"], "uuid": v["uuid"], "created": now()}
    reg_save("volume", {**new, "next": made} if new.get("ident") else {**new, **made})


def swap_image(v, copy):
    """The copy of a snapshot goes in the place of its volume's image (v, as the manifest has it): renamed over it, in its
    own folder (walked)."""
    dfd, leaf = walk_parent(v["path"])
    try:
        os.rename(os.path.basename(copy), leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


# --- S3-backed folder volumes ----------------------------------------------------------------
# The VM never sees the bucket or the keys: it sees a folder volume, a local copy on the Mac (the shared
# copy), kept in step with the bucket in two stages (exchange() with a private sync copy, which rclone
# bisync keeps in step with the bucket; see "S3: the two stages"). The keys live in the login Keychain (`volume keys`
# stores them through `security`'s own prompt); for each run they're read into rclone's environment
# only (an rclone remote defined by RCLONE_CONFIG_MCS3_*), never into argv, rclone.conf, logs or events.
SECURITY = "/usr/bin/security"
NO_SUCH_ITEM = 44            # its exit code when the Keychain has no such item
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
ENDPOINT_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?\Z")
REGION_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\Z")
REMOTE = "mcs3"
SMALL_FOLDER = 50            # bisync refuses a run where every file changed; below this many, that's normal


def keychain_service(name):
    return f"metacomputer-s3:{name}"


def keychain_get(name, what, probe=False, security=None):
    """A key from the login Keychain, or None. probe: only whether it exists (the value isn't read)."""
    cmd = [security or SECURITY, "find-generic-password", "-s", keychain_service(name), "-a", what]
    if not probe:
        cmd.append("-w")
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return True if probe else r.stdout.rstrip("\n")


def s3_dir(name):
    return os.path.join(state_home(), "s3", name)


def s3_remote(b):
    return f"{REMOTE}:{b['bucket']}" + (f"/{b['prefix']}" if b.get("prefix") else "")


def provider_for(endpoint):
    host = re.sub(r"^https?://", "", endpoint).split("/")[0].split(":")[0].lower()
    if host.endswith("amazonaws.com"):
        return "AWS"
    if host.endswith("r2.cloudflarestorage.com"):
        return "Cloudflare"
    return "Other"


def rclone_conf():
    conf = os.path.join(state_home(), "s3", "rclone.conf")
    os.makedirs(os.path.dirname(conf), mode=0o700, exist_ok=True)
    if not os.path.exists(conf):
        open(conf, "w").close()
    os.chmod(conf, 0o600)
    return conf


def rclone_env(b, keys, home=None):
    """The whole environment rclone runs with: nothing of ours but a path, a home (its own state folder) and
    the remote."""
    conf = rclone_conf()
    home = home or os.path.dirname(conf)
    tmp = os.path.join(home, "tmp")
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    e = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "TMPDIR": tmp, "LANG": "C",
         "RCLONE_CONFIG": conf, f"RCLONE_CONFIG_{REMOTE.upper()}_TYPE": "s3",
         f"RCLONE_CONFIG_{REMOTE.upper()}_PROVIDER": b.get("provider") or provider_for(b["endpoint"]),
         f"RCLONE_CONFIG_{REMOTE.upper()}_ENDPOINT": b["endpoint"],
         f"RCLONE_CONFIG_{REMOTE.upper()}_ENV_AUTH": "false",
         f"RCLONE_CONFIG_{REMOTE.upper()}_NO_CHECK_BUCKET": "true",
         f"RCLONE_CONFIG_{REMOTE.upper()}_ACCESS_KEY_ID": keys[0],
         f"RCLONE_CONFIG_{REMOTE.upper()}_SECRET_ACCESS_KEY": keys[1]}
    if b.get("region"):
        e[f"RCLONE_CONFIG_{REMOTE.upper()}_REGION"] = b["region"]
    return e


def scrub(text, keys):
    for k in keys or ():
        if k and len(k) >= 4:
            text = text.replace(k, "[key]")
    return text


def rclone_pins():
    """(version, zip name, zip sha256, program sha256) from config/defaults.env; StorageError if one is malformed."""
    ver, zipname = env("RCLONE_VERSION", ""), env("RCLONE_ZIP", "")
    zsha, bsha = env("RCLONE_SHA256", "").lower(), env("RCLONE_BIN_SHA256", "").lower()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ver or ""):
        raise StorageError("RCLONE_VERSION isn't set (config/defaults.env)")
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.zip", zipname or "") or ".." in zipname:
        raise StorageError("RCLONE_ZIP isn't set (config/defaults.env)")
    for name, v in (("RCLONE_SHA256", zsha), ("RCLONE_BIN_SHA256", bsha)):
        if not re.fullmatch(r"[0-9a-f]{64}", v or ""):
            raise StorageError(f"{name} isn't set (config/defaults.env)")
    return ver, zipname, zsha, bsha


def file_sha256(path):
    """SHA-256 of the file at path itself (a link there isn't followed), or None when there's none."""
    import hashlib
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 8 * MIB)
            if not chunk:
                return h.hexdigest()
            h.update(chunk)
    finally:
        os.close(fd)


def unpack_rclone(d, zipname, zsha, bsha):
    """Unpack the rclone program from the downloaded zip in d, if the zip is the pinned one (RCLONE_SHA256) and the
    program in it is the pinned one (RCLONE_BIN_SHA256): written beside, then renamed over d/rclone. True when done."""
    import hashlib
    import zipfile
    z = os.path.join(d, zipname)
    if file_sha256(z) != zsha:
        return False
    try:
        with zipfile.ZipFile(z) as zf:
            members = [i for i in zf.infolist() if not i.is_dir() and i.filename.split("/")[-1] == "rclone"]
            if len(members) != 1:
                return False
            data = zf.read(members[0])
    except (OSError, zipfile.BadZipFile):
        return False
    if hashlib.sha256(data).hexdigest() != bsha:
        return False
    part = os.path.join(d, "rclone.part")
    try:
        os.unlink(part)
    except FileNotFoundError:
        pass
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o755)
    try:
        write_all(fd, data, 0)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(part, 0o755)
    os.replace(part, os.path.join(d, "rclone"))
    try:
        os.unlink(os.path.join(d, "rclone.sha256"))      # an earlier version's digest file: never read, so gone
    except OSError:
        pass
    return True


def rclone_bin(fetch=True, cache=None):
    """The pinned rclone (CACHE/rclone-vVERSION/rclone, CACHE being the checkout's .cache), checked before every use
    against the program's pinned digest (RCLONE_BIN_SHA256 in config/defaults.env), never against a file on disk.
    Missing or different (a planted program included), it's unpacked again from the downloaded zip once that zip
    matches its own pin; failing that, downloaded and verified again (scripts/fetch-artifacts.sh rclone: the signed
    SHA256SUMS, the zip's pin, the program's pin)."""
    ver, zipname, zsha, bsha = rclone_pins()
    d = os.path.join(cache or os.path.join(LAB, ".cache"), f"rclone-v{ver}")
    b = os.path.join(d, "rclone")
    if file_sha256(b) != bsha and not (os.path.isdir(d) and unpack_rclone(d, zipname, zsha, bsha)):
        if not fetch:
            raise StorageError(f"{b} isn't the pinned rclone (RCLONE_BIN_SHA256) and the pinned zip isn't there to "
                               "unpack it again; scripts/fetch-artifacts.sh rclone downloads and verifies it")
        r = subprocess.run([os.path.join(LAB, "scripts", "fetch-artifacts.sh"), "rclone"], stdout=sys.stderr)
        if r.returncode != 0:
            raise StorageError("could not download and verify rclone (scripts/fetch-artifacts.sh rclone)")
    return verify_rclone(b, ver, bsha)


def verify_rclone(b, ver, want=None):
    """b is the pinned rclone: its SHA-256 is want (RCLONE_BIN_SHA256 unless given), checked before it's ever run,
    and only then does it have to report version ver."""
    want = (want or rclone_pins()[3]).lower()
    got = file_sha256(b)
    if got is None:
        raise StorageError(f"rclone isn't installed ({b}); scripts/fetch-artifacts.sh rclone installs it")
    if got != want:
        raise StorageError(f"{b} isn't the pinned rclone (its SHA-256 isn't RCLONE_BIN_SHA256); not running it")
    r = subprocess.run([b, "version"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    first = (r.stdout.splitlines() or [""])[0].strip()
    if first != f"rclone v{ver}":
        raise StorageError(f"{b} reports {first!r}, not rclone v{ver}")
    return b


def s3_keys(name, security=None):
    k = keychain_get(name, "access_key_id", security=security)
    s = keychain_get(name, "secret_access_key", security=security)
    if not k or not s:
        raise StorageError(f"volume '{name}' has no keys in the Keychain; in your own terminal: metacomputer volume keys {name}")
    return k, s


SANDBOX_EXEC = "/usr/bin/sandbox-exec"
# rclone never sees a folder the VM can reach (the two stages, below), so nothing the VM does can point it
# anywhere. The sandbox is a second line, against rclone itself: it may write only in the volume's own state
# folder (which holds the sync copy), nowhere else; and it may not read everyone's home folders, other drives
# or the shared temporary folders, except that state folder, its config and itself.
SANDBOX_DENY = ("/Users", "/System/Volumes/Data/Users", "/Volumes", "/private/tmp", "/private/var/folders",
                "/System/Volumes/Data/private/tmp", "/System/Volumes/Data/private/var/folders")


def sb_str(p):
    return '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'


def sandbox_profile(rclone, state):
    """The sandbox-exec profile rclone runs under: writes only in state, reads denied in SANDBOX_DENY except
    state, its config and itself. The kernel checks each access against the path it actually reaches."""
    allow = sorted({state, canon_or_abs(state)})
    sub = " ".join(f"(subpath {sb_str(d)})" for d in allow)
    return ("(version 1)\n(allow default)\n"
            "(deny file-write*)\n"
            f'(allow file-write* {sub} (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") '
            '(literal "/dev/dtracehelper"))\n'
            "(deny file-read* " + " ".join(f"(subpath {sb_str(d)})" for d in SANDBOX_DENY) + ")\n"
            f"(allow file-read* {sub} (literal {sb_str(rclone)}) (literal {sb_str(canon_or_abs(rclone))}) "
            f"(literal {sb_str(rclone_conf())}))\n")


RCLONE_OUT_MAX = 4 << 20       # the tail of rclone's output kept for the log and for reading conflicts


def run_rclone(args, b, keys, rclone, timeout=1800, stdin=None, state=None, sandbox=True, watch_free=None, whole=False):
    """rclone with the remote in its environment, confined by sandbox-exec to state (the volume's own folder,
    which holds its sync copy). watch_free: a path whose filesystem must keep the free-space reserve while
    rclone runs (checked twice a second; below it, rclone is stopped). Returns (rc, the tail of its output, or all of
    it with whole, with any key scrubbed): 124 past timeout, 125 stopped for space, 126 no sandbox. What it prints may
    hold a key, and two may run for one volume at a time (a sync, a `volume test`): so each run's output goes to a file
    of its own that has no name in any folder, and is gone when it has been read."""
    state = state or os.path.join(state_home(), "s3", "_rclone")
    os.makedirs(state, mode=0o700, exist_ok=True)
    rclone = os.path.realpath(rclone)       # exec'd by its real path: the sandbox allows exactly that file
    cmd = [rclone, "--color", "NEVER", *args]
    if sandbox:
        if not os.access(SANDBOX_EXEC, os.X_OK):
            return 126, f"{SANDBOX_EXEC} is missing, so rclone can't be confined; not running it"
        cmd = [SANDBOX_EXEC, "-p", sandbox_profile(rclone, state), *cmd]
    try:
        os.unlink(os.path.join(state, "rclone-run.out"))        # an earlier version's, which kept what rclone printed
    except OSError:
        pass
    reserve = reserve_bytes()
    with tempfile.TemporaryFile(dir=state) as out:
        p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, env=rclone_env(b, keys, home=state), cwd=state,
                             stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL, start_new_session=True)
        rc, why = wait_rclone(p, timeout, stdin, watch_free, reserve)
        size = os.fstat(out.fileno()).st_size
        out.seek(0 if whole else max(0, size - RCLONE_OUT_MAX))
        text = out.read().decode("utf-8", "replace")
    return rc, scrub(text + (("\n" + why) if why else ""), keys)


def wait_rclone(p, timeout, stdin, watch_free, reserve):
    """(return code, why it was stopped, if it was) of a run of run_rclone's, once it has ended or been stopped."""
    import signal
    if stdin is not None:
        try:
            p.stdin.write(stdin.encode())
            p.stdin.close()
        except OSError:
            pass
    end, rc, why = time.monotonic() + timeout, None, ""
    while rc is None:
        try:
            rc = p.wait(timeout=0.5)
            break
        except subprocess.TimeoutExpired:
            pass
        if time.monotonic() > end:
            why, rc = f"rclone took longer than {timeout} s", 124
        elif watch_free and free_bytes_path(watch_free) < reserve:
            why, rc = (f"rclone was stopped: the Mac's disk fell below the free-space reserve of {human(reserve)} "
                       "(IMPORT_MIN_FREE_GB)"), 125
        if why:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()
    return rc, why


def free_bytes_path(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def backup_budget():
    try:
        gb = float(env("S3_BACKUP_MAX_GB", "5") or 5)
    except ValueError:
        gb = 5.0
    return int(max(gb, 0) * (1 << 30))


def prune_backups(folder, budget):
    """Keep the newest backups that fit in budget bytes (the folder is ours: the VM can't reach it). A delete that
    walks a tree, so it goes through lib/safedelete.py: the folder is checked first (never one that is, holds or has
    a link on the way to a folder a VM uses) and walked without following a link."""
    def choose(files):
        total, out = 0, []
        for _mtime, size, rel in sorted(files, reverse=True):
            total += size
            if total > budget:
                out.append(rel)
        return out
    try:
        safedelete.prune_files(folder, choose)
    except safedelete.Refused as e:
        print(f"storage: not pruning the backups in {esc(folder)}: {esc(str(e))}", file=sys.stderr)


# --- free space: claims ------------------------------------------------------------------------
# Every operation that writes a lot (an S3 sync's stages and rclone) first claims part of the free space on
# each filesystem it writes to. What's free above the reserve, less what other live claims there hold, is
# what's left; an operation takes what it needs, or half of what's left when it can't know, so two
# operations never spend the same bytes and the reserve is never planned away. The real free space is also
# checked before each copy and while rclone runs.
def space_dir():
    d = os.path.join(state_home(), "space")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


SPACE_NAME = re.compile(r"(?P<what>[A-Za-z0-9][A-Za-z0-9._-]*)-(?P<pid>[1-9][0-9]*)-[0-9a-f]{8}\.json")


def claims_on(pool):
    """Bytes held on the pool by claims (space_pool; every *.json there counts) whose process isn't certainly gone
    (holder_state). Stale claims are removed: only space claim files of ours (SPACE_NAME, their pid in the name),
    through lib/safedelete.py (which refuses when the folder is a link or is, holds or reaches a folder some VM uses;
    then they're kept)."""
    held, stale = 0, []
    d = space_dir()
    for f in os.listdir(d):
        rec = read_json(os.path.join(d, f)) if f.endswith(".json") else None
        if not isinstance(rec, dict):
            continue
        if holder_state(rec) == "dead":
            m = SPACE_NAME.fullmatch(f)
            if m and rec.get("pid") == int(m.group("pid")) and "pool" in rec:
                stale.append(f)
        elif rec.get("pool") == pool:
            held += int(rec.get("bytes", 0))
    if stale:
        try:
            safedelete.remove_records(d, stale, SPACE_NAME)
        except (safedelete.Refused, OSError):
            pass
    return held


@contextmanager
def space_claims(paths, what):
    """Claim free space in the pool of each path (space_pool: an APFS container, else the filesystem; one claim per
    pool). Yields {path: bytes held}, the same number for paths drawing on one pool; StorageError when one has
    nothing left above the reserve."""
    pool_of = {p: space_pool(p) for p in paths}
    pools = {}
    for p in paths:
        pools.setdefault(pool_of[p], p)
    files, grants = [], {}
    mark = own_mark()
    try:
        with GlobalLock():
            for pool, p in pools.items():
                left = free_bytes_path(p) - reserve_bytes() - claims_on(pool)
                if left <= 0:
                    raise StorageError(f"the disk holding {p} has nothing free above the reserve of "
                                       f"{human(reserve_bytes())} (IMPORT_MIN_FREE_GB) that other operations haven't "
                                       "claimed; not syncing")
                grants[pool] = left // 2
                f = os.path.join(space_dir(), f"{what}-{os.getpid()}-{uuid.uuid4().hex[:8]}.json")
                atomic_json(f, {"pool": pool, "bytes": grants[pool], **mark, "what": what, "since": now()})
                files.append(f)
        yield {p: grants[pool_of[p]] for p in paths}
    finally:
        for f in files:
            try:
                os.unlink(f)
            except OSError:
                pass


# --- S3: the two stages ------------------------------------------------------------------------
# rclone never touches a folder the VM can reach or swap. Each S3 volume has two copies:
#   1. the shared copy, rec["path"]: the folder the VM sees (and Finder shows);
#   2. the sync copy, s3_dir(name)/sync: inside metacomputer's state folder, which can never be shared.
# rclone bisync runs between the sync copy and the bucket only, confined to the volume's state folder. Before
# and after it, exchange() brings the two copies into agreement, through descriptors: every component opened
# without following links from the shared copy's own descriptor (checked to be the folder that was created),
# only plain files copied (links, FIFOs, devices never), each file bound to what was listed, new files there
# written under a temporary name, given the quarantine attribute, and only then renamed into place, so nothing
# from the bucket is ever visible in the shared copy without it. Changes are found against what both copies
# held after the last exchange (stage.json): a change on one side goes to the other; a file changed on both
# keeps both (the older one renamed NAME.conflictN.EXT); a deletion goes across unless the other side changed.
# Empty folders aren't carried (like rclone's bisync, and buckets, which have no folders).
STAGE_TMP = ".metacomputer-tmp-"
PARTIAL = ".mcomp-partial"            # rclone's temporary files in the sync copy (--partial-suffix: 16 at most)
EXCHANGE_MAX = 1800.0                 # seconds one exchange may take
RENAME_EXCL = 0x00000004


def stage_excluded(name):
    return (name == ".DS_Store" or name.startswith("._") or name.startswith(".metacomputer-")
            or name.endswith(".link-removed.txt") or name.endswith(PARTIAL))


def _fsig(st):
    return ["f", st.st_size, st.st_mtime_ns, st.st_ino]


def rename_excl(fromfd, old, tofd, new):
    """renameatx_np(RENAME_EXCL): old in folder fromfd becomes new in folder tofd (one filesystem), atomically;
    new must not exist (FileExistsError)."""
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    if libc.renameatx_np(fromfd, old.encode("utf-8", "surrogateescape"), tofd, new.encode("utf-8", "surrogateescape"),
                         RENAME_EXCL) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), new)


def stage_scan(rootfd, deadline, limit=None, cleanup=()):
    """({relative path: ("f", size, mtime_ns, inode)} of the plain files, the set of folders) under rootfd,
    through descriptors (walk_fd: bounded in entries, depth and time; links and special files never followed
    or listed). Excluded names are left out. cleanup: name prefixes of temporary files this program made in an
    exchange that was interrupted (session_prefixes); only plain files with one of them are removed, nothing else
    (and the shared copy is never given any: nothing is made there under a temporary name)."""
    files, dirs = {}, set()
    cleanup = tuple(cleanup)

    def visit(dfd, n, r, st):
        if stage_excluded(n):
            if cleanup and n.startswith(cleanup) and stat.S_ISREG(st.st_mode):
                try:
                    os.unlink(n, dir_fd=dfd)
                except OSError:
                    pass
            return None
        if stat.S_ISDIR(st.st_mode):
            cfd = _open_at(dfd, n, st, DIR_NOFOLLOW)
            if cfd is not None:
                dirs.add(r)
            return cfd
        if stat.S_ISREG(st.st_mode):
            files[r] = _fsig(st)
        return None
    walk_fd(rootfd, visit, limit=limit, deadline=deadline)
    return files, dirs


def _dir_at(rootfd, parts, create=False, quarantine=False, stage=None, prefix=None):
    """The descriptor of the folder rootfd/parts..., every component opened without following links. With
    create, a missing one is made (0755), given the quarantine attribute when asked; with stage (a folder on the
    same filesystem that no VM sees), it's made and marked there first and then renamed into place, so it never
    appears without the attribute. None when a component is missing (without create) or can't be made (the folder is locked, say), a link, or not a folder."""
    fd = os.dup(rootfd)
    try:
        for c in parts:
            try:
                nfd = os.open(c, DIR_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    return None
                nfd = None
                if stage is not None:
                    tmp = (prefix or STAGE_TMP) + uuid.uuid4().hex[:12]
                    os.mkdir(tmp, 0o755, dir_fd=stage)
                    tfd = os.open(tmp, DIR_NOFOLLOW, dir_fd=stage)
                    try:
                        if quarantine:
                            ensure_quarantine_fd(tfd)
                        rename_excl(stage, tmp, fd, c)
                        nfd, tfd = tfd, None
                    except OSError as e:                # (one there by now, or a folder that nothing can be made in)
                        os.rmdir(tmp, dir_fd=stage)
                        if isinstance(e, PermissionError):
                            return None
                        if not isinstance(e, FileExistsError):
                            raise
                    finally:
                        if tfd is not None:
                            os.close(tfd)
                else:
                    try:
                        os.mkdir(c, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                    except PermissionError:
                        return None
                if nfd is None:
                    try:
                        nfd = os.open(c, DIR_NOFOLLOW, dir_fd=fd)
                    except OSError:
                        return None
                    if quarantine and stage is None:
                        try:
                            ensure_quarantine_fd(nfd)
                        except BaseException:
                            os.close(nfd)
                            raise
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                    return None
                raise
            os.close(fd)
            fd = nfd
        out, fd = fd, None
        return out
    finally:
        if fd is not None:
            os.close(fd)


def _lstat_sig(dfd, name):
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return _fsig(st) if stat.S_ISREG(st.st_mode) else ["other", stat.S_IFMT(st.st_mode)]


class Exchange:
    """One exchange between the shared copy (side 1) and the sync copy (side 2); see the comment above."""

    def __init__(self, roots, base, left, deadline, stage=None, session=None, cleanup=()):
        self.root = roots                     # {1: fd, 2: fd}
        self.stage = stage                    # side 1's staging folder (open_stage): where its new files are made
        self.prefix = STAGE_TMP + (f"{session}-" if session else "")   # this sync's temporary names (tracked)
        self.cleanup = tuple(cleanup)         # earlier sessions' prefixes: their leftovers in the sync copy go
        self.scanned = False
        self.base = {1: base.setdefault("one", {}), 2: base.setdefault("two", {})}
        self.left = left                      # {1: bytes, 2: bytes} each side may write ("_shared": one pool)
        self.deadline = deadline
        self.dev = {k: os.fstat(fd).st_dev for k, fd in roots.items()}
        self.copied = {1: 0, 2: 0}
        self.deleted = {1: 0, 2: 0}
        self.conflicts, self.skipped = [], []

    def spend(self, side, n):
        self.left[side] -= n
        if self.left.get("_shared"):
            self.left[3 - side] -= n

    def digest(self, side, rel, want):
        """SHA-256 of the file at rel on side, read from its descriptor while it's still want; None otherwise."""
        import hashlib
        parts = rel.split("/")
        d = _dir_at(self.root[side], parts[:-1])
        if d is None:
            return None
        try:
            fd = os.open(parts[-1], FILE_NOFOLLOW, dir_fd=d)
        except OSError:
            return None
        finally:
            os.close(d)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or _fsig(st) != list(want):
                return None
            h, pos = hashlib.sha256(), 0
            while pos < st.st_size:
                if time.monotonic() > self.deadline:
                    raise StorageError(f"the exchange took longer than {EXCHANGE_MAX:.0f} s; the rest waits for the "
                                       "next sync")
                chunk = os.pread(fd, min(8 * MIB, st.st_size - pos), pos)
                if not chunk:
                    break
                h.update(chunk)
                pos += len(chunk)
            return h.hexdigest()
        finally:
            os.close(fd)

    def copy(self, src, dst, rel, want, expect):
        """Copy the file at rel from side src (it must still be want) to side dst (whose entry must still be
        expect, None for none). A file bound for the shared copy is made in its staging folder (no VM sees it),
        given the quarantine attribute through the descriptor this process holds, and only then renamed into
        the shared copy in one step. Returns the new file's signature on dst, or None when it's left for the next
        exchange (something changed meanwhile, it can't be read, the place is taken by a folder or a link, or what's
        there, or its folder, is locked or can't be written to)."""
        parts = rel.split("/")
        name = parts[-1]
        sdir = _dir_at(self.root[src], parts[:-1])
        if sdir is None:
            return None
        ddir = sfd = tfd = None
        tmp = None
        to_vm = dst == 1
        if to_vm and self.stage is None:
            raise StorageError("no staging folder for the shared copy")
        try:
            try:
                sfd = os.open(name, FILE_NOFOLLOW, dir_fd=sdir)
            except OSError:
                return None
            st = os.fstat(sfd)
            if not stat.S_ISREG(st.st_mode) or _fsig(st) != list(want):
                return None
            ddir = _dir_at(self.root[dst], parts[:-1], create=True, quarantine=to_vm,
                           stage=self.stage if to_vm else None, prefix=self.prefix)
            if ddir is None or _lstat_sig(ddir, name) != (list(expect) if expect else None) or self.held(ddir, name):
                return None
            tdir = self.stage if to_vm else ddir
            tmp = self.prefix + uuid.uuid4().hex[:12]
            how, wrote = copy_from_fd(sfd, tdir, tmp, st, budget=max(self.left[dst], 0),
                                      clone=self.dev[src] == os.fstat(tdir).st_dev)
            self.spend(dst, wrote)
            tfd = os.open(tmp, FILE_NOFOLLOW, dir_fd=tdir)
            os.fchmod(tfd, (stat.S_IMODE(st.st_mode) & 0o755) | 0o600)
            if to_vm:
                ensure_quarantine_fd(tfd)            # on the file this process holds, before it has a name there
            os.utime(tfd, ns=(st.st_atime_ns, st.st_mtime_ns))
            new = _fsig(os.fstat(tfd))
            try:
                if expect is None:
                    rename_excl(tdir, tmp, ddir, name)
                else:
                    if _lstat_sig(ddir, name) != list(expect):
                        return None
                    os.rename(tmp, name, src_dir_fd=tdir, dst_dir_fd=ddir)
            except OSError as e:
                if e.errno in (errno.EEXIST, errno.EISDIR, errno.ENOTEMPTY, errno.ENOTDIR, errno.EPERM, errno.EACCES):
                    return None
                raise
            tmp = None
            self.copied[dst] += 1
            return new
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=self.stage if to_vm else ddir)
                except (OSError, TypeError):
                    pass
            for fd in (tfd, sfd, ddir, sdir):
                if fd is not None:
                    os.close(fd)

    def held(self, dfd, name):
        """Whether what's called name in the open folder dfd, or the folder, shows that nothing can be put there (stays_put)."""
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            st = None
        return bool(stays_put(st, dfd))

    def carry(self, src, dst, rel, want, expect):
        """copy(), noted for both sides. A file that's left for the next exchange is named, unless it's gone by now."""
        new = self.copy(src, dst, rel, want, expect)
        if new:
            self.base[src][rel], self.base[dst][rel] = want, new
        elif not self.gone(src, rel):
            self.skipped.append(rel)

    def gone(self, side, rel):
        """Whether there's really no file at rel on side any more, for one that the scan didn't find. A scan passes over what's
        being replaced while it reads (a program in the VM swaps a folder for another), so what it didn't find isn't deleted yet."""
        parts = rel.split("/")
        fd = os.dup(self.root[side])
        try:
            for c in parts[:-1]:
                nfd = os.open(c, DIR_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nfd
            return (_lstat_sig(fd, parts[-1]) or ["other"])[0] == "other"
        except OSError as e:
            return e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)      # no such folder; any other can't be told
        finally:
            os.close(fd)

    def delete(self, side, rel, want):
        """Remove the file at rel on side, if it's still want. True when it's gone; not when it, or its folder, is locked."""
        parts = rel.split("/")
        d = _dir_at(self.root[side], parts[:-1])
        if d is None:
            return True
        try:
            cur = _lstat_sig(d, parts[-1])
            if cur is None:
                return True
            if cur != list(want):
                return False
            try:
                os.unlink(parts[-1], dir_fd=d)
            except FileNotFoundError:
                return True
            except PermissionError:
                return False
            self.deleted[side] += 1
            return True
        finally:
            os.close(d)

    def set_aside(self, side, rel, want, taken):
        """Rename the file at rel on side to NAME.conflictN.EXT (a name neither copy has). Returns the new
        relative path, or None (it changed, or it or its folder is locked)."""
        parts = rel.split("/")
        stem, ext = os.path.splitext(parts[-1])
        d = _dir_at(self.root[side], parts[:-1])
        if d is None:
            return None
        try:
            if _lstat_sig(d, parts[-1]) != list(want):
                return None
            for n in range(1, 1000):
                new = f"{stem}.conflict{n}{ext}"
                newrel = "/".join(parts[:-1] + [new])
                if newrel in taken:
                    continue
                try:
                    rename_excl(d, parts[-1], d, new)
                except FileExistsError:
                    continue
                except PermissionError:
                    return None
                return newrel
            return None
        finally:
            os.close(d)

    def prune(self, side, rels, keep):
        """Remove folders on side left empty by deletions, deepest first, unless the other side has them."""
        for rel in sorted(rels, key=lambda r: -r.count("/")):
            if not rel or rel in keep:
                continue
            parts = rel.split("/")
            d = _dir_at(self.root[side], parts[:-1])
            if d is None:
                continue
            try:
                os.rmdir(parts[-1], dir_fd=d)
            except OSError:
                pass
            finally:
                os.close(d)

    def rename(self, side, folder, old, new):
        """Give the file or folder called old in folder on side the name new. Whether that could be done."""
        d = _dir_at(self.root[side], folder.split("/") if folder else [])
        if d is None:
            return False
        try:
            rename_excl(d, old, d, new)
            return True
        except OSError:
            return False
        finally:
            os.close(d)

    def one_name(self, side, a, b):
        """Whether the disk that side is on takes the paths a and b for one: both lead to the same file or folder there."""
        found = []
        for *folder, name in (a.split("/"), b.split("/")):
            d = _dir_at(self.root[side], folder)
            if d is None:
                return False
            try:
                found.append(os.stat(name, dir_fd=d, follow_symlinks=False))
            except OSError:
                return False
            finally:
                os.close(d)
        return os.path.samestat(*found)

    def respell(self, files, dirs):
        """Give each name one spelling on both sides. Names that differ only in capitals, or in how an accent is encoded, are
        one name to most of a Mac's disks (fold), so a file or a folder that the two sides spell differently was renamed on
        one: the side that still has the name of the last exchange gets the new one (the sync copy's, when neither has it).
        Taken as they are, a rename would be a new file that the old one is in the way of, and a deleted one. Where the disks
        of both sides keep the two apart, they're two names like any others.
        Returns the names to leave alone in this exchange: a file whose rename couldn't be made (it's locked, or its folder
        is), and all that's in a folder like that. The record keeps the names it has for them: they tell which side renamed
        them, and the next exchange tries again."""
        lone = {1: {}, 2: {}}
        for k, other in ((1, 2), (2, 1)):
            for rel in {*files[k], *dirs[k]} - {*files[other], *dirs[other]}:
                lone[k].setdefault(fold(rel), []).append(rel)
        pairs = sorted(((rels[0], lone[2][f][0]) for f, rels in lone[1].items() if len(rels) == len(lone[2].get(f, ())) == 1),
                       key=lambda p: p[0].count("/"))                 # (a folder before what's in it)
        had, now_ = set(), {1: {}, 2: {}}       # the last exchange's names by folder; {path as scanned: as it's spelled now}
        stuck = set()                           # what couldn't be renamed (folded)
        for rel in {*self.base[1], *self.base[2]} if pairs else ():
            while rel:
                rel, name = os.path.split(rel)
                had.add((fold(rel), name))

        def now_at(k, rel):
            if rel and rel not in now_[k]:
                folder, name = os.path.split(rel)
                return os.path.join(now_at(k, folder), name)
            return now_[k].get(rel, "")
        for one, two in pairs:
            rel = {1: one, 2: two}
            name = {k: os.path.basename(r) for k, r in rel.items()}
            at = now_at(1, os.path.dirname(one))
            if name[1] == name[2] or (one in dirs[1]) != (two in dirs[2]) or at != now_at(2, os.path.dirname(two)):
                continue                        # (the last: they're in a folder that wasn't renamed)
            is_one = {k: self.one_name(k, *(os.path.join(at, n) for n in name.values())) for k in (1, 2)}
            if not any(is_one.values()):
                continue
            folder = fold(at)
            accent = unicodedata.normalize("NFD", name[1]) == unicodedata.normalize("NFD", name[2])
            new = 1 if not accent and (folder, name[2]) in had and (folder, name[1]) not in had else 2
            old = 3 - new
            # (Where both encodings of an accent lead to the file it stays as it is: some disks keep only one.)
            if not (accent and is_one[old]) and not self.rename(old, at, name[old], name[new]):
                stuck.add(fold(one))
                continue
            now_[old][rel[old]] = os.path.join(at, name[new])
        given = {}                              # {a file as scanned: its name from now on}
        for k in (1, 2) if pairs else ():
            given.update({rel: now_at(k, rel) for rel in files[k]})
            files[k] = {given[rel]: sig for rel, sig in files[k].items()}
            dirs[k] = {now_at(k, rel) for rel in dirs[k]}
        left = set()
        for rel in {*files[1], *files[2], *self.base[1], *self.base[2]} if stuck else ():
            up = fold(rel)
            while up and up not in stuck:
                up = os.path.dirname(up)
            if up:
                left.add(rel)
        in_vm = {fold(rel) for rel in left if rel in files[1]}         # (each file is named once: as the VM has it, if it does)
        self.skipped += sorted(rel for rel in left if rel in files[1] or rel in files[2] and fold(rel) not in in_vm)
        # The record goes on under the new name that a file got here, or has on both sides already (each renamed it, or an
        # exchange that did ended before its record was written). One that a side renamed and the other deleted is new, as it
        # would be under any other name, so the record forgets it.
        earlier = {*self.base[1], *self.base[2]} - {*files[1], *files[2]} - left
        here = {k: {fold(rel): rel for rel in files[k]} for k in (1, 2)} if earlier else {}
        for rel in earlier:
            now = {k: given.get(rel) or here[k].get(fold(rel)) for k in (1, 2)}
            new = now[1] or now[2]
            if not new or rel not in given and not any(self.one_name(k, rel, new) for k in (1, 2)):
                continue                        # no such file any more, by any spelling
            if any(not now[k] and not self.gone(k, rel) for k in (1, 2)):
                continue                        # there after all: the next exchange sees what it is now
            for b in self.base.values():
                sig = b.pop(rel, None)
                if sig and now[1] == now[2]:
                    b.setdefault(new, sig)
        return left

    def run(self):
        f1, d1 = stage_scan(self.root[1], self.deadline)
        f2, d2 = stage_scan(self.root[2], self.deadline, cleanup=self.cleanup)
        self.scanned = True
        scan, dirs = {1: f1, 2: f2}, {1: d1, 2: d2}
        left = self.respell(scan, dirs)
        B = self.base
        taken = (set(scan[1]) | set(scan[2]) | set(B[1]) | set(B[2])) - left
        emptied = {1: set(), 2: set()}
        for rel in sorted(taken, key=lambda r: (r.count("/"), r)):
            if time.monotonic() > self.deadline:
                raise StorageError(f"the exchange took longer than {EXCHANGE_MAX:.0f} s; the rest waits for the next sync")
            s = {1: scan[1].get(rel), 2: scan[2].get(rel)}
            b = {1: B[1].get(rel), 2: B[2].get(rel)}
            c = {k: (list(s[k]) if s[k] else None) != (list(b[k]) if b[k] else None) for k in (1, 2)}
            if not c[1] and not c[2]:
                continue
            if any(b[k] and s[k] is None and not self.gone(k, rel) for k in (1, 2)):
                self.skipped.append(rel)               # there after all: the next exchange sees what it is now
                continue
            if c[1] and c[2]:
                if s[1] is None and s[2] is None:
                    B[1].pop(rel, None)
                    B[2].pop(rel, None)
                    continue
                if s[1] and s[2] and s[1][1:3] == s[2][1:3]:
                    # Same size and time aren't proof of the same contents: they're compared, each read from its
                    # checked descriptor. The same: recorded as in step. Different: a conflict (below; both kept).
                    h1, h2 = self.digest(1, rel, s[1]), self.digest(2, rel, s[2])
                    if h1 is None or h2 is None:
                        self.skipped.append(rel)       # one changed meanwhile, or can't be read
                        continue
                    if h1 == h2:
                        B[1][rel], B[2][rel] = s[1], s[2]
                        continue
                if s[1] and s[2]:
                    win = 1 if s[1][2] >= s[2][2] else 2
                    lose = 3 - win
                    newrel = self.set_aside(lose, rel, s[lose], taken)
                    if newrel is None:
                        self.skipped.append(rel)
                        continue
                    taken.add(newrel)
                    self.conflicts.append(rel)
                    B[lose].pop(rel, None)
                    self.carry(win, lose, rel, s[win], None)
                    continue
                src = 2 if s[1] is None else 1            # changed on one side, deleted on the other: the change
            else:
                src = 1 if c[1] else 2
            dst = 3 - src
            if s[src] is None:
                if self.delete(dst, rel, s[dst]):
                    B[1].pop(rel, None)
                    B[2].pop(rel, None)
                    emptied[dst].add(rel.rsplit("/", 1)[0] if "/" in rel else "")
                else:
                    self.skipped.append(rel)
            else:
                self.carry(src, dst, rel, s[src], s[dst])
        for side in (1, 2):
            parents = set()
            for p in emptied[side]:
                while p:
                    parents.add(p)
                    p = p.rsplit("/", 1)[0] if "/" in p else ""
            self.prune(side, parents, dirs[3 - side])
        return {"to_vm": self.copied[1], "from_vm": self.copied[2], "deleted_in_vm": self.deleted[1],
                "deleted_from_vm": self.deleted[2], "conflicts": self.conflicts, "skipped": self.skipped[:20]}


def open_copy_root(rec):
    """The shared copy's folder descriptor, after checking that it may still be shared (the refusals, again)
    and that its path still leads to the folder that was created (same canonical path, is_made),
    opened without following a link: a copy the VM swapped, or whose parent it swapped, is refused, never
    followed or allowed. StorageError otherwise."""
    path = rec.get("path", "")
    if not rec.get("ident"):
        raise StorageError(legacy_msg("volume", "s3", rec["name"], path))
    if not os.path.isdir(path):
        raise StorageError(f"the local copy {path} is missing (is its drive connected?)")
    real, ident = check_shareable_id(path)
    try:
        fd = os.open(path, DIR_NOFOLLOW)
    except OSError as e:
        raise StorageError(f"the local copy {path} can't be opened as itself ({e.strerror}); not syncing")
    made = is_made(rec, fd) if real.rstrip("/") == path.rstrip("/") else False
    if not made:
        os.close(fd)
        raise StorageError(copy_msg(rec["name"], path, made))
    if made_at(fd)["ident"] != list(ident):
        os.close(fd)
        raise StorageError(f"the local copy {path} changed while it was checked; not syncing")
    return fd


def open_sync_root(name):
    """The sync copy (s3_dir(name)/sync, made 0700 if missing): rclone's side, never shared."""
    p = os.path.join(s3_dir(name), "sync")
    os.makedirs(p, mode=0o700, exist_ok=True)
    fd = os.open(p, DIR_NOFOLLOW)
    st = os.fstat(fd)
    if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise StorageError(f"{p} isn't this user's private folder")
    return fd, p


def stage_folder(rec):
    """The shared copy's staging folder: .NAME.mcstage.noindex beside it, on its filesystem, refused as a share
    (protected_paths), where files bound for the shared copy are made and quarantined before an atomic rename puts
    them in place."""
    return os.path.join(os.path.dirname(rec["path"].rstrip("/")), f".{rec['name']}.mcstage.noindex")


def stage_item(rec):
    """The lock on a volume's staging folder (pair_conflict: no folder shared with any VM may overlap it)."""
    p = stage_folder(rec)
    return {"kind": "stage", "name": rec["name"], "path": p, "lock": lock_key("stage", p)}


def stage_sessions_path(name):
    return os.path.join(s3_dir(name), "stage-sessions.json")


def recorded_sessions(name):
    rec = read_json(stage_sessions_path(name)) or {}
    return [s for s in rec.get("sessions", []) if isinstance(s, str) and re.fullmatch(r"[0-9a-f]{16}", s)]


def session_prefixes(sessions):
    return tuple(f"{STAGE_TMP}{s}-" for s in sessions)


def clean_stage(fd, sessions):
    """Remove from the staging folder only what this program made in the given sessions: entries named with one
    of their prefixes (session_prefixes), plain files, and folders only when empty. Nothing else is touched."""
    prefixes = session_prefixes(sessions)
    if not prefixes:
        return
    for n in os.listdir(fd):
        if not n.startswith(prefixes):
            continue
        try:
            st = os.stat(n, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode):
                os.unlink(n, dir_fd=fd)
            elif stat.S_ISDIR(st.st_mode):
                os.rmdir(n, dir_fd=fd)
        except OSError:
            pass


def make_stage(rec, dfd=None):
    """Make a volume's staging folder, exclusively (it must not exist yet: an existing folder is never taken over),
    0700; returns its [device, inode] for the registry."""
    p = stage_folder(rec)
    own = dfd is None
    if own:
        dfd, leaf = walk_parent(p)
    else:
        leaf = os.path.basename(p)
    try:
        try:
            os.mkdir(leaf, 0o700, dir_fd=dfd)
        except FileExistsError:
            raise StorageError(f"{p} already exists; not touching it (move it aside)")
        st = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
        return [st.st_dev, st.st_ino]
    finally:
        if own:
            os.close(dfd)


def is_stage(rec, fd):
    """Whether the open folder fd is the staging folder this program made for the volume. It was made beside the local copy,
    on its drive, so its inode number names it there: on the recorded drive, or, for a record of an earlier version
    whose device number is another one by now, on the drive of a copy that's still the one that was made (is_made)."""
    st, want = os.fstat(fd), rec.get("stage_ident")
    if not want or st.st_ino != list(want)[-1]:
        return False
    if drive_of(fd)[0] == rec["drive"] if rec.get("drive") else st.st_dev == list(want)[0]:
        return True
    try:
        copy = walk_dir(rec["path"])
    except OSError:
        return False
    try:
        return bool(rec.get("ident") and os.fstat(copy).st_dev == st.st_dev and is_made(rec, copy))
    finally:
        os.close(copy)


def remove_stage(rec):
    """At volume delete: the staging folder, if it's the one this program made, emptied of what this program made
    (clean_stage) and removed when that leaves it empty. Anything else in it stays, and so does the folder."""
    p = stage_folder(rec)
    try:
        fd = walk_dir(p)
    except FileNotFoundError:
        try:
            look_away(p, rec)
        except Away:
            print(f"  ! {esc(p)}, where its syncs put files together, stays there too: its drive doesn't seem to be connected")
        return
    except OSError:
        return
    try:
        if not is_stage(rec, fd):
            print(f"  ! {esc(p)} isn't the staging folder metacomputer made; left as it is")
            return
        clean_stage(fd, recorded_sessions(rec["name"]))
    finally:
        os.close(fd)
    try:
        dfd, leaf = walk_parent(p)
        try:
            os.rmdir(leaf, dir_fd=dfd)
        finally:
            os.close(dfd)
    except OSError:
        print(f"  ! {esc(p)} holds files metacomputer didn't put there; left as it is")


def open_stage(rec, root1):
    """The staging folder's descriptor: reached without following links, and the folder this program made for
    the volume (is_stage); this user's, 0700, on the shared copy's filesystem. If it's
    gone, it's made again (exclusively) and recorded. A folder there that isn't the recorded one is refused, and
    nothing in it is touched. StorageError otherwise."""
    p = stage_folder(rec)
    try:
        dfd, leaf = walk_parent(p)
    except OSError as e:
        raise StorageError(f"{os.path.dirname(p)} can't be reached without following a link ({e.strerror})")
    try:
        try:
            fd = os.open(leaf, DIR_NOFOLLOW, dir_fd=dfd)
        except FileNotFoundError:
            ident = make_stage(rec, dfd)
            cur = reg_load("volume", rec["name"]) or rec
            cur["stage_ident"] = rec["stage_ident"] = ident
            reg_save("volume", cur)
            fd = os.open(leaf, DIR_NOFOLLOW, dir_fd=dfd)
        except OSError as e:
            raise StorageError(f"the staging folder {p} can't be opened as itself ({e.strerror}); not syncing")
    finally:
        os.close(dfd)
    st = os.fstat(fd)
    if not is_stage(rec, fd):
        os.close(fd)
        raise StorageError(f"{p} isn't the staging folder metacomputer made for this volume (replaced, or made by "
                           "someone else); not syncing, and nothing in it is touched. Move it aside: the next sync "
                           "makes a new one")
    if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077 or st.st_dev != os.fstat(root1).st_dev:
        os.close(fd)
        raise StorageError(f"{p} isn't this user's private folder on the local copy's disk")
    return fd


def stage_base_path(name):
    return os.path.join(s3_dir(name), "stage.json")


def folder_empty(path):
    try:
        with os.scandir(path) as it:
            return not any(not stage_excluded(e.name) for e in it)
    except OSError:
        return False


PC_CASE_SENSITIVE = 11                # <unistd.h>: the disk keeps a.txt and A.txt apart


def one_name_twice(names, disk):
    """The first two of names (files in a bucket, with their folders) that the disk at path disk takes for one, or None."""
    try:
        apart = os.pathconf(disk, PC_CASE_SENSITIVE) == 1
    except OSError:
        apart = False
    seen = {}
    for name in names:
        while name:
            key = unicodedata.normalize("NFD", name) if apart else fold(name)
            if key in seen:
                if seen[key] != name:
                    return seen[key], name
                break                      # (a folder: those above it were looked at with it)
            seen[key] = name
            name = os.path.dirname(name)
    return None


def nothing_recorded(bisync):
    """Whether rclone has no record of a sync in this folder (its .lst listings), or only that of one that found no file on
    either side. It refuses to go on from that one too, so the sync after it is a first one again."""
    for f in os.listdir(bisync):
        if f.endswith(".lst"):
            with open(os.path.join(bisync, f), errors="replace") as fh:
                lines = fh.read(4096).splitlines()        # a comment, then a line for each file
            if not lines or not all(ln.startswith("#") for ln in lines):
                return False
    return True


def resync_keeps(rec):
    """What becomes of the older of two different copies in a resync, in words. rclone can put the bucket's aside only for a
    volume with a prefix (--backup-dir2: a folder in the bucket, outside of what's synced)."""
    if (rec.get("s3") or {}).get("prefix"):
        return "the older one goes to the backup folders"
    return ("an older one on the Mac goes to the backup folder; an older one in the bucket is lost, unless versioning is on there: "
            f"metacomputer volume test {rec['name']} says whether it is")


def s3_sync(rec, reason="manual", force=False, rclone=None, security=None, resync=False, sandbox=True, users_check=None):
    """One sync of an S3 volume, serialized per volume: exchange (shared copy -> sync copy), rclone bisync
    (sync copy <-> bucket), exchange again (sync copy -> shared copy). Never raises; returns {"ok", "summary",
    "conflicts", ...} and records it (last-sync.json, the log, events).
    - The shared copy is checked and reserved first (open_copy_root; a reservation, so no VM can attach a
      read-write folder around it until the sync is done); a copy that was replaced isn't synced.
    - Free space is claimed on each disk written to (space_claims); rclone's transfers are capped to its claim,
      and it's stopped if the disk falls below the reserve anyway.
    - A resync (which picks one side where both changed) runs only when asked for (resync=True), never on its
      own, and the first sync of a copy that already holds files counts as one, unless the bucket is empty.
    - Backups (older versions rclone replaced) are pruned to S3_BACKUP_MAX_GB before and after.
    - users_check (a manual sync's): called under the sync lock and the reservation, before each exchange with the
      shared copy; HoldersUnknown from it stops the sync there, before that exchange writes anything ("refused")."""
    name, b = rec["name"], rec.get("s3") or {}
    d = s3_dir(name)
    out = {"ok": False, "at": now(), "reason": reason, "conflicts": [], "resynced": False, "forced": False}
    turn = root1 = root2 = stage1 = None
    try:
        keys = None
        try:
            turn = take_turn(rec)
            os.makedirs(os.path.join(d, "bisync"), mode=0o700, exist_ok=True)
            base = read_json(stage_base_path(name)) or {}
            if not isinstance(base, dict) or not all(isinstance(base.get(k, {}), dict) for k in ("one", "two")):
                base = {}                 # unreadable: every file counts as changed on both sides (kept, not lost)
            path = rec.get("path", "")
            copy_item = {"kind": "s3", "name": name, "path": path, "rw": False, "exclusive": False,
                         "lock": lock_key("s3copy", path)}
            with reserved([], "s3-sync", [copy_item, stage_item(rec)]):
                if users_check:
                    users_check()
                root1 = open_copy_root(rec)
                root2, sync = open_sync_root(name)
                stage1 = open_stage(rec, root1)
                remember("volume", rec, root1, stage_ident=made_at(stage1)["ident"])
                prior = recorded_sessions(name)
                session = uuid.uuid4().hex[:16]
                atomic_json(stage_sessions_path(name), {"sessions": prior + [session]})   # before any is used
                clean_stage(stage1, prior)
                done = []
                prune_backups(os.path.join(d, "backup"), backup_budget())
                with space_claims([path, sync], f"s3-{name}") as grant:
                    shared_disk = space_pool(path) == space_pool(sync)       # one allocation pool
                    left = {1: grant[path], 2: grant[sync], "_shared": shared_disk}
                    deadline = time.monotonic() + EXCHANGE_MAX
                    ex = Exchange({1: root1, 2: root2}, base, left, deadline, stage1, session,
                                  session_prefixes(prior + [session]))
                    try:
                        out["before"] = ex.run()
                    finally:
                        atomic_json(stage_base_path(name), base)
                        if ex.scanned:
                            done.append(1)
                    rclone = rclone or rclone_bin()
                    keys = s3_keys(name, security)
                    first = nothing_recorded(os.path.join(d, "bisync"))
                    cap = max(left[2], 0)
                    if cap <= 0:
                        raise StorageError("no free space left in this sync's claim for rclone; not syncing")
                    leave_out = ["--exclude", ".DS_Store", "--exclude", "._*", "--exclude", "*.link-removed.txt",
                                 "--exclude", ".metacomputer-*", "--exclude", "*" + PARTIAL]
                    base_args = ["bisync", sync, s3_remote(b), "--workdir", os.path.join(d, "bisync"),
                                 "--conflict-resolve", "newer", "--conflict-loser", "num", "--conflict-suffix", "conflict",
                                 "--suffix-keep-extension", "--resilient", "--recover", "--max-lock", "2m",
                                 "--backup-dir1", os.path.join(d, "backup"), "--max-transfer", f"{cap}B",
                                 "--partial-suffix", PARTIAL, "--fix-case",    # (else a rename by case in the bucket stops it)
                                 *leave_out, "-v"]
                    extra = []
                    if first or resync:
                        extra = ["--resync", "--resync-mode", "newer"]
                        if b.get("prefix"):
                            extra += ["--backup-dir2", f"{REMOTE}:{b['bucket']}/{b['prefix']}.metacomputer-backup"]
                    free_before = free_bytes_path(sync)
                    run = lambda args: run_rclone(args, b, keys, rclone, state=d, sandbox=sandbox,  # noqa: E731
                                                  watch_free=sync)
                    # A bucket can hold two names that are one to a Mac's disk. rclone would write one of the files over the
                    # other in the sync copy, and then in the bucket, so the bucket's names are looked at first. (The slash:
                    # a folder, which rclone needn't find out first, and says why when the store can't be reached.)
                    rc, text = run_rclone(["lsf", "-R", "--files-only", *leave_out, s3_remote(b) + "/"], b, keys, rclone,
                                          state=d, sandbox=sandbox, whole=True)
                    listed = rc == 0                   # (if not, text holds names of files, not only what rclone says)
                    if listed:
                        twice = one_name_twice(text.split("\n"), sync)
                        if twice:
                            raise StorageError(f"the bucket has two names that this Mac's disk takes for one, {twice[0]} and "
                                               f"{twice[1]}, and one would be written over the other. Rename or move one of them "
                                               f"in the bucket, then: metacomputer volume sync {name}")
                        if first and not resync and text.strip("\n") and not folder_empty(sync):
                            raise StorageError(f"the local copy already holds files, and a first sync keeps only the newer one "
                                               f"wherever both sides have a different file ({resync_keeps(rec)}). When you're "
                                               f"ready: metacomputer volume sync {name} --resync")
                        out["resynced"] = bool(extra)
                        rc, text = run(base_args + extra + (["--force"] if force else []))
                        if rc != 0 and "all files were changed" in text and not force and count_files(sync) < SMALL_FOLDER:
                            rc, text = run(base_args + extra + ["--force"])
                            out["forced"] = True
                    used = max(0, free_before - free_bytes_path(sync))
                    left[2] -= used
                    if shared_disk:
                        left[1] -= used
                    log = os.open(os.path.join(d, "rclone.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                                  | os.O_CLOEXEC, 0o600)
                    try:
                        os.write(log, f"--- {out['at']} {reason} (exit {rc})\n{text[-200000:]}\n".encode())
                    finally:
                        os.close(log)
                    out["conflicts"] = conflicts_in(text) if listed else []
                    out["ok"] = rc == 0
                    if rc == 0:
                        out["summary"] = ("first sync with" if first else "synced with") \
                            + f" s3://{b['bucket']}/{b.get('prefix') or ''}"
                    else:
                        why = [l for l in text.splitlines() if "ERROR" in l or "Failed" in l or "abort" in l.lower()
                               or "stopped" in l]
                        out["error"] = (why or text.strip().splitlines()[-1:] or ["rclone failed"])[-1][:300]
                        hint = ""
                        if listed and "--resync" in text and "must run" in text.lower():
                            hint = (f"; rclone needs a resync, which keeps only the newer one wherever both sides have a "
                                    f"different file ({resync_keeps(rec)}). When you're ready: metacomputer volume sync "
                                    f"{name} --resync")
                        elif listed and "all files were changed" in text:
                            hint = f"; if every file really changed, metacomputer volume sync {name} --force"
                        out["summary"] = f"sync failed ({out['error']})" + hint
                    # Whatever rclone managed (all of it, part, nothing) reaches the shared copy the same way.
                    if users_check:
                        users_check()
                    back = Exchange({1: root1, 2: root2}, base, left, time.monotonic() + EXCHANGE_MAX, stage1, session)
                    try:
                        after = back.run()
                    finally:
                        atomic_json(stage_base_path(name), base)
                    out["after"] = after
                    out["quarantined"] = after["to_vm"]
                    out["conflicts"] += [c for c in out["before"]["conflicts"] + after["conflicts"]
                                         if c not in out["conflicts"]]
                    # (Also what only the first exchange left: it's in the sync copy by now, but the bucket hasn't got it.)
                    skipped = list(dict.fromkeys(ex.skipped + back.skipped))
                    out["skipped"] = skipped[:20]
                    if out["ok"] and out["conflicts"]:
                        out["summary"] += f"; {len(out['conflicts'])} conflict(s): both copies kept"
                    if out["ok"] and skipped:
                        out["summary"] += f"; {len(skipped)} file(s) not synced"
        except (StorageError, ProtectionFailure) as e:
            out["ok"] = False
            out["error"] = str(e)
            out["refused"] = isinstance(e, HoldersUnknown)
            out["summary"] = f"not synced: {e}"
        except OSError as e:
            out["ok"] = False
            out["error"] = f"{e.strerror or e}"
            out["summary"] = f"not synced: {out['error']}"
        if turn is not None:              # (without it, another sync or the volume's delete may be at work there)
            try:
                prune_backups(os.path.join(d, "backup"), backup_budget())
            except OSError:
                pass                      # (the next sync begins with it, and fails while it can't be done)
        try:
            # (without its turn, only while the volume is still this one, and can't be deleted: see take_turn)
            with nullcontext() if turn is not None else GlobalLock():
                if (turn is not None or same_volume(rec)) and os.path.isdir(d):
                    atomic_json(os.path.join(d, "last-sync.json"), out)
        except (OSError, HoldersUnknown):
            pass
        if out["conflicts"]:
            emit("task", "s3_conflict", f"S3 volume '{name}': {len(out['conflicts'])} file(s) changed on both sides; both "
                 "copies kept (the older one with a .conflictN name)", "warn",
                 data={"volume": name, "files": out["conflicts"][:10]}, origin="watcher" if reason == "interval" else "cli")
        if not out["ok"] and reason != "manual":
            emit("task", "s3_sync_failed", f"S3 volume '{name}' didn't sync ({reason})", "error",
                 data={"volume": name, "reason": reason, "error": out.get("error", "")[:200]},
                 action=f"metacomputer volume sync {name}", origin="watcher" if reason == "interval" else "cli")
        return out
    finally:
        if stage1 is not None:
            try:
                clean_stage(stage1, prior + [session])
                if done:                  # the sync copy was scanned: earlier sessions' leftovers there are gone
                    atomic_json(stage_sessions_path(name), {"sessions": []})
            except (OSError, NameError):
                pass
        for fd in (root1, root2, stage1):
            if fd is not None:
                os.close(fd)
        if turn is not None:
            fcntl.flock(turn, fcntl.LOCK_UN)
            os.close(turn)


def conflicts_in(text):
    """Files bisync kept twice in this run: changed on both sides and with a copy renamed .conflictN (it
    also warns about a file that changed on both sides but ended up identical, and keeps one copy)."""
    both = re.findall(r"New or changed in both paths\s*-\s*(\S.*)$", text, re.M)
    renamed = [os.path.basename(r.strip()) for r in re.findall(r"Renaming Path[12] copy\s*-\s*(\S.*)$", text, re.M)]
    out = []
    for n in both:
        stem = os.path.splitext(os.path.basename(n.strip()))[0]
        if any(r.startswith(stem + ".conflict") for r in renamed) and n.strip() not in out:
            out.append(n.strip())
    return out[:50]


def count_files(root):
    n = 0
    for _, _, fs in os.walk(root):
        n += len(fs)
        if n >= SMALL_FOLDER:
            break
    return n


def take_sync_lock(it, vm, lab, pid):
    """One VM at a time keeps a volume in sync (others attach the same local copy without syncing)."""
    lk = {"kind": "s3sync", "name": it["name"], "path": it["path"], "lock": lock_key("s3sync", it["path"])}
    try:
        acquire([lk], vm, lab, pid)
        return True
    except StorageError:
        return False


def create_s3(a):
    if a.size or a.folder:
        raise StorageError("an S3 volume takes --bucket and --endpoint (and --region, --prefix, --dir), not --size or --folder")
    if not a.bucket or not BUCKET_RE.match(a.bucket) or ".." in a.bucket:
        raise StorageError("--bucket: an S3 bucket name (3-63 lowercase letters, digits, dots and dashes)")
    if not a.endpoint or not ENDPOINT_RE.match(a.endpoint):
        raise StorageError("--endpoint: a URL like https://s3.us-east-1.amazonaws.com, "
                           "https://ACCOUNT.r2.cloudflarestorage.com or http://127.0.0.1:9000")
    if a.region and not REGION_RE.match(a.region):
        raise StorageError("--region: like us-east-1 (or auto for R2)")
    prefix = (a.prefix or "").strip("/")
    if prefix and (not PREFIX_RE.match(prefix) or ".." in prefix.split("/")):
        raise StorageError("--prefix: folder names of letters, digits, . _ - separated by /")
    kept = s3_dir(a.name)
    if os.path.lexists(kept):
        raise StorageError(f"{kept} is still there, the private folder of an earlier volume '{a.name}'. A new one by that name would "
                           "go by what's in it, and could delete files that were never in it. Its backup folder has the older "
                           "versions that the syncs kept: take out what you want, move the folder away, then run this again")
    d, create = destination("volumes", a.dir, "copy")
    dfd = None
    leaf = a.name + ".noindex"
    local = os.path.join(d, leaf)
    # A local copy is meant to be shared, so a registered folder above it is fine; what isn't is a folder a VM
    # has read-write around it right now (the reservation refuses that), or a refused place (check_shareable_id).
    copy_item = {"kind": "s3", "name": a.name, "path": local, "rw": False, "exclusive": False,
                 "lock": lock_key("s3copy", local)}
    endpoint = a.endpoint.rstrip("/")
    host = re.sub(r"^https?://", "", endpoint).split(":")[0]
    b = {"bucket": a.bucket, "endpoint": endpoint, "region": a.region or "", "prefix": prefix,
         "provider": provider_for(endpoint)}
    try:
        # The staging folder beside the copy is reserved too: no VM may have a folder (even read-only) holding it.
        with reserved([], "create", [copy_item, stage_item({"name": a.name, "path": local})]):
            dfd = open_destination(d, create)
            d = fd_path(dfd)
            local = os.path.join(d, leaf)
            try:
                os.mkdir(leaf, 0o755, dir_fd=dfd)
            except FileExistsError:
                raise StorageError(f"{local} already exists; not touching it")
            lfd = os.open(leaf, DIR_NOFOLLOW, dir_fd=dfd)
            try:
                made = made_at(lfd)
            finally:
                os.close(lfd)
            try:
                real, ident = check_shareable_id(local)
                if list(ident) != made["ident"]:
                    raise StorageError(f"{local} changed while it was made")
                stage_ident = make_stage({"name": a.name, "path": real}, dfd)
            except StorageError:
                os.rmdir(leaf, dir_fd=dfd)
                raise
            # Identities recorded, inside the reservation: every sync and start checks the copy and its staging
            # folder are still these (open_copy_root, open_stage).
            reg_save("volume", {"name": a.name, "kind": "s3", "path": real, **made,
                                "stage_ident": stage_ident, "s3": b, "created": now()})
    finally:
        if dfd is not None:
            os.close(dfd)
    print(f"volume '{a.name}': s3://{a.bucket}/{prefix} at {endpoint}, kept in step with the local copy "
          f"{esc(real)} (visible in Finder; the VM sees only that folder; rclone works on a private copy in "
          f"{esc(os.path.join(s3_dir(a.name), 'sync'))}, which no VM ever sees)")
    if endpoint.startswith("http://") and host not in ("127.0.0.1", "localhost", "::1"):
        print("  ! the endpoint is plain http: keys sign each request, but the files travel unencrypted")
    print(f"Next, in your own terminal: metacomputer volume keys {a.name}   (asks for the access key ID and secret; "
          f"they go into the macOS Keychain)")
    print(f"Then: metacomputer volume test {a.name}, and VOLUMES={a.name} (read-only) or {a.name}:rw in the config")
    note_rebuild()
    return 0


def cmd_volume_keys(a):
    rec = reg_load("volume", check_name(a.name))
    if not rec or rec.get("kind") != "s3":
        raise StorageError(f"no S3 volume named {a.name} (metacomputer volume list)")
    import owners
    if not owners.at_user_terminal((0,)):
        raise StorageError("volume keys asks for the keys at your terminal; run it in your own terminal, not through "
                           "Claude Code, Codex or a script (keys never go on a command line)")
    svc = keychain_service(a.name)
    for what, label in (("access_key_id", "access key ID"), ("secret_access_key", "secret access key")):
        print(f"The {label} for s3://{rec['s3']['bucket']} (macOS asks twice; nothing shows as you type):", flush=True)
        r = subprocess.run([SECURITY, "add-generic-password", "-U", "-s", svc, "-a", what,
                            "-l", f"metacomputer S3 volume {a.name}: {label}", "-w"])
        if r.returncode != 0:
            raise StorageError(f"the {label} wasn't stored (security exited {r.returncode})")
    print(f"keys for '{a.name}' are in your login Keychain (service {svc}); check them: metacomputer volume test {a.name}")
    return 0


def cmd_volume_test(a):
    rec = reg_load("volume", check_name(a.name))
    if not rec or rec.get("kind") != "s3":
        raise StorageError(f"no S3 volume named {a.name} (metacomputer volume list)")
    b = rec["s3"]
    rclone = rclone_bin()
    print(f"  ✓ rclone {env('RCLONE_VERSION')} (pinned, verified)")
    keys = s3_keys(a.name)
    print("  ✓ keys in the Keychain")
    rc, text = run_rclone(["lsf", s3_remote(b), "--max-depth", "1"], b, keys, rclone, timeout=60, state=s3_dir(a.name))
    if rc != 0:
        why = [l for l in text.splitlines() if l.strip()][-1:] or ["no answer"]
        raise StorageError(f"listing s3://{b['bucket']}/{b.get('prefix') or ''} failed: {esc(why[0][:300])}")
    print(f"  ✓ the endpoint answers and the keys may list s3://{b['bucket']}/{b.get('prefix') or ''}")
    probe = f".metacomputer-test-{uuid.uuid4().hex[:12]}"
    target = s3_remote(b) + "/" + probe
    rc, text = run_rclone(["rcat", target], b, keys, rclone, timeout=60, stdin="metacomputer volume test\n", state=s3_dir(a.name))
    rc2, _ = run_rclone(["deletefile", target], b, keys, rclone, timeout=60, state=s3_dir(a.name)) if rc == 0 else (1, "")
    if rc != 0:
        raise StorageError(f"the keys can't write to the bucket: {esc((text.strip().splitlines() or [''])[-1][:300])}")
    print("  ✓ the keys may write" + ("" if rc2 == 0 else " (but the test object couldn't be deleted: " + probe + ")"))
    rc, text = run_rclone(["backend", "versioning", f"{REMOTE}:{b['bucket']}"], b, keys, rclone, timeout=60, state=s3_dir(a.name))
    state = text.strip().splitlines()[-1].strip().strip("\"") if rc == 0 and text.strip() else ""
    if state == "Enabled":
        print("  ✓ bucket versioning is on: every change on the bucket's side keeps the earlier version")
    elif state:
        print(f"  ! bucket versioning is {state}: turn it on, so an overwrite or delete synced from the VM can be undone")
    else:
        print("  ! couldn't read the bucket's versioning (this store may not support it); with versioning on, an "
              "overwrite or delete synced from the VM can be undone")
    return 0


def _related(a, b):
    """Two paths of which one is the other or inside it, compared as the filesystem compares names, links resolved."""
    try:
        a, b = os.path.realpath(a), os.path.realpath(b)
    except (OSError, ValueError, TypeError):
        return False
    return inside(a, b) or inside(b, a)


def volume_users(name, path=None):
    """(VM, checkout) of every computer that has the volume, or what's inside or around its folder, attached now: the
    live records of its holders (an attached disk, a shared folder, an S3 copy kept in sync, a folder volume whose path
    is the copy, inside it or holding it), never a command's own operation record. Records that can't be read raise
    HoldersUnknown (all_locks(strict=True)), and so does one that may be the volume's whose holder can't be told: no VM,
    or a process that may be alive (holder_state "unknown"). Only a holder whose process is certainly gone is left out."""
    out = set()
    for r in all_locks(strict=True):
        vm = r.get("vm")
        if isinstance(vm, str) and vm.startswith(OPERATION):
            continue
        rname, rpath = r.get("name"), r.get("path")
        if not (rname == name or (path and isinstance(rpath, str) and rpath and _related(rpath, path))):
            if isinstance(rname, str) and rname and (not path or isinstance(rpath, str)):
                continue                # another volume's
        if not isinstance(vm, str) or not vm:
            raise record_unknown(os.path.join(state_home(), "locks", r["_file"]), "it names no VM")
        state = holder_state(r)
        if state == "unknown":
            raise HoldersUnknown(f"whether the holder of the storage lock record {r['_file']} (VM '{vm}', process "
                                 f"{r.get('pid')!r}) is still running can't be told")
        if state == "alive":
            out.add((vm, str(r.get("lab") or "")))
    return out


def _who(pairs):
    """PAIRS with each checkout spelled one way (its real path; "" is this one)."""
    return {(vm, os.path.realpath(lab) if lab else lab_root()) for vm, lab in pairs}


def gate_computers(pairs):
    """The handoff gate (lib/handoff_gate.py) of every computer in PAIRS ((VM, checkout); a checkout "" is this one):
    each told from its checkout's settings (labconfig.computers), this command's own VM as main() told it, all taken in
    one order (wait_or_hold_all). One that can't be told refuses (exit 4): its handoff can't be checked."""
    import handoff_gate
    dirs = []
    for vm, lab in sorted(pairs):
        root = os.path.realpath(lab) if lab else lab_root()
        if vm == vm_name() and root == lab_root():
            dirs.append(handoff_gate.owners_dir_for(name=vm, run_dir=os.environ.get("MCOMP_RUN_DIR")))
            continue
        try:
            comp = next((c for c in labconfig.computers(root) if c["name"] == vm and c["run_dir"]), None)
        except Exception:       # noqa: BLE001  (its checkout's settings can't be read)
            comp = None
        if comp is None:
            handoff_gate.refuse(f"VM '{vm}'{'' if root == lab_root() else f' (from {lab})'} uses this volume, but its "
                                "settings aren't in a checkout this can read, so its handoff can't be checked; nothing "
                                "was done")
        dirs.append(os.path.join(comp["run_dir"], "owners"))
    handoff_gate.wait_or_hold_all(dirs)


def cmd_volume_sync(a):
    rec = reg_load("volume", check_name(a.name))
    if not rec or rec.get("kind") != "s3":
        raise StorageError(f"no S3 volume named {a.name} (metacomputer volume list)")
    # What it syncs is what the computers that have it attached see (the copy, a folder inside it or around it): each
    # of them waits during its handoff, not only the one this command was run for (held by main() already). Who they are
    # is read again under the sync's own lock, before each exchange with the copy: one that attached meanwhile (whose
    # handoff wasn't checked) stops it there, with exit 4; no dispatch lock is taken after the sync lock.
    import handoff_gate
    try:
        gated = _who({(vm_name(), "")} | volume_users(rec["name"], rec.get("path")))
    except HoldersUnknown as e:
        handoff_gate.refuse(f"which computers' handoffs to check for volume '{rec['name']}' can't be told, so nothing "
                            f"was done: {e}")
    gate_computers(gated)

    def same_users():
        now_ = _who(volume_users(rec["name"], rec.get("path")))
        if not now_ <= gated:
            raise HoldersUnknown("a computer attached it meanwhile (" + ", ".join(sorted(v for v, _ in now_ - gated))
                                 + "), whose handoff this didn't check; run it again")
    r = s3_sync(rec, reason="manual", force=a.force, resync=a.resync, users_check=same_users)
    if r.get("refused"):
        handoff_gate.refuse(f"volume '{rec['name']}' wasn't synced on: {r.get('error')}")
    print(("  ✓ " if r["ok"] else "  ! ") + esc(r["summary"]))
    for c in r["conflicts"][:20]:
        print(f"    conflict: {esc(c)} (both copies kept)")
    for c in r.get("skipped", []):
        print(f"    not synced: {esc(c)} (it's being changed or can't be read, it or its folder is locked or can't be written to, or "
              "something else has its name on the other side; the next sync tries again)")
    return 0 if r["ok"] else 1


# --- read-write folders: the watcher ---------------------------------------------------------
# While a VM has a Mac folder read-write, everything it writes there is on the Mac. Measured
# through Apple's virtiofs (docs/storage.md): the VM can create links to anywhere, FIFOs and hard
# links, and list, remove or rewrite any extended attribute, com.apple.quarantine included (a value
# with the "user approved" flag lets an unsigned binary run). So, every few seconds, the watcher
# compares the folder with what it saw before: a new or changed file or folder gets (back) the
# quarantine attribute, so Gatekeeper checks it like a download; a link whose target resolves
# outside the folder is replaced by a note; a FIFO, socket or device is removed; set-id bits go.
# What was there before the VM booted is left alone (that was the Mac's).
QUARANTINE = "com.apple.quarantine"
QUAR_OK = re.compile(rb"^0081;[0-9a-f]{8};metacomputer;\Z")
XATTR_NOFOLLOW = 0x0001
WATCH_EVERY = 2.0


class ProtectionFailure(Exception):
    """The watcher can't cover a read-write folder completely (too many entries or too deep, unreadable, an
    attribute that won't stick, the Mac's disk nearly full): protection fails loudly and the VM is stopped."""


MAX_DEPTH = 128


def watch_limit():
    """MAX_WATCH; MCOMP_WATCH_MAX can only lower it (the tests use that)."""
    v = os.environ.get("MCOMP_WATCH_MAX", "")
    return min(MAX_WATCH, int(v)) if v.isdigit() else MAX_WATCH


PASS_MAX = 300.0             # seconds one pass over the read-write folders may take
STALL_MAX = 60.0             # seconds the supervisor waits for the watcher to show progress
SUPERVISE_EVERY = 0.5        # how often the supervisor checks free space and progress


def _lower_only(var, ceiling):
    """A limit the environment can only lower (the tests use that)."""
    try:
        v = float(os.environ.get(var, ""))
    except ValueError:
        return ceiling
    return min(ceiling, v) if v > 0 else ceiling


def pass_limit():
    return _lower_only("MCOMP_WATCH_PASS_MAX", PASS_MAX)


def stall_limit():
    return _lower_only("MCOMP_WATCH_STALL_MAX", STALL_MAX)


_HEART = {"fd": None, "last": 0.0}


def beat():
    """Tell the supervisor the watcher is making progress (a byte down its pipe, at most four times a
    second). A supervisor that's gone is a ProtectionFailure: nothing would stop the VM if the watcher died."""
    fd = _HEART["fd"]
    if fd is None or threading.current_thread() is not threading.main_thread():
        return                                   # a sync thread's progress isn't the watcher's
    t = time.monotonic()
    if t - _HEART["last"] < 0.25:
        return
    _HEART["last"] = t
    try:
        os.write(fd, b".")
    except BlockingIOError:
        pass
    except OSError as e:
        raise ProtectionFailure(f"the watcher's supervisor is gone ({e.strerror})")


def reserve_bytes():
    try:
        gb = float(env("IMPORT_MIN_FREE_GB", "10") or 10)
    except ValueError:
        gb = 10.0
    return int(max(gb, 0) * (1 << 30))


def free_bytes_at(fd):
    st = os.fstatvfs(fd)
    return st.f_bavail * st.f_frsize


def _xlibc():
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    for fn, first in (("getxattr", ctypes.c_char_p), ("setxattr", ctypes.c_char_p),
                      ("fgetxattr", ctypes.c_int), ("fsetxattr", ctypes.c_int)):
        f = getattr(libc, fn)
        f.argtypes = [first, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        f.restype = ctypes.c_ssize_t if fn.endswith("getxattr") else ctypes.c_int
    return libc


def get_xattr(path, name):
    """An attribute of the file at path itself (links not followed). For reports and tests: the watcher uses
    descriptors."""
    buf = ctypes.create_string_buffer(256)
    n = _xlibc().getxattr(path.encode(), name.encode(), buf, 256, 0, XATTR_NOFOLLOW)
    return None if n < 0 else buf.raw[:n]


def set_xattr(path, name, value):
    if _xlibc().setxattr(path.encode(), name.encode(), value, len(value), 0, XATTR_NOFOLLOW) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), path)


def fget_xattr(fd, name):
    buf = ctypes.create_string_buffer(256)
    n = _xlibc().fgetxattr(fd, name.encode(), buf, 256, 0, 0)
    return None if n < 0 else buf.raw[:n]


def fsetxattr_fd(fd, name, value):
    if _xlibc().fsetxattr(fd, name.encode(), value, len(value), 0, 0) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def quarantine_value():
    return f"0081;{int(time.time()):08x};metacomputer;".encode()


def ensure_quarantine_fd(fd):
    """The open file or folder carries our quarantine value, exactly; True when it had to be set. A file the
    VM made unwritable gets its owner's write bit back first (the owner may always change the mode)."""
    v = fget_xattr(fd, QUARANTINE)
    if v is not None and QUAR_OK.match(v):
        return False
    try:
        fsetxattr_fd(fd, QUARANTINE, quarantine_value())
    except OSError as e:
        if e.errno not in (errno.EACCES, errno.EPERM):
            raise ProtectionFailure(f"couldn't set the quarantine attribute ({e.strerror})")
        st = os.fstat(fd)
        os.fchmod(fd, stat.S_IMODE(st.st_mode) | (0o700 if stat.S_ISDIR(st.st_mode) else 0o600))
        try:
            fsetxattr_fd(fd, QUARANTINE, quarantine_value())
        except OSError as e2:
            raise ProtectionFailure(f"couldn't set the quarantine attribute ({e2.strerror})")
    return True


def ensure_quarantine(path):
    """By path, for a file this program made (a note); never through a folder the VM controls."""
    fd = os.open(path, FILE_NOFOLLOW)
    try:
        return ensure_quarantine_fd(fd)
    finally:
        os.close(fd)


def _sig(st):
    return (stat.S_IFMT(st.st_mode), st.st_mode, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _stat_at(dfd, name):
    """lstat relative to a folder descriptor; a folder the VM left without search permission gets it back."""
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except PermissionError:
        os.fchmod(dfd, stat.S_IMODE(os.fstat(dfd).st_mode) | 0o700)
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)


def _as_listed(dfd, name, st):
    """Whether name in dfd is still the entry st describes: not one the VM removed since it was listed, or put
    something else in the place of."""
    try:
        now_ = _stat_at(dfd, name)
    except FileNotFoundError:
        return False
    return (now_.st_dev, now_.st_ino, stat.S_IFMT(now_.st_mode)) == (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def _on_entry(dfd, name, st, act, permit):
    """act(), a call on name in dfd; None when that's no longer the entry st describes. Programs in the VM remove and
    replace files all the time, so that's no failure: the next pass sees what's there then. An act the VM's mode bits
    deny runs once more after permit(), which gives the owner's back."""
    denied = False
    while True:
        try:
            return act()
        except OSError as e:
            if not _as_listed(dfd, name, st):
                return None
            if denied or not isinstance(e, PermissionError):
                raise
        denied = True
        try:
            permit()
        except FileNotFoundError:
            return None


def _open_at(dfd, name, st, flags):
    """Open name in dfd without following links; None when it's no longer the entry st describes (_on_entry). An entry
    the VM made unreadable gets its owner's bits back."""
    fd = _on_entry(dfd, name, st, lambda: os.open(name, flags, dir_fd=dfd),
                   lambda: os.chmod(name, stat.S_IMODE(st.st_mode) | (0o700 if flags & os.O_DIRECTORY else 0o600),
                                    dir_fd=dfd, follow_symlinks=False))
    if fd is None:
        return None
    fst = os.fstat(fd)
    if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)
        return None
    return fd


def _permit_folder(dfd):
    os.fchmod(dfd, stat.S_IMODE(os.fstat(dfd).st_mode) | 0o700)


def _readlink_at(dfd, name, st):
    """Where the link leads, as text; None when it's no longer the entry st describes."""
    return _on_entry(dfd, name, st, lambda: os.readlink(name, dir_fd=dfd), lambda: _permit_folder(dfd))


def _remove_at(dfd, name, st):
    """Take the entry st describes out of dfd, from a folder the VM made read-only too. False, and nothing taken out,
    when something else has its name by now."""
    def remove():
        if not _as_listed(dfd, name, st):
            return False
        os.unlink(name, dir_fd=dfd)
        return True
    return bool(_on_entry(dfd, name, st, remove, lambda: _permit_folder(dfd)))


def link_escapes(rel, target, rootcanon=None):
    """Whether a link at rel (inside the folder) with this target could lead out of it, from the text alone (no
    lookups, so nothing the VM changes meanwhile matters). Only one shape is kept: a relative target whose ".."
    steps all come first, no more of them than the link's own depth, then names going down. Why that holds for
    chains of links: the kernel resolves ".." from the real folder it has reached, and the link sits in a real
    folder at that depth, so its leading ".." steps stay inside; after them it only goes down, and each link met
    on the way down is held to the same rule from its own real folder. Anything else goes: an absolute target
    (the Mac's paths aren't the VM's; "ROOT/../.." names a way out), and a ".." after a name (with a -> ".",
    "a/../outside" climbs out of the folder however each link looks on its own)."""
    if not target or target.startswith("/") or "\0" in target:
        return True
    depth = rel.count("/")                      # folders between the share's root and the link
    ups, down = 0, False
    for c in target.split("/"):
        if c in ("", "."):
            continue
        if c == "..":
            if down:
                return True
            ups += 1
        else:
            down = True
    return ups > depth


def _note_at(dfd, name, target):
    shown = esc(target)[:500]
    try:
        fd = os.open(name + ".link-removed.txt", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o644, dir_fd=dfd)
    except OSError:
        return
    try:
        os.write(fd, ("metacomputer removed a symbolic link the VM made here: it pointed outside this shared folder,\n"
                      f"to {shown!r}, where a program on the Mac following it would have left the folder.\n").encode())
        try:
            fsetxattr_fd(fd, QUARANTINE, quarantine_value())
        except OSError:
            pass
    finally:
        os.close(fd)


def open_root(path, ident=None):
    """The folder's descriptor, checked to be the folder that was checked (device and inode)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    st = os.fstat(fd)
    if ident is not None and [st.st_dev, st.st_ino] != list(ident):
        os.close(fd)
        raise ProtectionFailure(f"{path} is no longer the folder that was checked")
    return fd


def walk_fd(rootfd, visit, limit=None, deadline=None):
    """Every entry under rootfd, through descriptors: visit(dirfd, name, rel, st) is called for each, and
    returns a folder descriptor to enter (which walk_fd closes) or None. Entries are counted as the folder is
    listed, so a folder with millions of entries fails at the limit instead of being read whole first. Over
    limit entries, MAX_DEPTH levels, or past deadline (time.monotonic()) is a ProtectionFailure."""
    limit = limit or watch_limit()
    count = [0]

    def check():
        if deadline is not None and time.monotonic() > deadline:
            raise ProtectionFailure("a pass over the folder ran past its time limit")
        beat()

    def listing(dfd):
        try:
            it = os.scandir(dfd)
        except PermissionError:
            os.fchmod(dfd, stat.S_IMODE(os.fstat(dfd).st_mode) | 0o700)
            it = os.scandir(dfd)
        names = []
        with it:
            for e in it:
                count[0] += 1
                if count[0] > limit:
                    raise ProtectionFailure(f"over {limit} files and folders, more than the watcher covers")
                check()
                names.append(e.name)
        return names

    def walk(dfd, rel, depth):
        if depth > MAX_DEPTH:
            raise ProtectionFailure(f"folders nested more than {MAX_DEPTH} deep")
        for n in listing(dfd):
            check()
            r = f"{rel}/{n}" if rel else n
            try:
                st = _stat_at(dfd, n)
            except FileNotFoundError:
                continue
            cfd = visit(dfd, n, r, st)
            if cfd is not None:
                try:
                    walk(cfd, r, depth + 1)
                finally:
                    os.close(cfd)
    walk(rootfd, "", 0)


def snapshot(path, ident=None):
    """What a read-write folder holds before the VM boots: {relative path: signature}."""
    fd = open_root(path, ident)
    out = {}
    try:
        def visit(dfd, n, r, st):
            out[r] = _sig(st)
            return _open_at(dfd, n, st, DIR_NOFOLLOW) if stat.S_ISDIR(st.st_mode) else None
        walk_fd(fd, visit)
    finally:
        os.close(fd)
    return out


def walk_sigs(root, limit=None):
    """snapshot() without the identity check; None past the limit (kept for callers that only report)."""
    try:
        return snapshot(root) if limit is None else _snapshot_limited(root, limit)
    except ProtectionFailure:
        return None


def _snapshot_limited(root, limit):
    fd = open_root(root)
    out = {}
    try:
        def visit(dfd, n, r, st):
            out[r] = _sig(st)
            return _open_at(dfd, n, st, DIR_NOFOLLOW) if stat.S_ISDIR(st.st_mode) else None
        walk_fd(fd, visit, limit)
    finally:
        os.close(fd)
    return out


def protect_fd(rootfd, rootcanon, prev, ours, stats, deadline=None, last=False):
    """One pass over a read-write folder, every action relative to a folder descriptor opened without
    following links, so a folder the VM swaps for a link mid-pass leads nowhere. Entries unchanged since the
    VM booted are left alone; everything else gets the quarantine attribute, verified through its own
    descriptor on every pass (so one the VM strips right after it was set is put back next time); links out
    of the folder become notes; FIFOs, sockets and devices go; set-id bits go. An entry that vanished or became
    another since it was listed is left out, for the next pass. last: the VM is gone, and can't fill the disk any more.
    Returns (picture, links, special); raises ProtectionFailure when the pass can't cover the folder."""
    if not last and free_bytes_at(rootfd) < reserve_bytes():
        raise ProtectionFailure(f"the Mac's disk has less than {reserve_bytes() >> 30} GB free (IMPORT_MIN_FREE_GB); "
                                "a read-write folder could fill it")
    cur, links, special = {}, [], []

    def quarantine(fd, r, dfd, n, st):
        """Whether the entry has the attribute now; False when it's gone, or another by now."""
        try:
            put = ensure_quarantine_fd(fd)
        except ProtectionFailure:
            if _as_listed(dfd, n, st):
                raise
            return False
        if put:
            stats["restored" if r in ours else "quarantined"] += 1
        ours.add(r)
        return True

    def visit(dfd, n, r, st):
        sig = _sig(st)
        untouched = r not in ours and prev.get(r) == sig
        t = stat.S_IFMT(st.st_mode)
        if t == stat.S_IFLNK:
            if not untouched:
                target = _readlink_at(dfd, n, st)
                if target is None:
                    return None
                if link_escapes(r, target, rootcanon):
                    if not _remove_at(dfd, n, st):
                        return None
                    _note_at(dfd, n, target)
                    links.append((r, target))
                    stats["links_removed"] += 1
                    return None
            cur[r] = sig
            return None
        if t == stat.S_IFDIR:
            cfd = _open_at(dfd, n, st, DIR_NOFOLLOW)
            if cfd is None:
                return None
            if not untouched:
                if not quarantine(cfd, r, dfd, n, st):
                    os.close(cfd)
                    return None
                cur[r] = _sig(os.fstat(cfd))
            else:
                cur[r] = sig
            return cfd
        if t == stat.S_IFREG:
            if untouched:
                cur[r] = sig
                return None
            ffd = _open_at(dfd, n, st, FILE_NOFOLLOW)
            if ffd is None:
                return None
            try:
                fst = os.fstat(ffd)
                if fst.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    os.fchmod(ffd, stat.S_IMODE(fst.st_mode) & ~(stat.S_ISUID | stat.S_ISGID))
                if quarantine(ffd, r, dfd, n, st):
                    cur[r] = _sig(os.fstat(ffd))
            finally:
                os.close(ffd)
            return None
        if not _remove_at(dfd, n, st):               # FIFO, socket, device
            return None
        special.append(r)
        stats["special_removed"] += 1
        return None
    walk_fd(rootfd, visit, deadline=deadline)
    return cur, links, special


def protect_path(root, prev, ours, stats, ident=None):
    """protect_fd on a folder given by path (opened and checked once)."""
    fd = open_root(root, ident)
    try:
        return protect_fd(fd, canon(root, directory=True)[0], prev, ours, stats)
    finally:
        os.close(fd)


protect = protect_path


def watcher_pid_path():
    return os.path.join(run_dir(), "storage-watcher.pid")


def watch_stats_path():
    return os.path.join(run_dir(), "storage-watch.json")


def lume_pid():
    try:
        return int(open(os.path.join(run_dir(), "lume.pid")).read().strip())
    except (OSError, ValueError):
        return 0


def command_of(pid):
    """A process's command line: the kernel's (this account's processes), else ps's; "" when neither can say."""
    import procinfo
    args = procinfo.argv(pid)
    try:
        return " ".join(args) if args else (procinfo.field(pid, "command", ps="ps", timeout=10) or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def stop_vm(vm_pid, vm_start, grace=10.0):
    """Power the VM off from the Mac: end its `lume run` process (Virtualization.framework runs in it) with
    SIGTERM, then SIGKILL after grace seconds, unless that process is gone (its pid names none, or another by now).
    Never asks the guest anything. When it can't be told whether it's still that process, it's ended anyway:
    protection that can't check fails closed."""
    import procinfo
    import signal
    if type(vm_pid) is not int or vm_pid <= 1 or procinfo.whether(vm_pid, vm_start) == procinfo.GONE:
        return False                        # (0 and below would signal whole groups of processes)
    try:
        os.kill(vm_pid, signal.SIGTERM)
    except OSError:
        return False
    end = time.monotonic() + grace
    while time.monotonic() < end:
        if procinfo.whether(vm_pid, vm_start) == procinfo.GONE:
            return True
        time.sleep(0.2)
    try:
        os.kill(vm_pid, signal.SIGKILL)
    except OSError:
        pass
    return True


def fail_closed(reason, vm_pid, vm_start, stats, folders, origin="watcher"):
    """Protection failed: the VM is stopped first, from the Mac, before anything that could itself fail (a
    full disk can make writing the stats raise); then, each on its own and best effort, the stats, a line in
    the log and the event."""
    try:
        stop_vm(vm_pid, vm_start)
    except BaseException:  # noqa: BLE001 - nothing may keep the reports from running
        pass
    for report in (lambda: atomic_json(watch_stats_path(), dict(stats, failed=reason), mode=0o644),
                   lambda: print(f"metacomputer: storage protection failed: {esc(reason)}; the VM was stopped",
                                 file=sys.stderr, flush=True),
                   lambda: emit("security", "storage_protection_failed",
                                f"Protection of a read-write folder failed ({reason[:200]}); the VM {vm_name()} was "
                                "stopped", "error", data={"reason": reason[:300], "folders": list(folders)},
                                action="metacomputer stop, then look at the folder (and storage-watcher.log) before "
                                "starting again", origin=origin)):
        try:
            report()
        except BaseException:  # noqa: BLE001
            pass


def vm_gone(vm_pid, vm_start):
    """The VM's process is certainly gone: there's no VM left to stop, nor to protect a folder from."""
    import procinfo
    return procinfo.whether(vm_pid, vm_start) == procinfo.GONE


NO_PROGRESS = "the watcher showed no progress"


def supervise(rfd, vm_pid, vm_start, root_fds):
    """The watcher's supervisor: a child process forked before the watcher's first pass, apart from it. It
    stops the VM from the Mac when the watcher ends without saying it finished (killed, crashed), shows no
    progress for STALL_MAX seconds (stuck in a pass), or when a read-write folder's disk drops below the
    reserve (checked every SUPERVISE_EVERY seconds, whatever the scans are doing). Returns the reason it
    stopped the VM (or is to), or None. Once the VM is gone, only a watcher that's stuck is a reason: one that ended
    early left its last pass to be made late (check_late)."""
    import select
    last, done, reserve, stall = time.monotonic(), None, reserve_bytes(), stall_limit()
    while True:
        ready, _, _ = select.select([rfd], [], [], SUPERVISE_EVERY)
        if ready:
            data = os.read(rfd, 4096)
            if not data:
                if done is None:
                    if vm_gone(vm_pid, vm_start):
                        return None
                    stop_vm(vm_pid, vm_start)
                    return "the watcher ended without finishing"
                if done == "F":
                    stop_vm(vm_pid, vm_start)      # it stopped the VM and reported; once more, to be sure
                return None
            if b"Q" in data:
                done = "Q"
            elif b"F" in data:
                done = "F"
            last = time.monotonic()
        if done:
            continue
        for fd in root_fds:
            try:
                free = free_bytes_at(fd)
            except OSError:
                continue
            if free < reserve and not vm_gone(vm_pid, vm_start):
                return (f"the Mac's disk has less than {reserve >> 30} GB free (IMPORT_MIN_FREE_GB); a read-write "
                        "folder could fill it")
        if time.monotonic() - last > stall:
            return f"{NO_PROGRESS} for {stall:.0f} s"


def start_supervisor(vm_pid, vm_start, root_fds, folders, stats):
    """Fork the supervisor; the watcher keeps the write end of its pipe (beat())."""
    import signal
    r, w = os.pipe()
    watcher = os.getpid()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(w)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)     # it ends when the watcher's pipe closes
            why = supervise(r, vm_pid, vm_start, root_fds)
            if why:
                last = dict(read_json(watch_stats_path()) or stats, stuck=why.startswith(NO_PROGRESS))
                if last["stuck"] and vm_gone(vm_pid, vm_start):    # (any other reason came up while the VM ran)
                    try:
                        atomic_json(watch_stats_path(), last, mode=0o644)
                    except OSError:
                        pass
                else:
                    fail_closed(why, vm_pid, vm_start, last, folders, origin="watcher")
                try:
                    os.kill(watcher, signal.SIGKILL)      # stuck, or about to fail the same way: it's reported
                except OSError:
                    pass
        finally:
            os._exit(0)
    os.close(r)
    os.set_blocking(w, False)
    _HEART["fd"], _HEART["last"] = w, 0.0
    return pid


def finish_supervisor(how):
    """Tell the supervisor how the watcher ends (b"Q": finished; b"F": failed, VM stopped, reported)."""
    fd = _HEART["fd"]
    _HEART["fd"] = None
    if fd is None:
        return
    try:
        os.set_blocking(fd, True)
        os.write(fd, how)
    except OSError:
        pass
    os.close(fd)


def sync_ended(syncs, why):
    """The watcher can't go on, and had only syncs to do (S3 volumes attached read-only): the VM can write to no folder,
    so it runs on. The log and an event say what ended, each on its own and best effort."""
    said = "isn't kept in sync any more (the folder watcher ended)"
    for name in [it["name"] for it in syncs]:
        for report in (lambda: print(f"metacomputer: S3 volume '{name}' {said}: {why}", file=sys.stderr, flush=True),
                       lambda: emit("task", "s3_sync_failed", f"S3 volume '{name}' {said}", "error",
                                    data={"volume": name, "reason": "watcher", "error": why},
                                    action="metacomputer start", origin="watcher")):
            try:
                report()
            except BaseException:  # noqa: BLE001
                pass


def cmd_watch(a):
    import signal
    st = load_state() or {}
    folders = [it for it in st.get("items", []) if writable_folder(it)]
    syncs = [it for it in st.get("items", []) if it["kind"] == "s3" and it.get("sync")]
    if not folders and not syncs:
        return 0
    vm_pid = lume_pid()
    vm_start = proc_start(vm_pid)
    if not vm_start:
        # Without it there's no telling when the VM ends, nor what to stop when protection fails. (`started` sees that
        # there's no watcher.)
        print("metacomputer: the folder watcher can't tell which process the VM is (its run process, pid "
              f"{vm_pid or 'unknown'}, has ended or can't be looked up), so it isn't watching", file=sys.stderr, flush=True)
        return 1
    # Told to end (a kill, a cleanup), it goes on: the VM can still write. It ends when the VM's process has (watch_loop). A
    # handler that does nothing, not SIG_IGN, which the programs it starts would inherit.
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: None)
    stop = {"now": False}                       # set once the VM is gone: the syncs' thread ends with it
    with open(watcher_pid_path(), "w") as f:
        f.write(str(os.getpid()))
    known, ours, roots = {}, {}, {}
    # finished (each folder's, and all of them): the last pass, after the VM's end, went over it (late_folders).
    stats = {"pid": os.getpid(), "started": now(), "vm": vm_name(), "folders": {}, "finished": False}
    names = [it["name"] for it in folders]
    rc = 1
    try:
        for it in folders:
            roots[it["name"]] = (open_root(it["path"], it.get("ident")), canon(it["path"], directory=True)[0])
            snap = read_json(snap_path(it["name"])) or {}
            known[it["name"]] = {k: tuple(v) for k, v in snap.items()}
            ours[it["name"]] = set()
            stats["folders"][it["name"]] = no_counts(it)
        if folders:
            stats["supervisor"] = start_supervisor(vm_pid, vm_start, [fd for fd, _ in roots.values()], names, stats)
        atomic_json(watch_stats_path(), stats, mode=0o644)
        rc = watch_loop(folders, roots, known, ours, stats, stop, vm_pid, vm_start, syncs)
        finish_supervisor(b"Q")
    except BaseException as e:  # noqa: BLE001 - protection that can't run stops the VM, first
        reason = str(e) if isinstance(e, ProtectionFailure) else f"the watcher failed: {type(e).__name__}: {e}"
        if vm_gone(vm_pid, vm_start):
            if folders:
                print("metacomputer: the VM has ended, and the last pass over what it wrote didn't get through "
                      f"({esc(reason)}): stop checks it late", file=sys.stderr, flush=True)
        elif folders:
            fail_closed(reason, vm_pid, vm_start, stats, names)
        else:
            sync_ended(syncs, getattr(e, "strerror", None) or type(e).__name__)
        finish_supervisor(b"F")
        rc = 1
    finally:
        for fd, _ in roots.values():
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if watcher_pid() == os.getpid():        # (another run's watcher may have put its own there)
                os.unlink(watcher_pid_path())
        except OSError:
            pass
    return rc


def cmd_kill_vm(a):
    """Power this VM off from the Mac, now (bin/metacomputer's storage_abort: a storage-security failure at
    start). Its `lume run` process, checked to be this VM's by its command line, gets SIGTERM, then SIGKILL.
    The guest is never asked anything, so a guest that stalls can't keep itself running."""
    pid = lume_pid()
    if not pid or f" run {vm_name()} " not in f" {command_of(pid)} ":
        return 0
    stop_vm(pid, proc_start(pid), grace=a.grace)
    return 0


def no_counts(it):
    """What the watcher counts for a folder, before its first pass."""
    return {"path": it["path"], "quarantined": 0, "restored": 0, "links_removed": 0, "special_removed": 0, "errors": 0,
            "last_scan": None}


def report_pass(it, links, special, restored):
    """The events of one pass over a read-write folder."""
    if links:
        emit("security", "symlink_neutralized",
             f"The VM made {len(links)} link(s) leading out of the shared folder '{it['name']}'; removed",
             data={"volume": it["name"], "folder": it["path"],
                   "links": [{"path": r, "target": t} for r, t in links[:10]]}, origin="watcher")
    if special:
        emit("security", "special_file_removed",
             f"The VM made {len(special)} FIFO(s), socket(s) or device(s) in the shared folder '{it['name']}'; removed",
             data={"volume": it["name"], "folder": it["path"], "paths": special[:10]}, origin="watcher")
    if restored > 0:
        emit("security", "quarantine_restored",
             f"The VM removed or changed the quarantine attribute on {restored} item(s) in the shared folder "
             f"'{it['name']}'; put back", data={"volume": it["name"], "folder": it["path"]}, origin="watcher")


def watch_loop(folders, roots, known, ours, stats, stop, vm_pid, vm_start, syncs=()):
    """Pass after pass over the folders until the VM's process is certainly gone (one that can't be told about may be
    running, and its folder is protected), then a last one."""
    def ended():
        stop["now"] = stop["now"] or vm_gone(vm_pid, vm_start)
        return stop["now"]
    last_write = 0
    if syncs:
        import threading

        def sync_loop():
            every = max(15, int(float(env("S3_SYNC_INTERVAL", "60") or 60)))
            while not stop["now"]:
                end = time.monotonic() + every
                while time.monotonic() < end and not stop["now"]:
                    time.sleep(0.5)
                if stop["now"]:
                    break
                for it in syncs:
                    rec = reg_load("volume", it["name"])
                    if rec:
                        s3_sync(rec, reason="interval")
        threading.Thread(target=sync_loop, daemon=True).start()
    while True:
        t0 = time.monotonic()
        deadline = t0 + pass_limit()
        final = ended()
        for it in folders:
            fs = stats["folders"][it["name"]]
            before = dict(fs)
            rootfd, rootcanon = roots[it["name"]]
            known[it["name"]], links, special = protect_fd(rootfd, rootcanon, known[it["name"]], ours[it["name"]], fs,
                                                           deadline, last=final)
            fs["last_scan"] = now()
            if final:
                fs["finished"] = True
                atomic_json(watch_stats_path(), stats, mode=0o644)      # (this one is done, whatever the next one does)
            report_pass(it, links, special, fs["restored"] - before["restored"])
        elapsed = time.monotonic() - t0
        if final:
            stats["finished"] = True
        if final or time.monotonic() - last_write > 5:
            stats["interval_s"] = round(max(WATCH_EVERY, 5 * elapsed), 2)
            atomic_json(watch_stats_path(), stats, mode=0o644)
            last_write = time.monotonic()
        if final:
            return 0
        end = time.monotonic() + max(WATCH_EVERY, 5 * elapsed)
        while time.monotonic() < end and not ended():
            beat()
            time.sleep(0.2)


def watcher_pid():
    try:
        with open(watcher_pid_path()) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def began(pid):
    """When a process started, in seconds; 0 when there's none, or it can't be told."""
    try:
        return float(proc_start(pid))
    except ValueError:
        return 0.0


def watcher_alive():
    """The pid of this computer's watcher, 0 when it isn't running. A process that started after that pid was written down
    is another one, with the pid of a watcher that's gone: another computer's watcher, even."""
    pid = watcher_pid()
    try:
        written = os.stat(watcher_pid_path()).st_mtime
    except OSError:
        return 0
    return pid if "storage.py watch" in command_of(pid) and began(pid) <= written + 5 else 0


def watcher_start():
    """This run's watcher, started unless it's there: one that started before the VM's process did watches the run before,
    and ends with it."""
    pid = watcher_alive()
    if pid and began(pid) >= began(lume_pid()):
        return pid
    log = os.path.join(os.environ.get("MCOMP_LOG_DIR") or os.path.join(LAB, "logs"), "storage-watcher.log")
    import handoff_gate
    with open(log, "a") as out:
        # The hold this command looked under is handed on: the watcher's own one look at its start counts it, then
        # closes its copy (it runs on, holding nothing).
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "watch"], stdin=subprocess.DEVNULL,
                             stdout=out, stderr=out, start_new_session=True, pass_fds=tuple(handoff_gate.held_fds()))
    for _ in range(40):
        if watcher_alive() == p.pid:
            return p.pid
        if p.poll() is not None:
            return 0
        time.sleep(0.1)
    return p.pid if p.poll() is None else 0


def watcher_stop():
    """Wait for the watcher's last pass, the VM being off (while it runs, the watcher goes on); returns its final stats. It
    may be in the middle of a pass when the VM ends, so that's as long as two may take; past that it's stuck, and killed."""
    pid = watcher_alive()
    if pid:
        import signal
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        t0, said = time.monotonic(), False
        while time.monotonic() < t0 + 2 * pass_limit() + 30 and watcher_alive() == pid:
            if not said and time.monotonic() > t0 + 5:
                said = True
                print("  waiting for the folder watcher's last pass over what the VM wrote (minutes, for a large folder)",
                      file=sys.stderr, flush=True)
            time.sleep(0.2)
        if watcher_alive() == pid:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            st = read_json(watch_stats_path())
            return dict(st if isinstance(st, dict) else {}, stuck=True)     # (also one that got stuck before its first word)
    st = read_json(watch_stats_path())
    return st if isinstance(st, dict) else None


def late_folders(st, stats):
    """The read-write folders of the run st records in which the VM may have written after the watcher's last pass over them
    (it was killed, got stuck, ran out of time, the Mac restarted). An earlier version's watcher doesn't say."""
    folders = [it for it in (st or {}).get("items", []) if writable_folder(it)]
    if stats:
        if "finished" not in stats and not stats.get("stuck"):
            return []
        done = stats.get("folders") or {}
        return [it for it in folders if not (done.get(it["name"]) or {}).get("finished")]
    try:                                           # no watcher at all: whether there was a VM (vm_start notes its pid then)
        ran = os.stat(os.path.join(run_dir(), "lume.pid")).st_mtime >= os.stat(state_files()["plan"]).st_mtime
    except OSError:
        ran = False
    return folders if ran else []


UNCHECKED = re.compile(r"storage-unchecked-([a-z0-9][a-z0-9-]*)-[0-9a-f]{8}\.json")


def note_unchecked(folders):
    """Keep, for each folder, what was in it before the run began, until check_late has gone by it: a note of its own that
    outlives the run's records. One that's there already is older, and stays."""
    import hashlib
    for it in folders:
        which = hashlib.sha256(json.dumps([it["path"], it.get("ident")]).encode()).hexdigest()[:8]
        p = os.path.join(run_dir(), f"storage-unchecked-{it['name']}-{which}.json")
        if not os.path.lexists(p):
            atomic_json(p, {"path": it["path"], "ident": it.get("ident"), "snap": read_json(snap_path(it["name"]))})


def check_late(it):
    """The check that the watcher owed the folder of it (attached now, or just let go of; its lock held), by each note there
    is of it (note_unchecked). By now the user may have worked in it too, and nothing tells whose is whose. So what's new
    or changed gets the quarantine attribute, and nothing is deleted, moved or rewritten: a link that leads out, a socket
    or a FIFO is named. Without what was there before, all of it is new. Raises when the folder can't be gone over."""
    try:
        there = sorted(os.listdir(run_dir()))
    except FileNotFoundError:
        return
    for f in there:
        name = UNCHECKED.fullmatch(f)
        note = os.path.join(run_dir(), f)
        rec = read_json(note) if name else None
        known = isinstance(rec, dict) and isinstance(rec.get("path"), str)
        if not name or not (fold(rec["path"]) == fold(it["path"]) or rec.get("ident") and rec["ident"] == it.get("ident")
                            if known else name[1] == it["name"]):
            continue
        fd = walk_dir(it["path"])
        try:
            if known and rec.get("ident") and by_numbers(rec, os.fstat(fd), drive_of(fd)) is False:
                print(f"  ! volume '{it['name']}': another folder is at {esc(it['path'])} now. What the VM wrote last in the one that "
                      f"was there wasn't checked: treat what's new in it like a download. To forget it: rm {shlex.quote(note)}",
                      file=sys.stderr)
                continue
            snap = rec.get("snap") if known else None
            marked, left = mark_new(fd, {k: tuple(v) for k, v in snap.items()} if isinstance(snap, dict) else {})
        finally:
            os.close(fd)
        os.unlink(note)
        print(f"  ✓ volume '{it['name']}': the last check of what the VM wrote was made late. {marked} file(s) and folder(s) "
              + ("new or changed since the VM started" if isinstance(snap, dict) else "in it (what was there before isn't known)")
              + " are quarantined, your own changes there too", file=sys.stderr)
        if left:
            more = f" and {len(left) - 20} more" if len(left) > 20 else ""
            print(f"  ! volume '{it['name']}': left as they are, since the VM or you may have made them; look at them before you use "
                  f"them: {', '.join(esc(x) for x in left[:20])}{more}", file=sys.stderr)


def mark_new(rootfd, prev):
    """The quarantine attribute on each file and folder that isn't as prev has it. Returns (how many, what's left as it is, in
    words: links that lead out, what's neither file nor folder, and what's locked). Modes stay as they are, but for a folder that
    can't be looked into: it gets its owner's permission back, as in every look at a shared folder (walk_fd)."""
    marked, left = [0], []

    def mark(fd, mode):
        v = fget_xattr(fd, QUARANTINE)
        if v is None or not QUAR_OK.match(v):
            try:
                fsetxattr_fd(fd, QUARANTINE, quarantine_value())
            except PermissionError:                 # (a file that's only to be read has its mode back afterwards)
                os.fchmod(fd, mode | 0o600)
                try:
                    fsetxattr_fd(fd, QUARANTINE, quarantine_value())
                finally:
                    os.fchmod(fd, mode)
        marked[0] += 1

    def visit(dfd, n, r, st):
        t, mode, new = stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), prev.get(r) != _sig(st)
        if not new and t != stat.S_IFDIR:
            return None
        if t == stat.S_IFLNK:
            target = _readlink_at(dfd, n, st)
            if target is not None and link_escapes(r, target):
                left.append(f"{r} (a link to {target[:200]})")
            return None
        if t not in (stat.S_IFREG, stat.S_IFDIR):
            left.append(f"{r} (a socket, a FIFO or a device)")
            return None
        cant = f"{r} (it couldn't be quarantined: it's locked, or not yours)"
        try:
            fd = _open_at(dfd, n, st, DIR_NOFOLLOW if t == stat.S_IFDIR else FILE_NOFOLLOW)
        except PermissionError:
            left.append(cant)
            return None
        if fd is None:
            return None
        try:
            if new:
                mark(fd, mode)
        except PermissionError:
            left.append(cant)
        except BaseException:
            os.close(fd)
            raise
        if t == stat.S_IFDIR:
            return fd
        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
            os.fchmod(fd, mode)                      # (one that couldn't be read was opened with its owner's bits)
        os.close(fd)
        return None
    walk_fd(rootfd, visit)
    return marked[0], left


def watcher_status():
    st = read_json(watch_stats_path()) or {}
    pid = watcher_alive()
    return dict(st, running=bool(pid), pid=pid or st.get("pid")) if (st or pid) else None


# --- status ----------------------------------------------------------------------------------
def status():
    st = load_state() or {}
    configured = bool((env("VOLUMES") or "").strip() or (env("REFDISKS") or "").strip())
    return {"configured": configured, "volumes": env("VOLUMES"), "refdisks": env("REFDISKS"),
            "guest_features": guest_features().get("storage") == "1", "items": st.get("items", []),
            "attached": st.get("attached"), "watcher": watcher_status()}


def describe_status(host, guest, running):
    """Lines for `metacomputer status` (host: status(); guest: guest-status's "storage", or None). What the VM
    reports is untrusted: used only where it's an object with a list of objects, and only to look things up."""
    lines = []
    if not isinstance(guest, dict):
        guest = None
    elif not isinstance(guest.get("items"), list):
        guest = dict(guest, items=[])
    else:
        guest = dict(guest, items=[g for g in guest["items"] if isinstance(g, dict)
                                   and isinstance(g.get("kind"), str) and isinstance(g.get("name"), str)])
    supported = guest.get("supported") if guest is not None else host.get("guest_features")
    if not host.get("configured") and not host.get("items"):
        return lines
    if not supported:
        lines.append("storage       \033[33mthis VM was built before storage support\033[0m: VOLUMES and REFDISKS need a "
                     f"rebuild ({cli_words()} build --replace; volumes are kept)")
        return lines
    if not host.get("items"):
        lines.append("storage       nothing attached" + (" (started with --no-volumes, or before it was configured; "
                                                         "metacomputer restart attaches it)" if running else ""))
        return lines
    mounted = {(g.get("kind"), g.get("name")): g.get("mounted") for g in (guest or {}).get("items", [])}
    lines.append(f"storage       {len(host['items'])} attached   (metacomputer volume list)")
    for it in host["items"]:
        m = mounted.get((guest_kind(it["kind"]), it["name"]))
        mark = "\033[32m✓\033[0m" if m else ("\033[31m✗\033[0m" if running else "-")
        lines.append(f"  {mark} {it['kind']:<8} {it['name']:<14} {it['mount']:<28} {'rw' if it['rw'] else 'ro'}  "
                     f"{esc(it['path'])}")
    if any(it["kind"] in FOLDER_KINDS and it["rw"] for it in host["items"]):
        w = host.get("watcher") or {}
        if w.get("running"):
            tot = lambda k: sum(f.get(k, 0) for f in (w.get("folders") or {}).values())  # noqa: E731
            lines.append(f"  watcher  running: {tot('quarantined')} quarantined, {tot('links_removed')} links and "
                         f"{tot('special_removed')} special files removed (metacomputer security)")
        elif running:
            lines.append("  \033[31m✗\033[0m watcher  not running: what the VM writes isn't quarantined "
                         "(metacomputer restart)")
    return lines


def security_summary(host):
    """What `metacomputer security` shows about storage (host: status())."""
    host = host or {}
    return {"configured": bool(host.get("configured")), "volumes": host.get("volumes") or "",
            "refdisks": host.get("refdisks") or "", "guest_features": bool(host.get("guest_features")),
            "attached": [{k: it.get(k) for k in ("kind", "name", "mount", "rw", "path")}
                         for it in host.get("items") or []], "watcher": host.get("watcher")}


PROTECTION = {
    "disk": "read-write, this VM only (locked while it runs); the VM can read and change everything on it",
    "refdisk": "read-only at the hypervisor; any number of VMs",
    "folder-ro": "a Mac folder, read-only: the Mac refuses writes (checked as root at each start)",
    "folder-rw": "a Mac folder, read-write, this VM only: what it writes is quarantined, links out of the folder and "
                 "special files are removed, Spotlight is kept out (.noindex)",
}


def protection(it):
    k = it["kind"]
    extra = "; a local copy of an S3 bucket, synced on the Mac (the VM never sees the keys)" if k == "s3" else ""
    if k in FOLDER_KINDS:
        k = "folder-rw" if it.get("rw") else "folder-ro"
    return PROTECTION.get(k, "") + extra


def describe_security(s):
    lines = ["Storage (docs/storage.md: what each kind lets the VM do)"]
    if not s.get("attached"):
        if s.get("configured"):
            lines.append(f"  nothing attached now; at the next start: VOLUMES={s['volumes'] or '-'}  "
                         f"REFDISKS={s['refdisks'] or '-'}")
        else:
            lines.append("  nothing attached: the VM shares no storage with this Mac or other VMs")
        return lines
    for it in s["attached"]:
        lines.append(f"  {it['kind']:<8} {it['name']:<14} at {it['mount']:<24} {protection(it)}")
    w = s.get("watcher")
    if any(it["kind"] in FOLDER_KINDS and it.get("rw") for it in s["attached"]):
        if w and w.get("running"):
            lines.append(f"  watcher  running (pid {w.get('pid')})" + "".join(
                f"; {n}: {f.get('quarantined', 0)} quarantined, {f.get('links_removed', 0)} links and "
                f"{f.get('special_removed', 0)} special files removed, quarantine restored {f.get('restored', 0)}x"
                for n, f in (w.get("folders") or {}).items()))
        else:
            lines.append("  \033[33m! the folder watcher isn't running\033[0m: nothing quarantines what the VM writes "
                         "(metacomputer restart starts it)")
    return lines


def cmd_status(a):
    print(json.dumps(status(), indent=2))
    return 0


# --- the command line ------------------------------------------------------------------------
# What changes the computer: its start's storage (prepare, started, attach), what it sees of an S3 volume (sync), its
# volumes' snapshots for a checkpoint, letting its storage go (release: the folder watcher stops, the locks go),
# powering it off (kill-vm), and the folder watcher (it quarantines and removes what the VM writes, and stops the VM when
# it can't: it looks once when it starts). Volumes and reference disks themselves are images and records on this Mac,
# attached at a start (refused while a running computer holds one).
# tests/acting.py's table names the same.
def changes_computer(a):
    if a.cmd == "volume":
        return a.op == "sync"
    if a.cmd == "checkpoint":
        return a.op != "list"
    return a.cmd in ("prepare", "started", "attach", "release", "kill-vm", "watch")


def main(argv):
    ap = strictargs.Parser(prog="metacomputer", add_help=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    vol = sub.add_parser("volume").add_subparsers(dest="op", required=True)
    p = vol.add_parser("create")
    p.add_argument("name")
    p.add_argument("--size")
    p.add_argument("--dir")
    p.add_argument("--folder")
    p.add_argument("--s3", action="store_true")
    p.add_argument("--bucket")
    p.add_argument("--endpoint")
    p.add_argument("--region")
    p.add_argument("--prefix")
    p.set_defaults(fn=cmd_volume_create)
    p = vol.add_parser("keys")
    p.add_argument("name")
    p.set_defaults(fn=cmd_volume_keys)
    p = vol.add_parser("test")
    p.add_argument("name")
    p.set_defaults(fn=cmd_volume_test)
    p = vol.add_parser("sync")
    p.add_argument("name")
    p.add_argument("--force", action="store_true")
    p.add_argument("--resync", action="store_true")
    p.set_defaults(fn=cmd_volume_sync)
    p = vol.add_parser("list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_volume_list)
    p = vol.add_parser("delete")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--keep-image", action="store_true")
    p.set_defaults(fn=cmd_volume_delete)
    p = vol.add_parser("resize")
    p.add_argument("name")
    p.add_argument("--size")
    p.set_defaults(fn=cmd_volume_resize)
    ref = sub.add_parser("refdisk").add_subparsers(dest="op", required=True)
    p = ref.add_parser("create")
    p.add_argument("name")
    p.add_argument("--from", dest="src")
    p.add_argument("--dir")
    p.set_defaults(fn=cmd_refdisk_create)
    p = ref.add_parser("list")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_refdisk_list)
    p = ref.add_parser("delete")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--keep-image", action="store_true")
    p.set_defaults(fn=cmd_refdisk_delete)
    p = sub.add_parser("prepare")
    p.add_argument("--pid", type=int, required=True)
    p.add_argument("--no-volumes", action="store_true")
    p.set_defaults(fn=cmd_prepare)
    p = sub.add_parser("started")
    p.add_argument("--pid", type=int, required=True)
    p.add_argument("--running", action="store_true")
    p.set_defaults(fn=cmd_started)
    sub.add_parser("attached").set_defaults(fn=cmd_attached)
    p = sub.add_parser("attach")
    p.add_argument("--running", action="store_true")
    p.add_argument("--transport", type=int, required=True)
    p.add_argument("rest", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_attach)
    p = sub.add_parser("release")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_release)
    sub.add_parser("watch").set_defaults(fn=cmd_watch)
    p = sub.add_parser("kill-vm")
    p.add_argument("--grace", type=float, default=10.0)
    p.set_defaults(fn=cmd_kill_vm)
    p = sub.add_parser("checkpoint")
    p.add_argument("op", choices=["save", "clear", "saved", "restore", "delete", "list"])
    p.add_argument("name")
    p.set_defaults(fn=cmd_checkpoint)
    sub.add_parser("checkpoints").set_defaults(fn=cmd_checkpoints)
    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_status)
    a = ap.parse_args(argv)
    # While the user has the computer (a handoff), what changes it waits (lib/handoff_gate.py): exit 4 before anything
    # is read or written, except at the user's own terminal or under the hold of the command that runs this
    # (bin/metacomputer's start, stop, restore, checkpoint and volume sync; scripts/build-vm.sh).
    # The computer is the one it acts on: its name (vm_name()) and its run folder (run_dir()) must be one computer's,
    # told from this checkout's settings (handoff_gate.owners_dir_for); otherwise it refuses.
    # attach reaches the guest through the transport it's given: that transport's computer is the one checked (a name
    # that disagrees with it refuses). The folder watcher runs for as long as its VM does: it looks once, when it
    # starts, and holds nothing (handoff_gate.look_once), the hold of `started`, which starts it, handed on to it.
    if changes_computer(a):
        import handoff_gate
        where = handoff_gate.owners_dir_for(name=vm_name(), run_dir=os.environ.get("MCOMP_RUN_DIR"),
                                            transport=a.rest[:a.transport] if a.cmd == "attach" else None)
        if a.cmd == "watch":
            handoff_gate.look_once(where)
        else:
            handoff_gate.wait_or_hold(where)
    try:
        return a.fn(a)
    except StorageError as e:
        print(f"metacomputer: {esc(str(e))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
