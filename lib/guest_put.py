#!/usr/bin/env python3
"""metacomputer put: copy files from the Mac into the VM, checked.

    guest_put.py --transport N SSH-COMMAND... [--to GUEST_DIR] [--overwrite] HOST_PATH...

(bin/metacomputer passes the ops SSH command; N is how many of the arguments it takes.)

The transport is the one `put` always used: tar on the Mac (no Mac metadata or extended
attributes), over the ops SSH connection, into tar in the VM as the desktop user
(--no-same-owner). On top of it:

- each item has one name, the one it has in its own folder, for the checks, the hashes, tar and
  the move (source): `.`, `..` and a path ending in / are the folder they reach;
- everything lands first in a fresh hidden folder inside GUEST_DIR (.mcomp-put.XXXXXX);
- every regular file is hashed (SHA-256) on the Mac before it's sent and again in the VM
  after it arrived; any difference, a missing file or an extra one, and nothing is put in
  place (the hidden folder is removed);
- then each item is renamed into GUEST_DIR. A name that's taken is never overwritten: the
  copy lands as "name (1).ext", "name (2).ext", ... (atomically: renameat2 RENAME_NOREPLACE).
  --overwrite replaces the existing file or folder instead: the new one takes its place in one
  step (renameat2 RENAME_EXCHANGE; where the disk can't, the old one waits under a hidden name),
  and only then is the old one deleted. A step that fails leaves the old one, or puts it back.

Prints each item's final path in the VM, one per line. The VM's answers are checked and
bounded, and text from it is escaped before it reaches a terminal.
"""
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import boundedrun  # noqa: E402
from termsafe import escape_for_terminal as esc  # noqa: E402

GUEST_PATH_RE = re.compile(r"^[A-Za-z0-9._/@+,:= -]+$")
MAX_REPLY = 32 << 20             # the hashes of a large folder fit; a VM can't make the Mac hold more
MAX_ERR = 64 << 10

# Runs in the VM (python3 -I -c): SHA-256 of every regular file under a folder, as JSON.
HASH_SCRIPT = r'''
import hashlib, json, os, stat, sys
root = sys.argv[1]
out = {}
for d, dirs, fs in os.walk(root):
    for n in fs:
        p = os.path.join(d, n)
        if stat.S_ISREG(os.lstat(p).st_mode):
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            out[os.path.relpath(p, root)] = h.hexdigest()
print(json.dumps(out))
'''

# Runs in the VM: move each item from the staging folder into place; never overwrite unless asked.
MOVE_SCRIPT = r'''
import ctypes, json, os, shutil, signal, sys

def candidates(name, is_dir):
    yield name
    stem, ext = (name, "") if is_dir else os.path.splitext(name)
    n = 1
    while True:
        yield f"{stem} ({n}){ext}"
        n += 1

def rename_with(a, b, mac_flag, linux_flag):
    if sys.platform == "darwin":        # a macOS guest
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.renamex_np(a.encode("utf-8", "surrogateescape"), b.encode("utf-8", "surrogateescape"), mac_flag)
    else:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        rc = libc.renameat2(-100, a.encode("utf-8", "surrogateescape"), -100, b.encode("utf-8", "surrogateescape"), linux_flag)
    if rc != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), b)

def rename_noreplace(a, b):
    rename_with(a, b, 4, 1)             # RENAME_EXCL, RENAME_NOREPLACE

def folder(p):
    return os.path.isdir(p) and not os.path.islink(p)

def replace(src, target, dest, left):
    """src in target's place, and then what was there deleted: never the other way round. left: gets what couldn't be."""
    if not folder(src) and not folder(target):
        os.rename(src, target)          # (one step, whatever is there)
        return
    try:
        rename_with(src, target, 2, 2)  # RENAME_SWAP, RENAME_EXCHANGE: the old one goes with the staging folder
        return
    except OSError:
        pass                            # (a disk that can't, or a folder that may only be renamed where it is)
    held = os.path.join(dest, ".mcomp-old." + os.urandom(4).hex())
    os.rename(target, held)
    try:
        os.rename(src, target)
    except OSError as e:
        try:
            os.rename(held, target)
        except OSError:
            raise OSError(f"{e}; what was there is whole, as {held}") from None
        raise
    if folder(held):
        shutil.rmtree(held, ignore_errors=True)
    else:
        try:
            os.unlink(held)
        except OSError:
            pass                        # (the new one is in place: what's left is named)
    if os.path.lexists(held):
        left.append(held)

def put(tmp, dest, overwrite, names, out=None, left=None):
    out, left = [] if out is None else out, [] if left is None else left
    for name in names:       # before anything is moved or deleted: `.`, say, would be dest itself
        if name in ("", ".", "..") or "/" in name:
            raise OSError(f"{name!r} is not an item's name")
    for name in names:
        src = os.path.join(tmp, name)
        is_dir = folder(src)
        if overwrite:
            target = os.path.join(dest, name)
            if os.path.lexists(target):
                replace(src, target, dest, left)
            else:
                os.rename(src, target)
            out.append({"name": name, "dest": target, "renamed": False})
            continue
        for cand in candidates(name, is_dir):
            target = os.path.join(dest, cand)
            try:
                rename_noreplace(src, target)
            except FileExistsError:
                continue
            out.append({"name": name, "dest": target, "renamed": cand != name})
            break
    return out

if __name__ == "__main__":
    tmp, dest, overwrite = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
    for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(s, signal.SIG_IGN)            # (a connection that ends now doesn't stop it between two steps)
    out, left, said = [], [], {"ok": True}
    try:
        put(tmp, dest, overwrite, sys.argv[4:], out, left)
    except OSError as e:
        said = {"ok": False, "error": str(e)}
    shutil.rmtree(tmp, ignore_errors=True)          # (with what an exchange put there: its place was taken)
    if os.path.lexists(tmp):
        left.append(tmp)
    print(json.dumps(dict(said, items=out, left=left)))
'''


class PutError(Exception):
    pass


def source(path):
    """(folder, name) of an item to copy: the folder it's in and its name there, which is what lands in the VM. A path
    that ends in /, /. or /.. names a folder without its name, so it's the folder it reaches, under that folder's own
    name; any other last part is the item itself, a link included (tar sends it as one)."""
    last = os.path.basename(path)
    if last in ("", ".", ".."):
        folder, name = os.path.split(os.path.realpath(path))
    else:
        folder, name = os.path.realpath(os.path.dirname(path) or "."), last
    if not name:
        raise PutError(f"{path} is the whole disk, which has no name to land under: name a file or folder on it")
    return folder, name


def host_hashes(folder, base):
    """{relative name as it lands in the staging folder: SHA-256} for every regular file of an item (source)
    (links aren't followed and aren't hashed: tar sends them as links)."""
    path = os.path.join(folder, base)
    out = {}
    st = os.lstat(path)
    if stat.S_ISREG(st.st_mode):
        out[base] = sha256_file(path)
    elif stat.S_ISDIR(st.st_mode):
        for d, dirs, fs in os.walk(path):
            for n in fs:
                p = os.path.join(d, n)
                if not stat.S_ISREG(os.lstat(p).st_mode):
                    continue
                out[os.path.join(base, os.path.relpath(p, path))] = sha256_file(p)
    return out


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compare(host, guest):
    """Differences between the Mac's hashes and the VM's, as readable lines ([] when they match)."""
    if not isinstance(guest, dict):
        return ["the VM didn't send its hashes"]
    problems = []
    for name, h in sorted(host.items()):
        g = guest.get(name)
        if g is None:
            problems.append(f"missing in the VM: {name}")
        elif g != h:
            problems.append(f"different in the VM (changed while it was copied?): {name}")
    for name in sorted(set(guest) - set(host)):
        problems.append(f"in the VM but not sent: {name}")
    return problems


def guest_dir(p, user):
    from guestkit import manifests as _gm, registry as _gr     # the guest's homes folder (its manifest's)
    home = f"{_gm.manifest(_gr.of_env())['homes']}/{user}"
    if p == "~":
        p = home
    elif p.startswith("~/"):
        p = home + p[1:]
    elif not p.startswith("/"):
        p = f"{home}/{p}"
    if not GUEST_PATH_RE.match(p):
        raise PutError(f"unsupported characters in guest path: {p}")
    return p.rstrip("/") or "/"


def remote(ssh, cmd, stdin=None, timeout=600):
    """One command in the VM. Its answer is untrusted: read as it comes, at most MAX_REPLY bytes (MAX_ERR of
    stderr), within timeout seconds; past either the connection is ended and PutError raised."""
    try:
        rc, out, err = boundedrun.run(ssh + [cmd], stdin=stdin, max_out=MAX_REPLY, max_err=MAX_ERR, timeout=timeout)
    except boundedrun.Overflow:
        raise PutError(f"the VM sent more than {MAX_REPLY >> 20} MB in answer; the copy was stopped")
    except boundedrun.Timeout:
        raise PutError(f"the VM didn't answer within {timeout} s; the copy was stopped")
    return rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def vm_said(err):
    """What the VM's command said on its stderr, for a message: secrets masked, a short piece of it, escaped."""
    from capture_gate import quoted
    return quoted([err.strip()])[0][:200]


def last_json(text):
    for line in reversed(text.strip().splitlines()):
        try:
            return json.loads(line)
        except ValueError:
            continue
    return None


def put(ssh, files, to, overwrite, user):
    from capture_gate import quoted      # what a message shows of the VM's words
    dest = guest_dir(to, user)
    for f in files:
        if not os.path.lexists(f):
            raise PutError(f"no such file: {f}")
    items = [source(f) for f in files]
    names = [name for _, name in items]
    for name in names:
        if names.count(name) > 1:
            raise PutError(f"two items named {name}: put them one at a time")
    hashes = {}
    for folder, name in items:
        hashes.update(host_hashes(folder, name))
    rc, out, err = remote(ssh, f"mkdir -p -- {shlex.quote(dest)} && mktemp -d {shlex.quote(dest + '/.mcomp-put.XXXXXX')}")
    tmp = out.strip().splitlines()[-1] if rc == 0 and out.strip() else ""
    if not tmp or os.path.dirname(tmp) != dest or not re.fullmatch(r"\.mcomp-put\.[A-Za-z0-9]{6}", os.path.basename(tmp)):
        raise PutError(f"cannot create {dest} in the guest ({vm_said(err)})")
    done = False
    try:
        for f, (folder, name) in zip(files, items):
            # (./NAME: a name that starts with - or @ is a file, never an option or an archive to read)
            tar = subprocess.Popen(["tar", "--no-mac-metadata", "--no-xattrs", "-C", folder, "-cf", "-", "--",
                                    "./" + name], stdout=subprocess.PIPE, env=dict(os.environ, COPYFILE_DISABLE="1"))
            rc, _, err = remote(ssh, f"tar -C {shlex.quote(tmp)} --no-same-owner -xf -", stdin=tar.stdout)
            tar.stdout.close()
            if tar.wait() != 0 or rc != 0:
                raise PutError(f"copy failed: {f}" + (f" ({vm_said(err)})" if err.strip() else ""))
        rc, out, err = remote(ssh, f"python3 -I -c {shlex.quote(HASH_SCRIPT)} {shlex.quote(tmp)}")
        problems = compare(hashes, last_json(out) if rc == 0 else None)
        if problems:
            raise PutError("the copy in the VM doesn't match (nothing was put in place):\n  "
                           + "\n  ".join(quoted(problems[:20])))
        # From here the move script removes the staging folder. When its answer is lost it may still be at work, with what
        # it replaces in there: this Mac deletes nothing then.
        done = True
        try:
            rc, out, err = remote(ssh, f"python3 -I -c {shlex.quote(MOVE_SCRIPT)} {shlex.quote(tmp)} {shlex.quote(dest)} "
                                       f"{'1' if overwrite else '0'} " + " ".join(shlex.quote(n) for n in names))
        except PutError as e:
            out, err = "", str(e)
        res = last_json(out)
        placed = res.get("items") if isinstance(res, dict) else None
        if not isinstance(placed, list) or (res.get("ok") is True and not (
                all(isinstance(i, dict) and isinstance(i.get("dest"), str) for i in placed) and [i.get("name") for i in placed] == names)):
            raise PutError(f"no answer from the VM on putting the files in place in {dest}"
                           + (f" ({vm_said(err)})" if err.strip() else "") + ": each is there now or what was "
                           f"there still is. Look in {dest}; the copies may still be in {tmp} there")
        left = [str(p) for p in res.get("left") or [] if isinstance(p, str)] if isinstance(res.get("left"), list) else []
        if left:
            print("metacomputer: not everything that was to go could be deleted; what's left is in the VM: "
                  + ", ".join(quoted(left[:20])), file=sys.stderr)
        if res.get("ok") is not True:
            there = [str(i.get("dest", "")) for i in placed if isinstance(i, dict)]
            raise PutError(f"could not put the files in place in {dest}: {quoted([res.get('error')])[0]}"
                           + (" (in place before that: " + ", ".join(quoted(there[:20])) + ")" if there else ""))
        # shown: for a terminal. The path that was asked for is the user's own; another one is the VM's words.
        shown = [esc(i["dest"]) if i["dest"] == os.path.join(dest, i["name"]) else said
                 for i, said in zip(placed, quoted([i["dest"] for i in placed]))]
        return [dict(i, shown=s) for i, s in zip(placed, shown)], len(hashes)
    finally:
        if not done:
            try:
                remote(ssh, f"rm -rf -- {shlex.quote(tmp)}", timeout=60)
            except PutError:
                pass


def main(argv):
    if argv in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    if len(argv) < 2 or argv[0] != "--transport" or not argv[1].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    n = int(argv[1])
    ssh, rest = argv[2:2 + n], argv[2 + n:]
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import strictargs           # what follows the transport, by metacomputer's rules, before anything is copied
    strictargs.expect(rest, ["PATH... [--to GUEST_DIR] [--overwrite]"], prog="metacomputer put",
                      usage="usage: metacomputer put HOST_PATH... [--to GUEST_DIR] [--overwrite]")
    to, overwrite, files, to_given = "~/Inbox", False, [], False
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--to":
            if to_given:                        # one folder: a second --to is refused, never let through
                print("metacomputer: --to given twice (one folder, please)", file=sys.stderr)
                return 2
            to_given = True
            if i + 1 >= len(rest):
                print("metacomputer: --to needs a folder in the VM", file=sys.stderr)
                return 2
            to = rest[i + 1]
            i += 2
            continue
        if a == "--overwrite":
            if overwrite:
                print("metacomputer: --overwrite given twice", file=sys.stderr)
                return 2
            overwrite = True
        elif a in ("-h", "--help"):        # usage only, never a file to copy
            print(__doc__)
            return 0
        elif a.startswith("-") and a != "-":    # an option it doesn't have, never a file to copy (./-name is one)
            print(f"metacomputer: unknown option {a[:60]!r}; usage: metacomputer put HOST_PATH... [--to GUEST_DIR] "
                  "[--overwrite]", file=sys.stderr)
            return 2
        else:
            files.append(a)
        i += 1
    if not files:
        print("usage: metacomputer put HOST_PATH... [--to GUEST_DIR] [--overwrite]", file=sys.stderr)
        return 2
    # It writes in the guest: while the user has the computer (a handoff) it waits (lib/handoff_gate.py): exit 4 before
    # anything is read or sent, except at the user's own terminal or under the hold of the command that runs this
    # (bin/metacomputer put).
    # The computer is the one its transport reaches (the SSH folder it names), and a run folder given must be that
    # computer's (handoff_gate.owners_dir_for): never the default folder for another computer.
    import handoff_gate
    handoff_gate.wait_or_hold(handoff_gate.owners_dir_for(name=os.environ.get("MCOMP_VM_NAME") or None,
                                                          run_dir=os.environ.get("MCOMP_RUN_DIR"), transport=ssh))
    user = os.environ.get("MCOMP_GUEST_USER") or "cua"
    try:
        items, nfiles = put(ssh, files, to, overwrite, user)
    except PutError as e:
        print(f"metacomputer: {e}", file=sys.stderr)
        return 1
    for it in items:
        print(it["shown"])
        if it.get("renamed"):
            print(f"  (a {esc(it['name'])} already exists there; this copy is {os.path.basename(it['shown'])}; "
                  "--overwrite replaces instead)", file=sys.stderr)
    print(f"  ✓ {nfiles} file{'s' if nfiles != 1 else ''} verified (SHA-256)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
