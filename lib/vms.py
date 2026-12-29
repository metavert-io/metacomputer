#!/usr/bin/env python3
"""metacomputer's VMs on this Mac: what `metacomputer vm list` shows, and the facts `vm delete` checks.
bin/metacomputer (scripts/vm-commands.sh) gathers this checkout's settings files, each resolved the way every
command resolves them (scripts/lib.sh), and the runner's list (`lume ls --format json`); this merges the two.

    vms.py list --settings ROWS.jsonl (--runner LIST.json | --runner-failed) [--selected NAME] [--default NAME]
               [--default-problem TEXT] [--overridden-by TEXT] [--on PLACE] [--os OS] [--os-default OS=NAME ...]
               [--os-default-problem OS=TEXT ...] [--json]
                                               `metacomputer list` / `vm list`: every computer, what it runs
                                               (lib/guestkit/about.py), where it is (lib/placement.py), the one these
                                               settings act on, the default and each OS's default
    vms.py facts NAME BASELINE < LIST.json      KEY=VALUE lines: the VM, its baseline, its previous one, checkpoints
    vms.py identity --home HOME [--no-ports] < RECORDS
                                               the identity rule: one VM's names, ports and folders against every
                                               other VM's, and every VM's folders against the runner's VM storage
    vms.py delete-check --target NAME --baseline B --home HOME < ROWS.jsonl
                                               what `vm delete` would delete, against every other VM's names
    vms.py storage-check --home HOME --lab LAB --name LOC --path PATH < RECORDS
                                               a storage location for a VM's copies (VM_STORAGE): its folder there now,
                                               and no VM's folder or the checkout, around it or in it; its canonical path
    vms.py elsewhere --vm NAME --baseline B --storage LOC < LIST.json
                                               the VM's copies the runner keeps in another location than LOC
    vms.py where --name NAME < LIST.json        the one location the runner keeps NAME in
    vms.py move-plan --vm NAME --baseline B --dest LOC --setting VM_STORAGE < LIST.json
                                               what `vm move` copies (and from where), what's there already, and an
                                               original an earlier move left behind
    vms.py copy-facts --name NAME < GET.json    a copy's location, disk size, MAC address and machine identifier
    vms.py apart --home HOME A B                whether two folders, as they physically are, are apart (exit 0)
    vms.py ident --home HOME PATH               the folder's physical identity (device:inode:the part not made yet)
    vms.py move-room --dest-path PATH [--min-free-gb N] < ITEMS
                                               the space a move needs at PATH (a copy to another volume is written in
                                               full), the free space there and the margin

Nothing here changes anything: vm delete's delete of a VM's own folders is lib/safedelete.py's (`own`), checked
against the same protected folders as every other delete. Names from the runner are escaped on a terminal
(lib/termsafe.py)."""
import argparse
import json
import os
import re
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from termsafe import escape_for_terminal as esc  # noqa: E402

COPY = re.compile(r"^(?P<owner>.+?)(?:-baseline(?:-prev)?|-ckpt-(?P<ckpt>.+))$")
SAFE = re.compile(r"[A-Za-z0-9._-]{1,128}")
PATH_KEYS = ("SSH_DIR", "RUN_DIR", "LOG_DIR", "VAULT_DIR", "EVENTS_SPOOL")
# The account's own vault folder and event spool, which the main VM and MCOMP_CONFIG VMs share unless their settings
# give them their own (as before there was more than one VM): each such VM's folder, but not one they keep apart.
SHARED_KEYS = ("SHARED_VAULT_DIR", "SHARED_EVENTS_SPOOL")
FOLDER_KEYS = PATH_KEYS + SHARED_KEYS
# Places no VM's folder may be in or hold (scripts/lib.sh mc_identity_input sends them as "@NAME PATH value" records;
# "@runner ERROR reason" when its storage can't be read): only the runner's VM storage, where the runner's own delete
# of a VM takes its whole folder. Every other recursive delete checks its own target (lib/safedelete.py), and
# tests/test_multi_vm.py (delete_inventory) fails on one that doesn't.
PLACES = {"@runner": "the runner's VM storage"}
RUNNER = "@runner"


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


class Refused(Exception):
    pass


# --- folders as the folders they are --------------------------------------------------------------------------
def absolute(path, home, what="a folder"):
    """path as an absolute path (~/ is the account's home); no . or .. components. Refused otherwise."""
    if not isinstance(path, str) or not path:
        raise Refused(f"{what} is empty")
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    if not path.startswith("/"):
        raise Refused(f"{what} must be an absolute folder, not {path!r}")
    parts = [c for c in path.split("/") if c]
    if any(c in (".", "..") for c in parts):
        if ".." in parts:
            raise Refused(f"{what} can't have .. in it ({path})")
        parts = [c for c in parts if c != "."]
    return "/" + "/".join(parts)


def fold(name):
    """name as macOS's volumes compare names: the two Unicode forms of a letter (one character, or a letter and its
    accent) are the same, and so are its cases. For comparing only, never a path to use."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def physical(path, home, what="a folder"):
    """(identity, chain) of the folder path physically is. The part that exists is resolved with every link at every
    level followed (realpath), then the part that doesn't exist yet is added. A folder's identity is (device, inode)
    of its nearest existing folder plus the rest of the path (fold: as macOS's volumes compare names); its
    chain holds the identities of it and of every folder physically above it, so B's identity is in A's chain exactly
    when A is B or is inside it, however either is spelled (a link anywhere above, a firmlink, `x/.`, `..`, `//`).
    Anything that can't be read (a folder it may not search, a loop of links) refuses: it isn't known."""
    if not isinstance(path, str) or not path:
        raise Refused(f"{what} is empty")
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    if not path.startswith("/"):
        raise Refused(f"{what} must be an absolute folder, not {path!r}")
    try:
        parts = [c for c in os.path.realpath(path).split("/") if c]
    except (OSError, ValueError) as e:
        raise Refused(f"can't read {what} ({path}): {e}")
    k = len(parts)
    while True:
        try:
            st = os.stat("/" + "/".join(parts[:k]))
            break
        except (FileNotFoundError, NotADirectoryError):
            if k == 0:
                raise Refused(f"can't read {what} ({path})")
            k -= 1
        except OSError as e:
            raise Refused(f"can't read {what} ({path}): {e.strerror}")
    ids = []
    for j in range(k + 1):
        try:
            sj = os.stat("/" + "/".join(parts[:j]))
        except OSError as e:
            raise Refused(f"can't read {what} ({path}): {e.strerror}")
        ids.append((sj.st_dev, sj.st_ino, ()))
    for j in range(k + 1, len(parts) + 1):
        ids.append((st.st_dev, st.st_ino, tuple(fold(c) for c in parts[k:j])))
    return ids[-1], set(ids)


def identity(path, home, what="a folder"):
    """The folder's identity (physical): two spellings of one folder get the same one."""
    return physical(path, home, what)[0]


def chain(path, home, what="a folder"):
    """The identities of the folder and of every folder physically above it (physical)."""
    return physical(path, home, what)[1]


def canonical(path, home, what="a folder"):
    """path with the links in the part that exists resolved (what the vault is handed)."""
    return os.path.realpath(absolute(path, home, what))


def read_records(stream):
    """NUL-separated OWNER KEY VALUE records -> {owner: {key: [values]}} in the order owners first appear."""
    data = stream.read().split("\0")
    owners = {}
    for i in range(0, len(data) - 2, 3):
        owner, key, value = data[i], data[i + 1], data[i + 2]
        owners.setdefault(owner, {}).setdefault(key, []).append(value)
    return owners


def names_of(ids):
    """A VM's own names: itself, its baseline and the baseline's previous copy; and its checkpoint prefix."""
    vm = (ids.get("VM_NAME") or [""])[0]
    base = (ids.get("BASELINE_NAME") or [""])[0]
    return {n for n in (vm, base, base + "-prev" if base else "") if n}, (vm + "-ckpt-" if vm else None)


def shown(k):
    return k.replace("SHARED_", "")


def folders_of(ids, home, who):
    """[(KEY, value, identity, chain)] for an owner's folders."""
    out = []
    for k in FOLDER_KEYS:
        for v in ids.get(k, []):
            out.append((k, v, *physical(v, home, f"{who} {shown(k)}")))
    return out


def places_of(owners, home):
    """The places no VM's folder may be in or hold ("@NAME PATH value" records), as (label, value, identity, chain).
    Fails closed: the runner's storage must be listed, and every place must resolve."""
    out = []
    for owner, label in PLACES.items():
        recs = owners.pop(owner, {})
        for reason in recs.get("ERROR", []):
            raise Refused(f"{label} can't be known ({reason}), so no VM's folder can be checked against it")
        paths = [v for v in recs.get("PATH", [])]
        if owner == RUNNER and not paths:
            raise Refused(f"{label} isn't known (the runner listed no storage location), so no VM's folder can be "
                          "checked against it")
        for v in paths:
            out.append((label, v, *physical(v, home, label)))
    for owner in [o for o in owners if o.startswith("@")]:
        raise Refused(f"unknown place {owner}")
    return out


def relation(a, b):
    """'is' when folder a is folder b, 'is inside' when a is in b, 'holds' when b is in a, else None
    (a and b are (KEY, value, identity, chain))."""
    if a[2] == b[2]:
        return "is"
    if b[2] in a[3]:
        return "is inside"
    if a[2] in b[3]:
        return "holds"
    return None


def check_identity(owners, home, ports=True):
    """The identity rule, for one VM ("self") against every other: no name of one is a name or checkpoint of another,
    no port is shared (unless ports=False: deleting a VM ends a clash), no folder of its (SSH_DIR, RUN_DIR, LOG_DIR,
    VAULT_DIR, EVENTS_SPOOL) is, is inside or holds another's, compared physically, and no VM's folder (its own or
    another's) is in or holds a place in PLACES (the runner's VM storage and the other roots something deletes in on
    its own); a place that can't be known refuses. The account's shared vault
    and spool (SHARED_*) may be shared by the VMs that use them, and nothing else. Another VM whose settings can't be
    read refuses: its folders aren't known. Returns self's vault folder and spool as their canonical paths."""
    places = places_of(owners, home)
    me = owners.pop("self", None)
    if not me:
        raise Refused("nothing to check")
    my_names, my_ckpt = names_of(me)
    my_ports = {p for k in ("SSH_PORT", "VNC_PORT") for p in me.get(k, []) if p} if ports else set()
    mine = folders_of(me, home, "its")

    def in_storage(f, who):
        for p in places:
            rel = relation(f, p)
            if rel:
                raise Refused(f"{who} {shown(f[0])} ({f[1]}) {rel} {p[0]} ({p[1]}); no VM's folder may be in it or "
                              "hold it (what's in it gets deleted on its own)")
    for f in mine:
        in_storage(f, "its")
    for owner, ids in owners.items():
        if ids.get("UNREADABLE"):
            raise Refused(f"{owner} can't be read, so this VM can't be checked against it; fix it (or remove it) first")
        names, ckpt = names_of(ids)
        for n in sorted(my_names):
            if n in names or (ckpt and n.startswith(ckpt)):
                raise Refused(f"the name {n} is {owner}'s (its VM, baseline or a copy); every VM needs its own")
        for n in sorted(names):
            if my_ckpt and n.startswith(my_ckpt):
                raise Refused(f"{owner}'s {n} would be one of this VM's checkpoints")
        for k in ("SSH_PORT", "VNC_PORT"):
            for p in ids.get(k, []):
                if p and p in my_ports:
                    raise Refused(f"port {p} is {owner}'s {k}; every VM needs its own ports")
        try:
            theirs = folders_of(ids, home, f"{owner}'s")
        except Refused as e:
            raise Refused(f"{e}: {owner}'s folders aren't known, so this VM can't be checked against them; fix it first")
        for t in theirs:
            in_storage(t, f"{owner}'s")
            for f in mine:
                if f[0] in SHARED_KEYS and t[0] in SHARED_KEYS:
                    continue                  # the account's own vault and spool, which both use (as before)
                rel = relation(f, t)
                if rel == "is":
                    raise Refused(f"its {shown(f[0])} ({f[1]}) is the same folder as {owner}'s {shown(t[0])} ({t[1]}); "
                                  "every VM needs its own")
                if rel:
                    raise Refused(f"its {shown(f[0])} ({f[1]}) {rel} {owner}'s {shown(t[0])} ({t[1]}); no VM's folder "
                                  "may be in another's or hold one")
    return {k: canonical(me[k][0], home, k) for k in ("VAULT_DIR", "EVENTS_SPOOL") if me.get(k)}


# --- what vm delete deletes -----------------------------------------------------------------------------------
def rows_from(stream):
    out = []
    for line in stream:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict):
            out.append(d)
    return out


VMS_FILE = re.compile(r"^config/vms/(?P<name>[A-Za-z0-9_][A-Za-z0-9._-]{0,63})\.env$")


def error_row(owners, file, vm, error):
    """The row for a settings file that was refused: its names and folders as the file says them (unchecked,
    `mc_identity_records`), kept so `vm delete` still protects them."""
    ids = next(iter(owners.values()), {})
    first = lambda k: (ids.get(k) or [""])[0]     # noqa: E731
    known = bool(ids) and not ids.get("UNREADABLE")     # an unreadable file says nothing: no guessed defaults
    return {"file": file, "vm": vm or (first("VM_NAME") if known else "") or None, "ok": False, "error": error,
            "raw_vm": first("VM_NAME") if known else "", "raw_baseline": first("BASELINE_NAME") if known else "",
            "folders": [v for k in FOLDER_KEYS for v in ids.get(k, [])] if known else [],
            "volumes": first("VOLUMES") if known else None, "known": known}


def delete_check(rows, target, baseline):
    """The names `vm delete TARGET` deletes (the VM, BASELINE, BASELINE-prev) against every other VM this checkout
    has settings for: none may be another VM, its baseline, its previous baseline or one of its checkpoints. A
    settings file that was refused counts by the names it says (unchecked) and, for config/vms/NAME.env, by NAME and
    NAME's copies too; one whose names can't be read at all refuses."""
    if baseline != target + "-baseline":
        raise Refused(f"its baseline is named {baseline}, not {target}-baseline; delete that VM by hand if you mean to")
    doomed = {target, baseline, baseline + "-prev"}
    for r in rows:
        owner = r.get("file") or "another VM's settings"
        if r.get("ok"):
            if r.get("vm") == target:
                continue
            groups = [names_of({"VM_NAME": [r.get("vm") or ""], "BASELINE_NAME": [r.get("baseline") or ""]})]
        else:
            if not r.get("known"):
                # Its names can't be read, and the file's own name isn't enough (it could set any VM's): nothing that
                # might be one of them is deleted. (vm delete has checked that every file reads cleanly by now.)
                raise Refused(f"{owner} can't be read ({r.get('error')}), so its VMs aren't known; fix it first")
            m = VMS_FILE.match(r.get("file") or "")
            groups = []
            if m:
                if m.group("name") == target:
                    continue
                n = m.group("name")
                groups.append(({n, n + "-baseline", n + "-baseline-prev"}, n + "-ckpt-"))
            if r.get("raw_vm"):
                groups.append(names_of({"VM_NAME": [r["raw_vm"]], "BASELINE_NAME": [r.get("raw_baseline") or ""]}))
            if not groups:
                raise Refused(f"{owner} can't be read ({r.get('error')}), so its VMs aren't known; fix it first")
        for names, ckpt in groups:
            for d in sorted(doomed):
                if d in names or (ckpt and d.startswith(ckpt)):
                    raise Refused(f"{d} is {owner}'s (its VM, baseline or a copy); nothing was deleted")
            for n in sorted(names):
                if n.startswith(target + "-ckpt-"):
                    raise Refused(f"{owner}'s {n} looks like one of {target}'s checkpoints; nothing was deleted")


# --- where a VM's copies live (VM_STORAGE: docs/storage.md, "Where VMs live") ---------------------------------------
LOC_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,127}")      # a storage location's name, as the runner takes one (never a path)
MAC = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")
MACHINE_ID = re.compile(r"[A-Za-z0-9+/=]{1,4096}")


def location_word(loc):
    return loc if isinstance(loc, str) and LOC_NAME.fullmatch(loc) else "?"


def storage_check(owners, home, lab, name, path):
    """A storage location (NAME, its folder PATH as the runner lists it) as a place for a VM's copies: an absolute
    folder that's there now and can be written, and, as the folder it physically is, neither any VM's folder (the
    VM's own among them), nor inside one or holding one, nor the checkout, inside it or holding it, nor any other of
    the runner's locations ("@loc" records: NAME, its folder), inside one or holding one: two names for one folder
    would let a copy and its original be one and the same, and deleting one would lose both. Another VM whose
    settings can't be read, and another location whose folder can't be told, refuse. Returns its canonical path."""
    if not isinstance(name, str) or not LOC_NAME.fullmatch(name) or name == "ephemeral":
        raise Refused(f"{name!r} isn't the name of one of the runner's storage locations")
    p = absolute(path, home, f"the storage location {name}'s folder")
    if not os.path.isdir(p):
        raise Refused(f"the storage location {name}'s folder, {p}, isn't there: is its drive connected? (Nothing of "
                      "a VM's is copied, started or deleted there while it's missing)")
    if not os.access(p, os.W_OK | os.X_OK):
        raise Refused(f"the storage location {name}'s folder, {p}, can't be written to (a drive that's read-only, or a "
                      "folder that isn't yours)")
    loc = ("LOCATION", p, *physical(p, home, f"the storage location {name}'s folder"))
    for other, paths in sorted(owners.pop("@loc", {}).items()):
        if other == name:
            continue
        for q in paths:
            try:
                o = ("LOCATION", q, *physical(q, home, f"the runner's storage location {other}'s folder"))
            except Refused as e:
                raise Refused(f"{e}, so whether it's the storage location {name}'s folder can't be told")
            rel = relation(loc, o)
            if rel:
                raise Refused(f"the storage location {name} ({p}) {'is the same folder as' if rel == 'is' else rel} the "
                              f"runner's storage location {esc(other or '(unnamed)')} ({esc(q)}): two names for one "
                              "folder would let a copy and its original be one, so neither is used for a VM's copies")
    for owner in [o for o in owners if o.startswith("@")]:
        owners.pop(owner)              # the runner's own list (this location among them): not a VM's folder
    out = [("CHECKOUT", lab, *physical(lab, home, "this checkout"), "this checkout")]
    for owner, ids in owners.items():
        if ids.get("UNREADABLE"):
            raise Refused(f"{owner} can't be read, so its folders aren't known and the storage location {name} can't be "
                          "checked against them; fix it (or remove it) first")
        who = "this VM's" if owner == "self" else f"{owner}'s"
        try:
            out += [(*f, f"{who} {shown(f[0])}") for f in folders_of(ids, home, who)]
        except Refused as e:
            raise Refused(f"{e}: so the storage location {name} can't be checked against them")
    for f in out:
        rel = relation(loc, f[:4])
        if rel:
            raise Refused(f"the storage location {name} ({p}) {rel} {f[4]} folder ({f[1]})" if f[0] != "CHECKOUT" else
                          f"the storage location {name} ({p}) {rel} this checkout ({f[1]})")
    return os.path.realpath(p)


def own_name(n, vm, base):
    """Whether n is one of a VM's own names: itself, its baseline, the baseline's -prev, a checkpoint."""
    return isinstance(n, str) and bool(vm) and (n in (vm, base, base + "-prev") or n.startswith(vm + "-ckpt-"))


def runner_entries(runner):
    return [v for v in runner or [] if isinstance(v, dict) and isinstance(v.get("name"), str)]


def elsewhere(runner, vm, base, storage):
    """The VM's own names the runner keeps in another location than storage, as words ("x in home, y in old"), or ""."""
    out = sorted(f"{esc(v['name'])} in {location_word(v.get('locationName'))}" for v in runner_entries(runner)
                 if own_name(v["name"], vm, base) and v.get("locationName") != storage)
    return ", ".join(out)


def where(runner, name):
    """The one storage location the runner keeps name in (its own list's word), or Refused."""
    locs = [v.get("locationName") for v in runner_entries(runner) if v["name"] == name]
    if not locs:
        raise Refused(f"the runner has no VM named {esc(name)}")
    if len(locs) > 1:
        raise Refused(f"the runner has {esc(name)} in more than one storage location "
                      f"({', '.join(sorted(location_word(x) for x in locs))}), so which one is meant can't be told")
    if location_word(locs[0]) == "?":
        raise Refused(f"the runner doesn't say which storage location holds {esc(name)}")
    return locs[0]


def _size(v, key):
    d = v.get("diskSize") if isinstance(v.get("diskSize"), dict) else {}
    n = d.get(key)
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else None


def move_plan(runner, vm, base, dest, setting):
    """What `vm move` does with each of the VM's own names the runner has, in order (the VM, its baseline, the
    baseline's -prev, its checkpoints): ("copy", NAME, FROM, FULL, USED, MAC, MACHINE_ID, STATE) for one kept in another
    location only; ("there", NAME, DEST, "-", "-", "-", "-", STATE) for one in dest only; ("left", NAME, FROM, FULL, "-",
    MAC, MACHINE_ID, STATE) for an original an earlier move left behind (a copy in dest, its settings naming dest
    already) and ("match", ...) the same for one whose settings don't yet (a move that stopped before it wrote them),
    both only when the two are one VM's copy and original (same_copy). Anything else (a name in two locations
    otherwise, a copy that differs, what the runner doesn't say) is Refused: nothing is guessed."""
    if not LOC_NAME.fullmatch(dest or "") or dest == "ephemeral":
        raise Refused(f"{dest!r} isn't the name of one of the runner's storage locations")
    by = {}
    for v in runner_entries(runner):
        if own_name(v["name"], vm, base):
            by.setdefault(v["name"], []).append(v)
    order = [n for n in (vm, base, base + "-prev") if n in by] + sorted(n for n in by if n.startswith(vm + "-ckpt-"))
    out = []
    for n in order:
        es = by[n]
        locs = [e.get("locationName") for e in es]
        if any(location_word(x) == "?" for x in locs):
            raise Refused(f"the runner doesn't say which storage location holds {esc(n)}; nothing was copied")
        if len(es) == 1 and locs[0] == dest:
            out.append(("there", n, dest, "-", "-", "-", "-", str(es[0].get("status") or "unknown")))
            continue
        if len(es) == 1:
            e = es[0]
            full, used, mac = _size(e, "total"), _size(e, "allocated"), e.get("macAddress")
            mid = e.get("machineIdentifier") or ""
            if full is None or not isinstance(mac, str) or not MAC.fullmatch(mac):
                raise Refused(f"the runner doesn't say {esc(n)}'s disk size and MAC address, so a copy of it couldn't "
                              "be checked; nothing was copied")
            if mid and not (isinstance(mid, str) and MACHINE_ID.fullmatch(mid)):
                raise Refused(f"the runner's machine identifier for {esc(n)} isn't one it would take back; nothing was copied")
            out.append(("copy", n, locs[0], str(full), str(used if used is not None else full), mac.lower(), mid or "-",
                        str(e.get("status") or "unknown")))
            continue
        if len(es) == 2 and dest in locs and locs[0] != locs[1]:
            here, there = (es[0], es[1]) if locs[0] == dest else (es[1], es[0])
            if not same_copy(here, there):
                raise Refused(f"{esc(n)} is in {dest} and in {location_word(there.get('locationName'))}, and they differ "
                              "(MAC address, machine identifier or disk size), so which is the VM can't be told; nothing "
                              "was copied or deleted")
            mac, mid = there["macAddress"].lower(), there.get("machineIdentifier") or "-"
            # Its settings name dest already: an original an earlier move left behind. Otherwise: an earlier move that
            # stopped before its settings were written (its copy in dest checks out against the original).
            out.append(("left" if setting == dest else "match", n, there.get("locationName"), str(_size(there, "total")),
                        "-", mac, mid, str(there.get("status") or "unknown")))
            continue
        raise Refused(f"the runner has {esc(n)} in more than one storage location "
                      f"({', '.join(sorted(location_word(x) for x in locs))}), so which is the VM can't be told; "
                      "nothing was copied")
    return out


def same_copy(a, b):
    """Whether two of the runner's entries of one name are one VM's copy and its original: the same MAC address (a valid
    one), the same machine identifier (or none on either) and the same disk size, both told. Nothing else passes."""
    def mac(v):
        m = v.get("macAddress")
        return m.lower() if isinstance(m, str) and MAC.fullmatch(m) else None
    def mid(v):
        m = v.get("machineIdentifier") or ""
        return m if m == "" or (isinstance(m, str) and MACHINE_ID.fullmatch(m)) else None
    return (mac(a) is not None and mac(a) == mac(b) and mid(a) is not None and mid(a) == mid(b)
            and _size(a, "total") is not None and _size(a, "total") == _size(b, "total"))


def apart(home, a, b):
    """None when folders a and b, as they physically are, are neither one folder nor one inside the other; else what
    they are to each other ("is the same folder as", "is inside", "holds"). Refused when either can't be told."""
    fa = ("A", a, *physical(a, home, a))
    fb = ("B", b, *physical(b, home, b))
    rel = relation(fa, fb)
    return None if rel is None else ("is the same folder as" if rel == "is" else rel)


def ident_text(path, home):
    """The physical identity of the folder at path (physical: links at every level followed; the nearest folder that
    exists by device and inode, then the part that doesn't exist yet, without case) as one line, to compare later:
    "DEVICE:INODE:REST". Refused when it can't be read."""
    dev, ino, rest = physical(path, home, path)[0]
    return f"{dev}:{ino}:{'/'.join(rest)}"


def copy_facts(got, name):
    """(location, disk size, MAC address, machine identifier or "-") of the one VM `lume get NAME --storage LOC` describes,
    or Refused: an answer that isn't exactly that VM is never taken for it."""
    d = got if isinstance(got, list) else [got]
    if len(d) != 1 or not isinstance(d[0], dict) or d[0].get("name") != name:
        raise Refused(f"the runner's answer about {esc(name)} isn't about it")
    v = d[0]
    full, mac, mid = _size(v, "total"), v.get("macAddress"), v.get("machineIdentifier") or ""
    if full is None or not isinstance(mac, str) or not MAC.fullmatch(mac) or (mid and not (isinstance(mid, str)
                                                                                         and MACHINE_ID.fullmatch(mid))):
        raise Refused(f"the runner doesn't say {esc(name)}'s disk size and MAC address")
    return location_word(v.get("locationName")), str(full), mac.lower(), mid or "-"


def move_room(dest_path, items, min_free_gb=10):
    """(lines, ok): what each copy writes at dest_path and the space it needs, against the space free there. A copy to
    another volume is written in full (the runner's clone falls back to a plain copy, which doesn't keep a disk image
    sparse: its whole size lands); one on the same volume is an APFS clone when the volume is APFS, counted in full all
    the same. The margin: min_free_gb (IMPORT_MIN_FREE_GB) plus a tenth of what's written."""
    st = os.statvfs(dest_path)
    free = st.f_bavail * st.f_frsize
    dev = os.stat(dest_path).st_dev
    lines, need = [], 0
    for name, frm, src_dir, full, used in items:
        full, used = int(full), int(used)
        same = os.stat(src_dir).st_dev == dev
        need += full
        how = ("on the same volume: an APFS clone takes almost none of it at first" if same else
               "to another volume, so its whole disk is written")
        lines.append(f"  {esc(name)}: from {location_word(frm)} ({esc(src_dir)}), {human(used)} used of {human(full)}; "
                     f"{how}")
    margin = int(min_free_gb * 1e9 + need / 10)
    ok = free >= need + margin
    lines.append(f"It writes up to {human(need)} at {esc(dest_path)}, and keeps a margin of {human(margin)} free; "
                 f"{human(free)} is free there: " + ("room enough." if ok else "not enough room."))
    return lines, ok


def human(n):
    if not isinstance(n, (int, float)) or isinstance(n, bool) or n < 0:
        return "-"
    if n < 1e9:
        return f"{n / 1e6:.0f} MB"
    return f"{n / 1e9:.1f} GB"


def runner_index(runner, prefer=None):
    """name -> {"state", "bytes", "os", "location"} for every VM the runner lists; skips entries that aren't VMs. A name
    the runner keeps in more than one storage location: the entry in prefer.get(name) (its VM_STORAGE) when there's
    one there, else the last."""
    out = {}
    for v in runner or []:
        if not isinstance(v, dict) or not isinstance(v.get("name"), str):
            continue
        loc = v.get("locationName") if isinstance(v.get("locationName"), str) and LOC_NAME.fullmatch(v["locationName"]) else None
        if v["name"] in out and prefer and prefer.get(v["name"]) and out[v["name"]]["location"] == prefer[v["name"]]:
            continue
        disk = v.get("diskSize") if isinstance(v.get("diskSize"), dict) else {}
        alloc = disk.get("allocated")
        out[v["name"]] = {"state": str(v.get("status") or "unknown"),
                          "bytes": alloc if isinstance(alloc, int) and not isinstance(alloc, bool) else None,
                          "os": v["os"] if isinstance(v.get("os"), str) and SAFE.fullmatch(v["os"]) else None,
                          "location": loc}
    return out


def runner_locations(runner):
    """name -> the storage locations the runner keeps it in (its words), for a name it keeps in more than one."""
    locs = {}
    for v in runner_entries(runner):
        locs.setdefault(v["name"], []).append(location_word(v.get("locationName")))
    return {n: sorted(ls) for n, ls in locs.items() if len(ls) > 1}


def facts(runner, name, baseline):
    idx = runner_index(runner)
    prev = baseline + "-prev"
    pre = name + "-ckpt-"
    ckpts = sorted(n[len(pre):] for n in idx if n.startswith(pre))
    f = {"vm": "present" if name in idx else "absent", "vm_state": idx.get(name, {}).get("state", "absent"),
         "vm_bytes": idx.get(name, {}).get("bytes"), "base": "present" if baseline in idx else "absent",
         "base_bytes": idx.get(baseline, {}).get("bytes"), "prev": "present" if prev in idx else "absent",
         "prev_bytes": idx.get(prev, {}).get("bytes"), "ckpts": " ".join(c for c in ckpts if SAFE.fullmatch(c))}
    return f


def _os_of(guest, run_dir, place):
    """A VM's operating system (lib/guestkit/about.py), or None for a guest this checkout doesn't have."""
    from guestkit import about, registry as guests
    if guest not in guests.GUESTS:
        return None
    return about.of(guest, run_dir or None, place)


def build(rows, runner, selected=None, default=None, on=None, default_problem=None, overridden_by=None, os_=None,
          os_defaults=None, os_default_problems=None, os_pick=None, default_storage=None, locations=None):
    """The listing: this checkout's VMs (one per settings file), the runner's other VMs, and problems. Each VM has a
    place and an operating system (os, os_label, os_version, arch: lib/guestkit/about.py, from its build's record; no
    VM is asked) and says whether it's the default computer (`default`, a name) and its OS's default (`os_default`:
    os_defaults, {OS: NAME}, config/default-vm-OS); `on` keeps only the computers at that place (lib/placement.py),
    `os_` those that run that OS, and a listing with none left says so in `note`; os_pick says which one --os OS acts
    on ({"name", "how"}, or {"name": None, "problem"}: scripts/lib.sh's choice, as it would make it). Where the runner
    keeps each (VM_STORAGE: docs/storage.md, "Where VMs live"): `storage`, its storage location's name (None when the
    runner doesn't list it), `storage_setting` (VM_STORAGE; "" for Lume's default) and `storage_default` (whether
    `storage` is the runner's default location, default_storage; None when that isn't known). A VM whose VM_STORAGE
    the runner doesn't list, or whose location's folder isn't there (locations: {NAME: FOLDER}, the runner's list), is
    in state "storage location not found" or "drive not connected", never "not built", with `storage_problem` saying
    so (None otherwise)."""
    # Imported here, not above: lib/safedelete.py imports this module for the identity rule, under any python3.
    import placement
    from guestkit import about, manifests as gm, registry as guests
    os_defaults = dict(os_defaults or {})
    default_storage = default_storage if isinstance(default_storage, str) and LOC_NAME.fullmatch(default_storage) else None
    prefer = {}
    for r in rows:
        st = r.get("storage") or ""
        if r.get("ok") and r.get("vm") and LOC_NAME.fullmatch(st):
            base = r.get("baseline") or ""
            for n in [r["vm"], base, base + "-prev"] + [v.get("name") for v in runner_entries(runner)
                                                       if v["name"].startswith(r["vm"] + "-ckpt-")]:
                prefer[n] = st
    idx = runner_index(runner, prefer)
    twice = runner_locations(runner)

    def where_kept(name):
        loc = idx.get(name, {}).get("location")
        return {"storage": loc, "storage_default": (loc == default_storage) if loc and default_storage else None}
    claimed = set()
    vms, problems = [], []
    seen = {}
    for r in rows:
        name = r.get("vm") or ""
        place = placement.normal(r.get("place") or placement.LOCAL)
        item = {"name": name or None, "settings": r.get("file"), "kind": r.get("kind"), "error": r.get("error"),
                "selected": bool(r.get("ok") and selected and name == selected),
                "place": place, "where": placement.label(place),
                "default": bool(r.get("ok") and default and name == default)}
        if r.get("ok"):
            guest = r.get("guest") or guests.DEFAULT
            info = _os_of(guest, r.get("run_dir"), place)
            if info is None:
                problems.append(f"{r.get('file')}: GUEST={guest} isn't an operating system this checkout has "
                                f"({', '.join(guests.GUESTS)})")
            item.update(os=info["os"] if info else None, os_label=info["os_label"] if info else None,
                        os_version=info["os_version"] if info else None, os_build=info["os_build"] if info else None,
                        arch=info["arch"] if info else None, os_from=info["os_from"] if info else None,
                        os_default=bool(info and os_defaults.get(info["os"]) == name))
            lume_os = gm.manifest(info["os"])["lume_os"] if info else None
            if info and name in idx and idx[name].get("os") and idx[name]["os"].lower() != lume_os.lower():
                problems.append(f"{name}'s settings say it runs {info['os_label']} (GUEST), but the runner lists it as "
                                f"{idx[name]['os']}")
            base = r.get("baseline") or ""
            prev = base + "-prev"
            pre = name + "-ckpt-"
            ckpts = sorted(n for n in idx if n.startswith(pre))
            claimed.update([name, base, prev, *ckpts])
            remote = place != placement.MAC
            if remote:
                # A computer elsewhere: not one of the runner's VMs. Its SSH answering or not (lib/remote.py probe).
                state = {"reachable": "running", "unreachable": "unreachable"}.get(r.get("remote_state"),
                                                                                   r.get("remote_state") or "unknown")
            item.update({
                "state": state if remote else (idx[name]["state"] if name in idx else ("not built" if runner is not None else "unknown")),
                "disk_bytes": idx.get(name, {}).get("bytes"),
                "baseline": {"name": base, "present": base in idx, "disk_bytes": idx.get(base, {}).get("bytes")},
                "previous_baseline": ({"name": prev, "disk_bytes": idx[prev]["bytes"]} if prev in idx else None),
                "checkpoints": [c[len(pre):] for c in ckpts],
                "ssh_port": r.get("ssh_port"), "vnc_port": r.get("vnc_port"),
                "provider": r.get("provider") if remote else None,
                "vault": r.get("vault"), "spool": r.get("spool"), "volumes": r.get("volumes") or ""})
            if remote:
                item.update(storage=None, storage_setting="", storage_default=None, storage_problem=None)
            else:
                setting = r.get("storage") or ""
                item.update(where_kept(name), storage_setting=setting, storage_problem=None)
                if setting and name not in idx and runner is not None and locations is not None:
                    # The runner leaves out a location whose folder isn't there: its VMs aren't "not built".
                    if setting not in locations:
                        item.update(state="storage location not found",
                                    storage_problem=f"VM_STORAGE={setting}: the runner has no storage location of that name")
                    elif not os.path.isdir(locations[setting]):
                        item.update(state="drive not connected",
                                    storage_problem=f"VM_STORAGE={setting}: its folder, {locations[setting]}, isn't there "
                                                    "(is its drive connected?)")
                    if item["storage_problem"]:
                        problems.append(f"{name}: {item['storage_problem']}")
                if setting and name in idx and idx[name].get("location") != setting:
                    problems.append(f"{name}'s settings keep it in the storage location {setting} (VM_STORAGE), but the "
                                    f"runner has it in {idx[name].get('location') or '?'}: metacomputer vm move {name} "
                                    f"--storage {setting} moves it there (or set VM_STORAGE to where it is)")
                for n in sorted({name, base, prev, *ckpts} & set(twice)):
                    problems.append(f"the runner has {n} in more than one storage location ({', '.join(twice[n])}); "
                                    + (f"commands act on the one in {setting} (VM_STORAGE)" if setting else
                                       "a command that names it acts on the first, in the runner's own order"))
            if name in seen:
                problems.append(f"{name} has two settings files here: {seen[name]} and {r.get('file')}")
            seen.setdefault(name, r.get("file"))
        else:
            problems.append(f"{r.get('file')}: {r.get('error')}")
        vms.append(item)
    # Ports: no two VMs here may share one (a gateway can't start on a taken port).
    ports = {}
    for v in vms:
        for k in ("ssh_port", "vnc_port"):
            p = v.get(k)
            if p:
                ports.setdefault(str(p), []).append(f"{v['name']} ({k[:3].upper()})")
    for p, who in sorted(ports.items()):
        if len(who) > 1:
            problems.append(f"port {p} is used by " + " and ".join(who))
    other = []
    if runner is not None:
        rest = sorted(n for n in idx if n not in claimed)
        owners = {}
        for n in rest:
            m = COPY.match(n)
            if m and m.group("owner") in idx and m.group("owner") not in claimed:
                owners.setdefault(m.group("owner"), []).append(n)
        copies = {c for cs in owners.values() for c in cs}
        for n in rest:
            if n in copies:
                continue
            o = {"name": n, "state": idx[n]["state"], "disk_bytes": idx[n]["bytes"], "copies": [],
                 "place": placement.LOCAL, "where": placement.label(placement.LOCAL),
                 "runner_os": idx[n]["os"], **where_kept(n)}
            for c in sorted(owners.get(n, [])):
                o["copies"].append({"name": c, "disk_bytes": idx[c]["bytes"]})
            other.append(o)
    # A VM named like a place (made by hand: vm create refuses those names) is never what --on means.
    for v in vms:
        if v.get("name") and placement.place_name(v["name"]):
            problems.append(f"the VM {v['name']} has a place's name: --on {v['name'].lower()} means the place, never "
                            f"this VM; name it with --vm {v['name']}, or move to a VM with another name (vm create "
                            "NEWNAME; a VM can't be renamed in place)")
    # The default computer (config/default-vm's, or the main VM's) must be one of these, with settings that load.
    broken = bool(default_problem)
    if default and not any(v["default"] for v in vms):
        broken = True
        if default_problem:
            pass                                     # why, as scripts/lib.sh found it (below)
        elif any(v.get("error") and v.get("name") == default for v in vms):
            problems.append(f"your default computer, {default} (config/default-vm), has settings that are refused "
                            "(above), so a command that names no VM refuses: metacomputer default NAME chooses another")
        else:
            problems.append(f"config/default-vm makes {default} your default computer, but this checkout has no "
                            f"settings for it, so a command that names no VM refuses: metacomputer default NAME "
                            "chooses another")
    if default_problem:
        problems.append(default_problem)
    # Each OS's own default must be one of these, with settings that load, and run that OS.
    for g, n in sorted(os_defaults.items()):
        mine = [v for v in vms if v.get("name") == n and not v.get("error")]
        lab = gm.label(g) if g in guests.GUESTS else g
        if not mine:
            problems.append(f"config/default-vm-{g} makes {n} your default {lab} computer, but this checkout has no "
                            f"settings for it that load, so --os {g} refuses: metacomputer default --os {g} NAME "
                            "chooses another")
        elif mine[0].get("os") != g:
            problems.append(f"config/default-vm-{g} makes {n} your default {lab} computer, but it runs "
                            f"{mine[0].get('os_label') or 'another system'}, so --os {g} refuses: metacomputer default "
                            f"--os {g} NAME chooses another")
    for g, why in sorted((os_default_problems or {}).items()):
        problems.append(f"{why}; metacomputer default --os {g} NAME chooses another")
    note = None
    if on:
        where = on.strip().lower()
        vms = [v for v in vms if placement.is_place(where) and placement.at(v["place"], where)]
        other = [o for o in other if placement.is_place(where) and placement.at(o["place"], where)]
        if not vms and not other:
            note = placement.nothing_at(on)
    if os_:
        g = about.os_word(os_)
        if g is None:
            note = f"there's no operating system called {os_!r} here (the systems: {', '.join(guests.GUESTS)})"
            vms, other = [], []
        else:
            lume_os = gm.manifest(g)["lume_os"].lower()
            vms = [v for v in vms if v.get("os") == g]
            other = [o for o in other if (o.get("runner_os") or "").lower() == lume_os]
            if not vms and not other and note is None:
                note = (f"there's no {gm.label(g)} computer here" + (f" {placement.on_place(on)}" if on else "")
                        + f" (metacomputer vm create NAME --os {g} makes one)")
    return {"vms": vms, "other": other, "selected": selected or None, "default": default or None,
            "default_broken": broken, "overridden_by": overridden_by or None, "on": on or None,
            "os": (about.os_word(os_) or os_) if os_ else None, "os_pick": os_pick if os_ else None,
            "os_defaults": {g: os_defaults.get(g) for g in guests.GUESTS}, "note": note,
            "runner_ok": runner is not None, "problems": problems}


def storage_shown(listing):
    """Whether the listing has a STORAGE column: a VM with VM_STORAGE set, one the runner keeps elsewhere than its
    default location, or VMs in more than one location (where the default isn't known)."""
    every = listing["vms"] + listing["other"]
    locs = {x.get("storage") for x in every if x.get("storage")}
    return (any(x.get("storage_setting") for x in listing["vms"]) or any(x.get("storage_default") is False for x in every)
            or len(locs) > 1)


def storage_word(x):
    """A computer's STORAGE cell: its location, "-" for the runner's default one."""
    if x.get("storage_default") is True and not x.get("storage_setting"):
        return "-"
    return esc(x.get("storage") or x.get("storage_setting") or "-")


def render(listing):
    lines = []
    head = ("", "VM", "OS", "WHERE", "STATE", "DISK", "BASELINE", "SSH", "VNC", "SETTINGS")
    rows = []
    for v in listing["vms"]:
        if v.get("error"):
            rows.append(("", esc(v.get("name") or "?"), "", esc(v["where"]), "settings refused", "", "", "", "",
                         esc(v.get("settings") or "")))
            continue
        b = v["baseline"]
        base = human(b["disk_bytes"]) if b["present"] else "none"
        if v["checkpoints"]:
            base += f" +{len(v['checkpoints'])} ckpt"
        here = v.get("place", "local") == "local"    # a computer elsewhere: SSH goes to its own address, not a port here
        system = f"{v['os_label']} {v['os_version']}" if v.get("os_label") else "?"
        rows.append(("*" if v["selected"] else "", esc(v["name"]), esc(system), esc(v["where"]), esc(v["state"]),
                     human(v["disk_bytes"]), base, esc(str(v["ssh_port"])) if here else "-", esc(str(v["vnc_port"])),
                     esc(v["settings"] or "")))
    if listing.get("note"):
        lines.append(esc(listing["note"]))
        for p in listing["problems"]:
            lines.append(f"! {esc(p)}")
        return "\n".join(lines)
    shown_storage = storage_shown(listing)
    if shown_storage:
        # STORAGE, after WHERE: the runner's storage location each is kept in ("-": its default one).
        cells = ["" if v.get("error") or v.get("place", "local") != "local" else storage_word(v) for v in listing["vms"]]
        head = head[:4] + ("STORAGE",) + head[4:]
        rows = [r[:4] + (c,) + r[4:] for r, c in zip(rows, cells)]
    widths = [max(len(r[i]) for r in [head, *rows]) for i in range(len(head))]
    for r in [head, *rows]:
        lines.append("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip())
    pick = listing.get("os_pick")
    if pick and listing.get("os"):
        from guestkit import manifests as gm
        o = listing["os"]
        how = {"os-default": f"your default {gm.label(o)} computer", "default": "your default computer",
               "only": f"the one {gm.label(o)} computer"}.get(pick.get("how") or "", "")
        lines.append(f"--os {esc(o)} acts on {esc(pick['name'])}" + (f" ({how})" if how else "") if pick.get("name")
                     else f"--os {esc(o)} can't choose one: {esc(pick.get('problem') or '')}")
    sel, dflt = listing["selected"], listing.get("default")
    if sel and sel == dflt:
        lines.append(f"* your default computer ({esc(sel)}): what a command acts on when no VM is named; another: "
                     "metacomputer --vm NAME ..., or metacomputer default NAME to change it")
    elif sel:
        by = f", chosen by {esc(listing['overridden_by'])}" if listing.get("overridden_by") else ""
        about = ""
        if dflt and listing.get("default_broken"):
            about = f" Your default computer, {esc(dflt)}, doesn't resolve (below)."
        elif dflt:
            about = f" Your default computer is {esc(dflt)} (metacomputer default)."
        lines.append(f"* the VM these settings act on ({esc(sel)}{by}); another: metacomputer --vm NAME ...{about}")
    elif listing.get("default_broken"):
        lines.append("no VM is chosen here without --vm NAME: your default computer doesn't resolve (below)")
    else:
        lines.append("no VM is chosen here without --vm NAME (this checkout has no config/local.env, and there's more "
                     "than one to choose from)")
    ods = [(g, n) for g, n in (listing.get("os_defaults") or {}).items() if n]
    if ods:
        from guestkit import manifests as gm
        lines.append("your default for each system (--os OS): " + ", ".join(
            f"{esc(gm.label(g))}: {esc(n)}" for g, n in ods) + "; metacomputer default --os OS NAME changes one")
    if not listing["runner_ok"]:
        lines.append("! couldn't list the VMs with the runner: states and disk use are unknown")
    if listing["other"]:
        lines.append("")
        lines.append("Other VMs in the runner (no settings for them in this checkout):")
        orows = []
        for o in listing["other"]:
            base = next((c for c in o["copies"] if c["name"] == o["name"] + "-baseline"), None)
            more = len(o["copies"]) - (1 if base else 0)
            orows.append(("", esc(o["name"]), esc(o.get("runner_os") or "?"), esc(o["state"]), human(o["disk_bytes"]),
                          (human(base["disk_bytes"]) if base else "none") + (f" +{more} more" if more else ""))
                         + ((storage_word(o),) if shown_storage else ()))
        ohead = ("", "VM", "OS (the runner's)", "STATE", "DISK", "BASELINE") + (("STORAGE",) if shown_storage else ())
        ow = [max(len(r[i]) for r in [ohead, *orows]) for i in range(len(ohead))]
        for r in [ohead, *orows]:
            lines.append("  ".join(c.ljust(ow[i]) for i, c in enumerate(r)).rstrip())
    for p in listing["problems"]:
        lines.append(f"! {esc(p)}")
    return "\n".join(lines)


def main(argv=None):
    ap = strictargs.Parser(prog="vms.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list")
    p.add_argument("--settings", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--runner")
    g.add_argument("--runner-failed", action="store_true")
    p.add_argument("--selected", default="")
    p.add_argument("--default", default="")
    p.add_argument("--default-problem", default="")
    p.add_argument("--overridden-by", default="", action="text")     # what chose the VM: "--vm NAME", "MCOMP_VM=NAME"
    p.add_argument("--on", default="")
    p.add_argument("--os", default="")
    p.add_argument("--os-default", action="append", default=[])          # OS=NAME: config/default-vm-OS
    p.add_argument("--os-default-problem", action="append", default=[])  # OS=why it can't be read
    p.add_argument("--os-pick", default="")                  # with --os: the computer --os OS acts on (scripts/lib.sh)
    p.add_argument("--os-pick-how", default="")              # ...and how it was chosen (os-default, default, only)
    p.add_argument("--os-pick-problem", default="", action="text")   # ...or why --os OS can't choose one (may start with -)
    p.add_argument("--default-storage", default="")          # the runner's default storage location (its config get)
    p.add_argument("--location", action="append", default=[])   # NAME=FOLDER: each storage location the runner lists
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("facts")
    p.add_argument("name")
    p.add_argument("baseline")
    p = sub.add_parser("identity")
    p.add_argument("--home", required=True)
    p.add_argument("--no-ports", action="store_true")
    p = sub.add_parser("delete-check")
    p.add_argument("--target", required=True)
    p.add_argument("--baseline", required=True)
    p = sub.add_parser("error-row")
    p.add_argument("--file", required=True)
    p.add_argument("--vm", default="")
    p.add_argument("--error", default="")
    sub.add_parser("all-known")
    p = sub.add_parser("storage-check")
    p.add_argument("--home", required=True)
    p.add_argument("--lab", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--path", required=True, action="text")
    p = sub.add_parser("elsewhere")
    p.add_argument("--vm", required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--storage", required=True)
    p = sub.add_parser("where")
    p.add_argument("--name", required=True)
    p = sub.add_parser("move-plan")
    p.add_argument("--vm", required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--dest", required=True)
    p.add_argument("--setting", default="")
    p = sub.add_parser("apart")
    p.add_argument("--home", required=True)
    p.add_argument("a")
    p.add_argument("b")
    p = sub.add_parser("ident")
    p.add_argument("--home", required=True)
    p.add_argument("path")
    p = sub.add_parser("copy-facts")
    p.add_argument("--name", required=True)
    p = sub.add_parser("move-room")
    p.add_argument("--dest-path", required=True, action="text")
    p.add_argument("--min-free-gb", default="10")
    a = ap.parse_args(argv)
    if a.cmd == "apart":
        # Two folders that must be apart (a copy and its original, a location and another): exit 0 when they are, 1
        # with what they are to each other, or why that can't be told (which never counts as apart).
        try:
            rel = apart(a.home, a.a, a.b)
        except Refused as e:
            print(str(e))
            return 1
        if rel:
            print(f"{esc(a.a)} {rel} {esc(a.b)}")
            return 1
        return 0
    if a.cmd == "ident":
        # One folder's physical identity, to compare with another's, or one recorded earlier: exit 1 when it can't be
        # told (which never matches anything).
        try:
            print(ident_text(a.path, a.home))
        except Refused as e:
            print(str(e), file=sys.stderr)
            return 1
        return 0
    if a.cmd == "copy-facts":
        try:
            print("\t".join(copy_facts(json.load(sys.stdin), a.name)))
        except ValueError:
            print("couldn't read the runner's answer")
            return 1
        except Refused as e:
            print(str(e))
            return 1
        return 0
    if a.cmd in ("elsewhere", "where", "move-plan"):
        # The runner's list (`lume ls --format json`) on stdin: one that can't be read is never "nothing there".
        try:
            runner = json.load(sys.stdin)
        except ValueError:
            print("couldn't read the runner's list of VMs")
            return 1
        if not isinstance(runner, list):
            print("couldn't read the runner's list of VMs")
            return 1
        try:
            if a.cmd == "elsewhere":
                out = elsewhere(runner, a.vm, a.baseline, a.storage)
                if out:
                    print(out)
            elif a.cmd == "where":
                print(where(runner, a.name))
            else:
                for row in move_plan(runner, a.vm, a.baseline, a.dest, a.setting):
                    print("\t".join(row))
        except Refused as e:
            print(str(e))
            return 1
        return 0
    if a.cmd == "storage-check":
        try:
            print(storage_check(read_records(sys.stdin), a.home, a.lab, a.name, a.path))
        except Refused as e:
            print(str(e))
            return 1
        return 0
    if a.cmd == "move-room":
        # NAME, FROM (its location), SRC_DIR, FULL_BYTES, USED_BYTES: one tab-separated line per copy, on stdin.
        items = [ln.split("\t") for ln in sys.stdin.read().splitlines() if ln.strip()]
        try:
            if any(len(i) != 5 or not i[3].isdigit() or not i[4].isdigit() for i in items):
                raise ValueError("an item isn't NAME, FROM, FOLDER, FULL, USED")
            lines, ok = move_room(a.dest_path, items, float(a.min_free_gb))
        except (OSError, ValueError) as e:
            print(f"couldn't tell how much room the move needs: {e}")
            return 1
        print("\n".join(lines))
        return 0 if ok else 3
    if a.cmd == "all-known":
        # Every other settings file must read cleanly (mc_identity_records): one that can't is unknown, and nothing
        # that might be one of its folders may be deleted.
        bad = [o for o, ids in read_records(sys.stdin).items() if ids.get("UNREADABLE") and not o.startswith("@")]
        if bad:
            print(", ".join(bad))
            return 1
        return 0
    if a.cmd == "error-row":
        print(json.dumps(error_row(read_records(sys.stdin), a.file, a.vm, a.error)))
        return 0
    if a.cmd in ("identity", "delete-check"):
        try:
            if a.cmd == "identity":
                for k, v in check_identity(read_records(sys.stdin), a.home, ports=not a.no_ports).items():
                    print(f"{k}={v}")
            else:
                delete_check(rows_from(sys.stdin), a.target, a.baseline)
        except Refused as e:
            print(str(e))
            return 1
        return 0
    if a.cmd == "facts":
        try:
            runner = json.load(sys.stdin)
        except ValueError:
            return 1
        if not isinstance(runner, list):
            return 1
        for k, v in facts(runner, a.name, a.baseline).items():
            print(f"{k}={'' if v is None else v}")
        return 0
    rows = []
    with open(a.settings) as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                rows.append(d)
    runner = None
    if not a.runner_failed:
        try:
            with open(a.runner) as f:
                runner = json.load(f)
            if not isinstance(runner, list):
                runner = None
        except (OSError, ValueError):
            runner = None
    listing = build(rows, runner, a.selected or None, a.default or None, a.on or None, a.default_problem or None,
                    a.overridden_by or None, a.os or None,
                    dict(x.split("=", 1) for x in a.os_default if "=" in x),
                    dict(x.split("=", 1) for x in a.os_default_problem if "=" in x),
                    ({"name": a.os_pick, "how": a.os_pick_how or None} if a.os_pick else
                     {"name": None, "problem": a.os_pick_problem} if a.os_pick_problem else None),
                    a.default_storage or None,
                    dict(x.split("=", 1) for x in a.location if "=" in x) if a.location else None)
    print(json.dumps(listing, indent=2) if a.json else render(listing))
    return 0 if listing["runner_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
