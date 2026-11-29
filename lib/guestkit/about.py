"""Which operating system a computer runs, as the listings, the resolver's --os, the MCP bridge's list_computers and
the hub's health_report say it: its guest (its settings' GUEST, lib/guestkit/registry.py of_computer), that guest's
label, the version the guest itself reported when its build checked it (RUN_DIR/vm-build.json, written by
lib/update.py record_build from the build's guest-status), else the release its guest is built from (the manifest's
version), and its architecture. Nothing here reaches a computer: no VM is started, nothing is asked over SSH.

    of(guest, run_dir=None, place=None)   {"os", "os_label", "os_version", "os_build", "arch", "os_from"}
    words(info)                            "macOS 27.2.1", "Ubuntu 24.04"
    os_word(word)                          the guest a word names (its folder's name or its label, any case), or None

os_from says where os_version came from: "guest" (what the guest reported at its build) or "release" (the release its
image or restore image is: its build's record, else the guest's manifest). The build's record is this checkout's own file (only metacomputer's build
writes it), read without following a link and with a byte cap; a value that isn't a version, a build or an
architecture is left out, never shown. Works under any python3 (macOS's 3.9 included)."""
import json
import os
import re
import stat

from . import manifests, registry

RECORD = "vm-build.json"             # in a VM's RUN_DIR: lib/update.py record_build
REMOTE_RECORD = "remote.json"        # in a computer elsewhere's RUN_DIR: lib/remote.py's record (its arch)
MAX_RECORD = 16384
VERSION = re.compile(r"[0-9][0-9.]{0,19}")
BUILD = re.compile(r"[0-9A-Za-z]{1,16}")
ARCH_WORDS = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}
LOCAL_PLACES = ("", "local", "mac")  # this Mac (lib/placement.py LOCAL, with `mac`, its former name)


def read_json(path, limit=MAX_RECORD):
    """A small JSON object from a file, read without following a link or waiting on a FIFO; None for anything else."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > limit:
        return None
    try:
        d = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def arch_word(v):
    """An architecture as metacomputer says it (arm64, x86_64), or None for anything else."""
    return ARCH_WORDS.get(v.strip().lower()) if isinstance(v, str) else None


def os_word(word):
    """The guest a word names: its folder's name or its label, in any case ("macos", "macOS", "Ubuntu"); None."""
    w = (word or "").strip().lower() if isinstance(word, str) else ""
    for g in registry.GUESTS:
        if w == g or w == manifests.label(g).lower():
            return g
    return None


def of(guest, run_dir=None, place=None):
    """What a computer of `guest` runs (module docstring). run_dir: its runtime folder on this Mac (its build's record,
    or a computer elsewhere's record); place: where it is (this Mac's VMs are this Mac's architecture)."""
    m = manifests.manifest(guest)
    out = {"os": guest, "os_label": m["label"], "os_version": m["version"], "os_build": None, "arch": None,
           "os_from": "release"}
    local = (place or "") in LOCAL_PLACES
    rec = read_json(os.path.join(run_dir, RECORD)) if run_dir else None
    if rec and rec.get("os") == guest:
        v, b = rec.get("os_version"), rec.get("os_build")
        if isinstance(v, str) and VERSION.fullmatch(v):
            # The version it was built with: the guest's own word when its status said one (os_reported), else the
            # release the build used then (a manifest that moved on since doesn't change a VM already built).
            out.update(os_version=v, os_from="guest" if rec.get("os_reported") is True else "release")
            if isinstance(b, str) and BUILD.fullmatch(b):
                out["os_build"] = b
        out["arch"] = arch_word(rec.get("arch"))
    if out["arch"] is None:
        if local:
            out["arch"] = m["arch"][0]       # a VM on this Mac is this Mac's architecture (the manifest's first)
        elif run_dir:
            out["arch"] = arch_word((read_json(os.path.join(run_dir, REMOTE_RECORD), 65536) or {}).get("arch"))
    return out


def words(info):
    """"macOS 27.2.1": a computer's OS as a listing says it."""
    return f"{info['os_label']} {info['os_version']}"
