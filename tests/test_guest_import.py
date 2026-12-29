#!/usr/bin/env python3
"""Files copied from the VM to the Mac (lib/guest_import.py and its callers). No VM:
a fake `ssh` and a fake Lume stand in for a hostile VM that sends a tar stream with
links and special files. Needs ffmpeg on the Mac.

    python3 tests/test_guest_import.py

It checks that:
- only regular files and folders arrive; symbolic and hard links, FIFOs, devices,
  absolute names, `..` and names with control or bidi characters are left out and
  reported (escaped);
- a link the VM names `x-contact.png`, pointing at a Mac file, leaves that file
  untouched through `task finish` (which builds contact sheets) and `get`;
- a link already on the Mac where a file arrives is replaced, never written through;
  a folder entered through a link is refused;
- a stream cut off part-way keeps only the files that arrived whole;
- `contact-sheet` refuses an output that's a link and writes through a temporary
  file it then renames;
- `recordings --sync` goes through the same importer, and the listing escapes what
  it prints;
- `--keep-existing PREFIX` (task finish) keeps files the Mac already has under PREFIX,
  names and counts the ones the VM has changed since, and still replaces a link;
- two names this Mac's disk takes for one (they differ only in case, or in how an accent is
  written) never leave one file where the VM had two without a word: the first stays, the other
  is left out, named, not counted, and the copy isn't whole; nor is it for `recordings --sync`'s
  check of what the Mac doesn't have. A file copied before, whose path the Mac spells another way
  than the VM does now, is that file while its contents are the same, for the copy and for that check.
"""
import contextlib
import glob
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import guest_import  # noqa: E402

CLI = os.path.join(LAB, "bin", "metacomputer")
IMPORT = os.path.join(LAB, "lib", "guest_import.py")
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def add_file(tf, name, data, mode=0o644):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 1700000000
    tf.addfile(ti, io.BytesIO(data))


def add_special(tf, name, kind, target=""):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = target
    ti.mode = 0o644
    tf.addfile(ti)


def add_dir(tf, name):
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    tf.addfile(ti)


def tiny_video(path):
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10", "-t", "2",
                    "-pix_fmt", "yuv420p", path], check=True, stdin=subprocess.DEVNULL)
    return open(path, "rb").read()


def hostile_tar(video, victim, victim_dir, prefix="."):
    """What a hostile VM sends: a real video, a link named like its contact sheet pointing at a
    Mac file, and every other kind of entry that isn't a plain file or folder."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        add_dir(tf, prefix)
        add_dir(tf, f"{prefix}/recording")
        add_file(tf, f"{prefix}/recording/x.mp4", video)
        add_special(tf, f"{prefix}/recording/x-contact.png", tarfile.SYMTYPE, victim)
        add_special(tf, f"{prefix}/pipe", tarfile.FIFOTYPE)
        add_special(tf, f"{prefix}/hard", tarfile.LNKTYPE, victim)
        add_special(tf, f"{prefix}/dev", tarfile.CHRTYPE)
        add_special(tf, f"{prefix}/escape", tarfile.SYMTYPE, victim_dir)
        add_file(tf, f"{prefix}/escape/owned.txt", b"written through a link\n")
        add_file(tf, "/abs-planted.txt", b"absolute\n")
        add_file(tf, f"{prefix}/../up-planted.txt", b"up\n")
        add_file(tf, f"{prefix}/evil\x1b]52;c;SGk=\x07name.txt", b"escape in the name\n")
        add_file(tf, f"{prefix}/new\nline.mp4", b"not a video\n")
        add_dir(tf, f"{prefix}/files")
        add_file(tf, f"{prefix}/files/result.txt", b"the real output\n", 0o755)
    return b.getvalue()


def links_or_special(root):
    bad = []
    for d, dirs, fs in os.walk(root):
        for n in dirs + fs:
            st = os.lstat(os.path.join(d, n))
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                bad.append(os.path.join(d, n))
    return bad


def fake_vm(td, payload):
    """A fake ssh (prints PAYLOAD for any tar command) and a fake Lume (the VM is running)."""
    bindir = os.path.join(td, "bin")
    os.makedirs(bindir, exist_ok=True)
    with open(os.path.join(bindir, "ssh"), "w") as f:
        f.write("#!/bin/sh\n"
                "for a in \"$@\"; do last=\"$a\"; done\n"
                "case \"$last\" in *tar*) cat \"$MCOMP_TEST_TAR\" ;; *) exit 0 ;; esac\n")
    with open(os.path.join(bindir, "lume"), "w") as f:
        f.write("#!/bin/sh\n"
                "case \"$1\" in get) echo '{\"status\": \"running\"}' ;; ls) echo '[]' ;; esac\n")
    for n in ("ssh", "lume"):
        os.chmod(os.path.join(bindir, n), 0o755)
    tarpath = os.path.join(td, "guest.tar")
    with open(tarpath, "wb") as f:
        f.write(payload)
    cfg = os.path.join(td, "test.env")
    with open(cfg, "w") as f:
        f.write(f'VM_NAME=fake-import-vm\nLUME="{bindir}/lume"\nSSH_DIR="{td}/ssh"\nSSH_PORT=1\n'
                f'RUN_DIR="{td}/run"\nLOG_DIR="{td}/logs"\nACTION_LOG=off\n')
    env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), MCOMP_CONFIG=cfg,
               MCOMP_TEST_TAR=tarpath, MCOMP_EVENTS_DIR=os.path.join(td, "events"))
    return env


def main():
    if not shutil.which("ffmpeg"):
        print("SKIP: no ffmpeg")
        return 0
    td = tempfile.mkdtemp(prefix="mcomp-import-")
    try:
        return run(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run(td):
    harness_run_ids(td)
    unseen_in_names(td)
    victim_dir = os.path.join(td, "mac-files")
    os.makedirs(victim_dir)
    victim = os.path.join(victim_dir, "precious.txt")
    with open(victim, "w") as f:
        f.write("the Mac's own file\n")
    before = open(victim, "rb").read()
    video = tiny_video(os.path.join(td, "v.mp4"))
    payload = hostile_tar(video, victim, victim_dir)

    # 1. the importer on its own
    dest = os.path.join(td, "dest")
    r = subprocess.run([sys.executable, IMPORT, dest], input=payload, capture_output=True)
    err = r.stderr.decode()
    check("the importer reads the hostile stream (exit 0) and keeps the plain files", r.returncode == 0
          and open(os.path.join(dest, "recording", "x.mp4"), "rb").read() == video
          and open(os.path.join(dest, "files", "result.txt")).read() == "the real output\n", (r.returncode, err))
    check("...no link, FIFO or device reaches the Mac", links_or_special(dest) == [], links_or_special(dest))
    check("...the link named x-contact.png, the FIFO, the hard link, the device and the folder link are left out "
          "(escape/owned.txt lands in a real folder of that name)",
          not os.path.lexists(os.path.join(dest, "recording", "x-contact.png")) and not os.path.lexists(os.path.join(dest, "pipe"))
          and not os.path.lexists(os.path.join(dest, "hard")) and not os.path.lexists(os.path.join(dest, "dev"))
          and not os.path.islink(os.path.join(dest, "escape")), sorted(os.listdir(dest)))
    check("...nothing was written through the folder link, and the Mac file is untouched",
          not os.path.exists(os.path.join(victim_dir, "owned.txt")) and open(victim, "rb").read() == before)
    check("...absolute names and .. are left out", not os.path.exists("/abs-planted.txt")
          and not os.path.exists(os.path.join(td, "up-planted.txt")))
    check("...names with escape sequences or newlines are left out", not any("\x1b" in n or "\n" in n for n in os.listdir(dest)))
    check("...what was left out is reported, escaped", "x-contact.png (symbolic link)" in err and "(FIFO)" in err
          and "(hard link)" in err and "\x1b" not in err and "\\x1b]52" in err, err)
    check("...regular files keep an executable bit only as 0755, and the stream's mtime",
          stat.S_IMODE(os.stat(os.path.join(dest, "files", "result.txt")).st_mode) & 0o111
          and int(os.stat(os.path.join(dest, "recording", "x.mp4")).st_mtime) == 1700000000)
    check("...the private staging folder is gone", not [n for n in os.listdir(dest) if n.startswith(".mcomp-import-")])

    # 2. a link already on the Mac where a file arrives is replaced, not written through
    dest2 = os.path.join(td, "dest2")
    os.makedirs(os.path.join(dest2, "recording"))
    os.symlink(victim, os.path.join(dest2, "recording", "x.mp4"))
    os.symlink(victim_dir, os.path.join(dest2, "files"))
    r = subprocess.run([sys.executable, IMPORT, dest2], input=payload, capture_output=True)
    check("a link already on the Mac where the VM's file goes: replaced by the file, its target untouched",
          r.returncode == 0 and not os.path.islink(os.path.join(dest2, "recording", "x.mp4"))
          and open(os.path.join(dest2, "recording", "x.mp4"), "rb").read() == video and open(victim, "rb").read() == before)
    check("...a folder link on the Mac isn't entered: replaced by a real folder, nothing lands in its target",
          not os.path.islink(os.path.join(dest2, "files")) and os.path.isfile(os.path.join(dest2, "files", "result.txt"))
          and sorted(os.listdir(victim_dir)) == ["precious.txt"], sorted(os.listdir(victim_dir)))

    # 3. a stream cut off part-way
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        add_file(tf, "whole.txt", b"w" * 5000)
        add_file(tf, "cut.bin", b"c" * 200000)
    cut = b.getvalue()[:60000]
    dest3 = os.path.join(td, "dest3")
    rep = guest_import.import_tar(io.BytesIO(cut), dest3)
    check("a stream cut off part-way: the whole file kept, the cut one not, the failure reported",
          rep.failure is not None and os.path.isfile(os.path.join(dest3, "whole.txt"))
          and not os.path.exists(os.path.join(dest3, "cut.bin")), (rep.failure, os.listdir(dest3)))
    r = subprocess.run([sys.executable, IMPORT, os.path.join(td, "dest4")], input=b"", capture_output=True)
    check("an empty stream: exit 1, nothing came", r.returncode == 1 and b"nothing came" in r.stderr, r.stderr)

    # 4. contact-sheet: never through a link
    env = fake_vm(td, payload)
    vdir = os.path.join(td, "vids")
    os.makedirs(vdir)
    vid = os.path.join(vdir, "y.mp4")
    shutil.copy(os.path.join(td, "v.mp4"), vid)
    os.symlink(victim, os.path.join(vdir, "y-contact.png"))
    r = subprocess.run([CLI, "contact-sheet", vid], env=env, capture_output=True, text=True)
    check("contact-sheet refuses a default output that's a link; the Mac file is untouched", r.returncode != 0
          and "symbolic link" in r.stderr and open(victim, "rb").read() == before, (r.returncode, r.stderr))
    out = os.path.join(vdir, "z.png")
    r = subprocess.run([CLI, "contact-sheet", vid, out], env=env, capture_output=True, text=True)
    check("contact-sheet to a new file: a PNG, no temporary file left", r.returncode == 0
          and open(out, "rb").read(8) == b"\x89PNG\r\n\x1a\n" and not [n for n in os.listdir(vdir) if n.startswith(".contact")],
          (r.returncode, r.stderr, os.listdir(vdir)))

    # 5. task finish against the hostile VM, end to end
    name = time.strftime("mcomp-%Y%m%d-%H%M%S-import-test")
    host = os.path.join(LAB, "results", name)
    try:
        os.makedirs(host)
        with open(os.path.join(host, "task.json"), "w") as f:
            json.dump({"name": name, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "requested_from": td}, f)
        r = subprocess.run([CLI, "task", "finish", name], env=env, capture_output=True, text=True, timeout=120)
        g = os.path.join(host, "guest")
        check("task finish with a hostile VM: the video arrives, the link named x-contact.png doesn't",
              r.returncode == 0 and os.path.isfile(os.path.join(g, "recording", "x.mp4"))
              and links_or_special(host) == [], (r.returncode, r.stdout[-500:], r.stderr[-800:], links_or_special(host)))
        check("...the Mac file the link pointed at is untouched", open(victim, "rb").read() == before)
        sheet = os.path.join(g, "recording", "x-contact.png")
        check("...the contact sheet is a real PNG of its own", os.path.isfile(sheet) and not os.path.islink(sheet)
              and open(sheet, "rb").read(8) == b"\x89PNG\r\n\x1a\n")
        check("...what was left out is reported", "x-contact.png (symbolic link)" in r.stderr and "\x1b" not in r.stderr,
              r.stderr[-800:])
        arts = json.load(open(os.path.join(host, "artifacts.json")))
        check("...artifacts.json lists the video and its sheet", [os.path.basename(v["path"]) for v in arts["videos"]] == ["x.mp4"]
              and [os.path.basename(p) for p in arts["contact_sheets"]] == ["x-contact.png"], arts)
    finally:
        shutil.rmtree(host, ignore_errors=True)

    # 6. get: the same importer, into a folder of your choice
    gdest = os.path.join(td, "got")
    r = subprocess.run([CLI, "get", "~/metacomputer-runs/x", gdest], env=env, capture_output=True, text=True, timeout=60)
    check("get with a hostile VM: plain files only, the Mac file untouched", r.returncode == 0
          and os.path.isfile(os.path.join(gdest, "recording", "x.mp4")) and links_or_special(gdest) == []
          and open(victim, "rb").read() == before, (r.returncode, r.stderr[-500:]))

    # 7. recordings --sync: the same importer; the listing escapes the VM's words
    # (list every recording: the checkout may already hold newer ones than the one synced here)
    rec_payload = io.BytesIO()
    with tarfile.open(fileobj=rec_payload, mode="w") as tf:
        add_dir(tf, ".")
        add_file(tf, "./run1/clip.mp4", video)
        add_file(tf, "./run1/clip.json", json.dumps({"task": "demo \x1b[2J\x1b]52;c;SGk=\x07"}).encode())
        add_special(tf, "./run1/clip-contact.png", tarfile.SYMTYPE, victim)
    with open(env["MCOMP_TEST_TAR"], "wb") as f:
        f.write(rec_payload.getvalue())
    synced = os.path.join(LAB, "recordings", "guest-runs", "run1")
    existed = os.path.exists(synced)
    try:
        r = subprocess.run([CLI, "recordings", "--sync", "100000"], env=env, capture_output=True, text=True, timeout=120)
        check("recordings --sync: the clip arrives, the link doesn't", r.returncode == 0
              and os.path.isfile(os.path.join(synced, "clip.mp4")) and not os.path.lexists(os.path.join(synced, "clip-contact.png")),
              (r.returncode, r.stderr[-400:]))
        check("...the listing shows the VM's description escaped", "run1/clip.mp4" in r.stdout and "\x1b" not in r.stdout
              and "\\x1b[2J" in r.stdout, r.stdout[-600:])
    finally:
        if not existed:
            shutil.rmtree(synced, ignore_errors=True)
    # 8. limits: a VM can't fill the Mac's disk or memory
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        add_file(tf, "a.bin", b"a" * 300_000)
        add_file(tf, "b.bin", b"b" * 300_000)
        add_file(tf, "c.bin", b"c" * 300_000)
    big = b.getvalue()
    d8 = os.path.join(td, "dest8")
    rep = guest_import.import_tar(io.BytesIO(big), d8, max_bytes=700_000)
    check("past the size limit: the copy stops, whole files kept, the cut one removed",
          isinstance(rep.failure, guest_import.ImportLimit) and sorted(os.listdir(d8)) == ["a.bin", "b.bin"]
          and rep.bytes == 600_000, (rep.failure, os.listdir(d8)))
    d8b = os.path.join(td, "dest8b")
    rep = guest_import.import_tar(io.BytesIO(big), d8b, min_free=1 << 62)
    check("too little free space on the Mac: nothing is written", isinstance(rep.failure, guest_import.ImportLimit)
          and os.listdir(d8b) == [] and "free" in str(rep.failure), (rep.failure, os.listdir(d8b)))
    many = io.BytesIO()
    with tarfile.open(fileobj=many, mode="w") as tf:
        for i in range(30):
            add_special(tf, f"l{i}", tarfile.SYMTYPE, "/etc/passwd")
    saved = guest_import.MAX_MEMBERS, guest_import.MAX_DROPPED_KEPT
    guest_import.MAX_MEMBERS, guest_import.MAX_DROPPED_KEPT = 20, 5
    try:
        rep = guest_import.import_tar(io.BytesIO(many.getvalue()), os.path.join(td, "dest8c"))
    finally:
        guest_import.MAX_MEMBERS, guest_import.MAX_DROPPED_KEPT = saved
    check("past the entry limit: the copy stops; left-out names kept for the report are capped, the count exact",
          isinstance(rep.failure, guest_import.ImportLimit) and rep.dropped_count == 20 and len(rep.dropped) == 5,
          (rep.failure, rep.dropped_count, len(rep.dropped)))
    check("limits from the environment: VM_DISK_BYTES and IMPORT_MIN_FREE_GB; empty or bad values fall back",
          guest_import.limits_from_env({"MCOMP_IMPORT_MAX_BYTES": "1000", "MCOMP_IMPORT_MIN_FREE_GB": "2"}) == (1000, 2 << 30)
          and guest_import.limits_from_env({}) == (None, 10 << 30)
          and guest_import.limits_from_env({"MCOMP_IMPORT_MAX_BYTES": "x", "MCOMP_IMPORT_MIN_FREE_GB": "-1"}) == (None, 10 << 30))
    with open(env["MCOMP_TEST_TAR"], "wb") as f:
        f.write(big)
    with open(env["MCOMP_CONFIG"], "a") as f:
        f.write("VM_DISK_BYTES=700000\n")
    gdest2 = os.path.join(td, "got2")
    r = subprocess.run([CLI, "get", "~/x", gdest2], env=env, capture_output=True, text=True, timeout=60)
    check("get passes VM_DISK_BYTES as the limit: it stops and says why", r.returncode != 0
          and "stopped copying from the VM" in r.stderr and sorted(os.listdir(gdest2)) == ["a.bin", "b.bin"],
          (r.returncode, r.stderr[-400:], os.listdir(gdest2) if os.path.isdir(gdest2) else None))

    check("the Mac file is still untouched at the end", open(victim, "rb").read() == before)
    hostile_metadata_checks(td)
    command_checks(td)
    keep_checks(td)
    same_name_checks(td)
    spelled_apart_checks(td)
    any_names(td)
    task_folder_checks(td)
    vm_words_checks(td)

    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


def files_under(root):
    """{path under root, as its folders spell it: its content}."""
    return {os.path.relpath(os.path.join(d, f), root): open(os.path.join(d, f), "rb").read()
            for d, _, fs in os.walk(root) for f in fs}


def tar_of(*entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for name, data in entries:
            add_file(tf, name, data)
    return b.getvalue()


def unsynced(dest, *listed):
    """`recording.py unsynced` on dest, for what the VM lists: (path, size)."""
    lst = dest + ".listing"
    with open(lst, "wb") as f:
        f.write(b"".join(b"%d\t%s\0" % (size, n.encode()) for n, size in listed))
    return subprocess.run([sys.executable, os.path.join(LAB, "lib", "recording.py"), "unsynced", dest, lst],
                          capture_output=True, text=True)


def copy_then_check(dest, *vm):
    """What `reset` goes by: the VM's files (path, contents), sent in this order, are copied to dest, and then dest is asked
    for what the VM lists. (the copy's exit, the check's, what the two said)."""
    r = subprocess.run([sys.executable, IMPORT, dest], input=tar_of(*vm), capture_output=True)
    u = unsynced(dest, *((n, len(data)) for n, data in vm))
    return r.returncode, u.returncode, r.stderr.decode() + u.stderr


def spelled_apart_checks(td):
    # 13. The copy, and the check after it, on files whose path this Mac spells another way than the VM does
    if not os.path.exists(os.path.join(td, "case-probe")):       # (same_name_checks made it)
        print("SKIP: this disk keeps names that differ only in case apart")
        return
    nfc, nfd = "caf\u00e9.txt", unicodedata.normalize("NFD", "caf\u00e9.txt")

    def mac(name, **files):
        d = os.path.join(td, "apart-" + name)
        for n, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, n)), exist_ok=True)
            with open(os.path.join(d, n), "wb") as f:
                f.write(data)
        return d

    d = mac("folder", **{"demo/old.mp4": b"earlier"})
    got = copy_then_check(d, ("Demo/new.mp4", b"a new one"))
    check("a new file in a folder the Mac has in another case: copied there, and nothing is missing",
          got[:2] == (0, 0) and files_under(d) == {"demo/old.mp4": b"earlier", "demo/new.mp4": b"a new one"}, (got, files_under(d)))
    got = copy_then_check(d, ("Demo/new.mp4", b"a new one"))
    check("...and copied again, it's the same file still", got[:2] == (0, 0) and files_under(d)["demo/new.mp4"] == b"a new one", got)

    one, two = ("A/x", b"the x"), ("a/y", b"the y")
    d = mac("orders")
    runs = [copy_then_check(d, *files) for files in ((one, two), (one, two), (two, one))]
    check("a folder the VM has in two cases, copied, copied again, and in the other order: whole each time, nothing missing",
          [r[:2] for r in runs] == [(0, 0)] * 3 and files_under(d) == {"A/x": b"the x", "A/y": b"the y"}, (runs, files_under(d)))
    rep = guest_import.import_tar(io.BytesIO(tar_of(two, one)), d)
    check("...and both are counted", rep.files == 2 and not rep.clashed_count, (rep.files, rep.clashed))

    d = mac("renamed", **{"demo/a.mp4": b"aaaa", "demo/sub/b.mp4": b"bbbb", nfc: b"word"})
    got = copy_then_check(d, ("Demo/a.mp4", b"aaaa"), ("Demo/Sub/B.mp4", b"bbbb"), (nfd, b"word"))
    check("files whose path changed only in case, or in how an accent is written: the Mac's copies are theirs, and stay",
          got[:2] == (0, 0) and files_under(d) == {"demo/a.mp4": b"aaaa", "demo/sub/b.mp4": b"bbbb", nfc: b"word"}, (got, files_under(d)))
    before = files_under(d)
    got = copy_then_check(d, ("Demo/a.mp4", b"AAAA"), ("demo/sub/b.mp4", b"bbbb"), (nfd, b"WORD"))
    check("...with other contents, of the same size too, the VM's are other files: left out and named, and the copy isn't whole",
          got[0] == 1 and "left out 2 file(s)" in got[2] and "Demo/a.mp4 (demo/a.mp4 has the name)" in got[2]
          and files_under(d) == before, (got, files_under(d)))

    d = mac("kind", Demo=b"a file")
    got = copy_then_check(d, ("demo/x", b"in a folder"))
    check("...and so is a folder's file where the Mac has a file of that name in another case",
          got[:2] == (1, 1) and "demo/x (Demo has the name)" in got[2] and files_under(d) == {"Demo": b"a file"}, (got, files_under(d)))
    got = copy_then_check(mac("both"), ("Clip.mp4", b"12345"), ("clip.mp4", b"12345"))
    check("two files of the VM's with one name here stay two, the same contents or not", got[:2] == (1, 1)
          and got[2].count("clip.mp4") == 2, got)

    # Whose earlier copy the Mac's file is goes by the VM's own path, not by the entry that came first in its folder.
    for i, order in enumerate((lambda *f: f, lambda *f: f[::-1])):
        d = mac(f"other{i}", **{"A/y": b"of the VM's A/y"})
        got = copy_then_check(d, *order(("A/x", b"the x"), ("a/y", b"of its a/y, too")))
        check(f"the Mac's copy of A/y isn't replaced by the VM's a/y ({'after' if not i else 'before'} A/x in the stream)",
              got[0] == 1 and "a/y (A/y has the name)" in got[2] and files_under(d) == {"A/x": b"the x", "A/y": b"of the VM's A/y"},
              (got, files_under(d)))
        d = mac(f"newer{i}", **{"a/y": b"an earlier copy"})
        got = copy_then_check(d, *order(("A/x", b"the x"), ("a/y", b"changed since")))
        check("...while a newer a/y does replace the Mac's copy of a/y", got[:2] == (0, 0)
              and files_under(d) == {"a/x": b"the x", "a/y": b"changed since"}, (got, files_under(d)))


def unseen_in_names(td):
    """Names with characters that draw nothing: copied as they are (a terminal shows them escaped), unlike control and bidi
    characters."""
    names = [f"so\u00adft-{i}.txt" if c is None else f"{c}-{i}.txt" for i, c in enumerate(
        (None, "\ufeffbom", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f", "\u845b\U000e0100",
         "a\u2060b", "\u1820\u180e"))]
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for n in names:
            add_file(tf, n, n.encode())
        add_file(tf, "bidi\u202egpj.txt", b"no\n")
    dest = os.path.join(td, "unseen")
    r = subprocess.run([sys.executable, IMPORT, dest], input=b.getvalue(), capture_output=True)
    got = sorted(unicodedata.normalize("NFC", n) for n in os.listdir(dest))
    check("names with a soft hyphen, a BOM, a flag's tags or a variation selector are copied",
          got == sorted(unicodedata.normalize("NFC", n) for n in names), (r.returncode, got, r.stderr.decode()[-300:]))
    check("...and one with a bidi override is still left out, its name escaped", "bidi\\u202e" in r.stderr.decode(), r.stderr.decode())


def any_names(td):
    """Names of every kind, at random (the same each run): what the copy says, and what the check after it says, against the
    files themselves."""
    import argparse
    import contextlib
    import random
    import recording
    rnd = random.Random(8)
    folders, leaves = ("", "a/", "A/", "a/b/", "A/B/", "a/B/"), ("x", "X", "b", "B", "\u00e9", "e\u0301")
    whole = other = 0
    bad = []

    def tree():
        """A VM's files: paths it keeps apart, none a folder of another."""
        out = {}
        for _ in range(rnd.randint(1, 6)):
            p = rnd.choice(folders) + rnd.choice(leaves)
            if not any(p.startswith(q + "/") or q.startswith(p + "/") for q in out):
                out[p] = rnd.choice((b"one", b"two", b"four"))
        return out

    def missing(dest, vm):
        lst = dest + ".listing"
        with open(lst, "wb") as f:
            f.write(b"".join(b"%d\t%s\0" % (len(data), n.encode()) for n, data in vm.items()))
        with contextlib.redirect_stderr(io.StringIO()):
            return recording.cmd_unsynced(argparse.Namespace(dest=dest, listing=lst))

    for i in range(150):
        d = os.path.join(td, "any", str(i))
        for _ in range(3):                  # onto what the earlier copies left
            vm, before = tree(), files_under(d)
            order = list(vm.items())
            rnd.shuffle(order)
            rep = guest_import.import_tar(io.BytesIO(tar_of(*order)), d)
            after, left = files_under(d), {n for n, _ in rep.clashed}
            here = {}                       # which file of the Mac's each of the VM's is
            for n, data in vm.items():
                if n not in left:
                    p = os.path.join(d, n)
                    here[n] = os.stat(p).st_ino if os.path.isfile(p) and open(p, "rb").read() == data else None
            gone = [m for m, data in before.items() if after.get(m) != data
                    and m not in vm and not any(n.startswith(m + "/") for n in vm)]
            unsaid = missing(d, vm)
            if None in here.values() or len(set(here.values())) != len(here) or gone or rep.files != len(here) or rep.dropped \
                    or (not left and unsaid):
                bad.append((before, order, sorted(left), after, gone, rep.files, rep.dropped, unsaid))
            whole, other = whole + (not left), other + bool(left)
    check("whatever the names: a file of the VM's is on the Mac with its contents, as a file of its own, or it's named; the ones "
          "the Mac had stay, unless the VM has that very path; the count is right; and after a copy with none left out, "
          "nothing is missing", not bad and whole > 50 and other > 50, (len(bad), whole, other, bad[:1]))


def same_name_checks(td):
    # 12. names this Mac's disk takes for one: the VM's disk (Ubuntu's) keeps them apart
    nfc, nfd = "caf\u00e9.txt", unicodedata.normalize("NFD", "caf\u00e9.txt")
    probe = os.path.join(td, "Case-Probe")
    open(probe, "w").close()
    if not (os.path.exists(os.path.join(td, "case-probe"))):
        print("SKIP: this disk keeps names that differ only in case apart")
        return
    entries = [("Report.txt", b"the first"), ("report.txt", b"the second, longer"), (nfc, b"composed"), (nfd, b"decomposed"),
               ("Data/a.txt", b"upper a"), ("data/a.txt", b"lower a"), ("data/b.txt", b"lower b"),
               ("again.txt", b"named twice, earlier"), ("again.txt", b"named twice, later"), ("plain.txt", b"plain")]
    d = os.path.join(td, "names")
    rep = guest_import.import_tar(io.BytesIO(tar_of(*entries)), d)
    got = files_under(d)
    left = sorted(n for n, _ in getattr(rep, "clashed", []))
    check("two names the Mac's disk takes for one: the first stays as it came, and the other is named as left out (case, "
          "how an accent is written, and a folder's name)", got.get("Report.txt") == b"the first" and got.get(nfc) == b"composed"
          and got.get("Data/a.txt") == b"upper a" and left == sorted(["report.txt", nfd, "data/a.txt"]), (sorted(got), left))
    check("...every file the VM sent is on the Mac under its own name's content, or named: none is lost without a word",
          all(n in left or data in got.values() for n, data in entries if data != b"named twice, earlier"), (got, left))
    check("...a name the stream has twice is still the later one's, counted once: the count is the files that are there",
          got.get("again.txt") == b"named twice, later" and rep.files == len(got), (rep.files, len(got), got.get("again.txt")))
    r = subprocess.run([sys.executable, IMPORT, os.path.join(td, "names-cli")], input=tar_of(*entries), capture_output=True)
    err = r.stderr.decode()
    check("...the command says how many it left out, each beside the name it was taken for, and the copy isn't whole (exit 1)",
          r.returncode == 1 and "left out 3 file(s)" in err and "report.txt (Report.txt" in err and "data/a.txt (Data/a.txt" in err,
          (r.returncode, err))
    for i, (first, second, left_out, has) in enumerate((("Work", "work/x.txt", "work/x.txt", "Work"),
                                                        ("Work/x.txt", "work", "work", "work/"))):
        d = os.path.join(td, f"names-kind{i}")
        rep = guest_import.import_tar(io.BytesIO(tar_of((first, b"came first"), (second, b"came later"))), d)
        check(f"a file and a folder of one name ({first}, then {second}): the first stays, and the other is named",
              files_under(d) == {first: b"came first"} and getattr(rep, "clashed", None) == [(left_out, has)] and rep.files == 1,
              (files_under(d), getattr(rep, "clashed", None), rep.files))
    # Onto a folder the Mac already has: another file there is another file, whichever way its name is written.
    d = os.path.join(td, "names-there")
    os.makedirs(os.path.join(d, "Kept"))
    for n, data in (("Notes.txt", b"the Mac's"), ("Logs", b"a file of the Mac's"), ("Kept/x.txt", b"the Mac's x"),
                    ("same.txt", b"an earlier copy")):
        with open(os.path.join(d, n), "wb") as f:
            f.write(data)
    rep = guest_import.import_tar(io.BytesIO(tar_of(("notes.txt", b"the VM's"), ("logs/today.txt", b"a log"),
                                                    ("kept/x.txt", b"the VM's x"), ("kept/y.txt", b"new in it"),
                                                    ("same.txt", b"a newer copy"))), d)
    got = files_under(d)
    check("a file already on the Mac under a name its disk takes for the VM's isn't replaced: it stays, and the VM's is named",
          got.get("Notes.txt") == b"the Mac's" and got.get("Logs") == b"a file of the Mac's" and got.get("Kept/x.txt") == b"the Mac's x"
          and sorted(getattr(rep, "clashed", [])) == [("kept/x.txt", "Kept/x.txt"), ("logs/today.txt", "Logs"), ("notes.txt", "Notes.txt")],
          (got, getattr(rep, "clashed", None)))
    check("...while the same name is copied again as before, a new file lands, and only those are counted",
          got.get("same.txt") == b"a newer copy" and got.get("Kept/y.txt") == b"new in it" and rep.files == 2, (got, rep.files))
    # A folder inside one that came in two spellings: a/ comes first, so A/b is a/b here, and a/b is a file of the Mac's.
    for i, (what, vm, stays, files, named, dropped) in enumerate((
            ("with a file in it", ("a/x", "A/b/z"), True, 1, [("A/b/z", "a/b")], []),
            ("with nothing in it", ("a/x", "A/b/"), True, 1, [], ["A/b"]),
            ("a level further down", ("a/x", "A/c/y", "a/c/b/z"), False, 3, [], []),
            ("while the VM has a folder of the file's very path too", ("a/x", "A/b/z", "a/b/y"), False, 3, [], []))):
        d = os.path.join(td, f"names-inside{i}")
        there = "a/c/b" if "further" in what else "a/b"
        os.makedirs(os.path.dirname(os.path.join(d, there)))
        with open(os.path.join(d, there), "wb") as f:
            f.write(b"the Mac's")
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as tf:
            for n in vm:
                add_dir(tf, n) if n.endswith("/") else add_file(tf, n, b"the VM's")
        rep = guest_import.import_tar(io.BytesIO(b.getvalue()), d)
        got = files_under(d)
        check(f"a folder of the VM's in one whose name came in two spellings, {what}: a file of the Mac's in its place "
              + ("stays, and what's left out is named" if stays else "goes, as with any folder of the file's own path"),
              (got.get(there) == b"the Mac's") == stays and rep.files == files and getattr(rep, "clashed", None) == named
              and [n for n, _ in rep.dropped] == dropped and len(got) == files + stays,
              (sorted(got), rep.files, getattr(rep, "clashed", None), rep.dropped))
    # What `reset` asks before it deletes the VM's recordings: a file of the same size under another name isn't its copy.
    d = os.path.join(td, "names-unsynced")
    rep = guest_import.import_tar(io.BytesIO(tar_of(("run/Clip.mp4", b"12345"), ("run/clip.mp4", b"54321"), (nfc, b"123"),
                                                    (nfd, b"321"), ("run/plain.mp4", b"1"))), d)
    r = unsynced(d, ("run/Clip.mp4", 5), ("run/clip.mp4", 5), (nfc, 3), (nfd, 3), ("run/plain.mp4", 1))
    check("recording.py unsynced: a file left out for its name isn't taken for copied because the other has its size",
          r.returncode == 1 and "2 file(s)" in r.stderr and "run/clip.mp4" in r.stderr and "run/Clip.mp4" not in r.stderr
          and "plain" not in r.stderr, (r.returncode, r.stderr))
    r = unsynced(d, ("run/clip.mp4", 5), ("run/Clip.mp4", 5))
    check("...in whichever order the VM lists the two", r.returncode == 1 and "1 file(s)" in r.stderr and "run/clip.mp4" in r.stderr,
          (r.returncode, r.stderr))
    r = unsynced(d, ("RUN/CLIP.mp4", 5), ("run/CLIP.mp4", 5))
    check("...and one file on the Mac is the copy of one file only, though neither is spelled as it is", r.returncode == 1
          and "1 file(s)" in r.stderr and "run/CLIP.mp4" in r.stderr, (r.returncode, r.stderr))
    r = unsynced(d, ("run/Clip.mp4", 5), (nfc, 3), ("run/plain.mp4", 1))
    check("...while names that are there as the VM writes them are whole", r.returncode == 0, (r.returncode, r.stderr))
    r = unsynced(d, ("Run/Clip.mp4", 5), (nfd, 3), ("RUN/plain.mp4", 2))
    check("...and so are those the Mac spells another way (a folder's case, an accent), when the size is right",
          r.returncode == 1 and "1 file(s)" in r.stderr and "RUN/plain.mp4" in r.stderr, (r.returncode, r.stderr))
    # The test harness's copy of a run isn't whole either, and `get` says that something came and something didn't.
    import harness
    import test_recording as tr
    box = os.path.join(td, "names-get")
    os.makedirs(os.path.join(box, "lab"))
    for part in ("scripts", "config"):       # what the delete of the copy's own temporary folder reads (lib/safedelete.py)
        os.symlink(os.path.join(LAB, part), os.path.join(box, "lab", part))
    for stream, data in (("whole", tar_of(("notes/a.txt", b"one"))), ("none", b""),
                         ("two", tar_of(("notes/A.txt", b"one"), ("notes/a.txt", b"two")))):
        with open(os.path.join(box, stream), "wb") as f:
            f.write(data)
    ok, probs = harness.collect_guest(["/bin/cat", os.path.join(box, "two")], os.path.join(td, "names-run"), (10_000_000, 0))
    check("collection: a file left out for its name is reported, and the evidence isn't complete",
          not ok and any("left out 1 file(s)" in p for p in probs), (ok, probs))

    def get(stream):
        r = tr.run_bash(tr.cli_script(box, ["abs_host_path", "dest_mkdir", "guest_import", "do_get"],
                                      'guest_path() { printf "%s" "$1"; }; capture_gate() { return 0; }\n'
                                      'vm_tar_copy() { guest_import "$1" -- cat "$TD/$STREAM"; }\ndo_get /home/u/notes "$TD/got/$STREAM"'), {"STREAM": stream})
        return r, files_under(os.path.join(box, "got", stream))
    r, got = get("two")
    check("get: with one of them left out it fails, saying what it did copy and where",
          r.returncode == 9 and "left out 1 file(s)" in r.stderr and "not everything in /home/u/notes could be copied" in r.stderr
          and os.path.join(box, "got", "two") in r.stderr and got == {"notes/A.txt": b"one"}, (r.returncode, r.stderr[-600:], got))
    r, got = get("none")
    check("...with nothing copied, that nothing was", r.returncode == 9 and "could not copy /home/u/notes" in r.stderr and got == {},
          (r.returncode, r.stderr[-300:], got))
    r, got = get("whole")
    check("...and a whole copy prints where it is", r.returncode == 0 and got == {"notes/a.txt": b"one"}
          and r.stdout.strip() == os.path.join(box, "got", "whole", "notes"), (r.returncode, r.stdout, r.stderr[-300:]))


def harness_run_ids(td):
    """`metacomputer test --run-id ID`: the test's commands in the VM reach its own folder there, whatever ID holds, run here
    by sh with a folder of TD as the VM's; and an ID that leads elsewhere is refused before anything."""
    import types
    import harness
    import run_tests
    vm, asked = os.path.join(td, "vm"), []
    saved = harness.GUEST_RUNS, harness.LAB_ROOT, harness.guest, harness.collect_guest, harness.mcomp_sdk.Hub

    def sh(cmd, **_k):
        asked.append(cmd)
        return subprocess.run(["/bin/sh", "-c", cmd], cwd=vm, capture_output=True, timeout=30)
    answer = types.SimpleNamespace(is_error=False, structured={}, text="")
    hub = types.SimpleNamespace(connect=lambda: None, claim=lambda _w: {"claimed": True}, request=lambda *_a: {}, info={},
                                call=lambda *_a, **_k: answer, close=lambda: None, conn=None)
    try:
        harness.GUEST_RUNS, harness.LAB_ROOT, harness.guest = os.path.join(vm, "runs"), os.path.join(td, "lab"), sh
        harness.mcomp_sdk.Hub = lambda **_k: hub
        harness.collect_guest = lambda argv, _dest: (sh(argv[-1]).returncode == 0, [])
        for run_id in ("my run", "x; touch ran", "$(touch ran)", "it's", "plain-1", "day/one"):
            os.makedirs(os.path.join(vm, "run-A"), exist_ok=True)       # (what "my run" would have deleted beside its own)
            old = os.path.join(vm, "runs", run_id + "-A", "old")
            os.makedirs(old)
            t = harness.TestRun(run_id, "A", "t", "t")
            t.start()
            started = os.path.isdir(os.path.dirname(old)) and not os.path.exists(old)
            t.stop()
            check(f"--run-id {run_id!r}: the test's own folder in the VM is made anew and copied back, nothing else is touched",
                  started and t.evidence["collection_complete"] and os.path.isdir(os.path.join(vm, "run-A"))
                  and not os.path.exists(os.path.join(vm, "ran")), (asked[-2:], os.listdir(vm)))
    finally:
        harness.GUEST_RUNS, harness.LAB_ROOT, harness.guest, harness.collect_guest, harness.mcomp_sdk.Hub = saved
    raw = []
    for p in [os.path.join(LAB, "lib", "harness.py"), *sorted(glob.glob(os.path.join(LAB, "tests", "test_[a-f]_*.py")))]:
        text = open(p).read()
        held = {"guest_dir"} | set(re.findall(r"(\w+) = f\"\{t\.guest_dir\}", text))
        for call in re.findall(r"(?:guest|SSH \+ \[)\(?f([\"'].*)", text):
            raw += [f"{os.path.basename(p)}: {call[:80]}" for h in held if re.search(r"\{(?:\w+\.)?" + h + r"\}", re.sub(
                r"\{shlex\.quote\((?:[^()]|\([^()]*\))*\)\}", "", call))]
    check("...and no test puts its folder unquoted into a command for the VM's shell", not raw, raw)
    ran, real = [], run_tests.subprocess.run
    run_tests.subprocess.run = lambda *a, **_k: ran.append(a) or types.SimpleNamespace(stdout="{}")
    try:
        for run_id in ("../x", "a/../../x", "/tmp/x", "..", "a\nb"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = run_tests.main(["A", "--run-id", run_id])
            check(f"--run-id {run_id!r} is refused before anything is asked of the VM", rc == 2 and not ran
                  and "names a folder in results/" in out.getvalue(), (rc, ran, out.getvalue()))
    finally:
        run_tests.subprocess.run = real


class Counting:
    """A stream that counts what was read from it."""

    def __init__(self, data):
        self.b, self.n = io.BytesIO(data), 0

    def read(self, n=-1):
        d = self.b.read(n)
        self.n += len(d)
        return d


def one_member(name="ok.txt", data=b"ok\n"):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        add_file(tf, name, data)
    return b.getvalue()


def ext_header(kind, size, name="././@LongLink"):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.size = size
    return ti.tobuf(tarfile.GNU_FORMAT)


def objects_under(root):
    return sum(len(ds) + len(fs) for _, ds, fs in os.walk(root))


def hostile_metadata_checks(td):
    # 9. what a VM can send besides file data: tar extension headers, folder floods, the stream itself
    gi = guest_import
    n = 0

    def dest():
        nonlocal n
        n += 1
        return os.path.join(td, f"meta{n}")
    for kind, label in ((tarfile.GNUTYPE_LONGNAME, "a GNU long-name header"), (tarfile.XHDTYPE, "a pax header")):
        s = Counting(ext_header(kind, 100 << 20) + b"a" * (2 << 20))
        rep = gi.import_tar(s, dest())
        check(f"{label} that claims 100 MB is refused before its payload is read (memory stays bounded)",
              isinstance(rep.failure, gi.ImportLimit) and "extension header" in str(rep.failure) and s.n < 100_000,
              (rep.failure, s.n))
    ln = tarfile.TarInfo._create_gnu_long_header("x" * 200, tarfile.GNUTYPE_LONGNAME, "utf-8", "surrogateescape")
    rep = gi.import_tar(io.BytesIO(ln * (gi.MAX_EXT_CHAIN + 1) + one_member()), dest())
    check("a chain of extension headers longer than MAX_EXT_CHAIN is refused (no recursion through them)",
          isinstance(rep.failure, gi.ImportLimit) and "in a row" in str(rep.failure), rep.failure)
    d = dest()
    rep = gi.import_tar(io.BytesIO(ln + one_member()), d)
    check("…while one long name is fine (and the name it gives is checked like any other)",
          rep.failure is None and rep.files == 1 and len(os.listdir(d)) == 1, (rep.failure, os.listdir(d)))
    gh = tarfile.TarInfo.create_pax_global_header({"comment": "x" * 40000})
    rep = gi.import_tar(io.BytesIO(gh + gh + one_member()), dest())
    check("global pax headers (they stay for the whole stream) are capped in all",
          isinstance(rep.failure, gi.ImportLimit) and "global pax" in str(rep.failure), rep.failure)
    rep = gi.import_tar(io.BytesIO(ext_header(tarfile.GNUTYPE_SPARSE, 1000, "sparse.bin") + b"\0" * 1024), dest())
    check("a GNU sparse entry (its extra headers can go on and on) is refused",
          isinstance(rep.failure, gi.ImportLimit) and "sparse" in str(rep.failure), rep.failure)
    deep = io.BytesIO()
    with tarfile.open(fileobj=deep, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for i in range(5):
            add_file(tf, "/".join(f"d{i}-{j}" for j in range(30)) + "/f.txt", b"x")
    saved = gi.MAX_OBJECTS
    gi.MAX_OBJECTS = 50
    try:
        d = dest()
        rep = gi.import_tar(io.BytesIO(deep.getvalue()), d)
    finally:
        gi.MAX_OBJECTS = saved
    check("folders a path implies count: 5 entries can't make 150 folders past the object limit (50)",
          isinstance(rep.failure, gi.ImportLimit) and "files and folders" in str(rep.failure) and objects_under(d) <= 50,
          (rep.failure, objects_under(d)))
    dirs = io.BytesIO()
    with tarfile.open(fileobj=dirs, mode="w") as tf:
        for i in range(3):
            add_dir(tf, f"only-dir-{i}")
    d = dest()
    rep = gi.import_tar(io.BytesIO(dirs.getvalue()), d, min_free=1 << 62)
    check("a stream of folders only meets the free-space floor too (nothing made)",
          isinstance(rep.failure, gi.ImportLimit) and "free" in str(rep.failure) and os.listdir(d) == [],
          (rep.failure, os.listdir(d)))
    skipped = io.BytesIO()
    with tarfile.open(fileobj=skipped, mode="w") as tf:
        add_file(tf, "/abs-left-out.bin", b"s" * (5 << 20))      # left out, but tar reads past its data
    saved = gi.MAX_MEMBERS, gi.STREAM_SLACK
    gi.MAX_MEMBERS, gi.STREAM_SLACK = 10, 0
    try:
        s = Counting(skipped.getvalue())
        rep = gi.import_tar(s, dest(), max_bytes=1000)
    finally:
        gi.MAX_MEMBERS, gi.STREAM_SLACK = saved
    check("the whole stream is capped too (data of left-out entries counts): it stops near the cap",
          isinstance(rep.failure, gi.ImportLimit) and "stream passed" in str(rep.failure) and s.n < 100_000,
          (rep.failure, s.n))
    import gzip
    d = dest()
    rep = gi.import_tar(io.BytesIO(gzip.compress(one_member())), d)
    check("a compressed stream isn't decompressed (`tar -cf` never compresses): refused, nothing made",
          isinstance(rep.failure, tarfile.ReadError) and os.listdir(d) == [], (rep.failure, os.listdir(d)))
    # pax GNU sparse 1.0: its map is read from the stream into a list before the entry is yielded
    sp = io.BytesIO()
    data = b"5000000\n" + b"1\n2\n" * 300_000
    with tarfile.open(fileobj=sp, mode="w", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("sparse-map.bin")
        ti.size = len(data)
        ti.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "sparse-map.bin",
                          "GNU.sparse.realsize": "1000000"}
        tf.addfile(ti, io.BytesIO(data))
    s = Counting(sp.getvalue())
    d = dest()
    rep = gi.import_tar(s, d)
    check("a pax GNU sparse (1.0) entry is refused before its map is read from the stream",
          isinstance(rep.failure, gi.ImportLimit) and "sparse" in str(rep.failure) and s.n < 100_000
          and os.listdir(d) == [], (rep.failure, s.n))
    sp01 = io.BytesIO()
    with tarfile.open(fileobj=sp01, mode="w", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("sparse01.bin")
        ti.size = 3
        ti.pax_headers = {"GNU.sparse.size": "100", "GNU.sparse.map": "0,1," * 5000}
        tf.addfile(ti, io.BytesIO(b"abc"))
    rep = gi.import_tar(io.BytesIO(sp01.getvalue()), dest())
    check("…and the pax 0.1 form (a map in the header) too", isinstance(rep.failure, gi.ImportLimit)
          and "sparse" in str(rep.failure), rep.failure)
    # no TarInfo kept per member: watch tarfile's own member list while 60 pax entries go by
    many = io.BytesIO()
    with tarfile.open(fileobj=many, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for i in range(60):
            ti = tarfile.TarInfo(f"m{i}.txt")
            ti.size = 1
            ti.pax_headers = {"comment": "c" * 2000}
            tf.addfile(ti, io.BytesIO(b"x"))
    real_next, seen = tarfile.TarFile.next, []

    def watching_next(self):
        seen.append(len(self.members))
        return real_next(self)
    tarfile.TarFile.next = watching_next
    try:
        rep = gi.import_tar(io.BytesIO(many.getvalue()), dest())
    finally:
        tarfile.TarFile.next = real_next
    check("members aren't cached as the stream goes by (the list stays empty: no metadata piles up)",
          rep.failure is None and rep.files == 60 and seen and max(seen) <= 1, (rep.failure, max(seen) if seen else None))
    saved = gi.MAX_EXT_TOTAL
    gi.MAX_EXT_TOTAL = 20_000
    try:
        rep = gi.import_tar(io.BytesIO(many.getvalue()), dest())
    finally:
        gi.MAX_EXT_TOTAL = saved
    check("every extension header counts against one metadata budget for the stream",
          isinstance(rep.failure, gi.ImportLimit) and "metadata budget" in str(rep.failure) and rep.files < 60,
          (rep.failure, rep.files))
    # A negative size (base-256 in the size field) would subtract from those budgets where tarfile accepts it
    # (Python 3.9 does): refused first, whatever the Python.
    neg = negative_size(tarfile.TarInfo.create_pax_global_header({"comment": "x"})[:512], -(1 << 30))
    gh = tarfile.TarInfo.create_pax_global_header({"comment": "y" * 30000})
    body = b"".join(gh + bare_member(f"f{i}.txt") for i in range(20))   # 600 KB of global pax, never in a row
    rep = gi.import_tar(io.BytesIO(neg + body + one_member()), dest())
    check("a tar header with a negative size is refused before any budget counts it",
          isinstance(rep.failure, gi.ImportLimit) and "negative" in str(rep.failure), rep.failure)
    rep = gi.import_tar(io.BytesIO(negative_size(one_member()[:512], -512) + b"\0" * 1024), dest())
    check("…for an ordinary entry too", isinstance(rep.failure, gi.ImportLimit) and "negative" in str(rep.failure),
          rep.failure)


def bare_member(name, data=b"ok\n"):
    """One file entry (header and data blocks), with no end-of-archive blocks after it."""
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti.tobuf(tarfile.USTAR_FORMAT) + data.ljust(512, b"\0")


def negative_size(header, size):
    """A 512-byte tar header with its size field set to a negative number (base-256), checksum fixed."""
    h = bytearray(header[:512])
    h[124:136] = b"\xff" + (256 ** 11 + size).to_bytes(11, "big")
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


PRODUCER = r'''
import io, sys, tarfile, time
mode = sys.argv[1]
out = sys.stdout.buffer
if mode == "endless":                        # one entry that never ends
    ti = tarfile.TarInfo("endless.bin"); ti.size = 10 << 30
    out.write(ti.tobuf(tarfile.GNU_FORMAT))
    while True:
        out.write(b"e" * (1 << 20))
if mode == "noisy":                          # 2 MB on stderr first
    for _ in range(32):
        sys.stderr.write("\x1b]52;c;SGk=\x07" + "n" * 65000 + "\n")
    sys.stderr.flush()
with tarfile.open(fileobj=out, mode="w|") as tf:
    for n in ("a", "b", "c"):
        data = n.encode() * 300_000
        ti = tarfile.TarInfo(n + ".bin"); ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
out.flush()
if mode == "noisy":
    time.sleep(30)                           # keeps the connection open, as a VM could
'''


def command_checks(td):
    # 10. the GUI test harness's copy: streamed into the importer, with the same limits, the command reaped
    gi = guest_import
    prod = os.path.join(td, "producer.py")
    with open(prod, "w") as f:
        f.write(PRODUCER)
    d = os.path.join(td, "cmd1")
    t0 = time.time()
    rep, rc, err = gi.import_from_command([sys.executable, prod, "noisy"], d, max_bytes=700_000)
    took = time.time() - t0
    check("from a command: stops at the size limit, keeps the whole files, stops the command at once",
          isinstance(rep.failure, gi.ImportLimit) and sorted(os.listdir(d)) == ["a.bin", "b.bin"] and rc != 0
          and took < 10, (rep.failure, os.listdir(d), rc, took))
    import wirelimits
    check("…and of its 2 MB of stderr only a short tail is kept", 0 < len(err) <= wirelimits.STDERR_KEEP, len(err))
    d = os.path.join(td, "cmd2")
    t0 = time.time()
    rep, rc, err = gi.import_from_command([sys.executable, prod, "endless"], d, max_bytes=1_000_000)
    check("an entry that never ends: cut off at the limit, the command killed, nothing half-written kept",
          isinstance(rep.failure, gi.ImportLimit) and os.listdir(d) == [] and rc != 0 and time.time() - t0 < 10,
          (rep.failure, os.listdir(d), rc))
    d = os.path.join(td, "cmd3")
    rep, rc, err = gi.import_from_command([sys.executable, prod, "quiet"], d, max_bytes=10_000_000)
    check("a stream that arrives whole: every file, the command's own exit code",
          rep.failure is None and sorted(os.listdir(d)) == ["a.bin", "b.bin", "c.bin"] and rc == 0, (rep.failure, rc))
    # The idle limit is about the VM. What this Mac does with a copy that has arrived (its pictures and videos checked,
    # its files put in place) isn't counted: here its clock is 20 minutes on when the files are put in place.
    ahead, merge, clock = [0], gi.merge, gi.time

    class Clock:
        monotonic = staticmethod(lambda: time.monotonic() + ahead[0])

    def slow_merge(*a, **k):
        ahead[0] = 1200
        time.sleep(1.2)                  # (the watcher looks twice a second)
        return merge(*a, **k)
    d = os.path.join(td, "cmd4")
    gi.merge, gi.time = slow_merge, Clock
    try:
        rep, rc, err = gi.import_from_command([sys.executable, prod, "quiet"], d, max_bytes=10_000_000, timeout=None, idle=300)
    finally:
        gi.merge, gi.time = merge, clock
    check("the idle limit counts only waiting for the VM: a whole copy this Mac is slow to put in place is a whole copy",
          rep.failure is None and sorted(os.listdir(d)) == ["a.bin", "b.bin", "c.bin"] and rc == 0, (rep.failure, rc))
    stall = (f"import sys, subprocess, time; out = subprocess.run([sys.executable, {prod!r}, 'quiet'], capture_output=True)"
             ".stdout; sys.stdout.buffer.write(out[:400_000]); sys.stdout.flush(); time.sleep(600)")
    d = os.path.join(td, "cmd5")
    t0 = time.time()
    rep, rc, err = gi.import_from_command([sys.executable, "-c", stall], d, max_bytes=10_000_000, timeout=None, idle=4)
    check("...a VM that sends part of it and nothing more is given up on, and says so", isinstance(rep.failure, gi.ImportLimit)
          and "sent nothing" in str(rep.failure) and rc != 0 and time.time() - t0 < 120, (rep.failure, rc, time.time() - t0))
    run = os.path.join(td, "run-unread")
    os.makedirs(os.path.join(run, "capture-shields.jsonl"))              # (a record that can't be read)
    saved = os.environ.get("MCOMP_RUN_DIR")
    os.environ["MCOMP_RUN_DIR"] = run
    d = os.path.join(td, "cmd6")
    try:
        rep, rc, err = gi.import_from_command([sys.executable, "-c", stall], d, max_bytes=10_000_000, timeout=None, idle=4,
                                              media=True)
    finally:
        os.environ.pop("MCOMP_RUN_DIR") if saved is None else os.environ.__setitem__("MCOMP_RUN_DIR", saved)
    check("...and when nothing of it was kept, because its pictures couldn't be checked, it says that",
          isinstance(rep.failure, gi.MediaWithheld) and os.listdir(d) == [], (rep.failure, os.listdir(d)))
    check("limits for Python callers come from the settings (VM_DISK_BYTES, IMPORT_MIN_FREE_GB)",
          gi.limits_from_config({"VM_DISK_BYTES": "1000", "IMPORT_MIN_FREE_GB": "2"}) == (1000, 2 << 30)
          or bool(os.environ.get("MCOMP_IMPORT_MAX_BYTES")))
    src = open(os.path.join(LAB, "lib", "harness.py")).read()
    check("the harness copies through import_from_command with those limits (no capture_output of the stream)",
          "import_from_command" in src and "limits_from_config" in src and "capture_output=True, timeout=600" not in src)
    # the harness's collection says when evidence is missing, whatever the reason
    import harness
    lim = (10_000_000, 0)
    ok, probs = harness.collect_guest([sys.executable, "-c", "import sys; sys.stderr.write('no such dir\\x1b[2J'); "
                                       "sys.exit(3)"], os.path.join(td, "col1"), lim)
    check("collection: a command that fails before sending anything is reported (exit code, escaped stderr), "
          "evidence incomplete", not ok and any("exited 3" in p and "\\x1b[2J" in p for p in probs)
          and not any("\x1b" in p for p in probs), probs)
    partial = (f"import sys, subprocess; out = subprocess.run([sys.executable, {prod!r}, 'quiet'], capture_output=True)"
               ".stdout; sys.stdout.buffer.write(out[:400_000]); sys.stdout.flush(); sys.exit(1)")
    ok, probs = harness.collect_guest([sys.executable, "-c", partial], os.path.join(td, "col2"), lim)
    check("collection: a stream cut short is reported too, and what arrived whole is kept",
          not ok and any("exited 1" in p for p in probs) and any("incomplete" in p for p in probs)
          and os.listdir(os.path.join(td, "col2")) == ["a.bin"], (probs, os.listdir(os.path.join(td, "col2"))))
    ok, probs = harness.collect_guest([sys.executable, prod, "quiet"], os.path.join(td, "col3"), lim)
    check("collection: a whole copy is complete, with nothing to report", ok and probs == [], probs)


def task_folder_checks(td):
    """get and shot --task NAME write into a folder of results/ (`web --task`'s rule: lib/browser_tools.py task_name)."""
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as tf:
        add_file(tf, "x", b"theirs\n")
    env = fake_vm(td, payload.getvalue())
    results, away = os.path.join(LAB, "results"), os.path.join(td, "elsewhere")
    out = os.path.relpath(away, results)

    def cli(*args, **more):
        r = subprocess.run([CLI, *args], env=dict(env, **more), capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr
    cmds = (("get", "~/x"), ("shot",))
    got = {cmd: cli(*cmd, "--task", out) for cmd in cmds}
    check("get and shot --task: a name that leads out of results/ is refused before anything runs", all(
        rc == 2 and "a folder in results/" in said for rc, said in got.values()) and not os.path.exists(away), got)
    got = {(cmd, name): cli(*cmd, "--task", name, MCOMP_PARSE_ONLY="1") for cmd in cmds
           for name in (away, "a/../" + out, "..", "../elsewhere", "a/..", ".", "./", "a/../b")}
    check("...however it does, and one that is results/ itself", all(
        rc == 2 and "a folder in results/" in said for rc, said in got.values()), got)
    names = ("mcomp-20270102-030405-shop", "my check 2", "shop/first", "v1..2", "..notes", "")
    got = {(cmd, name): cli(*cmd, "--task", name, MCOMP_PARSE_ONLY="1") for cmd in cmds for name in names}
    check("...and any other name is taken, as `web` takes it", all(rc == 99 for rc, _ in got.values()), got)
    mine = f"mcomp-import-test-{os.getpid()}"
    try:
        rc, said = cli("get", "~/x", "--task", mine + "/first")
        check("...into its own folder there, private to this account", rc == 0
              and files_under(os.path.join(results, mine)) == {"first/files/x": b"theirs\n"}
              and stat.S_IMODE(os.stat(os.path.join(results, mine)).st_mode) == 0o700, (rc, said))
    finally:
        shutil.rmtree(os.path.join(results, mine), ignore_errors=True)


def vm_words_checks(td):
    """What a message quotes from the VM (its command's errors, its files' names): secrets masked, as in `sh`'s output."""
    print("\nthe VM's words in messages about a copy")
    key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"           # (made up)
    box = os.path.join(td, "words")
    os.makedirs(os.path.join(box, "run"))
    env = dict(os.environ, MCOMP_RUN_DIR=os.path.join(box, "run"))
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        link = tarfile.TarInfo(f"links/{key}")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/hosts"
        tf.addfile(link)
        for name, data in ((f"d/{key}.TXT", b"one"), (f"d/{key}.txt", b"two"), (f"turn-1/{key}", b"new text")):
            add_file(tf, name, data)
    stream = os.path.join(box, "stream.tar")
    with open(stream, "wb") as f:
        f.write(b.getvalue())
    dest = os.path.join(box, "dest")
    os.makedirs(os.path.join(dest, "turn-1"))
    with open(os.path.join(dest, "turn-1", key), "w") as f:
        f.write("old")
    r = subprocess.run([sys.executable, IMPORT, dest, "--keep-existing", "turn-", "--", "/bin/sh", "-c",
                        'echo "tar: the server said $2" >&2; cat "$1"', "x", stream, key], capture_output=True, text=True, env=env)
    check("a copy's messages (the VM's error, what's left out, what the Mac kept): said, without the key in them",
          "the VM said: tar: the server said" in r.stderr and "links/" in r.stderr and "differ in the VM now" in r.stderr
          and ("has the name" in r.stderr or not os.path.exists(IMPORT.upper())) and key not in r.stderr + r.stdout, r.stderr.replace(key, "<THE KEY>"))
    u = unsynced(dest, (f"new/{key}.png", 5))
    check("...nor in what `recordings --sync` says isn't on the Mac", u.returncode == 1 and "new/" in u.stderr
          and key not in u.stderr, u.stderr.replace(key, "<THE KEY>"))
    env = fake_vm(box, b.getvalue())
    with open(os.path.join(box, "bin", "ssh"), "w") as f:
        f.write('#!/bin/sh\nfor a in "$@"; do last="$a"; done\n'
                f'case "$last" in *tar*) echo "tar: the server said {key}" >&2; exit 2 ;; *) exit 0 ;; esac\n')
    r = subprocess.run([os.path.join(LAB, "bin", "metacomputer"), "get", "/home/u/notes", os.path.join(box, "got")],
                       capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=120)
    check("`metacomputer get`: the VM's error is said, without the key in it, and the copy failed", r.returncode != 0
          and "tar: the server said" in r.stderr and "could not copy" in r.stderr and key not in r.stderr + r.stdout,
          (r.returncode, r.stderr.replace(key, "<THE KEY>")[-600:]))
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        add_file(tf, key, b"new")
        add_file(tf, "notes", b"new")
    env = fake_vm(box, b.getvalue())
    said = {}
    for name in (key, "notes"):
        got = os.path.join(box, "got-" + name[:3])
        os.makedirs(got)
        with open(os.path.join(got, name), "w") as f:
            f.write("old")
        r = subprocess.run([os.path.join(LAB, "bin", "metacomputer"), "get", "/home/u/notes", got], capture_output=True, text=True,
                           env=env, stdin=subprocess.DEVNULL, timeout=120)
        said[name] = (r.returncode, r.stdout + r.stderr)
    check("...and the name of a file that's there already: said without the key, whole where it's the one you asked for", all(
        rc != 0 and "already exists" in text and key not in text for rc, text in said.values()) and "got-not/notes already" in said["notes"][1],
        str(said).replace(key, "<THE KEY>"))
    import capture_gate
    import guest_put
    with open(os.path.join(box, "note.txt"), "w") as f:
        f.write("x")
    try:
        guest_put.put(["/bin/sh", "-c", f'echo "mkdir: {key}: no room" >&2; exit 1'], [os.path.join(box, "note.txt")], "up",
                      False, "u")
        said = ""
    except guest_put.PutError as e:
        said = str(e)
    check("`put`: likewise", "mkdir: " in said and "no room" in said and key not in said, said.replace(key, "<THE KEY>"))

    # A whole `put`, the VM a shell on this Mac with an answer of its own to the last step.
    import handoff_gate
    inbox, answer = os.path.join(os.path.realpath(box), "inbox"), os.path.join(box, "answer")
    shell = ["/bin/sh", "-c", f'case "$1" in *renameat2*) cat "{answer}" ;; *) exec /bin/sh -c "$1" ;; esac', "sh"]

    def put(said, name="note.txt"):
        with open(answer, "w") as f:
            json.dump(said, f)
        with open(os.path.join(box, name), "w") as f:
            f.write("x")
        out, err, keep = io.StringIO(), io.StringIO(), (handoff_gate.wait_or_hold, handoff_gate.owners_dir_for)
        handoff_gate.wait_or_hold, handoff_gate.owners_dir_for = (lambda *a, **k: None), (lambda *a, **k: None)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = guest_put.main(["--transport", str(len(shell)), *shell, os.path.join(box, name), "--to", inbox])
        except Exception as e:      # noqa: BLE001  (a traceback, to the user)
            return repr(e), out.getvalue(), err.getvalue()
        finally:
            handoff_gate.wait_or_hold, handoff_gate.owners_dir_for = keep
        return rc, out.getvalue(), err.getvalue()
    rc, out, err = put({"ok": True, "left": [], "items": [{"name": "note.txt", "dest": f"{inbox}/{key}", "renamed": True}]})
    check("...and when it worked: where the VM says a copy is, without the key in it", rc == 0 and out.startswith(inbox + "/")
          and "this copy is" in err and key not in out + err, (rc, (out + err).replace(key, "<THE KEY>")))
    rc, out, err = put({"ok": True, "left": [], "items": [{"name": key, "dest": f"{inbox}/{key}", "renamed": False}]}, name=key)
    check("...a path that's the one you gave is said as it is", rc == 0 and out == f"{inbox}/{key}\n", (rc, len(out), err.replace(key, "<THE KEY>")))
    odd = [put({"ok": True, "left": [], "items": items}) for items in (
        ["note.txt"], [None], [{"name": "note.txt"}], [{"name": "note.txt", "dest": 5}], [{"name": key, "dest": f"{inbox}/{key}"}], [])]
    check("...an answer of another shape is one that can't be read: said, exit 1", all(rc == 1 and "no answer from the VM" in err and not out
          and key not in err for rc, out, err in odd), [(rc, (out + err).replace(key, "<THE KEY>")[:200]) for rc, out, err in odd])
    real = capture_gate.ask

    def unknown(*_a, **_k):
        raise capture_gate.Unknown("no answer")
    capture_gate.ask = unknown
    try:
        got = capture_gate.quoted(["tar: a word", "a-name"])
        rows = capture_gate.left_out([("a-name", "why")])
    finally:
        capture_gate.ask = real
    check("where it can't be told what's a secret, none of the VM's words are shown", got == [capture_gate.NOT_SHOWN] * 2
          and "a-name" not in rows and "(why)" in rows, (got, rows))


def keep_checks(td):
    # 11. --keep-existing (task finish): recording turns copied while the task ran can't be swapped by the VM later
    dest = os.path.join(td, "keep")
    for rel, data in (("recording/turn-00001/a.json", b"as copied\n"), ("recording/turn-00001/b.png", b"same\n"),
                      ("files/out.txt", b"old output\n")):
        os.makedirs(os.path.dirname(os.path.join(dest, rel)), exist_ok=True)
        with open(os.path.join(dest, rel), "wb") as f:
            f.write(data)
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        add_file(tf, "./recording/turn-00001/a.json", b"doctored by the VM\n")
        add_file(tf, "./recording/turn-00001/b.png", b"same\n")
        add_file(tf, "./recording/turn-00002/c.json", b"new turn\n")
        add_file(tf, "./recording/recording.mp4", b"video\n")
        add_file(tf, "./files/out.txt", b"new output\n")
    report = os.path.join(td, "keep-report.json")
    r = subprocess.run([sys.executable, IMPORT, dest, "--quiet", "--keep-existing", "recording/turn-"],
                       input=b.getvalue(), capture_output=True, env=dict(os.environ, MCOMP_IMPORT_KEEP_REPORT=report))
    err = r.stderr.decode()
    rd = lambda rel: open(os.path.join(dest, rel), "rb").read()  # noqa: E731
    check("--keep-existing: a turn file the Mac already had keeps the Mac's copy", r.returncode == 0
          and rd("recording/turn-00001/a.json") == b"as copied\n", (r.returncode, err))
    check("...new turn files and anything outside the prefix arrive as usual",
          rd("recording/turn-00002/c.json") == b"new turn\n" and rd("recording/recording.mp4") == b"video\n"
          and rd("files/out.txt") == b"new output\n")
    check("...a kept file the VM has changed since is named on stderr (escaped), an identical one isn't",
          "1 of them differ in the VM now" in err and "recording/turn-00001/a.json" in err and "b.png" not in err, err)
    rep = json.load(open(report)) if os.path.exists(report) else {}
    check("...and counted for the caller's event, with folder names only", rep == {"kept": 2, "changed": 1,
                                                                                  "changed_in": ["turn-00001"]}, rep)
    # Without the option the importer replaces, as before (recordings --sync, get).
    with tarfile.open(fileobj=(b2 := io.BytesIO()), mode="w") as tf:
        add_file(tf, "recording/turn-00001/a.json", b"replaced\n")
    r = subprocess.run([sys.executable, IMPORT, dest, "--quiet"], input=b2.getvalue(), capture_output=True)
    check("without --keep-existing a file is replaced as before", r.returncode == 0
          and rd("recording/turn-00001/a.json") == b"replaced\n")
    # A kept name on the Mac that's a link isn't kept: it's replaced, never followed (the usual rule).
    target = os.path.join(td, "keep-target.txt")
    with open(target, "w") as f:
        f.write("the Mac's\n")
    os.remove(os.path.join(dest, "recording/turn-00001/a.json"))
    os.symlink(target, os.path.join(dest, "recording/turn-00001/a.json"))
    with tarfile.open(fileobj=(b3 := io.BytesIO()), mode="w") as tf:
        add_file(tf, "recording/turn-00001/a.json", b"from the VM\n")
    r = subprocess.run([sys.executable, IMPORT, dest, "--quiet", "--keep-existing", "recording/turn-"],
                       input=b3.getvalue(), capture_output=True)
    p = os.path.join(dest, "recording/turn-00001/a.json")
    check("...a link where a kept file would be is replaced, its target untouched", not os.path.islink(p)
          and open(p, "rb").read() == b"from the VM\n" and open(target).read() == "the Mac's\n")
    for bad in ("/abs", "../up", ""):
        r = subprocess.run([sys.executable, IMPORT, dest, "--keep-existing", bad], input=b"", capture_output=True)
        check(f"--keep-existing {bad!r} is refused", r.returncode == 2, r.stderr)

    # A folder where a kept file is: the file stays (before, the file was unlinked to make room for the folder).
    with open(p, "wb") as f:
        pass
    os.remove(p)
    with open(p, "wb") as f:
        f.write(b"as copied\n")
    with tarfile.open(fileobj=(b4 := io.BytesIO()), mode="w") as tf:
        add_dir(tf, "recording/turn-00001/a.json")
        add_file(tf, "recording/turn-00001/a.json/inner.txt", b"x\n")
    r = subprocess.run([sys.executable, IMPORT, dest, "--quiet", "--keep-existing", "recording/turn-"],
                       input=b4.getvalue(), capture_output=True)
    check("--keep-existing: a folder the VM sends in a kept file's place doesn't replace it",
          os.path.isfile(p) and open(p, "rb").read() == b"as copied\n" and b"differ in the VM now" in r.stderr,
          (r.returncode, r.stderr[-300:]))
    # Another spelling of the same path (case, Unicode normalization): on macOS's default filesystem it's the same
    # file, and it's kept like the first spelling.
    probe_dir = tempfile.mkdtemp(dir=td)
    open(os.path.join(probe_dir, "Aa"), "w").close()
    insensitive = os.path.exists(os.path.join(probe_dir, "aA"))
    with tarfile.open(fileobj=(b5 := io.BytesIO()), mode="w") as tf:
        add_file(tf, "Recording/TURN-00001/a.json", b"doctored by the VM\n")
    r = subprocess.run([sys.executable, IMPORT, dest, "--quiet", "--keep-existing", "recording/turn-"],
                       input=b5.getvalue(), capture_output=True)
    if insensitive:
        check("--keep-existing: Recording/TURN-00001/... (another spelling of the kept path) doesn't replace it",
              open(p, "rb").read() == b"as copied\n" and b"differ in the VM now" in r.stderr, (r.returncode, r.stderr[-300:]))
    else:
        check("--keep-existing: another spelling is a different path here (case-sensitive filesystem)", True)
    check("guest_import.fold: case and Unicode normalization don't matter",
          guest_import.fold("Recording/Café") == guest_import.fold("recording/café"))

    # --only-top: only the folders asked for are taken from the stream.
    d6 = os.path.join(td, "only")
    names = os.path.join(td, "only-names")
    with open(names, "w") as f:
        f.write("turn-00003\n")
    with tarfile.open(fileobj=(b6 := io.BytesIO()), mode="w") as tf:
        add_file(tf, "turn-00003/action.json", b"asked for\n")
        add_file(tf, "./turn-00003/after.png", b"png\n")
        add_file(tf, "turn-00001/action.json", b"not asked for\n")
        add_file(tf, "evil.txt", b"not asked for\n")
    r = subprocess.run([sys.executable, IMPORT, d6, "--only-top", names], input=b6.getvalue(), capture_output=True)
    check("--only-top: only the folders asked for arrive; the rest is left out and named",
          r.returncode == 0 and sorted(os.listdir(d6)) == ["turn-00003"]
          and sorted(os.listdir(os.path.join(d6, "turn-00003"))) == ["action.json", "after.png"]
          and b"not one of the folders asked for" in r.stderr, (sorted(os.listdir(d6)), r.stderr[-300:]))
    for bad in ("../x", "a/b", ""):
        with open(names, "w") as f:
            f.write(bad + "\n")
        r = subprocess.run([sys.executable, IMPORT, d6, "--only-top", names], input=b"", capture_output=True)
        check(f"--only-top refuses a list naming {bad!r}", r.returncode == 2, r.stderr)

    # -- CMD with --timeout: the command's output is the stream, and a command that doesn't finish is stopped.
    with open(names, "w") as f:
        f.write("turn-00003\n")
    t0 = time.time()
    r = subprocess.run([sys.executable, IMPORT, os.path.join(td, "slow"), "--timeout", "2", "--",
                        sys.executable, "-c", "import time; time.sleep(60)"], capture_output=True, timeout=30)
    check("-- CMD: stopped at its --timeout, and that isn't a whole copy", r.returncode == 1 and time.time() - t0 < 15,
          (r.returncode, round(time.time() - t0, 1)))
    tarbytes = b6.getvalue()
    src = os.path.join(td, "stream.tar")
    open(src, "wb").write(tarbytes)
    r = subprocess.run([sys.executable, IMPORT, os.path.join(td, "fromcmd"), "--only-top", names, "--", "cat", src],
                       capture_output=True, timeout=30)
    check("-- CMD: its output is unpacked with the same rules", r.returncode == 0
          and sorted(os.listdir(os.path.join(td, "fromcmd"))) == ["turn-00003"], (r.returncode, r.stderr[-300:]))


if __name__ == "__main__":
    sys.exit(main())
