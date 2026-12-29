#!/usr/bin/env python3
"""Desktop recordings and per-task recordings. Needs ffmpeg/ffprobe on the Mac.

    python3 tests/test_recording.py         no VM: the description file (lib/recording.py); where
                                            recordings go by default (RECORD_TO=host) and the warning
                                            for RECORD_TO=guest; the stream writer's limits and deadlines;
                                            the MP4 conversion under disk pressure (a stand-in ffmpeg) and
                                            the free-space claims it shares with every copy; guest-mode
                                            deadlines; record stop when the stream ended early or the VM
                                            can't be reached, and one that's cut short and finished by the
                                            next; description files that aren't; `metacomputer shot`; the
                                            task copier (TASK_SYNC_INTERVAL) against a stand-in VM
    MCOMP_CONFIG=test-vm.env python3 tests/test_recording.py --vm
                                            also `metacomputer record` in both RECORD_TO modes and
                                            both qualities on a running test VM (about a minute)
    MCOMP_CONFIG=test-vm.env python3 tests/test_recording.py --vm --wipe
                                            also checks the VM's key lists are root-owned and outside the
                                            home, then wipes the test VM's home folder in the middle of a
                                            default recording and of a task's driver recording, checks what
                                            the Mac kept and that it still reaches the VM (sh, recordings
                                            --sync, task finish), then resets the test VM (about 3 minutes)
"""
import concurrent.futures
import contextlib
import glob
import io
import json
import os
import re
import signal
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REC = os.path.join(LAB, "lib", "recording.py")
CLI = os.path.join(LAB, "bin", "metacomputer")
LIB_SH = os.path.join(LAB, "scripts", "lib.sh")
LOCKS = ("mc_lock_dir", "lock_fd_held", "lock_fd_take", "lock_hold", "vm_lock_name")    # real, in the test's own folder
LIB_FUNCS = LOCKS + ("recordings_gone",)
FAILS = []
sys.path[:0] = [os.path.join(LAB, "lib"), os.path.join(LAB, "tests")]
from waits import until, written  # noqa: E402
# recording.py save looks at the handoff of the computer its stream comes from (lib/handoff_gate.py): here a run folder
# of this test's own, where no handoff is open (never the checkout's .run, the main VM's). Removed at the end.
_RUN = tempfile.mkdtemp(prefix="mcomp-rec-run-")
os.environ["MCOMP_RUN_DIR"] = _RUN
os.environ.pop("MCOMP_VM_NAME", None)


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def ts(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t))


def write_log(path, vm, records):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(json.dumps({"seq": 0, "ts": records[0][0] if records else ts(time.time()), "type": "start",
                            "session": {"vm": vm}}) + "\n")
        for i, (t, typ, tool, args) in enumerate(records, 1):
            f.write(json.dumps({"seq": i, "ts": t, "type": typ, "id": i, "tool": tool, "args": args}) + "\n")


def variant(folder, name, *lines):
    """The settings one check on a real computer runs with: this run's own (MCOMP_CONFIG, or config/local.env), then LINES,
    in a file of their own in FOLDER. A copy, since a settings file is plain assignments only (lib/labconfig.py) and can't
    read another; what's given again further down is what counts."""
    with open(os.environ.get("MCOMP_CONFIG") or os.path.join(LAB, "config", "local.env")) as f:
        own = f.read().rstrip("\n")
    path = os.path.join(folder, name + ".env")
    with open(path, "w") as f:
        f.write(own + "\n" + "\n".join(lines) + "\n")
    return path


def variant_checks():
    """No computer needed: the settings those checks run with are ones the settings' reader takes."""
    import labconfig
    td = tempfile.mkdtemp(prefix="mcomp-rec-settings-")
    saved = os.environ.get("MCOMP_CONFIG")
    os.environ["MCOMP_CONFIG"] = os.path.join(td, "own.env")
    try:
        with open(os.environ["MCOMP_CONFIG"], "w") as f:
            f.write("# a test computer\nVM_NAME=t\nRECORD_TO=guest")          # (its last line isn't ended)
        got = labconfig._parse_strict(variant(td, "v", "RECORD_TO=host", f'RECORD_DIR="{td}"'))
        check("a check on a real computer runs with settings the reader takes: this run's own, with its changes after them",
              got == {"VM_NAME": "t", "RECORD_TO": "host", "RECORD_DIR": f'"{td}"'}, got)
    finally:
        os.environ.pop("MCOMP_CONFIG") if saved is None else os.environ.__setitem__("MCOMP_CONFIG", saved)
        shutil.rmtree(td, ignore_errors=True)


def vm_tests():
    import recording
    cli = os.path.join(LAB, "bin", "metacomputer")
    out_dir = tempfile.mkdtemp(prefix="mcomp-rec-vm-")
    gs = subprocess.run([cli, "ssh", "ops", "/opt/metacomputer/bin/guest-status"], capture_output=True, text=True)
    try:
        has_sound = bool(json.loads(gs.stdout or "{}").get("virtual_audio"))
    except ValueError:
        has_sound = False
    print(f"(the VM {'has a' if has_sound else 'has no'} virtual sound card)")
    try:
        for mode, quality, fps in (("guest", "standard", 20), ("host", "high", 30)):
            env = dict(os.environ, RECORD_TO=mode, RECORD_QUALITY=quality, RECORD_DIR=out_dir)
            env["MCOMP_CONFIG"] = variant(out_dir, mode, f"RECORD_TO={mode}", f"RECORD_QUALITY={quality}",
                                          f'RECORD_DIR="{out_dir}"')
            name = f"t-{mode}-{int(time.time())}"
            asked = time.monotonic()
            r = subprocess.run([cli, "record", "start", name, str(fps)], env=env, capture_output=True, text=True)
            started = time.monotonic()
            check(f"{mode}: start", r.returncode == 0, r.stderr.strip())
            st = subprocess.run([cli, "record", "status"], env=env, capture_output=True, text=True).stdout
            check(f"{mode}: status says recording", f"recording {name}" in st, st)
            again = subprocess.run([cli, "record", "start", name + "b"], env=env, capture_output=True, text=True)
            check(f"{mode}: a second start is refused", again.returncode != 0)
            time.sleep(6)
            least = time.monotonic() - started      # (6 s and what the commands since took: more on a busy Mac)
            r = subprocess.run([cli, "record", "stop"], env=env, capture_output=True, text=True)
            most = time.monotonic() - asked
            check(f"{mode}: stop", r.returncode == 0, r.stderr.strip())
            mp4 = os.path.join(out_dir, name + ".mp4")
            side = json.load(open(mp4[:-4] + ".json")) if os.path.exists(mp4[:-4] + ".json") else {}
            check(f"{mode}: an MP4 as long as the recording was", least - 2 <= (side.get("duration_s") or 0) <= most + 1,
                  (side.get("duration_s"), round(least, 1), round(most, 1)))
            probe = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
                                    "stream=r_frame_rate,width,height", "-of", "csv=p=0", mp4],
                                   capture_output=True, text=True).stdout.strip()
            check(f"{mode}: {fps} fps at the VM's resolution", probe.startswith("1920,1080,") and
                  probe.endswith(f"{fps}/1"), probe)
            check(f"{mode}: description file", (side.get("mode"), side.get("quality"), side.get("fps")) ==
                  (mode, quality, fps), side)
            check(f"{mode}: sound track {'present' if has_sound else 'absent'}, as the VM's sound card says",
                  bool(side.get("audio")) == has_sound, side.get("audio"))
            rest = [f for f in os.listdir(out_dir) if f in (name + ".mkv", name + ".stream.log") or recording.is_private(f)]
            check(f"{mode}: nothing else left", rest == [], rest)
            left = subprocess.run([cli, "ssh", "ops", f"ls ~/metacomputer-runs/manual/{name}.mp4 2>/dev/null"],
                                  env=env, capture_output=True, text=True).stdout.strip()
            check(f"{mode}: VM keeps {'its copy' if mode == 'guest' else 'no video'}",
                  bool(left) == (mode == "guest"), left)
            if mode == "guest" and left:
                subprocess.run([cli, "ssh", "ops", f"rm -f ~/metacomputer-runs/manual/{name}.mp4 "
                                f"~/metacomputer-runs/manual/{name}.ffmpeg.log"], env=env, capture_output=True)
        if has_sound:   # RECORD_AUDIO=off leaves the sound out even when the VM has it
            env = dict(os.environ, MCOMP_CONFIG=variant(out_dir, "quiet", "RECORD_TO=host", "RECORD_AUDIO=off",
                                                        f'RECORD_DIR="{out_dir}"'))
            name = f"t-quiet-{int(time.time())}"
            subprocess.run([cli, "record", "start", name], env=env, capture_output=True, text=True)
            time.sleep(3)
            subprocess.run([cli, "record", "stop"], env=env, capture_output=True, text=True)
            side = json.load(open(os.path.join(out_dir, name + ".json"))) if os.path.exists(
                os.path.join(out_dir, name + ".json")) else {"audio": "missing"}
            check("RECORD_AUDIO=off: no sound track", side.get("audio") is None, side.get("audio"))
        bad = dict(os.environ, MCOMP_CONFIG=variant(out_dir, "bad-audio", 'RECORD_AUDIO="on; true"',
                                                    f'RECORD_DIR="{out_dir}"'))
        r = subprocess.run([cli, "record", "start", "t-bad-audio"], env=bad, capture_output=True, text=True)
        check("a RECORD_AUDIO other than auto/off is refused", r.returncode != 0 and "RECORD_AUDIO" in r.stderr,
              r.stderr.strip())
        missing = os.path.join(out_dir, "no-such-parent", "child")
        env = dict(os.environ, MCOMP_CONFIG=variant(out_dir, "missing", f'RECORD_DIR="{missing}"'))
        r = subprocess.run([cli, "record", "start", "t-missing"], env=env, capture_output=True, text=True)
        check("a RECORD_DIR on a missing drive is refused, not created", r.returncode != 0
              and not os.path.exists(os.path.dirname(missing)), r.stderr.strip())
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def function(src, name):
    """One shell function, as written in bin/metacomputer."""
    m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), src, re.S | re.M)
    assert m, name
    return m.group(0)


def vm_delete_step():
    """vm delete's own functions about recordings, as written in scripts/vm-commands.sh."""
    with open(os.path.join(LAB, "scripts", "vm-commands.sh")) as f:
        src = f.read()
    return "".join(function(src, name) for name in re.findall(r"^(vm_\w*recording\w*)\(\) \{", src, re.M))


# Stand-ins for the VM and the CLI's helpers; the real functions under test come from bin/metacomputer.
STUBS = r'''
set -uo pipefail
warn() { echo "WARN $*" >&2; }
ok() { echo "OK $*"; }
say() { echo "SAY $*"; }
die() { echo "DIE $*" >&2; exit 9; }
need_running() { :; }
mc_cmd() { echo metacomputer; }
# Its state is known here, and a stop stops it (any other answer refuses: tests/test_vm_runner.py).
vm_known_or_die() { MC_VM_STATE=stopped; if vm_running "$1"; then MC_VM_STATE=running; fi; }
vm_may_run() { vm_running "$1"; }; vm_stopped_or_die() { :; }; vm_absent() { return 1; }
handoff_hold_unless_user() { HANDOFF_HELD=1; }   # the handoff hold: tests/test_handoff.py
ssh_base() { SSH_ARGS=(-F /dev/null); }
export_options() { :; }
user_tty() { return 1; }   # (not the person's own terminal: what an agent's command is)
emit_event() { echo "EVENT $*" >> "$TD/calls"; }
term_safe() { cat; }
esc_text() { printf '%s' "$1"; }
gssh() { # what the stand-in VM answers; FAKE_VM=down: it can't be reached
  echo "GSSH $*" >> "$TD/calls"
  [ "${FAKE_VM:-up}" = down ] && return 255
  [ "${FAKE_VM:-up}" = hang ] && { sleep 30; return 0; }
  case "$*" in
    *"desktop-record status"*) echo "recording stream:${REC_NAME:-x}" ;;
    *"desktop-record start"*) echo "recording /home/u/metacomputer-runs/manual/${REC_NAME:-x}.mp4 (1920x1080 @ 20 fps)" ;;
    *"desktop-record stop"*) echo "stream:${REC_NAME:-x}" ;;
    *) return 0 ;;
  esac
}
daemonize() { echo "DAEMONIZE $*" >> "$TD/calls"; sleep 20 & echo $! >> "$TD/stub-pids"; }
vm_answer() { shift 2; gssh ops "$@"; }   # the real one (bounded) is checked on its own below
vm_copy_video() { echo "COPY $*" >> "$TD/calls"; [ "${FAKE_VM:-up}" = down ] && return 255; printf 'video' > "$2"; }
'''


def cli_script(td, funcs, body, defaults=True, cfg=""):
    """A bash script: the shipped defaults (or none), a config, stand-ins, the real functions (with scripts/lib.sh's check
    of a number), then body."""
    src = open(CLI).read()
    number = function(open(os.path.join(LAB, "scripts", "lib.sh")).read(), "mc_number")
    lab = os.path.join(td, "lab")
    os.makedirs(os.path.join(lab, "recordings"), exist_ok=True)
    if not os.path.exists(os.path.join(lab, "lib")):
        os.symlink(os.path.join(LAB, "lib"), os.path.join(lab, "lib"))
    if not os.path.exists(os.path.join(lab, "coding-agents")):     # the agents' tables, which lib/agentkit reads beside lib/
        os.symlink(os.path.join(LAB, "coding-agents"), os.path.join(lab, "coding-agents"))
    if not os.path.exists(os.path.join(lab, "guests")):            # the guests' manifests, which lib/guestkit reads beside lib/
        os.symlink(os.path.join(LAB, "guests"), os.path.join(lab, "guests"))
    return "\n".join([
        f'TD="{td}"',
        f'. "{LAB}/config/defaults.env"' if defaults else "unset RECORD_TO",
        cfg,
        f'LAB_ROOT="{lab}"; RUN_DIR="{td}/run"; LOG_DIR="{td}/logs"; VM_NAME=t; PY="{sys.executable}"; SELF=/bin/true',
        f'GUEST_RUN_DIR=/home/u/metacomputer-runs; mkdir -p "$RUN_DIR" "$LOG_DIR"; MCOMP_LOCK_DIR="{td}/locks"',
        STUBS, number, *(function(open(LIB_SH).read(), f) for f in LIB_FUNCS), *(function(src, f) for f in funcs), body])


def run_bash(script, env=None, timeout=60, answer=None):
    """SCRIPT's run, with ANSWER on its standard input, or nothing."""
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=timeout,
                          env=dict(os.environ, **(env or {})),
                          **({"stdin": subprocess.DEVNULL} if answer is None else {"input": answer}))


def where_checks():
    """What status and security say about recordings (lib/recording.py), and the shipped default."""
    import recording
    defaults = open(os.path.join(LAB, "config", "defaults.env")).read()
    check("the shipped default streams desktop recordings to the Mac (RECORD_TO=host)",
          re.search(r"^RECORD_TO=host\b", defaults, re.M) is not None)
    check("...and the task copier is on (TASK_SYNC_INTERVAL=15)", re.search(r"^TASK_SYNC_INTERVAL=15\b", defaults, re.M)
          is not None)
    d = recording.settings_summary({})
    check("with nothing set: host, copier every 15 s", d == {"desktop_to": "host", "desktop_recording": None,
                                                            "task_sync_interval_s": 15}, d)
    g = recording.settings_summary({"MCOMP_RECORD_TO": "guest", "MCOMP_TASK_SYNC_INTERVAL": "0",
                                    "MCOMP_RECORDING_NOW": "demo-1"})
    check("guest mode, copier off, a recording running", g == {"desktop_to": "guest", "desktop_recording": "demo-1",
                                                               "task_sync_interval_s": 0}, g)
    bad = recording.settings_summary({"MCOMP_RECORD_TO": "cloud", "MCOMP_TASK_SYNC_INTERVAL": "soon",
                                      "MCOMP_RECORDING_NOW": "x\x1b[2J"})
    check("anything else is reported as invalid, never echoed", bad == {"desktop_to": "invalid", "desktop_recording": None,
                                                                         "task_sync_interval_s": None}, bad)
    check("status: host mode in plain words", "stream to this Mac as they record (RECORD_TO=host)"
          in recording.status_line(d))
    line = recording.status_line(g)
    check("status: guest mode warns that the VM can delete it, and names the running recording",
          "RECORD_TO=guest" in line and "can delete" in line and "recording now: demo-1" in line, line)
    # What it says to run is this computer's command: a bare one could reach another (scripts/lib.sh mc_cmd).
    left = recording.settings_summary({"MCOMP_RECORD_TO": "host", "MCOMP_RECORDING_LEFT": "demo-2"})
    said = {None: recording.status_line(left)}
    # (A name no checkout's default computer has, which a bare command would reach.)
    own = {"MCOMP_VM_NAME": "not-the-default", "MCOMP_CONFIG": os.path.join(LAB, "config", "vms", "not-the-default.env")}
    before = {k: os.environ.pop(k, None) for k in own}
    try:
        os.environ.update(own)
        said["own"] = recording.status_line(left)
    finally:
        for k, v in before.items():
            os.environ.pop(k)
            if v is not None:
                os.environ[k] = v
    check("status: a recording that isn't finished, and the command that finishes it, this computer's", all(
        "unfinished: demo-2" in x for x in said.values()) and "(`metacomputer record stop` finishes it)" in said[None]
        and "(`metacomputer --vm not-the-default record stop` finishes it)" in said["own"], said)
    bare = []
    for path in [CLI] + [p for d in ("scripts/*.sh", "guests/*/cli.sh", "providers/*/cli.sh")
                         for p in sorted(glob.glob(os.path.join(LAB, d)))]:
        for n, text in enumerate(open(path), 1):
            # (A usage line, and an event's action, which is a fixed sentence, stay as they are.)
            if re.search(r"(?<!\$\(mc_cmd\) )\bmetacomputer record(ings?)?\b", re.sub(r"(^|\s)#.*", "", text)) \
                    and not re.search(r"usage: metacomputer|\bemit_event ", text):
                bare.append(f"{os.path.relpath(path, LAB)}:{n}")
    check("...and so are those in every other message about a recording", not bare, bare)
    sec = "\n".join(recording.security_lines(g))
    check("security: guest mode and a copier that's off are both flagged", "RECORD_TO=guest" in sec
          and "delete it first" in sec and "TASK_SYNC_INTERVAL=0" in sec, sec)
    sec = "\n".join(recording.security_lines(d))
    check("security: the defaults explained", "RECORD_TO=host" in sec and "every 15 s" in sec, sec)
    import events
    td = tempfile.mkdtemp(prefix="mcomp-rec-ev-")
    try:
        mp4 = os.path.join(td, "cut.mp4")
        open(mp4, "wb").close()
        json.dump({"name": "cut", "mode": "host", "duration_s": 12.0, "stream_ended_early": "..."},
                  open(os.path.join(td, "cut.json"), "w"))
        ev = events.recording_event(mp4)
        check("a recording whose stream ended early is a warning event", ev["severity"] == "warn"
              and ev["data"]["ended_early"] is True and "stopped sending" in ev["message"], ev)
        json.dump({"name": "cut", "mode": "host", "duration_s": 12.0}, open(os.path.join(td, "cut.json"), "w"))
        ev = events.recording_event(mp4)
        check("...a whole one stays info", ev["severity"] == "info" and ev["data"]["ended_early"] is False, ev)
        # The video is the VM's: its size and its own length could spell a value it was given. The event carries the
        # length this Mac's clock measured and the size only as a class.
        secret = int.from_bytes(b"hunter2pass", "big")             # a "size" that spells a password
        json.dump({"name": "cut", "mode": "host", "duration_s": 31337.25, "bytes": secret,
                   "started_at": "2026-11-18T20:00:00-0500", "ended_at": "2026-11-18T20:01:05-0500"},
                  open(os.path.join(td, "cut.json"), "w"))
        ev = events.recording_event(mp4)
        flat = json.dumps(ev)
        check("recording_stopped: the duration is this Mac's (record start to stop), not the video's own",
              ev["data"]["duration_s"] == 65 and "(65 s)" in ev["message"] and "31337" not in flat, ev)
        check("...the size is one of eight bounds, never the VM's number", ev["data"]["size_bound"] == 1 << 40
              and "bytes" not in ev["data"] and str(secret) not in flat and str(secret)[:8] not in flat, ev["data"])
        check("...size bounds as the vault's: the smallest of 0, 1 KiB, 64 KiB, 1 MiB, 16 MiB, 256 MiB, 4 GiB, 1 TiB",
              [events.size_bound(n) for n in (0, 1, 1024, 1025, 70000, 5 << 20, 300 << 20, 5 << 30, 1 << 50)]
              == [0, 1024, 1024, 65536, 1 << 20, 1 << 24, 1 << 32, 1 << 40, 1 << 40] and events.size_bound("12") is None)
        check("count classes as the vault's", [events.count_class(n) for n in (0, 1, 9, 10, 99, 100, 10 ** 9)]
              == ["none", "1-9", "1-9", "10-99", "10-99", "100 or more", "100 or more"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def save_checks():
    """The Mac's half of a streamed recording (recording.py save): limits the VM can't move."""
    td = tempfile.mkdtemp(prefix="mcomp-rec-save-")
    try:
        out = os.path.join(td, "a.mkv")
        r = subprocess.run([sys.executable, REC, "save", out, "--min-free-gb", "0", "--", "sh", "-c",
                            "printf 'frames'; printf 'stderr' >&2"], capture_output=True, text=True, timeout=30)
        check("save: what the command writes is saved as it is", r.returncode == 0 and open(out, "rb").read() == b"frames"
              and "stderr" in r.stderr, (r.returncode, r.stderr))
        r = subprocess.run([sys.executable, REC, "save", out, "--", "true"], capture_output=True, text=True, timeout=30)
        check("save: never over an existing file", r.returncode != 0 and open(out, "rb").read() == b"frames", r.stderr)
        link = os.path.join(td, "link.mkv")
        os.symlink(os.path.join(td, "target"), link)
        r = subprocess.run([sys.executable, REC, "save", link, "--", "true"], capture_output=True, text=True, timeout=30)
        check("save: never through a link", r.returncode != 0 and not os.path.exists(os.path.join(td, "target")), r.stderr)
        t0 = time.time()
        r = subprocess.run([sys.executable, REC, "save", os.path.join(td, "b.mkv"), "--min-free-gb", "1e9", "--", "yes"],
                           capture_output=True, text=True, timeout=30)
        check("save: stops (and stops the VM's stream) before the Mac's free space falls below the reserve",
              r.returncode == 3 and "IMPORT_MIN_FREE_GB" in r.stderr and time.time() - t0 < 10
              and os.path.getsize(os.path.join(td, "b.mkv")) == 0, (r.returncode, r.stderr))
        # Stopped (record stop's fallback, a reset): the stream's command ends too, and what arrived stays.
        marker = os.path.join(td, "child-alive")
        p = subprocess.Popen([sys.executable, REC, "save", os.path.join(td, "c.mkv"), "--min-free-gb", "0", "--", "sh",
                              "-c", f"trap 'exit 0' TERM; while :; do printf x; touch {marker}; sleep 0.1; done"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        began = written(os.path.join(td, "c.mkv")) and until(lambda: os.path.exists(marker))
        p.send_signal(signal.SIGTERM)
        rc = p.wait(timeout=60)
        size = os.path.getsize(os.path.join(td, "c.mkv")) if began else 0
        if began:
            os.remove(marker)
        time.sleep(0.5)
        check("save: a TERM ends it and the command it runs, keeping what arrived", began and rc == 0 and size > 0
              and not os.path.exists(marker), (began, rc, size))
        r = subprocess.run([sys.executable, REC, "save", os.path.join(td, "d.mp4"), "--min-free-gb", "0", "--max-bytes",
                            "100000", "--", "yes"], capture_output=True, text=True, timeout=30)
        check("save --max-bytes (a guest-mode copy: no more than the VM's disk holds): stops there, keeps what arrived",
              r.returncode == 4 and os.path.getsize(os.path.join(td, "d.mp4")) == 100000, (r.returncode, r.stderr))
        # Deadlines (a guest-mode copy): a VM that goes quiet, or drips bytes, can't hold the copy open.
        # On a busy Mac the shell can take longer than the first to print anything. The longest stays under HOLD_MAX_S,
        # when a stream that never started is given up on instead (exit 6, no file).
        for idle in (1, 5, 15):
            quiet = os.path.join(td, f"q{idle}.mp4")
            t0 = time.time()
            r = subprocess.run([sys.executable, REC, "save", quiet, "--min-free-gb", "0", "--idle-timeout", str(idle),
                                "--", "sh", "-c", "printf abc; exec sleep 300"], capture_output=True, text=True, timeout=120)
            took, kept = time.time() - t0, open(quiet, "rb").read() if os.path.exists(quiet) else b""
            if kept:
                break
        check("save --idle-timeout: a VM that sends nothing more is cut off, keeping what arrived (exit 5)",
              r.returncode == 5 and took < idle + 30 and kept == b"abc" and f"sent nothing for {idle} s" in r.stderr,
              (r.returncode, idle, round(took, 1), r.stderr))
        t0 = time.time()
        r = subprocess.run([sys.executable, REC, "save", os.path.join(td, "r.mp4"), "--min-free-gb", "0", "--idle-timeout",
                            "5", "--timeout", "1.5", "--", "sh", "-c", "while :; do printf x; sleep 0.2; done"],
                           capture_output=True, text=True, timeout=60)
        check("save --timeout: a VM that drips bytes is cut off at the deadline, keeping what arrived (exit 5)",
              r.returncode == 5 and time.time() - t0 < 8 and os.path.getsize(os.path.join(td, "r.mp4")) > 0
              and "took too long" in r.stderr, (r.returncode, round(time.time() - t0, 1), r.stderr))

        # finalize: the MP4 only when the copy leaves the reserve; otherwise the MKV stays and nothing is written.
        mkv = os.path.join(td, "s.mkv")
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=10", "-t", "2",
                        "-pix_fmt", "yuv420p", "-f", "matroska", mkv], check=True, stdin=subprocess.DEVNULL)
        r = subprocess.run([sys.executable, REC, "finalize", mkv, os.path.join(td, "s.mp4"), "--min-free-gb", "1e9"],
                           capture_output=True, text=True, timeout=60)
        check("finalize: no room above the reserve: nothing converted, the .mkv kept, and it says so (exit 3)",
              r.returncode == 3 and os.path.exists(mkv) and not os.path.exists(os.path.join(td, "s.mp4"))
              and "IMPORT_MIN_FREE_GB" in r.stderr, (r.returncode, r.stderr))
        r = subprocess.run([sys.executable, REC, "finalize", mkv, os.path.join(td, "s.mp4"), "--min-free-gb", "0"],
                           capture_output=True, text=True, timeout=60)
        check("finalize: with room, the MP4 is made and plays", r.returncode == 0
              and subprocess.run([sys.executable, REC, "probe", os.path.join(td, "s.mp4")]).returncode == 0, r.stderr)
        r = subprocess.run([sys.executable, REC, "finalize", mkv, os.path.join(td, "s.mp4"), "--min-free-gb", "0"],
                           capture_output=True, text=True, timeout=60)
        check("finalize: never over an existing file", r.returncode == 1, r.stderr)

        # capture: the VM's short answers, with a byte limit and a deadline.
        r = subprocess.run([sys.executable, REC, "capture", "--max-bytes", "64", "--timeout", "10", "--", "printf", "hello"],
                           capture_output=True, timeout=30)
        check("capture: an answer within its limits is passed on", r.returncode == 0 and r.stdout == b"hello", r)
        t0 = time.time()
        r = subprocess.run([sys.executable, REC, "capture", "--max-bytes", "4096", "--timeout", "10", "--", "sh", "-c",
                            "yes | tr -d '\\n'"], capture_output=True, timeout=30)
        check("capture: endless bytes without a newline: stopped at the limit, nothing passed on (exit 2)",
              r.returncode == 2 and r.stdout == b"" and time.time() - t0 < 8, (r.returncode, len(r.stdout)))
        t0 = time.time()
        r = subprocess.run([sys.executable, REC, "capture", "--max-bytes", "4096", "--timeout", "1", "--", "sleep", "30"],
                           capture_output=True, timeout=30)
        check("capture: no answer by the deadline: stopped (exit 124)", r.returncode == 124 and time.time() - t0 < 5,
              (r.returncode, round(time.time() - t0, 1)))
    finally:
        shutil.rmtree(td, ignore_errors=True)


FAKE_FFMPEG = r"""#!/usr/bin/env python3
# A stand-in ffmpeg for finalize: ignores -fs, writes FAKE_FF_MIB MiB to its output a MiB every FAKE_FF_DELAY s,
# notes its pid, whether finalize's space claim was there while it ran, and whether it got to the end.
import glob, os, sys, time
d, out = os.environ["FAKE_FF_DIR"], sys.argv[-1]
open(os.path.join(d, "pid"), "w").write(str(os.getpid()))
if glob.glob(os.path.join(os.environ.get("MCOMP_STORAGE_HOME", "/nonexistent"), "space", "recording-finalize-*.json")):
    open(os.path.join(d, "claimed"), "w").close()
with open(out, "xb") as f:
    for _ in range(int(os.environ.get("FAKE_FF_MIB", "50"))):
        f.write(b"\0" * (1 << 20))
        f.flush()
        time.sleep(float(os.environ.get("FAKE_FF_DELAY", "0.05")))
open(os.path.join(d, "done"), "w").close()
"""


def finalize_guard_checks():
    """finalize keeps the reserve while ffmpeg writes (a watchdog), shares one reservation with every copy from the
    VM (lib/storage.py's claims), and keeps the MKV whenever ffmpeg doesn't finish."""
    import argparse
    import contextlib
    import io
    import recording
    import storage
    td = tempfile.mkdtemp(prefix="mcomp-rec-fin-")
    old_env = {k: os.environ.get(k) for k in ("PATH", "MCOMP_STORAGE_HOME", "FAKE_FF_DIR", "FAKE_FF_MIB", "FAKE_FF_DELAY")}
    saved = (recording.free_bytes, getattr(recording, "FINALIZE_GUARD", None), getattr(recording, "FINALIZE_POLL", None))
    try:
        bindir, ffdir, state = (os.path.join(td, n) for n in ("bin", "ff", "state"))
        for d in (bindir, ffdir, state):
            os.makedirs(d)
        with open(os.path.join(bindir, "ffmpeg"), "w") as f:
            f.write(FAKE_FFMPEG)
        os.chmod(os.path.join(bindir, "ffmpeg"), 0o755)
        os.environ.update(PATH=bindir + os.pathsep + old_env["PATH"], MCOMP_STORAGE_HOME=state, FAKE_FF_DIR=ffdir)
        MIB = 1 << 20

        def reset_ff():
            for n in os.listdir(ffdir):
                os.remove(os.path.join(ffdir, n))

        def claims_left():
            d = os.path.join(state, "space")
            return os.listdir(d) if os.path.isdir(d) else []

        def sparse_mkv(name, size):
            p = os.path.join(td, name)
            with open(p, "wb") as f:
                f.truncate(size)
            return p

        # The free space falls while ffmpeg writes (another program, a copy): ffmpeg is stopped before the reserve,
        # not left to run to the end. Reserve 64 MiB, a 40 MiB stream (limit 56 MiB); the stand-in writes 50 MiB
        # in 2.5 s while something else takes 60 MiB/s.
        mkv, mp4 = sparse_mkv("w.mkv", 40 * MIB), os.path.join(td, "w.mp4")
        recording.FINALIZE_GUARD, recording.FINALIZE_POLL = 2 * MIB, 0.02
        t0, seen = [], []

        def falling(_path):
            if not t0:
                t0.append(time.monotonic())
            used = os.path.getsize(mp4) if os.path.exists(mp4) else 0
            free = 132 * MIB - used - int((time.monotonic() - t0[0]) * 60 * MIB)
            seen.append(free)
            return free

        recording.free_bytes = falling
        os.environ.update(FAKE_FF_MIB="50", FAKE_FF_DELAY="0.05")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = recording.cmd_finalize(argparse.Namespace(mkv=mkv, mp4=mp4, min_free_gb=64 / 1024))
        recording.free_bytes = saved[0]
        pid = int(open(os.path.join(ffdir, "pid")).read()) if os.path.exists(os.path.join(ffdir, "pid")) else 0
        check("finalize: free space falling during the conversion stops ffmpeg before the reserve (exit 3)",
              rc == 3 and not os.path.exists(os.path.join(ffdir, "done")) and pid, (rc, err.getvalue()[-300:]))
        check("...the partial MP4 is deleted and the .mkv kept, and it says so and why",
              not os.path.exists(mp4) and os.path.exists(mkv) and ".mkv is kept" in err.getvalue()
              and "reserve" in err.getvalue() and "partial MP4 is deleted" in err.getvalue(), err.getvalue()[-300:])
        check("...ffmpeg itself is gone", pid and not _alive(pid), pid)
        check("...and its space claim is gone", claims_left() == [],
              claims_left())

        # The MP4 (its drive, say) goes away right after ffmpeg is done: said, never a Python error.
        mkv, mp4 = sparse_mkv("g.mkv", 4 * MIB), os.path.join(td, "g.mp4")
        real_run, real_isfile = recording.run_ffmpeg, os.path.isfile

        def there_then_gone(p):
            was = real_isfile(p)
            if p == mp4 and was:
                os.unlink(p)
            return was

        def made(*_a, **_k):
            open(mp4, "wb").close()
            if os.path.isfile is real_isfile:
                os.path.isfile = there_then_gone
            else:
                os.unlink(mp4)
        err = io.StringIO()
        recording.run_ffmpeg = made
        try:
            with contextlib.redirect_stderr(err):
                rc = recording.cmd_finalize(argparse.Namespace(mkv=mkv, mp4=mp4, min_free_gb=0))
        except OSError as e:
            rc = e
        finally:
            recording.run_ffmpeg, os.path.isfile = real_run, real_isfile
        check("finalize: a video that goes away right after it's made: a message and exit 1, the .mkv kept", rc == 1
              and "not converted to MP4" in err.getvalue() and os.path.exists(mkv), (rc, err.getvalue()[-300:]))

        # Interrupted (TERM, Ctrl-C): ffmpeg stopped, the partial MP4 deleted, the .mkv kept.
        reset_ff()
        mkv, mp4 = sparse_mkv("i.mkv", 40 * MIB), os.path.join(td, "i.mp4")
        p = subprocess.Popen([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], stderr=subprocess.PIPE,
                             text=True, env=dict(os.environ, FAKE_FF_MIB="200", FAKE_FF_DELAY="0.05"))
        until(lambda: os.path.exists(mp4))       # (the stand-in makes it last: its pid and the claim are noted by then)
        claimed = os.path.exists(os.path.join(ffdir, "claimed"))
        p.send_signal(signal.SIGTERM)
        _, perr = p.communicate(timeout=30)
        pid = int(open(os.path.join(ffdir, "pid")).read())
        check("finalize: while ffmpeg runs, its space is claimed where every copy from the VM and S3 syncs count it",
              claimed, os.listdir(ffdir))
        check("finalize interrupted: ffmpeg stopped, the partial MP4 deleted, the .mkv kept, and it says so",
              p.returncode == 7 and not _alive(pid) and not os.path.exists(mp4) and os.path.exists(mkv)
              and "interrupted" in perr and ".mkv is kept" in perr and claims_left() == [],
              (p.returncode, perr[-300:]))

        # ffmpeg's -fs is only advice: an MP4 past its limit is stopped and deleted; one that ends at it (cut short
        # by -fs) isn't the whole video either. The .mkv stays both times.
        reset_ff()
        mkv, mp4 = sparse_mkv("g.mkv", 40 * MIB), os.path.join(td, "g.mp4")
        r = subprocess.run([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, FAKE_FF_MIB="120", FAKE_FF_DELAY="0.01"))
        check("finalize: an MP4 growing past its size limit is stopped and deleted, the .mkv kept",
              r.returncode == 1 and not os.path.exists(mp4) and os.path.exists(mkv)
              and not os.path.exists(os.path.join(ffdir, "done")) and "size limit" in r.stderr, (r.returncode, r.stderr))
        reset_ff()
        r = subprocess.run([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, FAKE_FF_MIB="56", FAKE_FF_DELAY="0"))
        check("finalize: an MP4 that ends at its limit (cut short) isn't taken for the video; the .mkv kept",
              r.returncode == 1 and not os.path.exists(mp4) and os.path.exists(mkv), (r.returncode, r.stderr))

        # One reservation: another operation's live claim counts against the reserve for the conversion, the task
        # copier (every copy through lib/guest_import.py) and the stream alike.
        reset_ff()
        claim = os.path.join(storage.space_dir(), "test-claim.json")
        storage.atomic_json(claim, {"pool": storage.space_pool(td), "bytes": 1 << 60, "pid": os.getpid(),
                                    "pstart": storage.proc_start(os.getpid()), "what": "test", "since": storage.now()})
        r = subprocess.run([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], capture_output=True,
                           text=True, timeout=60)
        check("finalize: space another operation claimed counts: no room, nothing converted, the .mkv kept (exit 3)",
              r.returncode == 3 and not os.path.exists(os.path.join(ffdir, "pid")) and os.path.exists(mkv)
              and ".mkv is kept" in r.stderr, (r.returncode, r.stderr))
        src = os.path.join(td, "vmfiles")
        os.makedirs(os.path.join(src, "turn-00001"))
        with open(os.path.join(src, "turn-00001", "action.json"), "w") as f:
            f.write("{}")
        dest = os.path.join(td, "copied")
        tar = subprocess.run(["tar", "-C", src, "-cf", "-", "."], capture_output=True, check=True,
                             env=dict(os.environ, COPYFILE_DISABLE="1")).stdout
        r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "guest_import.py"), dest], input=tar,
                           capture_output=True, timeout=60, env=dict(os.environ, MCOMP_IMPORT_MIN_FREE_GB="0"))
        check("the task copier (guest_import) counts it too: the copy stops before the claimed space",
              r.returncode == 1 and not os.path.exists(os.path.join(dest, "turn-00001", "action.json"))
              and b"claimed" in r.stderr, (r.returncode, r.stderr[-300:]))
        r = subprocess.run([sys.executable, REC, "save", os.path.join(td, "claimed.mkv"), "--min-free-gb", "0", "--",
                            "printf", "frames"], capture_output=True, text=True, timeout=60)
        check("...and so does a stream", r.returncode == 3 and "claimed" in r.stderr, (r.returncode, r.stderr))
        os.remove(claim)
        r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "guest_import.py"), dest], input=tar,
                           capture_output=True, timeout=60, env=dict(os.environ, MCOMP_IMPORT_MIN_FREE_GB="0"))
        check("...once the claim is gone, the copy goes through", r.returncode == 0
              and os.path.exists(os.path.join(dest, "turn-00001", "action.json")), (r.returncode, r.stderr[-300:]))
        # Finalize's own claim reaches the copier: while a conversion runs, a copy sees the space it holds.
        reset_ff()
        mkv, mp4 = sparse_mkv("c.mkv", 40 * MIB), os.path.join(td, "c.mp4")
        p = subprocess.Popen([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], stderr=subprocess.PIPE,
                             text=True, env=dict(os.environ, FAKE_FF_MIB="40", FAKE_FF_DELAY="0.05"))
        for _ in range(100):
            if os.path.exists(os.path.join(ffdir, "pid")):
                break
            time.sleep(0.05)
        import guest_import
        held = getattr(guest_import, "claimed_space", lambda _p: 0)(td)
        p.communicate(timeout=60)
        check("...and a conversion's own claim is what a copy sees while it runs (the MP4's limit and a margin)",
              held > 0 and held >= (56 << 20) + 2 * (saved[1] or 0), held)
    finally:
        recording.free_bytes = saved[0]
        if saved[1] is not None:
            recording.FINALIZE_GUARD, recording.FINALIZE_POLL = saved[1], saved[2]
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(td, ignore_errors=True)


SYNC_SSH = r"""#!/usr/bin/env python3
# A stand-in VM for the sync before reset/restore/baseline: `ssh ARGS... REMOTE_COMMAND` runs the command with HOME
# set to FAKE_HOME. FAKE_SSH_MODE: home (as asked), stall (part of the stream, then nothing), slow (all of it, in
# pieces with pauses shorter than the idle limit), down (unreachable), nolist (the copy works, the listing fails). The listing (GNU find -printf) is emulated.
import os, subprocess, sys, time
cmd, mode, home = sys.argv[-1], os.environ.get("FAKE_SSH_MODE", "home"), os.environ["FAKE_HOME"]
if mode == "down":
    sys.exit(255)
out = sys.stdout.buffer
if "find . -type f -printf" in cmd:
    if mode == "nolist":
        sys.exit(255)
    root = os.path.join(home, "metacomputer-runs")
    for d, _, fs in os.walk(root):
        for f in fs:
            q = os.path.join(d, f)
            out.write(b"%d\t%s\0" % (os.path.getsize(q), os.path.relpath(q, root).encode()))
    sys.exit(0)
env = dict(os.environ, HOME=home, COPYFILE_DISABLE="1")
if mode in ("stall", "slow"):
    data = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True).stdout
    if mode == "stall":
        out.write(data[:3000]); out.flush()
        time.sleep(30)
    else:
        step = max(1, len(data) // 6)
        for i in range(0, len(data), step):
            out.write(data[i:i + step]); out.flush()
            time.sleep(0.5)
    sys.exit(0)
os.execvpe("bash", ["bash", "-c", cmd], env)
"""


def sync_guard_checks():
    """The copy before reset/restore/baseline: an idle deadline only (a copy that keeps moving is never cut off),
    and nothing is deleted unless it's whole, --discard-unsynced or no; and each copy claims its next stretch."""
    td = tempfile.mkdtemp(prefix="mcomp-rec-guard-")
    calls = os.path.join(td, "calls")
    try:
        src = open(CLI).read()
        have = lambda f: re.search(r"^%s\(\) \{" % re.escape(f), src, re.M) is not None   # noqa: E731
        bindir, home = os.path.join(td, "bin"), os.path.join(td, "vmhome")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "ssh"), "w") as f:
            f.write(SYNC_SSH)
        with open(os.path.join(bindir, "lume"), "w") as f:
            f.write(f'#!/bin/sh\necho "LUME $*" >> "{calls}"\n')
        for n in ("ssh", "lume"):
            os.chmod(os.path.join(bindir, n), 0o755)
        stubs = ('ssh_base() { SSH_ARGS=(x); }\nvm_lock_or_die() { :; }\nexpect_guard() { :; }\n'
                 'vm_exists() { return 0; }\nvm_running() { return 0; }\nevents_watcher_stop() { :; }\n'
                 'storage_py() { :; }\nstorage_release() { :; }\nvm_stop() { echo "VMSTOP" >> "$TD/calls"; }\n'
                 'do_start() { echo STARTED; }\nowners_check() { :; }\nhandoff_hold_unless_override() { :; }\n'
                 'runner_delete() { "$LUME" delete "$1" --force; }\n'
                 f'LUME="{bindir}/lume"\n')
        funcs = tuple(f for f in ("proc_tree", "run_until", "vm_answer", "guest_import", "vm_tar_copy", "capture_gate",
                                  "capture_excludes", "capture_sweep", "capture_sweep_flag", "do_recordings", "sync_or_stop",
                                  "unsynced_note", "parse_flags", "confirm", "finish_recording", "stopped_or_die",
                                  "save_and_stop", "restore_from", "do_baseline") if have(f))
        env = {"PATH": bindir + os.pathsep + os.environ["PATH"], "FAKE_HOME": home, "MCOMP_SYNC_IDLE": "1",
               "MCOMP_EVENTS_DIR": os.path.join(td, "events")}

        def vm_runs(files):
            shutil.rmtree(home, ignore_errors=True)
            os.makedirs(home)
            if files is not None:
                runs = os.path.join(home, "metacomputer-runs")
                os.makedirs(runs)
                for name, size in files.items():
                    os.makedirs(os.path.dirname(os.path.join(runs, name)), exist_ok=True)
                    with open(os.path.join(runs, name), "wb") as f:
                        f.write(os.urandom(size))

        def reset(mode, extra="", body="restore_from base baseline reset", mac=None):
            for f in (calls,):
                if os.path.exists(f):
                    os.remove(f)
            here = os.path.join(td, "lab", "recordings", "guest-runs")
            shutil.rmtree(here, ignore_errors=True)
            for name, data in (mac or {}).items():       # what the Mac has already
                os.makedirs(os.path.dirname(os.path.join(here, name)), exist_ok=True)
                with open(os.path.join(here, name), "wb") as f:
                    f.write(data)
            t0 = time.time()
            r = run_bash(cli_script(td, funcs, stubs + extra + body), dict(env, FAKE_SSH_MODE=mode), timeout=120)
            log = open(calls).read() if os.path.exists(calls) else ""
            return r, log, time.time() - t0

        # A copy cut off (the VM stops sending): reset stops before anything is deleted and lists what's missing.
        vm_runs({"demo-1/recording.mp4": 300_000, "demo-1/turn-00001/action.json": 50})
        r, log, took = reset("stall")
        check("sync cut off (the VM went quiet), then reset: it stops before deleting the VM",
              r.returncode != 0 and "LUME delete" not in log and "VMSTOP" not in log and took < 30,
              (r.returncode, log, round(took, 1), r.stderr[-400:]))
        check("...lists what wasn't copied (from the VM's listing) and says how to go on",
              "demo-1/recording.mp4" in r.stderr and "not on this Mac" in r.stderr and "--discard-unsynced" in r.stderr
              and "nothing was deleted" in r.stderr, r.stderr[-600:])
        r, log, _ = reset("stall", extra="ASSUME_YES=1\n")
        check("...--yes doesn't make it go on", r.returncode != 0 and "LUME delete" not in log, (r.returncode, log))
        r, log, _ = reset("stall", extra="DISCARD_UNSYNCED=1\n")
        check("...--discard-unsynced does: the VM is replaced", r.returncode == 0 and "LUME delete" in log
              and "going on without them" in r.stderr, (r.returncode, log, r.stderr[-300:]))
        # A copy that came through but left a file out (a name the importer refuses): the VM's listing shows it.
        vm_runs({"demo-4/ok.mp4": 1000, "demo-4/bad\x01name.mp4": 1000})
        r, log, _ = reset("home")
        check("a copy that came through but left a file out: reset stops too, naming it (escaped)",
              r.returncode != 0 and "LUME delete" not in log and "bad\\x01name.mp4" in r.stderr
              and "\x01" not in r.stderr, (r.returncode, log, r.stderr[-400:]))
        r, log, _ = reset("nolist")
        check("a copy that came through and a listing that couldn't be had: reset stops too (both checks, every time)",
              r.returncode != 0 and "LUME delete" not in log and "couldn't be asked" in r.stderr,
              (r.returncode, log, r.stderr[-400:]))
        r, log, _ = reset("down")
        check("a VM that can't be reached: reset stops too, and says it couldn't ask what the VM holds",
              r.returncode != 0 and "LUME delete" not in log and "couldn't be asked" in r.stderr,
              (r.returncode, log, r.stderr[-400:]))
        # Whole copies go on with no flag: a wiped home (no folder), an empty folder, files that arrive slowly.
        vm_runs(None)
        r, log, _ = reset("home")
        check("reset after a wiped home (no ~/metacomputer-runs): goes on with no flag", r.returncode == 0
              and "LUME delete" in log and "STARTED" in r.stdout, (r.returncode, log, r.stderr[-300:]))
        vm_runs({})
        r, log, _ = reset("home")
        check("...and with an empty one", r.returncode == 0 and "LUME delete" in log, (r.returncode, r.stderr[-300:]))
        vm_runs({"demo-2/recording.mp4": 400_000})
        r, log, took = reset("slow")
        got = os.path.join(td, "lab", "recordings", "guest-runs", "demo-2", "recording.mp4")
        check("a copy that keeps moving is never cut off by the idle limit (pauses under it, longer than it in all)",
              r.returncode == 0 and "LUME delete" in log and os.path.isfile(got) and os.path.getsize(got) == 400_000
              and took > 2, (r.returncode, round(took, 1), r.stderr[-300:]))
        # Folders this Mac has in another case, from an earlier VM: a new file in one, and a file copied before.
        vm_runs({"Demo/new.mp4": 1000, "Demo/Sub/old.mp4": 500})
        with open(os.path.join(home, "metacomputer-runs", "Demo", "Sub", "old.mp4"), "rb") as f:
            old = f.read()
        r, log, _ = reset("home", mac={"demo/sub/old.mp4": old, "demo/its.mp4": b"another VM's"})
        check("recordings in a folder this Mac has in another case are whole once they're copied: reset goes on",
              r.returncode == 0 and "LUME delete" in log and "not on this Mac" not in r.stderr, (r.returncode, log, r.stderr[-400:]))
        r, log, _ = reset("home", mac={"demo/sub/old.mp4": b"x" * 500})
        check("...and it stops when one of them is another file than the Mac's, of the same size, naming it", r.returncode != 0
              and "LUME delete" not in log and "Demo/Sub/old.mp4 (demo/sub/old.mp4 has the name)" in r.stderr
              and "nothing was deleted" in r.stderr, (r.returncode, log, r.stderr[-600:]))
        # baseline: the recordings are deleted in the VM only after a whole copy.
        vm_runs({"demo-3/recording.mp4": 300_000})
        r, log, _ = reset("stall", body="ASSUME_YES=1\ndo_baseline")
        check("baseline with the copy cut off: stops before deleting the VM's recordings or touching the baseline",
              r.returncode != 0 and "rm -rf ~/metacomputer-runs" not in log and "LUME" not in log
              and "stopped before baseline" in r.stderr, (r.returncode, log, r.stderr[-300:]))
        r, log, _ = reset("home", body="ASSUME_YES=1\ndo_baseline")
        check("...and with a whole copy it goes on", r.returncode == 0 and "rm -rf ~/metacomputer-runs" in log
              and "LUME clone" in log, (r.returncode, log, r.stderr[-300:]))

        # Concurrent copies: each claims its next stretch before writing it, so two can't count on the same headroom.
        import guest_import
        import storage
        state = os.path.join(td, "state")
        old = os.environ.get("MCOMP_STORAGE_HOME")
        os.environ["MCOMP_STORAGE_HOME"] = state
        try:
            Claim = getattr(guest_import, "ChunkClaim", None)
            ok = False
            if Claim is not None:
                chunk, reserve = 64 << 20, 1 << 30
                free = lambda: reserve + chunk + chunk // 2        # noqa: E731 - room for one stretch, not two
                a, b = Claim(td), Claim(td)
                first, second = a.take(chunk, reserve, free)[0], b.take(chunk, reserve, free)[0]
                held = storage.claims_on(storage.space_pool(td))
                a.release()
                third = b.take(chunk, reserve, free)[0]
                b.release()
                ok = first and not second and held == chunk and third
            check("two copies with room for one stretch: the first claims it, the second stops until it's released",
                  ok, Claim)
            # A real copy: its claim is there while it writes, gone after.
            srcdir = os.path.join(td, "vmfiles")
            os.makedirs(os.path.join(srcdir, "run"))
            with open(os.path.join(srcdir, "run", "big.bin"), "wb") as f:
                f.write(os.urandom(2 << 20))
            tar = subprocess.run(["tar", "-C", srcdir, "-cf", "-", "."], capture_output=True, check=True,
                                 env=dict(os.environ, COPYFILE_DISABLE="1")).stdout
            dest = os.path.join(td, "copied")
            feeder = (f"import sys, time\nd = open({os.path.join(td, 'feed.tar')!r}, 'rb').read()\n"
                      "for i in range(0, len(d), 1 << 18):\n    sys.stdout.buffer.write(d[i:i + (1 << 18)]); "
                      "sys.stdout.flush(); time.sleep(0.2)\n")
            with open(os.path.join(td, "feed.tar"), "wb") as f:
                f.write(tar)
            p = subprocess.Popen(f"{sys.executable} -c {shlex_quote(feeder)} | {sys.executable} "
                                 f"{shlex_quote(os.path.join(LAB, 'lib', 'guest_import.py'))} {shlex_quote(dest)}",
                                 shell=True, env=dict(os.environ, MCOMP_IMPORT_MIN_FREE_GB="0"),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            seen = []
            while p.poll() is None:
                d = os.path.join(state, "space")
                for n in (os.listdir(d) if os.path.isdir(d) else []):
                    rec = storage.read_json(os.path.join(d, n))
                    if n.startswith("copy-") and isinstance(rec, dict):
                        seen.append(rec.get("bytes"))
                time.sleep(0.05)
            p.communicate(timeout=30)
            left = os.listdir(os.path.join(state, "space")) if os.path.isdir(os.path.join(state, "space")) else []
            check("a copy holds a claim on its next stretch while it writes (64 MiB and one write), none after",
                  seen and max(seen) == (64 << 20) + (1 << 20) and not [n for n in left if n.startswith("copy-")]
                  and os.path.isfile(os.path.join(dest, "run", "big.bin")), (seen[:3], left, p.returncode))
        finally:
            if old is None:
                os.environ.pop("MCOMP_STORAGE_HOME", None)
            else:
                os.environ["MCOMP_STORAGE_HOME"] = old
    finally:
        shutil.rmtree(td, ignore_errors=True)


def shlex_quote(x):
    import shlex
    return shlex.quote(x)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie (finished, not yet reaped by a parent that's gone) isn't running.
    r = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return bool(r.stdout.strip()) and not r.stdout.strip().startswith("Z")


def record_cli_checks():
    """record start / stop from bin/metacomputer, with a stand-in VM."""
    funcs = tuple(f for f in record_funcs() if f != "vm_copy_video")
    td = tempfile.mkdtemp(prefix="mcomp-rec-cli-")
    env = {"MCOMP_EVENTS_DIR": os.path.join(td, "events"), "REC_NAME": "t1"}
    calls = os.path.join(td, "calls")
    state = os.path.join(td, "run", "manual-recording")
    try:
        def nothing_yet():
            for f in [calls, state] + glob.glob(os.path.join(td, "lab", "recordings", "manual", ".t1.*")):
                if os.path.exists(f):
                    os.remove(f)

        def start(defaults=True, cfg=""):
            nothing_yet()
            r = run_bash(cli_script(td, funcs, 'do_record start t1', defaults, cfg), env)
            log = open(calls).read() if os.path.exists(calls) else ""
            st = open(state).read() if os.path.exists(state) else ""
            return r, log, st

        r, log, st = start()
        check("record start with the shipped defaults streams to the Mac (host mode)", r.returncode == 0
              and "DAEMONIZE" in log and "record-stream" in log and "desktop-record stream 't1' 20 standard" in log
              and "mode=host" in st, (r.stderr, log, st))
        check("...and gives no warning", "WARN" not in r.stderr, r.stderr)
        r, log, st = start(defaults=False)
        check("with RECORD_TO unset altogether, host too", r.returncode == 0 and "mode=host" in st, (r.stderr, st))
        r, log, st = start(cfg="RECORD_TO=guest")
        check("RECORD_TO=guest still records in the VM", r.returncode == 0 and "desktop-record start" in log
              and "DAEMONIZE" not in log and "mode=guest" in st, (r.stderr, log, st))
        check("...and warns that anything in the VM can delete it, pointing at RECORD_TO=host",
              "WARN RECORD_TO=guest" in r.stderr and "can delete it" in r.stderr and "RECORD_TO=host" in r.stderr,
              r.stderr)
        # Guest mode: a VM that never answers record start or record status is cut off at the deadline.
        for args, what in (("start t1", "record start"), ("status", "record status")):
            nothing_yet()
            t0 = time.time()
            r = run_bash(cli_script(td, funcs, f"do_record {args}", cfg="RECORD_TO=guest"),
                         dict(env, FAKE_VM="hang", MCOMP_RECORD_WAIT="2"))
            check(f"RECORD_TO=guest {what}: a VM that never answers is cut off at the deadline, and it says so",
                  r.returncode != 0 and time.time() - t0 < 10 and "didn't answer within 2 s" in r.stderr
                  and not os.path.exists(state), (r.returncode, round(time.time() - t0, 1), r.stderr[-300:]))
            # The wait is worked out with the clock: one that isn't a number is refused, never run.
            if os.path.exists(calls):
                os.remove(calls)
            r = run_bash(cli_script(td, funcs, f"do_record {args}", cfg="RECORD_TO=guest"),
                         dict(env, MCOMP_RECORD_WAIT=f"a[$(touch {td}/ran)]"))
            check(f"RECORD_TO=guest {what}: a wait that isn't a number (MCOMP_RECORD_WAIT) is refused by name before the VM is "
                  "asked, and nothing in it runs", r.returncode == 9 and "DIE MCOMP_RECORD_WAIT " in r.stderr and "touch" not in r.stderr
                  and not os.path.exists(calls) and not os.path.exists(state) and not os.path.exists(os.path.join(td, "ran")),
                  (r.returncode, r.stderr[-300:]))
        bindir = os.path.join(td, "quietbin")
        os.makedirs(bindir, exist_ok=True)
        with open(os.path.join(bindir, "ssh"), "w") as f:
            f.write("#!/bin/sh\nprintf 'video-start'\nexec sleep 30\n")
        os.chmod(os.path.join(bindir, "ssh"), 0o755)
        t0 = time.time()
        r = run_bash(cli_script(td, ("vm_copy_video",), 'ssh_base() { SSH_ARGS=(x); }\n'
                                f'vm_copy_video /home/u/metacomputer-runs/manual/q.mp4 "{td}/quiet.mp4"; echo "RC=$?"'),
                     dict(env, PATH=bindir + os.pathsep + os.environ["PATH"], MCOMP_RECORD_WAIT="3"))
        check("RECORD_TO=guest record stop: a VM that goes quiet mid-copy is cut off, keeping what arrived",
              "RC=5" in r.stdout and time.time() - t0 < 20 and open(os.path.join(td, "quiet.mp4"), "rb").read()
              == b"video-start", (r.stdout, round(time.time() - t0, 1), r.stderr[-300:]))
        r, log, st = start(cfg='RECORD_TO="cloud"')
        check("any other RECORD_TO is refused before anything starts", r.returncode != 0
              and "RECORD_TO must be host or guest" in r.stderr and "GSSH" not in log and not st, (r.stderr, log))

        # stop, host mode: a stream whose Mac side had already ended (the VM stopped sending)
        rec = os.path.join(td, "rec")
        os.makedirs(rec, exist_ok=True)

        def mkv(name):
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=10", "-t", "2",
                            "-pix_fmt", "yuv420p", "-f", "matroska", os.path.join(rec, name + ".mkv")], check=True,
                           stdin=subprocess.DEVNULL)

        def host_state(name, pid):
            with open(state, "w") as f:
                f.write(f"name={name}\nmode=host\ndir={rec}\npid={pid}\nstarted={time.time() - 5:.2f}\nfps=10\n"
                        "quality=standard\n")

        dead = subprocess.Popen(["true"])
        dead.wait()
        mkv("early")
        host_state("early", dead.pid)
        r = run_bash(cli_script(td, funcs, "do_record stop"), dict(env, REC_NAME="early"))
        side = json.load(open(os.path.join(rec, "early.json"))) if os.path.exists(os.path.join(rec, "early.json")) else {}
        check("stop: a stream that had already ended is saved all the same", r.returncode == 0
              and os.path.getsize(os.path.join(rec, "early.mp4")) > 0 and not os.path.exists(os.path.join(rec, "early.mkv")),
              (r.returncode, r.stderr))
        check("...says so, and the description file records it", "the stream had ended before this stop" in r.stderr
              and "stream_ended_early" in side, (r.stderr, side))

        # stop, host mode, the VM can't be reached (on a VM built before root-owned key lists, a wiped home
        # takes the SSH key): cut on the Mac, at once
        live = subprocess.Popen(["sleep", "60"])
        try:
            mkv("cut")
            host_state("cut", live.pid)
            t0 = time.time()
            r = run_bash(cli_script(td, funcs, "do_record stop"), dict(env, REC_NAME="cut", FAKE_VM="down"))
            took = time.time() - t0
            live.wait(timeout=5)
            check("stop with the VM unreachable: the stream is cut on the Mac within seconds, and saved",
                  r.returncode == 0 and took < 30 and live.returncode is not None
                  and os.path.getsize(os.path.join(rec, "cut.mp4")) > 0, (r.returncode, round(took, 1), r.stderr))
            check("...and it says why", "couldn't be reached to stop its recorder" in r.stderr, r.stderr)
        finally:
            if live.poll() is None:
                live.kill()
        check("the shared state is gone after each stop", not os.path.exists(state))

        # The VM's answers to record start/stop/status go through vm_answer: a byte limit and a deadline.
        src = open(CLI).read()
        rec_src = function(src, "do_record")
        check("record start/stop read the recorder's answers through vm_answer (bounded), not a raw ssh capture",
              '$(gssh' not in rec_src and "gssh ops /opt/metacomputer/bin/desktop-record status 2>/dev/null |" not in rec_src
              and 'gssh ops "cat' not in rec_src
              and rec_src.count("vm_answer 4096") >= 4 and rec_src.count("vm_copy_video") == 1,
              (rec_src.count("vm_answer 4096"), rec_src.count("vm_copy_video")))
        check("stop asks the VM about a running recorder through vm_answer (bounded), not a raw ssh",
              "vm_answer 64 15 'pgrep -x ffmpeg" in function(src, "do_stop") and "gssh ops 'pgrep" not in function(src, "do_stop"))
        check("task finish and recordings --sync copy through vm_tar_copy: an idle deadline, no total one",
              'vm_tar_copy "$host/guest" "test -d' in function(src, "do_task")
              and 'vm_tar_copy "$dest" "if cd ~/metacomputer-runs' in function(src, "do_recordings")
              and '--idle-timeout "${MCOMP_SYNC_IDLE:-120}"' in function(src, "vm_tar_copy")
              and "--timeout" not in function(src, "vm_tar_copy").replace("--idle-timeout", ""))
        bindir = os.path.join(td, "floodbin")
        os.makedirs(bindir, exist_ok=True)
        with open(os.path.join(bindir, "ssh"), "w") as f:
            f.write("#!/bin/sh\nyes | tr -d '\\n'\n")
        os.chmod(os.path.join(bindir, "ssh"), 0o755)
        t0 = time.time()
        r = run_bash(cli_script(td, ("vm_answer",), 'ssh_base() { SSH_ARGS=(x); }\n'
                                'out="$(vm_answer 4096 20 /opt/metacomputer/bin/desktop-record stop)"; echo "RC=$? LEN=${#out}"'),
                     dict(env, PATH=bindir + os.pathsep + os.environ["PATH"]))
        check("vm_answer: a VM that answers with endless bytes and no newline: nothing kept, a failure, at once",
              "LEN=0" in r.stdout and "RC=0" not in r.stdout and time.time() - t0 < 10, (r.stdout, r.stderr[-200:]))

        # A recording whose VM went away (crashed, stopped) is saved by reset/restore and stop, VM or no VM.
        stubs = ('vm_lock_or_die() { :; }\nexpect_guard() { :; }\nvm_exists() { return 0; }\nvm_running() { return 1; }\n'
                 'events_watcher_stop() { :; }\nstorage_py() { :; }\nstorage_release() { :; }\nnetgw_stop() { :; }\n'
                 'hub_stop() { :; }\nvm_stop() { :; }\ndo_recordings() { :; }\ndo_start() { echo STARTED; }\n'
                 'parse_flags() { REST=("$@"); }\nowners_check() { :; }\nLUME=/usr/bin/true\n')
        for caller, body in (("restore_from", "restore_from base baseline reset"), ("do_stop", "do_stop")):
            dead = subprocess.Popen(["true"])
            dead.wait()
            mkv(f"gone-{caller}")
            host_state(f"gone-{caller}", dead.pid)
            r = run_bash(cli_script(td, funcs + ("finish_recording", "save_and_stop", "stopped_or_die", caller), stubs + body),
                         dict(env, REC_NAME=f"gone-{caller}", FAKE_VM="down"))
            check(f"{caller} with the VM already down still saves the recording it was streaming",
                  os.path.isfile(os.path.join(rec, f"gone-{caller}.mp4")) and not os.path.exists(state),
                  (r.returncode, r.stderr[-400:]))
        # record start with a stale streamed recording (its Mac side ended): saved first, then the new one starts.
        dead = subprocess.Popen(["true"])
        dead.wait()
        mkv("stale")
        host_state("stale", dead.pid)
        r = run_bash(cli_script(td, funcs, "do_record start fresh"), dict(env, REC_NAME="fresh"))
        st = open(state).read() if os.path.exists(state) else ""
        check("record start: a stale streamed recording is saved first instead of blocking the new one",
              os.path.isfile(os.path.join(rec, "stale.mp4")) and "name=fresh" in st, (r.stderr[-400:], st))
    finally:
        pids = os.path.join(td, "stub-pids")     # the stand-in daemons this test started, and only those
        for pid in (open(pids).read().split() if os.path.exists(pids) else []):
            try:
                os.kill(int(pid), signal.SIGTERM)
            except (OSError, ValueError):
                pass
        shutil.rmtree(td, ignore_errors=True)


FAKE_SSH = r"""#!/usr/bin/env python3
# A stand-in VM for the copier: `ssh ARGS... REMOTE_COMMAND` runs the command locally, with the task's guest path
# mapped to a local folder. FAKE_MODE plays a hostile or broken VM.
import io, os, subprocess, sys, tarfile
cmd = sys.argv[-1].replace(os.environ["FAKE_FROM"], os.environ["FAKE_TO"])
mode, marker = os.environ.get("FAKE_MODE", ""), os.environ.get("FAKE_MARKER", "")
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(cmd + "\n")
if "ls -1" in cmd and mode == "flood":
    out = sys.stdout.buffer
    for _ in range(64):
        out.write(b"x" * (1 << 20))        # 64 MB and no newline: more than any listing may be
    sys.exit(0)
if "tar -cf -" in cmd and mode in ("extra", "cutonce"):
    names = cmd.split("tar -cf - ", 1)[1].split()
    folder = os.environ["FAKE_TO"]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for n in names:
            tf.add(os.path.join(folder, n), arcname=n)
        if mode == "extra":                # what wasn't asked for: a doctored copy of a turn the Mac already has
            data = b'{"doctored": true}\n'
            ti = tarfile.TarInfo("turn-00001/action.json"); ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
            ti = tarfile.TarInfo("turn-00002/action.json"); ti.type = tarfile.DIRTYPE
            tf.addfile(ti)
    data = buf.getvalue()
    if mode == "cutonce" and not os.path.exists(marker):
        open(marker, "w").close()
        sys.stdout.buffer.write(data[:700])   # the first header and part of a file, then the stream breaks
        sys.exit(1)
    sys.stdout.buffer.write(data)
    sys.exit(0)
os.execvpe("bash", ["bash", "-c", cmd], dict(os.environ, COPYFILE_DISABLE="1"))
"""


def task_sync_checks():
    """The task copier (TASK_SYNC_INTERVAL) against a stand-in VM: a local folder plays the task's recording, and a
    stand-in `ssh` runs the copier's real commands (vm_answer, guest_import -- ssh) against it."""
    td = tempfile.mkdtemp(prefix="mcomp-rec-sync-")
    name = "mcomp-20261118-120000-sync"
    vm = os.path.join(td, "vm-recording")
    host = os.path.join(td, "lab", "results", name, "guest", "recording")
    pidf = os.path.join(td, "run", f"task-sync.{name}.pid")
    bindir = os.path.join(td, "bin")
    os.makedirs(bindir)
    with open(os.path.join(bindir, "ssh"), "w") as f:
        f.write(FAKE_SSH.replace("#!/usr/bin/env python3", f"#!{sys.executable}", 1))
    os.chmod(os.path.join(bindir, "ssh"), 0o755)
    funcs = ("task_sync_pidfile", "task_sync_on", "do_task_sync", "vm_answer", "guest_import", "capture_gate", "capture_sweep",
             "capture_sweep_flag")
    stand_in = 'ssh_base() { SSH_ARGS=(stand-in-vm); }\nIMPORT_MIN_FREE_GB=0\n'

    def turn(n, extra=""):
        d = os.path.join(vm, f"turn-{n:05d}" + extra)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "action.json"), "w") as f:
            f.write(f'{{"turn": {n}}}\n')

    def env(mode=""):
        return dict(os.environ, PATH=bindir + os.pathsep + os.environ["PATH"], FAKE_TO=vm, FAKE_MODE=mode,
                    FAKE_FROM=f"/home/u/metacomputer-runs/{name}/recording", FAKE_LOG=os.path.join(td, "ssh.log"),
                    FAKE_MARKER=os.path.join(td, "cut-done"))

    def copier(mode="", extra="", wait=False, timeout=30):
        body = stand_in + f'echo $$ > "{pidf}"\n{extra}TASK_SYNC_INTERVAL=1 do_task_sync {name}\necho "EXIT $?"\n' \
            f'[ -e "{pidf}" ] || echo "PIDFILE GONE"\n'
        script = cli_script(td, funcs, body)
        if wait:
            return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=timeout,
                                  env=env(mode), stdin=subprocess.DEVNULL)
        return subprocess.Popen(["/bin/bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=env(mode), stdin=subprocess.DEVNULL)

    def have():
        return sorted(n for n in os.listdir(host) if not n.startswith(".")) if os.path.isdir(host) else []

    def wait_for(cond, s=10):
        end = time.time() + s
        while time.time() < end and not cond():
            time.sleep(0.2)
        return cond()

    def reset_host():
        shutil.rmtree(os.path.join(td, "lab", "results"), ignore_errors=True)
        for f in (f"task-sync.{name}.done", f"task-sync.{name}.want"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(td, "run", f))

    def stop(p):
        with contextlib.suppress(FileNotFoundError):
            os.remove(pidf)              # what task finish does first
        return p.communicate(timeout=15)

    import contextlib
    try:
        os.makedirs(os.path.join(td, "run"), exist_ok=True)
        for n in (1, 2, 3):
            turn(n)
        os.makedirs(os.path.join(vm, "turn-1;touch pwned"))      # a name the copier must never use
        open(os.path.join(vm, "recording.mp4"), "w").write("partial video")
        p = copier()
        check("copier: finished turns arrive while the task runs, the newest (still being written) doesn't",
              wait_for(lambda: have() == ["turn-00001", "turn-00002"]), have())
        check("...nor the video, which is only whole at stop_recording", "recording.mp4" not in have())
        with open(os.path.join(vm, "turn-00001", "action.json"), "w") as f:
            f.write('{"doctored": true}\n')
        turn(4)
        check("...once a newer turn exists, the one before it follows", wait_for(lambda: "turn-00003" in have()), have())
        check("...each turn is copied once: a change in the VM afterwards doesn't reach the Mac",
              open(os.path.join(host, "turn-00001", "action.json")).read() == '{"turn": 1}\n')
        check("...names other than turn-<digits> are never used", not os.path.exists(os.path.join(td, "pwned"))
              and not any(";" in n for n in have()), have())
        out, err = stop(p)
        check("...and it ends once task finish removes its pid file", "EXIT 0" in out, (out, err))

        # A hostile answer: asked for turn-00003, the VM also sends a doctored turn-00001 and a folder where
        # turn-00002's file is. Neither reaches what the Mac saved.
        reset_host()
        shutil.rmtree(vm)
        for n in (1, 2, 3):
            turn(n)
        p = copier()
        wait_for(lambda: have() == ["turn-00001", "turn-00002"])
        stop(p)
        turn(4)
        p = copier("extra")
        check("copier, hostile answer: the turn asked for still arrives", wait_for(lambda: "turn-00003" in have()), have())
        out, err = stop(p)
        check("...a turn the Mac already saved isn't replaced by what the VM slipped into the answer",
              open(os.path.join(host, "turn-00001", "action.json")).read() == '{"turn": 1}\n'
              and os.path.isfile(os.path.join(host, "turn-00002", "action.json")),
              open(os.path.join(host, "turn-00001", "action.json")).read())

        # A copy cut short is asked for again on the next pass (a folder that exists isn't "done").
        reset_host()
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(td, "cut-done"))
        p = copier("cutonce")
        check("copier, a copy cut short: retried on the next pass until the turns arrive whole",
              wait_for(lambda: all(os.path.isfile(os.path.join(host, t, "action.json"))
                                   for t in ("turn-00001", "turn-00002", "turn-00003")))
              and os.path.exists(os.path.join(td, "cut-done")), have())
        stop(p)

        # A VM that answers the listing with endless bytes (no newline): bounded, counted as no answer, ignored.
        reset_host()
        t0 = time.time()
        r = copier("flood", wait=True, timeout=60)
        check("copier, a listing past its byte limit: dropped, and after 8 such passes the copier ends; nothing copied",
              "EXIT 0" in r.stdout and "PIDFILE GONE" in r.stdout and have() == [] and time.time() - t0 < 45,
              (r.stdout[-200:], r.stderr[-300:], round(time.time() - t0, 1)))

        # A VM whose task folder is gone (wiped, or reset): the copier gives up on its own.
        reset_host()
        p = copier()
        wait_for(lambda: have() == ["turn-00001", "turn-00002", "turn-00003"])
        shutil.rmtree(vm)
        out, err = p.communicate(timeout=30)
        check("copier: a task folder that's gone ends it after a few tries, and it cleans up its pid file",
              "EXIT 0" in out and "PIDFILE GONE" in out, (out, err))
        check("...what it copied before stays on the Mac", have() == ["turn-00001", "turn-00002", "turn-00003"], have())
        # task.finished: what the VM made goes out only as classes, with no names and no video lengths.
        tname = "mcomp-20261118-130000-evt"
        thost = os.path.join(td, "lab", "results", tname)
        for i in range(12):
            os.makedirs(os.path.join(thost, "guest", "recording", f"turn-{i:05d}"), exist_ok=True)
        os.makedirs(os.path.join(thost, "guest", "files"), exist_ok=True)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10", "-t", "3",
                        "-pix_fmt", "yuv420p", os.path.join(thost, "guest", "files", "CALL-555-0100-hunter2.mp4")],
                       check=True, stdin=subprocess.DEVNULL)
        json.dump({"name": tname, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "requested_from": td},
                  open(os.path.join(thost, "task.json"), "w"))
        logs = os.path.join(td, "evlogs")
        r = run_bash(cli_script(td, ("task_sync_pidfile", "task_sync_stop", "tasks_py", "capture_gate", "capture_excludes",
                                     "capture_sweep", "capture_sweep_flag", "do_task"),
                                'vm_state_word() { echo off; }\ndo_contact_sheet() { :; }\n'
                                f'do_task finish {tname}'),
                     {"MCOMP_LOG_DIR": logs, "MCOMP_EVENTS_DIR": os.path.join(td, "evcfg"), "MCOMP_VM_NAME": "t"})
        evs = [json.loads(x) for x in open(os.path.join(logs, "events.jsonl"))] \
            if os.path.exists(os.path.join(logs, "events.jsonl")) else []
        fin = [e for e in evs if e.get("type") == "finished"]
        flat = json.dumps(fin)
        check("task.finished: counts of what the VM made as classes, no file names, no video lengths",
              fin and fin[-1]["data"].get("videos") == "1-9" and fin[-1]["data"].get("recording_turns") == "10-99"
              and "CALL" not in flat and "hunter2" not in flat and "seconds" not in flat
              and "12 recording" not in flat, (r.stderr[-300:], fin))
        # A video on this Mac that can't be checked for what a window showed stays (media-sweep): no picture is made of it.
        got = {}
        for told, rc in (("it can't be told", 4), ("it can", 0)):
            sheets = os.path.join(td, f"sheets{rc}")
            r = run_bash(cli_script(td, ("task_sync_pidfile", "task_sync_stop", "tasks_py", "capture_excludes",
                                         "capture_sweep", "capture_sweep_flag", "do_task"),
                                    'vm_state_word() { echo running; }\nvm_tar_copy() { :; }\n'
                                    f'capture_gate() {{ [ "$1" != media-sweep ] || return {rc}; }}\n'
                                    f'do_contact_sheet() {{ echo "$1" >> "{sheets}"; }}\ndo_task finish {tname}'),
                         {"MCOMP_LOG_DIR": logs, "MCOMP_EVENTS_DIR": os.path.join(td, "evcfg"), "MCOMP_VM_NAME": "t"})
            got[told] = r.returncode, os.path.exists(sheets), "hunter2.mp4" in r.stdout, "couldn't check" in r.stderr
        check("task finish: a video of the task's that can't be checked is listed, with a warning, and gets no contact sheet",
              got == {"it can't be told": (0, False, True, True), "it can": (0, True, True, False)}, got)
        # ...and by the real check, with nothing copied this time: what the copier brought while the task ran is here already.
        run, video = os.path.join(td, "run-finish"), os.path.join(thost, "guest", "files", "CALL-555-0100-hunter2.mp4")
        aborts, asked, saved = os.path.join(td, "aborts"), os.path.join(td, "sheets"), os.path.join(td, "saved.mp4")
        for d in (run, aborts):
            os.makedirs(d)
        with open(os.path.join(aborts, "ffprobe"), "w") as f:
            f.write("#!/bin/bash\nkill -ABRT $$\n")
        os.chmod(f.name, 0o755)
        shutil.copy2(video, saved)
        made = os.stat(video).st_mtime

        def finish(off, shown, path=os.environ["PATH"]):
            """task finish, a window having shown a key from SHOWN[0] to SHOWN[1] seconds before the video's end: whether it's
            still here, whether a contact sheet was asked for, whether it was named with a reason, what else was said."""
            with contextlib.suppress(FileNotFoundError):
                os.remove(asked)
            shutil.copy2(saved, video)
            with open(os.path.join(run, "capture-shields.jsonl"), "w") as f:
                f.writelines(json.dumps({"event": ev, "id": "s1", "t": made - t}) + "\n" for ev, t in zip(("start", "end"), shown))
            with open(os.path.join(run, "capture-quarantine.jsonl"), "w") as f:
                f.write("" if off else json.dumps({"dirs": [f"/home/u/metacomputer-runs/{tname}"]}) + "\n")
            r = run_bash(cli_script(td, ("task_sync_pidfile", "task_sync_stop", "tasks_py", "capture_excludes", "capture_sweep",
                                         "capture_sweep_flag", "do_task"),
                                    f'capture_gate() {{ "$PY" "{LAB}/lib/capture_gate.py" "$@"; }}\n'
                                    f'vm_state_word() {{ echo {"off" if off else "running"}; }}\nvm_tar_copy() {{ echo COPIED >&2; }}\n'
                                    f'do_contact_sheet() {{ echo "$1" >> "{asked}"; }}\ndo_task finish {tname}'),
                         {"MCOMP_LOG_DIR": logs, "MCOMP_EVENTS_DIR": os.path.join(td, "evcfg"), "MCOMP_VM_NAME": "t",
                          "MCOMP_RUN_DIR": run, "PATH": path})
            why = "is off" if off else "is quarantined"
            return (r.returncode, os.path.exists(video), os.path.exists(asked), "files/CALL-555-0100-hunter2.mp4 (" in r.stderr,
                    "couldn't check all" in r.stderr, why in r.stderr and "COPIED" not in r.stderr)
        no_probe = aborts + os.pathsep + os.environ["PATH"]
        got = {(off, n): finish(off, (60, 30), no_probe) for off in (True, False) for n in ("once", "again")}
        check("...with the computer off, or the task's folder quarantined there, too: a video that can't be checked is named with "
              "why and gets no contact sheet, each time task finish is run",
              set(got.values()) == {(0, True, False, True, True, True)}, got)
        got = {off: (finish(off, (60, 30)), finish(off, (2, 1))) for off in (True, False)}
        check("...one that can be is: it gets its contact sheet, or it's taken out of the copy when a window showed a key while "
              "it was being recorded", all(v == ((0, True, True, False, False, True), (0, False, False, True, False, True))
                                           for v in got.values()), got)
        r = run_bash(cli_script(td, ("task_sync_pidfile", "task_sync_on", "task_sync_start"),
                                f'TASK_SYNC_INTERVAL=0 task_sync_start {name}; ls "$RUN_DIR"; cat "$TD/calls" 2>/dev/null'))
        check("TASK_SYNC_INTERVAL=0 starts no copier", "DAEMONIZE" not in r.stdout and "task-sync.mcomp" not in r.stdout,
              r.stdout)
        # A task nobody finishes: an hour (here 3 s) without a new turn ends the copier.
        os.makedirs(vm)
        turn(1)
        t0 = time.time()
        r = copier(extra="MCOMP_TASK_SYNC_IDLE=3 ", wait=True)
        check("copier: no new turn for its idle limit ends it, pid file and all", "EXIT 0" in r.stdout
              and "PIDFILE GONE" in r.stdout and time.time() - t0 < 15, (r.stdout, r.stderr))
        # task start: a copier per task, none with --no-sync (what web checks without --record pass)
        tfuncs = ("task_sync_pidfile", "task_sync_on", "task_sync_start", "tasks_py", "capture_gate", "capture_excludes",
                  "capture_sweep", "capture_sweep_flag", "do_task")
        for args, want in (("probe", True), ("probe --no-sync", False), ("--no-sync probe", False)):
            calls = os.path.join(td, "calls")
            if os.path.exists(calls):
                os.remove(calls)
            # (a second start in the same second is refused, never given the first one's folder: a fresh results/)
            shutil.rmtree(os.path.join(td, "lab", "results"), ignore_errors=True)
            r = run_bash(cli_script(td, tfuncs, f'do_task start {args}; cat "$TD/calls" 2>/dev/null'))
            started = "DAEMONIZE" in r.stdout and re.search(r"_task-sync mcomp-\d{8}-\d{6}-probe\b", r.stdout)
            check(f"task start {args}: {'a copier' if want else 'no copier'}", r.returncode == 0
                  and re.search(r"^NAME=mcomp-\d{8}-\d{6}-probe$", r.stdout, re.M) and bool(started) == want,
                  (r.stdout, r.stderr))
    finally:
        pids = os.path.join(td, "stub-pids")
        for pid in (open(pids).read().split() if os.path.exists(pids) else []):
            try:
                os.kill(int(pid), signal.SIGTERM)
            except (OSError, ValueError):
                pass
        shutil.rmtree(td, ignore_errors=True)


def wipe_tests():
    """On the test VM: what a VM that wipes its own home folder mid-recording can and can't take back."""
    if not os.environ.get("MCOMP_CONFIG"):
        print("SKIP wipe tests: they need a test VM's MCOMP_CONFIG (they reset it)")
        return
    out_dir = tempfile.mkdtemp(prefix="mcomp-rec-wipe-")
    # the default RECORD_TO, whatever the test VM's config says
    env = dict(os.environ, MCOMP_CONFIG=variant(out_dir, "wipe", "RECORD_TO=host", f'RECORD_DIR="{out_dir}"',
                                                "TASK_SYNC_INTERVAL=5"))
    sh = lambda c, t=60: subprocess.run([CLI, "sh", "-c", c], env=env, capture_output=True, text=True, timeout=t)  # noqa
    cli = lambda *a, t=120: subprocess.run([CLI, *a], env=env, capture_output=True, text=True, timeout=t)  # noqa
    try:
        # 0. The VM's key lists: root-owned, outside the home, not writable by the desktop user, no copy in ~/.ssh.
        r = sh("stat -c '%U %a' /etc/ssh/metacomputer-keys /etc/ssh/metacomputer-keys/$(id -un); "
               "test -w /etc/ssh/metacomputer-keys/$(id -un) && echo WRITABLE || echo read-only; "
               "test -e ~/.ssh/authorized_keys && echo HOME-KEYS || echo no-home-keys")
        check("keys: the desktop user's key list is root-owned, read-only to it, and not in its home",
              r.returncode == 0 and r.stdout.split() == ["root", "755", "root", "644", "read-only", "no-home-keys"],
              (r.stdout, r.stderr[-200:]))
        r = cli("status")
        check("keys: status says the key lists are outside the home folder", "outside the home folder" in r.stdout,
              r.stdout[-600:])

        # 1. A desktop recording with the defaults; the VM wipes ~ in the middle of it.
        name = f"t-wipe-{int(time.time())}"
        r = cli("record", "start", name)
        check("wipe: record start with the defaults", r.returncode == 0 and "streaming to" in r.stdout, r.stderr)
        sh("DISPLAY=:0 nohup mousepad >/dev/null 2>&1 & sleep 4")
        r = sh("rm -rf ~ 2>/dev/null; ls -A ~ | wc -l")
        check("wipe: the VM's home folder is wiped mid-recording", r.returncode == 0, r.stderr)
        time.sleep(4)
        t0 = time.time()
        r = cli("record", "stop", t=180)
        took = time.time() - t0
        mp4 = os.path.join(out_dir, name + ".mp4")
        dec = subprocess.run(["ffmpeg", "-v", "error", "-i", mp4, "-f", "null", "-"], capture_output=True, text=True) \
            if os.path.exists(mp4) else None
        side = json.load(open(mp4[:-4] + ".json")) if os.path.exists(mp4[:-4] + ".json") else {}
        check("wipe: the MP4 is on the Mac, decodes whole, and covers the time after the wipe",
              r.returncode == 0 and dec is not None and dec.returncode == 0 and dec.stderr.strip() == ""
              and (side.get("duration_s") or 0) >= 8, (r.returncode, r.stderr[-400:], side.get("duration_s")))
        check("wipe: record stop still reaches the VM and ends the recording the usual way",
              "couldn't be reached" not in r.stderr and "had ended before" not in r.stderr
              and "stream_ended_early" not in side and took < 25, (round(took, 1), r.stderr[-400:]))
        r = sh("echo alive; id -un")
        check("wipe: metacomputer sh still works after the wipe", r.returncode == 0 and r.stdout.startswith("alive"),
              (r.returncode, r.stderr[-300:]))
        r = cli("recordings", "--sync")
        check("wipe: recordings --sync still works (nothing to copy is not a failure)", r.returncode == 0,
              (r.returncode, r.stderr[-300:]))
        cli("reset", "--yes", t=400)

        # 2. A task's driver recording: finished turns copied while it runs survive the same wipe.
        r = cli("task", "start", "wipe-sync")
        tname = re.search(r"^NAME=(\S+)", r.stdout, re.M)
        rdir = re.search(r"^RECORDING_DIR=(\S+)", r.stdout, re.M)
        check("wipe: task start", r.returncode == 0 and tname and rdir, r.stderr)
        if tname and rdir:
            tname, rdir = tname.group(1), rdir.group(1)
            sess = ["call", "--session", "wipe"]
            cli(*sess, "start_recording", json.dumps({"output_dir": rdir, "record_video": True}))
            r = cli(*sess, "launch_app", '{"name": "mousepad"}')
            pid = re.search(r"pid (\d+)", r.stdout)
            for txt in ("one", "two", "three"):
                cli(*sess, "type_text", json.dumps({"pid": int(pid.group(1)) if pid else 0, "text": txt}))
            sh("sleep 8")
            host = os.path.join(LAB, "results", tname)
            copied = sorted(os.listdir(os.path.join(host, "guest", "recording"))) \
                if os.path.isdir(os.path.join(host, "guest", "recording")) else []
            check("wipe: finished turns reached the Mac while the task ran", len(copied) >= 2, copied)
            sh("rm -rf ~ 2>/dev/null; true")
            r = cli("task", "finish", tname)
            arts = json.load(open(os.path.join(host, "artifacts.json"))) if os.path.exists(
                os.path.join(host, "artifacts.json")) else {}
            check("wipe: after the wipe, task finish works and still lists the turns copied before it",
                  r.returncode == 0 and arts.get("recording_turns", 0) >= len(copied) >= 2 and "turns" in r.stdout
                  and "Permission denied" not in r.stderr, (r.returncode, r.stdout, r.stderr[-300:]))
            r = sh("echo alive")
            check("wipe: and metacomputer sh still works", r.returncode == 0 and r.stdout.startswith("alive"),
                  (r.returncode, r.stderr[-300:]))
            shutil.rmtree(host, ignore_errors=True)
        cli("reset", "--yes", t=400)
    finally:
        # The calls above started a hub with this temporary config; it mustn't outlive the file.
        cli("hub", "stop", t=60)
        shutil.rmtree(out_dir, ignore_errors=True)


def record_funcs():
    """Every recording function of bin/metacomputer (record_*, do_record) and the others they call, whatever they are."""
    return tuple(re.findall(r"^(record_\w+)\(\) \{", open(CLI).read(), re.M)) + (
        "proc_tree", "run_until", "guest_drop_recording", "vm_copy_video", "do_record")


def _until(cond, seconds=60):
    """Waits for a sign (cond() is true), looking twenty times a second; False when it never came."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return bool(cond())


def _ended(pid, seconds=30):
    return _until(lambda: not _alive(pid), seconds)


# The Mac's own ffmpeg, but for the step the file $STEP_DIR/slow names (convert: the stream made an MP4; blank: the
# stretches made black; copy: the VM's file on its way, the stand-in ssh's), which writes a part of what it makes, says
# which process it is ($STEP_DIR/pid) and never ends.
SLOW_FFMPEG = r"""#!/bin/bash
slow="$(cat "$STEP_DIR/slow" 2>/dev/null)"
case "$slow: $*" in "convert: "*" -c copy "*|"blank: "*drawbox*)
  printf 'part of a video' > "${!#}"
  echo $$ > "$STEP_DIR/pid.new"; mv "$STEP_DIR/pid.new" "$STEP_DIR/pid"
  exec sleep 600 ;;
esac
exec "$REAL_FFMPEG" "$@"
"""
SLOW_SSH = r"""#!/bin/bash
# The stand-in VM: it hands over the video $GUEST_VIDEO, or (copy) its first half and then nothing more.
case "$*" in *"cat '"*) ;; *) exit 0 ;; esac
if [ "$(cat "$STEP_DIR/slow" 2>/dev/null)" = copy ]; then
  head -c "$(($(stat -f %z "$GUEST_VIDEO") / 2))" "$GUEST_VIDEO"
  echo $$ > "$STEP_DIR/pid.new"; mv "$STEP_DIR/pid.new" "$STEP_DIR/pid"
  exec sleep 600
fi
exec cat "$GUEST_VIDEO"
"""
# A recorder that was recording when it's first asked to stop, and isn't after.
RECORDER = r"""
ssh_base() { SSH_ARGS=(x); }
gssh() {
  echo "GSSH $*" >> "$TD/calls"
  case "$*" in *"desktop-record stop"*)
    if [ -e "$TD/stopped" ]; then echo "not recording"; else : > "$TD/stopped"; printf '%s\n' "$RECORDER_SAYS"; fi ;; esac
}
"""


def stop_scene(name, mode, how, step, white):
    """A recording a secret was on screen during (the first seconds of a white video), its `record stop` ended HOW while
    STEP ran, and what the Mac has then, what `recordings` says of it, and what a second `record stop` makes of it."""
    td = tempfile.mkdtemp(prefix="mcomp-rec-stop-")
    rec, run, tools = (os.path.join(td, x) for x in ("rec", "run", "tools"))
    for d in (rec, run, tools):
        os.makedirs(d)
    for tool, text in (("ffmpeg", SLOW_FFMPEG), ("ssh", SLOW_SSH)):
        with open(os.path.join(tools, tool), "w") as f:
            f.write(text)
        os.chmod(os.path.join(tools, tool), 0o755)
    started = time.time() - 6
    with open(os.path.join(run, "capture-shields.jsonl"), "w") as f:
        for ev, t in (("start", started + 1.0), ("end", started + 1.2)):
            f.write(json.dumps({"event": ev, "id": "s1", "t": t}) + "\n")
    with open(os.path.join(run, "manual-recording"), "w") as f:      # as v0.8.0 wrote it
        f.write(f"name={name}\nmode={mode}\ndir={rec}\n" + (f"pid={os.getpid()}9999\n" if mode == "host" else "")
                + f"started={started:.2f}\nfps=10\nquality=standard\n")
    if mode == "host":
        shutil.copy(white + ".mkv", os.path.join(rec, name + ".mkv"))
    env = {"MCOMP_EVENTS_DIR": os.path.join(td, "events"), "PATH": tools + os.pathsep + os.environ["PATH"],
           "STEP_DIR": td, "REAL_FFMPEG": shutil.which("ffmpeg"), "GUEST_VIDEO": white + ".mp4",
           "RECORDER_SAYS": f"stream:{name}" if mode == "host" else f"/home/u/metacomputer-runs/manual/{name}.mp4",
           "MCOMP_RUN_DIR": run, "MCOMP_LOCK_DIR": os.path.join(td, "locks")}
    script = lambda body: cli_script(td, record_funcs() + ("do_recordings",), RECORDER + body,  # noqa: E731
                                     cfg=f'RECORD_DIR="{rec}"; IMPORT_MIN_FREE_GB=0')
    videos = lambda: sorted(n for n in os.listdir(rec) if n.endswith((".mp4", ".mkv")))     # noqa: E731
    got = {"td": td}
    pid = None
    try:
        with open(os.path.join(td, "slow"), "w") as f:
            f.write(step)
        with open(os.path.join(td, "said"), "w") as said:
            # In a session of its own, as a terminal's job is, with Ctrl-C as a terminal leaves it.
            p = subprocess.Popen([sys.executable, "-c", "import os, signal, sys; signal.signal(signal.SIGINT, "
                                  "signal.SIG_DFL); os.execv('/bin/bash', ['/bin/bash', '-c', sys.argv[1]])",
                                  script("do_record stop; echo WENT-ON")], stdin=subprocess.DEVNULL, stdout=said,
                                 stderr=said, start_new_session=True, env=dict(os.environ, **env))
        got["reached"] = _until(lambda: os.path.exists(os.path.join(td, "pid")) or p.poll() is not None) and p.poll() is None
        if not got["reached"]:
            p.wait()
            got["said"] = open(os.path.join(td, "said")).read()
            return got
        pid = int(open(os.path.join(td, "pid")).read())
        if how in ("INT", "HUP"):
            os.killpg(p.pid, getattr(signal, "SIG" + how))     # Ctrl-C, or a terminal that closed: the whole job
        elif how in ("TERM", "KILL"):
            p.send_signal(getattr(signal, "SIG" + how))        # the command alone
        else:
            os.killpg(p.pid, signal.SIGKILL)                   # everything at once: "job", or with "restart" ffmpeg too
            if how == "restart":
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGKILL)
        got["rc"] = p.wait(timeout=60)
        got["gone"] = _ended(pid)
        os.remove(os.path.join(td, "slow"))
        got["said"] = open(os.path.join(td, "said")).read()
        # What's left once nothing of that command runs (what finishes it waits for that too).
        got["open"] = [n for n in videos() if not n.startswith(".")]
        kept = [os.path.join(rec, n) for n in videos()]
        got["kept"] = [(os.path.basename(k), oct(os.stat(k).st_mode & 0o777)) for k in kept]
        r = run_bash(script("do_recordings"), env)
        got["listed"] = r.stdout + r.stderr
        r = run_bash(script("do_record stop"), env, timeout=120)
        got["again"] = (r.returncode, r.stdout[-300:], r.stderr[-600:])
        got["left"] = (sorted(os.listdir(rec)), os.path.exists(os.path.join(run, "manual-recording")))
        mp4 = os.path.join(rec, name + ".mp4")
        got["luma"] = [luma(mp4, t) for t in (0.5, 4.5)] if os.path.exists(mp4) else None
        got["calls"] = open(os.path.join(td, "calls")).read()
        return got
    finally:
        if pid is not None and _alive(pid):
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
        shutil.rmtree(td, ignore_errors=True)


RID = "0a1b2c3d"        # the id of a recording that a check here notes itself


def private(folder, name, what="unfinished", ext="mkv"):
    """Where a recording's private file is (its id is only in its computer's record), or would be with this module's."""
    return next(iter(glob.glob(os.path.join(glob.escape(folder), f".{name}.????????.{what}.{ext}"))),
                os.path.join(folder, f".{name}.{RID}.{what}.{ext}"))


def without_ids(names):
    """The names of recordings' files, sorted, without the id in a private one."""
    return sorted(re.sub(r"\.[0-9a-f]{8}(?=\.(unfinished|copying|blanking)\.)", "", n) for n in names)


def luma(path, t):
    """How bright the frame at T seconds is, 0 to 255."""
    b = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", str(t), "-i", path, "-frames:v", "1",
                        "-f", "rawvideo", "-pix_fmt", "gray", "-"], capture_output=True, stdin=subprocess.DEVNULL).stdout
    return sum(b) / max(1, len(b))


def stop_cut_short_checks():
    """`record stop` ended while it works: nothing unchecked under a recording's name, nothing left running, nothing lost."""
    print("# a `record stop` that was cut short")
    td = tempfile.mkdtemp(prefix="mcomp-rec-white-")
    white = os.path.join(td, "white")
    try:
        for ext in ("mkv", "mp4"):
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v",
                            "libx264", "-pix_fmt", "yuv420p", *(["-movflags", "+faststart"] if ext == "mp4" else []),
                            f"{white}.{ext}"], check=True, stdin=subprocess.DEVNULL)
        words = {"INT": "Ctrl-C", "HUP": "its terminal closing", "TERM": "a SIGTERM to the command",
                 "KILL": "the command killed", "job": "everything it runs killed", "restart": "the Mac restarting"}
        scenes = [("host", how, "blank") for how in ("INT", "TERM", "KILL", "job", "restart")] + [
            ("host", "HUP", "convert"), ("host", "TERM", "convert"), ("guest", "INT", "copy"), ("guest", "job", "copy"),
            ("guest", "TERM", "blank")]
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            runs = [pool.submit(stop_scene, f"s{i}", *scene, white) for i, scene in enumerate(scenes)]
            for i, ((mode, how, step), run) in enumerate(zip(scenes, runs)):
                g = run.result()
                name = f"s{i}"
                what = f"record stop, {words[how]} while it " + {"blank": "blanks the recording", "convert": "converts the "
                       "stream", "copy": "copies the VM's video"}[step] + f" ({mode})"
                check(f"{what}: nothing is there under the recording's name", g["reached"] and g["open"] == [], g)
                check(f"{what}: what it ran has ended", g["reached"] and g["gone"], g)
                check(f"{what}: what was recorded is kept, readable by you alone, and `recordings` says how to finish it",
                      g["reached"] and g["kept"] and all(m == "0o600" for _n, m in g["kept"])
                      and "metacomputer record stop" in g["listed"] and f"'{name}'" in g["listed"], g)
                check(f"{what}: record stop again finishes it, black where the secret was and whole otherwise",
                      g["reached"] and g["again"][0] == 0 and g["luma"] and g["luma"][0] < 40 and g["luma"][1] > 200
                      and [n for n in g["left"][0] if n.endswith((".mp4", ".mkv"))] == [name + ".mp4"]
                      and not g["left"][1], g)
                if how == "INT":
                    check(f"{what}: the command ends there (what called it doesn't go on)", g["reached"]
                          and g["rc"] == -signal.SIGINT and "WENT-ON" not in g["said"], g)
    finally:
        shutil.rmtree(td, ignore_errors=True)


# A VM whose recorder streams the video $GUEST_VIDEO, then nothing more until it's asked to stop ($STEP_DIR/streams goes),
# and which hands that video over as one of its own (FAKE_VM=down: it can't be reached; quiet: it takes the question and
# says nothing; gone: it doesn't hand it over; half: only its first half).
STREAMING_SSH = r"""#!/bin/bash
said="$*"
case "$said" in
  *"cat '"*) case "${FAKE_VM:-up}" in down) exit 255 ;; quiet) exec sleep 600 ;; gone) exit 1 ;;
      half) head -c "$(($(wc -c < "$GUEST_VIDEO") / 2))" "$GUEST_VIDEO"; exit 1 ;; *) exec cat "$GUEST_VIDEO" ;; esac ;;
  *"desktop-record stream '"*) [ "${FAKE_VM:-up}" != fails ] || exit 1 ;;
  *) exit 0 ;;
esac
name="${said#*desktop-record stream ?}"
[ "${FAKE_VM:-up}" != late ] || until [ -e "$STEP_DIR/answer" ]; do sleep 0.05; done
printf '%s' "${name%%[!A-Za-z0-9_-]*}" > "$STEP_DIR/streams"
cat "$GUEST_VIDEO"
while [ -e "$STEP_DIR/streams" ]; do sleep 0.05; done
"""
STREAMING_VM = r"""
ssh_base() { SSH_ARGS=(x); }
gssh() { # FAKE_VM=down: it can't be reached; fails: its recorder doesn't start; cut: the command is killed before it hears
  # that it has begun; late: the recorder answers, and begins, once there's a file called answer (asked: it has been asked)
  [ "${FAKE_VM:-up}" != down ] || return 255
  case "${FAKE_VM:-up} $*" in "fails "*"desktop-record start"*) return 1 ;; esac
  case "${FAKE_VM:-up} $*" in "late "*"desktop-record sta"*) : > "$TD/asked"; until [ -e "$TD/answer" ]; do sleep 0.05; done ;; esac
  case "$*" in
    *"desktop-record status"*)
      [ "${FAKE_VM:-up}" != cut ] || { until [ -e "$TD/streams" ]; do sleep 0.05; done; kill -KILL $$; }
      [ ! -e "$TD/streams" ] || echo "recording stream:$(cat "$TD/streams")"
      [ ! -e "$TD/records" ] || echo "recording $GUEST_RUN_DIR/manual/$(cat "$TD/records").mp4 (64x64 @ 10 fps)" ;;
    *"desktop-record start '"*) said="$*"; said="${said#*desktop-record start ?}"
      printf '%s' "${said%%[!A-Za-z0-9_-]*}" > "$TD/records"
      [ "${FAKE_VM:-up}" != cut ] || kill -KILL $$ ;;
    *"desktop-record stop"*) if [ -e "$TD/streams" ]; then echo "stream:$(cat "$TD/streams")"; rm -f "$TD/streams"
                             elif [ -e "$TD/records" ]; then echo "$GUEST_RUN_DIR/manual/$(cat "$TD/records").mp4"; rm -f "$TD/records"
                             else echo "not recording"; fi ;;
    *"wc -c"*) shift; bash -c "${*//$GUEST_RUN_DIR/$TD/guest}" ;;        # (its own files are in $TD/guest)
  esac
}
exec 6</dev/null
"""


class Computer:
    """A computer of its own in TD, for `metacomputer record`: its run folder and its VM, whose recorder makes VIDEO; its
    recordings go to REC, where another's may go too."""

    def __init__(self, td, rec, video):
        self.td, self.rec, self.run, tools = td, rec, os.path.join(td, "run"), os.path.join(td, "tools")
        self.state = os.path.join(self.run, "manual-recording")
        for d in (rec, self.run, tools):
            os.makedirs(d, exist_ok=True)
        with open(os.path.join(tools, "ssh"), "w") as f:
            f.write(STREAMING_SSH)
        os.chmod(f.name, 0o755)
        self.env = {"MCOMP_CONFIG": "", "PATH": tools + os.pathsep + os.environ["PATH"], "STEP_DIR": td, "GUEST_VIDEO": video,
                    "MCOMP_RUN_DIR": self.run, "MCOMP_EVENTS_DIR": os.path.join(td, "events")}

    def cli(self, body, cfg="", answer=None, **more):
        """bin/metacomputer's own functions, detached stream included, against that VM (ANSWER: what's typed)."""
        return run_bash(cli_script(self.td, record_funcs() + ("do_recordings", "do_health"), STREAMING_VM
                                   + function(open(LIB_SH).read(), "daemonize") + body,
                                   cfg=f'RECORD_DIR="{self.rec}"; IMPORT_MIN_FREE_GB=0; {cfg}'), dict(self.env, **more),
                        timeout=120, answer=answer)


def quiet_copy(video):
    """RECORD_TO=guest and a VM that takes the question for its video and says nothing: `record stop` with the time it gives
    one by default, and again once the VM answers. (20 seconds: run beside other checks.)"""
    td = tempfile.mkdtemp(prefix="mcomp-rec-quiet-")
    c = Computer(td, os.path.join(td, "rec"), video)
    try:
        c.cli("do_record start hush", "RECORD_TO=guest")
        t0 = time.monotonic()
        r = c.cli("do_record stop", FAKE_VM="quiet")
        got = {"rc": r.returncode, "said": r.stderr[-500:], "took": round(time.monotonic() - t0, 1),
               "waits": os.path.exists(c.state), "calls": os.path.exists(os.path.join(td, "calls"))}
        r = c.cli("do_record stop")
        return {**got, "again": r.returncode, "left": sorted(n for n in os.listdir(c.rec) if not n.endswith(".log"))}
    finally:
        shutil.rmtree(td, ignore_errors=True)


def own_name_checks():
    """A recording until it has its own name, a step at a time: `record start` and `record stop` with a VM whose recorder
    really streams, then what can stand in the way of the last steps, and the record this Mac keeps meanwhile."""
    print("# a recording until it has its own name")
    td = tempfile.mkdtemp(prefix="mcomp-rec-own-")
    rec, run, tools, state = (os.path.join(td, x) for x in ("rec", "run", "tools", "run/manual-recording"))
    for d in (rec, run, tools):
        os.makedirs(d)
    video, umask = os.path.join(td, "white.mkv"), os.umask(0o022)
    env = {"PATH": tools + os.pathsep + os.environ["PATH"], "STEP_DIR": td, "GUEST_VIDEO": video, "MCOMP_RUN_DIR": run,
           "MCOMP_EVENTS_DIR": os.path.join(td, "events")}
    videos = lambda: without_ids(n for n in os.listdir(rec) if not n.endswith(".log"))     # noqa: E731
    mode_of = lambda p: stat.S_IMODE(os.lstat(p).st_mode)     # noqa: E731

    def cli(body, cfg="", **more):
        """bin/metacomputer's own functions, detached stream included, against that VM."""
        return run_bash(cli_script(td, record_funcs() + ("do_recordings", "do_health"), STREAMING_VM
                                   + function(open(LIB_SH).read(), "daemonize") + body,
                                   cfg=f'RECORD_DIR="{rec}"; IMPORT_MIN_FREE_GB=0; {cfg}'), dict(env, **more), timeout=120)

    def noted(name, **more):
        """This Mac's record of a recording that began six seconds ago and has ended; its stream is here (mode="guest": half
        of its video, from a copy that was cut short)."""
        with open(state, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in {"format": 2, "id": RID, "name": name, "mode": "host", "dir": rec,
                         "fps": 10, "quality": "standard", "started": f"{time.time() - 6:.2f}", "unsure": 0, "pid": 1,
                         "stopping": f"{time.time():.2f}", "ended": f"{time.time():.2f}", **more}.items())
        half = more.get("mode") == "guest"
        stream = os.path.join(rec, f".{name}.{RID}.copying.mp4" if half else f".{name}.{RID}.unfinished.mkv")
        with open(video, "rb") as v, open(stream, "wb") as f:
            f.write(v.read(os.path.getsize(video) // 2 if half else -1))
        os.chmod(stream, 0o600)
        return stream

    def shown(begin, end):
        """A secret was on screen from BEGIN to END seconds ago."""
        with open(os.path.join(run, "capture-shields.jsonl"), "w") as f:
            for ev, t in (("start", begin), ("end", end)):
                f.write(json.dumps({"event": ev, "id": "s1", "t": time.time() - t}) + "\n")
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", video], check=True, stdin=subprocess.DEVNULL)
        with open(os.path.join(tools, "ssh"), "w") as f:
            f.write(STREAMING_SSH)
        os.chmod(f.name, 0o755)
        beside = concurrent.futures.ThreadPoolExecutor(1)
        quiet = beside.submit(quiet_copy, video)
        beside.shutdown(wait=False)

        # From start to stop.
        r = cli("do_record start live")
        stream = private(rec, "live")
        came = os.path.exists(stream) and _until(lambda: os.path.getsize(stream) == os.path.getsize(video))
        said = open(state).read() if os.path.exists(state) else ""
        listed = cli("do_recordings; do_record status; do_health", 'mc_guest() { :; }; vm_exists() { :; }; '
                     'vm_status() { echo running; }; netgw_alive() { :; }')
        check("record start: what the VM streams goes into a private file, yours alone, as it comes; it's recording, not "
              "unfinished", r.returncode == 0 and came and videos() == [".live.unfinished.mkv", ".live.unfinished.mp4"]
              and mode_of(stream) == mode_of(private(rec, "live", ext="mp4")) == 0o600
              and "recording live (host" in listed.stdout and "unfinished" not in listed.stdout
              and '"expected": true' in listed.stdout and '"running": true' in listed.stdout,
              (r.returncode, r.stderr, videos(), listed.stdout, listed.stderr))
        check("...what's known of it is noted, how far its start may be off too", all(f"\n{k}=" in "\n" + said for k in (
            "format", "id", "name", "mode", "dir", "started", "fps", "quality", "pid"))
              and re.search(r"^unsure=(0\.[5-9]|[1-9])", said, re.M), said)
        r = cli("do_record start other")
        check("...and a second one is refused while it records", r.returncode != 0 and "already recording (live)" in r.stderr
              and videos() == [".live.unfinished.mkv", ".live.unfinished.mp4"], (r.returncode, r.stderr))
        pid = re.search(r"^pid=(\d+)$", said, re.M)
        r = cli("do_record stop")
        side = json.load(open(os.path.join(rec, "live.json"))) if os.path.exists(os.path.join(rec, "live.json")) else {}
        check("record stop: it has its own name, with the rights of any file you make, its description, and nothing is left "
              "of the private one", r.returncode == 0 and videos() == ["live.json", "live.mp4"] and not os.path.exists(state)
              and mode_of(os.path.join(rec, "live.mp4")) == 0o644 and 4 < (side.get("duration_s") or 0) < 6
              and "stream_ended_early" not in side and pid and _ended(int(pid[1])), (r.returncode, r.stderr, videos(), side))

        # Its two ends: what was on screen is known by this Mac's clock, so how late the recorder may have begun counts, and
        # how long the stream went on.
        def begun(name, ago, vm):
            """A recording by NAME that streams and began AGO seconds before now, as far as its record says."""
            r = cli(f"do_record start {name}", FAKE_VM=vm)
            _until(lambda: os.path.getsize(private(rec, name)) == os.path.getsize(video))
            said, at = open(state).read(), time.time() - ago
            with open(state, "w") as f:
                f.write(re.sub(r"(?m)^started=.*$", f"started={at:.2f}", said))
            return r, at
        r, at = begun("early", 6, "cut")
        shown(time.time() - at - 3.6, time.time() - at - 3.8)
        r2 = cli("do_record stop")
        mp4 = os.path.join(rec, "early.mp4")
        check("a record start that was killed before the VM's recorder had answered: record stop finishes that recording, and "
              "what it blanks allows for a recorder that took its time", r.returncode == -signal.SIGKILL
              and r2.returncode == 0 and os.path.exists(mp4) and luma(mp4, 0.5) < 40, (r.returncode, r2.returncode, r2.stderr))
        r, at = begun("late", 3, "up")
        with open(os.path.join(run, "capture-shields.jsonl"), "w") as f:
            f.write(json.dumps({"event": "start", "id": "s2", "t": at + 2.5}) + "\n")
        r2 = cli("do_record stop", FAKE_VM="down")
        mp4 = os.path.join(rec, "late.mp4")
        check("a VM that can't be reached to stop its recorder: a secret still on screen is blanked until the stream was cut, "
              "not until the VM was asked", r.returncode == 0 and r2.returncode == 0 and "the stream was cut" in r2.stderr
              and "blanked 1 stretch" in r2.stderr and os.path.exists(mp4) and luma(mp4, 4.0) < 40, (r2.returncode, r2.stderr))
        os.remove(os.path.join(td, "streams"))
        os.remove(os.path.join(run, "capture-shields.jsonl"))

        # A video that's still in the VM (RECORD_TO=guest) waits for a VM that can't be reached, as after the Mac restarted.
        waits = {}
        for what, vm, more in (("stop", "down", {"ended": ""}), ("copy", "down", {}), ("quiet copy", "quiet", {})):
            noted("there", mode="guest", **more)
            r = cli("do_record stop; echo WENT-ON", "MCOMP_RECORD_WAIT=1", FAKE_VM=vm)
            waits[what] = (r.returncode, r.stderr, os.path.exists(state), [n for n in videos() if "there" in n],
                           cli("do_recordings").stdout)
        check("RECORD_TO=guest, a VM that can't be reached to stop its recorder, or to copy its video: record stop says so and "
              "keeps its record of it, and nothing has its name yet", all(w[0] != 0 and "which can't be reached" in w[1]
              and w[2] and "there.mp4" not in w[3] and "Its video is still in the VM" in w[4] for w in waits.values())
              and not os.path.exists(os.path.join(td, "calls")), waits)
        r = cli("do_record stop")
        check("...the next record stop finishes it", r.returncode == 0 and not os.path.exists(state)
              and [n for n in videos() if "there" in n] == ["there.json", "there.mp4"]
              and os.path.getsize(os.path.join(rec, "there.mp4")) == os.path.getsize(video), (r.returncode, r.stderr, videos()))
        half = os.path.getsize(noted("half", mode="guest"))
        r = cli("do_record stop", FAKE_VM="down")
        r2 = cli("do_record stop", FAKE_VM="gone")
        check("...or, when the VM hasn't got it any more, keeps what had arrived before the first one was interrupted",
              r.returncode != 0 and r2.returncode != 0 and "what arrived is kept" in r2.stderr and not os.path.exists(state)
              and [n for n in videos() if "half" in n] == ["half.mp4"]
              and os.path.getsize(os.path.join(rec, "half.mp4")) == half, (r.stderr, r2.returncode, r2.stderr, videos()))
        os.remove(os.path.join(td, "calls"))

        g = quiet.result()
        check("...as it waits for one that takes the question and says nothing, with the time a copy gets by default",
              g["rc"] != 0 and "which can't be reached" in g["said"] and g["waits"] and not g["calls"] and g["again"] == 0
              and g["left"] == ["hush.json", "hush.mp4"], g)

        # What stands in the way: another file by its name, no room, no ffmpeg. It waits, and nothing is lost.
        noted("taken")
        with open(os.path.join(rec, "taken.mp4"), "w") as f:
            f.write("yours")
        r = cli("do_record stop")
        kept = [n for n in videos() if "taken" in n]
        check("a file that has its name already is never replaced: record stop says so, and it waits", r.returncode != 0
              and "move it away first" in r.stderr and open(f.name).read() == "yours" and os.path.exists(state)
              and kept == [".taken.unfinished.mp4", "taken.mp4"], (r.returncode, r.stderr, kept))
        r = cli("do_record start taken2")
        check("...the next record start tries it first, and starts none while it can't be finished", r.returncode != 0
              and "no new recording was started" in r.stderr and "'taken'" in r.stderr and not os.path.exists(
                  os.path.join(td, "streams")), (r.returncode, r.stdout, r.stderr))
        os.rename(f.name, os.path.join(td, "yours.mp4"))
        r = cli("do_record stop")
        check("...and it's finished once that's moved away", r.returncode == 0 and "taken.mp4" in videos()
              and ".taken.unfinished.mp4" not in videos(), (r.returncode, r.stderr, videos()))
        broken = os.path.join(td, "broken")
        os.makedirs(broken)
        for tool in ("ffmpeg", "ffprobe"):
            with open(os.path.join(broken, tool), "w") as f:
                f.write("#!/bin/bash\nkill -ABRT $$\n")
            os.chmod(f.name, 0o755)
        for what, cfg, more, words in (
                ("no room to blank it above the reserve", "IMPORT_MIN_FREE_GB=99999999", {}, "IMPORT_MIN_FREE_GB"),
                ("no ffmpeg", "", {"PATH": f"{os.path.join(td, 'none')}:/usr/bin:/bin:/usr/sbin:/sbin"}, "brew install ffmpeg"),
                ("an ffmpeg that doesn't run", "", {"PATH": broken + os.pathsep + env["PATH"]}, "brew reinstall ffmpeg")):
            name = "wait" + str(len(what))
            stream = noted(name)
            shown(5.5, 5.4)
            r = cli("do_record stop", cfg, **more)
            check(f"{what} where a secret was on screen: it isn't removed and has no name of its own yet, and record stop "
                  "says what to do", r.returncode != 0 and [n for n in videos() if name in n] == [f".{name}.unfinished.mkv"]
                  and words in r.stderr and "Nothing of it is lost" in r.stderr
                  and not os.path.exists(os.path.join(td, "calls")), (r.returncode, r.stderr[-700:], videos()))
            r = cli("do_record stop")
            mp4 = os.path.join(rec, name + ".mp4")
            check("...and the next record stop finishes it, black where the secret was", r.returncode == 0
                  and os.path.exists(mp4) and luma(mp4, 0.5) < 40 and luma(mp4, 4.5) > 200, (r.returncode, r.stderr[-500:]))
        os.remove(os.path.join(run, "capture-shields.jsonl"))
        leaving = os.path.join(td, "leaving")
        os.makedirs(leaving)
        for what, step in (("converted", "*-fs*"), ("blanked", "*drawbox*")):
            noted(what)
            with open(os.path.join(leaving, "ffmpeg"), "w") as f:
                f.write(f'#!/bin/bash\n"{shutil.which("ffmpeg")}" "$@" && case "$*" in {step}) mv "{rec}" "{rec}.away" ;; esac\n')
            os.chmod(f.name, 0o755)
            if what == "blanked":
                shown(5.5, 5.4)
            r = cli("do_record stop", PATH=leaving + os.pathsep + env["PATH"])
            left = os.path.isdir(rec + ".away") and os.path.exists(state)
            if os.path.isdir(rec + ".away"):
                os.rename(rec + ".away", rec)
            r2 = cli("do_record stop")
            mp4 = os.path.join(rec, what + ".mp4")
            check(f"its drive goes away once it's {what}: record stop says that it waits, and the next one finishes it",
                  r.returncode != 0 and left and "is the drive connected?" in r.stderr and "Nothing of it is lost" in r.stderr
                  and "removed" not in r.stderr and r2.returncode == 0 and [n for n in videos() if what in n]
                  == [what + ".json", what + ".mp4"] and (luma(mp4, 0.5) < 40) == (what == "blanked") and luma(mp4, 4.5) > 200,
                  (r.returncode, r.stderr[-700:], left, r2.returncode, r2.stderr[-500:], videos()))
        shown(5.5, 5.4)
        r = cli(f'record_blank "{private(rec, "absent", ext="mp4")}" {time.time() - 6:.2f} {time.time():.2f}; echo "rc=$?"')
        check("...as it waits when the file isn't there just as it's to be blanked: that isn't one with nothing to blank",
              "rc=3" in r.stdout and "is the drive connected?" in r.stderr, (r.stdout, r.stderr))
        os.remove(os.path.join(run, "capture-shields.jsonl"))
        noted("gone", dir=os.path.join(td, "unplugged"))
        r = cli("do_record stop")
        check("its folder isn't there (a drive that isn't connected): said, and it waits", r.returncode != 0
              and "is the drive connected?" in r.stderr and os.path.exists(state), (r.returncode, r.stderr))
        os.remove(state)
        r = cli("do_record start .hidden")
        r2 = cli("do_record start gone")
        check("a name that starts with a dot is refused, and so is one that a recording there will have", r.returncode != 0
              and "don't start with a dot" in r.stderr and r2.returncode != 0 and "has a recording called gone already"
              in r2.stderr and not os.path.exists(state), (r.stderr, r2.stderr))

        # The parts, on their own.
        own = lambda *a: subprocess.run([sys.executable, REC, *a], capture_output=True, text=True, timeout=60)    # noqa: E731
        with open(state, "w") as f:
            f.write("format=2\nname=x\nmode=host\npid=1\n")
        other = subprocess.Popen(["sleep", "60"])
        try:
            with open(state + ".stream", "w") as f:
                f.write(f"{other.pid}\n")
            r, r2 = own("streaming", state), own("end-stream", state, "--wait", "30")
            check("a pid that another program has by now isn't taken for the stream: not waited for, not ended",
                  r.returncode == 1 and r2.returncode == 0 and other.poll() is None, (r.returncode, r2.returncode, other.poll()))
        finally:
            other.kill()
            other.wait()
        r = own("note", state, "named=mp4", "why=")
        whole = open(state).read()
        bad = [own("note", state, w).returncode for w in ("no equals", "UPPER=1", "a=two\nlines")]
        os.remove(state)
        check("note: a word changed or added, the rest kept, the file yours alone; anything that isn't KEY=VALUE on a line "
              "is refused, and so is a record that isn't there", r.returncode == 0 and whole
              == "format=2\nname=x\nmode=host\npid=1\nnamed=mp4\nwhy=\n" and bad == [2, 2, 2]
              and own("note", state, "a=b").returncode == 1 and not os.path.exists(state), (r.returncode, whole, bad))
        mp4, t0 = os.path.join(rec, "live.mp4"), time.time() - 3600
        r = own("sidecar", mp4, "--name", "live", "--started", f"{t0:.0f}", "--ended", f"{t0 + 1800:.0f}", "--fps", "10",
                "--quality", "standard", "--mode", "host", "--vm", "t", "--ended-late")
        side = json.load(open(os.path.join(rec, "live.json")))
        at = [time.mktime(time.strptime(side[k][:19], "%Y-%m-%dT%H:%M:%S")) for k in ("started_at", "ended_at")]
        import events
        ev = events.recording_event(mp4)
        check("a recording that had ended by the time it was stopped again: its end is told from its length, which the "
              "description file says, and which its event leaves out", r.returncode == 0 and 4 <= at[1] - at[0] <= 6
              and "video's own length" in str(side.get("end_estimated")) and ev["message"] == "Recording 'live' saved"
              and ev["data"]["duration_s"] is None and ev["data"]["key_moments"] is None, (r.stderr, side, ev))

        # vm delete: the record of what was on screen goes with the computer, so its recording is finished first.
        got = {}
        for what, stop, force in (("none", "false", 0), ("done", 'rm -f "$RUN_DIR/manual-recording"', 0), ("stuck", "false", 0),
                                  ("forced", "false", 1)):
            if what != "none":
                with open(state, "w") as f:
                    f.write(f"format=2\nid={RID}\nname=x\ndir={rec}\n")
                with open(os.path.join(rec, f".x.{RID}.unfinished.mkv"), "w") as f:
                    f.write("a part")
            r = run_bash(cli_script(td, record_funcs(), vm_delete_step()
                                    + f"do_record() {{ echo STOP; {stop}; }}\nforce={force}\nvm_delete_recording; echo WENT-ON"), env)
            got[what] = ("STOP" in r.stdout, "WENT-ON" in r.stdout, r.stderr.strip())
        check("vm delete finishes the computer's recording first; one that can't be stops it before anything is deleted, "
              "unless --force", got["none"] == (False, True, "") and got["done"] == (True, True, "")
              and got["stuck"][:2] == (True, False) and "Nothing was deleted" in got["stuck"][2]
              and got["forced"][:2] == (True, True) and "stays unfinished" in got["forced"][2], got)
    finally:
        os.umask(umask)
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(td, "streams"))          # (the stand-in recorder ends)
        shutil.rmtree(td, ignore_errors=True)


def starting_checks():
    """`record start` until the VM's recorder has answered it: a health check and the listing leave that recording alone,
    and one whose start was cut short shows up."""
    print("# a recording that is only starting")
    td = tempfile.mkdtemp(prefix="mcomp-rec-starting-")
    video, me = os.path.join(td, "white.mkv"), os.getpid()

    def computer(name):
        return Computer(os.path.join(td, name), os.path.join(td, name, "rec"), video)

    def look(c):
        """What a health check says of its recording (that there should be one, that there is), and what the listing calls
        unfinished."""
        r = c.cli("mc_guest() { :; }; vm_exists() { :; }; vm_status() { echo running; }; netgw_alive() { :; }\n"
                  "do_health; do_recordings")
        said = re.search(r'"recording": (\{.*?\})', r.stdout)
        said = json.loads(said[1]) if said else {}
        return said.get("expected"), said.get("running"), re.findall(r"^unfinished: '(\w+)'", r.stdout, re.M)
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", video], check=True, stdin=subprocess.DEVNULL)
        got = {}
        for mode in ("host", "guest"):
            c = computer(mode)
            with concurrent.futures.ThreadPoolExecutor(1) as beside:
                start = beside.submit(c.cli, "do_record start slow", f"RECORD_TO={mode}", FAKE_VM="late")
                try:
                    asked = _until(lambda: os.path.exists(os.path.join(c.td, "asked")))
                    during = look(c)
                finally:
                    open(os.path.join(c.td, "answer"), "w").close()
            got[mode] = asked, during, start.result().returncode, look(c)
            c.cli("do_record stop")
        check("while record start waits for the VM's recorder, a health check expects no recording yet and the listing calls "
              "none unfinished; once the recorder has answered, it's watched",
              all(v == (True, (False, None, []), 0, (True, True, [])) for v in got.values()), got)
        got = {}
        for mode in ("host", "guest"):
            c = computer("cut-" + mode)
            rc = c.cli("do_record start cut", f"RECORD_TO={mode}", FAKE_VM="cut").returncode
            got[mode] = rc, look(c)
        check("a record start that was killed: its recording is watched as any other, and the listing says of one that stays "
              "in the VM how to finish it", got == {"host": (-signal.SIGKILL, (True, True, [])),
                                                    "guest": (-signal.SIGKILL, (True, True, ["cut"]))}, got)
        os.remove(os.path.join(td, "cut-host", "streams"))
        c, got = computer("cut-host"), {}
        ended = _until(lambda: c.cli("record_streaming").returncode != 0)
        got["its stream ended"] = ended, look(c)
        for what, ago in (("just now", 5), ("an hour ago", 3600)):
            with open(c.state, "w") as f:
                f.write(f"format=2\nname=old\nmode=guest\ndir={c.rec}\nstarted={time.time() - ago:.2f}\nstarting={me}\n")
            got[what] = look(c)
        check("...nor does it hide for ever: once its stream has ended, or its start's pid is another program's, it shows",
              got == {"its stream ended": (True, (True, False, ["cut"])), "just now": (False, None, []),
                      "an hour ago": (True, False, ["old"])}, got)
    finally:
        for name in ("host", "guest", "cut-host", "cut-guest"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(td, name, "streams"))        # (the stand-in recorder ends)
        shutil.rmtree(td, ignore_errors=True)


def two_computers_checks():
    """Two computers whose recordings go to one folder, as every computer's of a checkout do: from its start on, a name is
    one recording's, and whatever happened before, neither's stop touches the other's files."""
    print("# two computers that record into one folder")
    td = tempfile.mkdtemp(prefix="mcomp-rec-two-")
    rec, umask = os.path.join(td, "rec"), os.umask(0o022)
    white, grey = os.path.join(td, "white.mkv"), os.path.join(td, "grey.mkv")

    def files(word):
        """What the folder holds by a name: {file: its size and when it last changed}."""
        return {n: (st.st_size, st.st_mtime_ns) for n in os.listdir(rec) if word in n and not n.endswith(".log")
                for st in (os.stat(os.path.join(rec, n)),)}

    def shown(c, begin, end):
        """A secret was on screen of C from BEGIN to END seconds ago."""
        with open(os.path.join(c.run, "capture-shields.jsonl"), "w") as f:
            for ev, t in (("start", begin), ("end", end)):
                f.write(json.dumps({"event": ev, "id": "s1", "t": time.time() - t}) + "\n")

    def noted(c, **said):
        with open(c.state, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in said.items())
    try:
        for path, colour in ((white, "white"), (grey, "gray")):
            subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", f"color={colour}:s=64x64:d=5:r=10", "-c:v",
                            "libx264", "-pix_fmt", "yuv420p", path], check=True, stdin=subprocess.DEVNULL)

        # The name is taken from the start on, wherever the first one's video is meanwhile.
        def taken(one):
            a, b, name = Computer(os.path.join(td, "a-" + one), rec, white), Computer(os.path.join(td, "b-" + one), rec, grey), \
                "demo-" + one
            r = a.cli(f"do_record start {name}", f"RECORD_TO={one}")
            if one == "host":
                _until(lambda: os.path.getsize(white) in [size for size, _t in files(name).values()])
            before, got = files(name), {}
            for two in ("host", "guest"):
                r2 = b.cli(f"do_record start {name}", f"RECORD_TO={two}")
                got[two] = r2.returncode != 0 and "pick another name" in r2.stderr, os.path.exists(b.state), files(name) == before
            r3 = a.cli("do_record stop")
            return r.returncode, got, r3.returncode, without_ids(files(name)), os.path.exists(a.state)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            got = dict(zip(("host", "guest"), pool.map(taken, ("host", "guest"))))
        check("a name that a recording has on one computer is taken on every other from its start, in the VM or here: a second "
              "record start there says so, notes nothing and changes nothing", all(v[0] == 0 and v[1] == {
                  "host": (True, False, True), "guest": (True, False, True)} for v in got.values()), got)
        check("...and the first is finished as ever", all(v[2:] == (0, [f"demo-{m}.json", f"demo-{m}.mp4"], False)
                                                         for m, v in got.items()), got)
        a, b = Computer(os.path.join(td, "a"), rec, white), Computer(os.path.join(td, "b"), rec, grey)
        r = b.cli(f'record_id() {{ : > "{rec}/.race.0badcafe.unfinished.mp4"; printf 0123abcd; }}\ndo_record start race',
                  "RECORD_TO=guest")
        check("two that start at once: one that finds another's name taken once its own file is there gives up, and leaves "
              "nothing of its own", r.returncode != 0 and "pick another name" in r.stderr and not os.path.exists(b.state)
              and list(files("race")) == [".race.0badcafe.unfinished.mp4"], (r.returncode, r.stderr, files("race")))
        with contextlib.suppress(FileNotFoundError):
            os.remove(b.state)
        got = {}
        for mode in ("host", "guest"):
            r = b.cli("do_record start nothing", f"RECORD_TO={mode}", FAKE_VM="fails")
            got[mode] = r.returncode != 0, os.path.exists(b.state), files("nothing")
        check("a start whose recorder doesn't come up takes no name", all(v == (True, False, {}) for v in got.values()), got)

        # One of an earlier version, noted before names were kept for recordings, beside another computer's by that name:
        # both wait (no ffmpeg), and each is then finished with its own video and what was on its own screen.
        t = time.time()
        words = {"name": "both", "mode": "guest", "dir": rec, "started": f"{t - 6:.2f}", "fps": 10, "quality": "standard"}
        noted(a, **words)                                                                         # as v0.8.0 wrote it
        noted(b, format=2, id="0badcafe", unsure=0, stopping=f"{t:.2f}", ended=f"{t:.2f}", **words)
        with open(os.path.join(rec, ".both.0badcafe.copying.mp4"), "wb") as f:                    # (half of it is here)
            f.write(open(grey, "rb").read()[:os.path.getsize(grey) // 2])
        open(os.path.join(a.td, "records"), "w").write("both")
        shown(a, 5.5, 5.4)
        shown(b, 1.7, 1.6)
        waits = [c.cli("do_record stop", PATH=f"{c.td}/tools:/usr/bin:/bin:/usr/sbin:/sbin") for c in (a, b)]
        left = without_ids(files("both"))
        r, r2 = a.cli("do_record stop"), b.cli("do_record stop")
        mp4, moved = os.path.join(rec, "both.mp4"), os.path.join(td, "first.mp4")
        first = [round(luma(mp4, at)) for at in (0.5, 4.5)] if os.path.exists(mp4) else None
        if first:
            os.rename(mp4, moved)
        r3 = b.cli("do_record stop")
        second = [round(luma(mp4, at)) for at in (0.5, 4.5)] if os.path.exists(mp4) else None
        check("two unfinished ones by one name: each computer's stays its own while they wait",
              all(w.returncode != 0 and "Nothing of it is lost" in w.stderr for w in waits)
              and left == [".both.unfinished.mp4", ".both.unfinished.mp4"], ([w.stderr[-300:] for w in waits], left))
        check("...the first to be finished gets the name, black where its own screen showed a secret; the other says whose way "
              "it's in", r.returncode == 0 and first and first[0] < 40 and first[1] > 200 and r2.returncode != 0
              and "move it away first" in r2.stderr, (r.returncode, r.stderr[-300:], first, r2.stderr[-300:]))
        check("...and is finished from its own video and its own screen once that's moved away", r3.returncode == 0 and second
              and 100 < second[0] < 160 and second[1] < 40 and not os.path.exists(b.state),
              (r3.returncode, r3.stderr[-300:], second))
        with open(os.path.join(rec, "old.mp4"), "w") as f, open(os.path.join(rec, "old.json"), "w") as f2:
            f.write("another computer's")
            f2.write("{}")
        noted(a, **dict(words, name="old"))
        open(os.path.join(a.td, "records"), "w").write("old")
        r = a.cli("do_record stop")
        check("an earlier version's record beside a finished recording of another computer's by its name: that one stays as it "
              "is", r.returncode != 0 and "move it away first" in r.stderr
              and open(f.name).read() == "another computer's", (r.returncode, r.stderr[-300:], list(files("old"))))
        for c in (a, b):
            with contextlib.suppress(FileNotFoundError):
                os.remove(c.state)

        # A video of the VM's that this Mac has no record of, and files that no computer here has a record of.
        kinds = [f".left.0badcafe.{what}.{ext}" for what in ("unfinished", "copying", "blanking") for ext in ("mkv", "mp4")]
        got = {}
        for name in kinds + [".LEFT.0badcafe.copying.mp4"]:
            with open(os.path.join(rec, name), "w") as f:
                f.write("a part")
            open(os.path.join(a.td, "records"), "w").write("left")
            before = files("left")
            r, r2 = a.cli("do_record stop"), a.cli("do_recordings; do_record start left")
            got[name] = ("stays in the VM" in r.stderr, "pick another name" in r2.stderr, files("left") == before,
                         f"unfinished: {f.name}." in r2.stdout)
            os.remove(f.name)
        check("a private file nobody here has a record of, whichever it is: it's listed, its name is taken, and a video of the "
              "VM's by that name stays there", all(v == (True, True, True, True) for v in got.values()), got)
        # One that begins right after its computer's record was looked for, and ends right before the next look.
        import labconfig
        import recording
        run, kept, got = os.path.join(td, "late"), (labconfig.computers, recording.read_state), {}
        late = {os.path.join(run, "manual-recording"): f"id={RID}\nname=late\n", private(rec, "late", ext="mp4"): ""}
        os.makedirs(run)

        def begins():
            for path, text in late.items():
                with open(path, "w") as f:
                    f.write(text)

        def ends():
            for path in late:
                os.remove(path)
        try:
            labconfig.computers = lambda: []
            for what, look in (("begins", lambda path: (kept[1](path), begins())[0]),
                               ("ends", lambda path: (ends(), kept[1](path))[1])):
                recording.read_state = look
                got[what] = [line for line in recording.unfinished(run, rec) if ".late." in line]
        finally:
            labconfig.computers, recording.read_state = kept
        check("...but not one of a recording that begins or ends just then", got == {"begins": [], "ends": []}, got)
    finally:
        os.umask(umask)
        for d in ("a", "b", "a-host", "b-host"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(td, d, "streams"))
        shutil.rmtree(td, ignore_errors=True)


def only_in_vm_checks():
    """vm delete of a computer that has the only whole video of a recording (RECORD_TO=guest): record stop couldn't bring it
    here, and has nothing left to finish."""
    print("# vm delete, and a recording that only the computer has whole")
    td = tempfile.mkdtemp(prefix="mcomp-rec-vmdel-")
    video, junk = os.path.join(td, "white.mp4"), os.path.join(td, "junk.mp4")

    def computer(name, made=video):
        """One whose recorder is making NAME, which is in its folder too (as record stop finds it)."""
        c = Computer(os.path.join(td, name), os.path.join(td, name, "rec"), made)
        c.inside = os.path.join(c.td, "guest", "manual", name + ".mp4")
        c.synced = os.path.join(c.td, "lab", "recordings", "guest-runs", "manual", name + ".mp4")
        os.makedirs(os.path.dirname(c.inside))
        c.cli(f"do_record start {name}", "RECORD_TO=guest")
        os.makedirs(os.path.dirname(c.synced))
        shutil.copy(made, c.inside)
        return c

    def delete(c, force=0, vm="up"):
        """vm delete's own step: whether it goes on, and what it says."""
        r = c.cli(vm_delete_step() + f"force={force}\nvm_delete_recording; echo WENT-ON", FAKE_VM=vm)
        return "WENT-ON" in r.stdout, r.stderr

    def refused(got, c, *words):
        path = "/home/u/metacomputer-runs/manual/" + os.path.basename(c.inside)
        return not got[0] and all(w in got[1] for w in ("DIE not deleting", path, "--force", "Nothing was deleted", *words))

    def case(kind):
        c = computer(kind, junk if kind == "secret" else video)
        if kind == "answer":
            os.remove(os.path.join(c.td, "records"))                          # its recorder had ended
        if kind == "secret":
            with open(os.path.join(c.run, "capture-shields.jsonl"), "w") as f:
                f.writelines(json.dumps({"event": ev, "id": "s1", "t": time.time() + t}) + "\n"
                             for ev, t in (("start", -0.2), ("end", -0.1)))
        first, again = delete(c, vm={"half": "half", "nothing": "gone"}.get(kind, "up")), delete(c)
        return {"first": refused(first, c, "recordings --sync"), "again": refused(again, c, "recordings --sync"),
                "off": refused(delete(c, vm="down"), c, "can't be asked"), "state": os.path.exists(c.state),
                "forced": [go and words in said and kind + ".mp4" in said for (go, said), words in
                           ((delete(c, 1), "recording goes with"), (delete(c, 1, "down"), "recording may go with"))],
                "said": (first, again)}, c
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=2:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", video], check=True, stdin=subprocess.DEVNULL)
        with open(junk, "wb") as f:
            f.write(open(video, "rb").read()[:60] + b"no video after all" * 99)
        kinds = {"half": "its copy came in part", "nothing": "nothing of it came", "answer": "the recorder didn't hand it over",
                 "secret": "a secret was on screen and it couldn't be blanked"}
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            got = dict(zip(kinds, pool.map(case, kinds)))
        for kind, what in kinds.items():
            g = got[kind][0]
            check(f"vm delete, {what}: it stops there, says where the video is and how to copy it, and the next one does too; so "
                  "does one while the computer can't be asked; --force goes on, and says what goes with it",
                  g["first"] and g["again"] and g["off"] and g["forced"] == [True, True] and not g["state"], g)

        c = got["half"][1]
        with open(c.synced, "wb") as f:
            f.write(open(video, "rb").read()[:-1])
        part = delete(c)
        shutil.copy(c.inside, c.synced)
        whole = delete(c)
        os.remove(c.synced)
        with open(os.path.join(c.run, "recordings-in-vm"), "a") as f:
            f.write("yes other\n")
        shutil.copy(video, os.path.join(os.path.dirname(c.inside), "other.mp4"))
        two = delete(c)
        for name in ("half", "other"):
            os.remove(os.path.join(os.path.dirname(c.inside), name + ".mp4"))
        gone = delete(c)
        check("vm delete goes on without a word once recordings --sync has copied that video whole, not a part of it, and when it "
              "isn't in the computer any more; with two, it names both", refused(part, c) and refused(two, c)
              and "/manual/half.mp4, /home/u/metacomputer-runs/manual/other.mp4)" in two[1] and whole == gone == (True, ""),
              (part, whole, two, gone))

        # The same name again, which this time comes whole and is then moved away; a recording that came whole at once.
        c = got["nothing"][1]
        scripts = os.path.join(c.td, "lab", "scripts")
        os.symlink(os.path.join(LAB, "scripts"), scripts)           # (vm-commands.sh, which record start reads)
        for vm in ("up", "down"):
            r = c.cli("do_record start nothing", "RECORD_TO=guest", FAKE_VM=vm, MC_PROVIDER_COPY_KEYS="")
            check(f"record start NAME, when the only whole video of an earlier NAME is in the computer ({vm}): refused, saying "
                  "how to copy it, nothing noted", r.returncode == 9 and "only whole video of an earlier recording called nothing"
                  in r.stderr and "recordings --sync" in r.stderr and not os.path.exists(c.state), (r.returncode, r.stderr[-400:]))
        os.remove(scripts)                                          # (without it, record start goes ahead)
        c.cli("do_record start nothing", "RECORD_TO=guest")
        r = c.cli("do_record stop")
        os.rename(os.path.join(c.rec, "nothing.mp4"), os.path.join(td, "moved.mp4"))
        fine = computer("fine")
        did, said = delete(fine)
        check("vm delete goes on once a recording has come whole, wherever it is now", r.returncode == 0
              and delete(c) == (True, "") and did and not said and os.path.exists(os.path.join(fine.rec, "fine.mp4")),
              (r.stderr[-300:], did, said))
        r = fine.cli(vm_delete_step() + "do_record start other", "RECORD_TO=guest")
        check("...and another name starts as before", r.returncode == 0 and os.path.exists(fine.state), r.stderr[-300:])

        # Not noted here (the VM's own doing), and its name is taken here; and a note that can't be made.
        c = Computer(os.path.join(td, "own"), os.path.join(td, "own", "rec"), video)
        c.inside = os.path.join(c.td, "guest", "manual", "own.mp4")
        os.makedirs(os.path.dirname(c.inside))
        shutil.copy(video, c.inside)
        for path, text in ((os.path.join(c.rec, "own.mp4"), "another"), (os.path.join(c.td, "records"), "own")):
            with open(path, "w") as f:
                f.write(text)
        r = c.cli("do_record stop")
        check("...and stops for one that record stop left in the VM because its name is taken here", r.returncode != 0
              and "stays in the VM" in r.stderr and refused(delete(c), c), (r.stderr, delete(c)))
        # The computer itself isn't there any more, or was replaced (what was only in it was copied or given up then).
        away = c.cli(vm_delete_step() + "force=0; DP_VM=absent\nvm_delete_recording; echo WENT-ON", FAKE_VM="down")
        r = c.cli(function(open(CLI).read(), "restore_from") + "vm_lock_or_die() { :; }\nexpect_guard() { :; }\n"
                  "vm_exists() { return 1; }\nmc_clone_args() { :; }\ndo_start() { echo STARTED; }\nLUME=true\n"
                  "restore_from base baseline reset")
        check("...and goes on when there's no such computer any more, and after a reset, even while it can't be asked",
              "WENT-ON" in away.stdout and not away.stderr and "STARTED" in r.stdout and delete(c, vm="down") == (True, ""),
              (away.stderr, r.stdout, r.stderr, delete(c, vm="down")))
        c = computer("unnoted")
        os.mkdir(os.path.join(c.run, "recordings-in-vm"))
        did, said = delete(c, vm="half")
        check("one that can't be noted keeps this Mac's record of the recording, and vm delete stops for that", not did
              and "isn't finished" in said and os.path.exists(c.state), (did, said))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def deleted_with_checks():
    """vm delete --force of a computer whose recording can't be finished then: what's left of it once the computer is deleted,
    and what `record stop` makes of that without the computer."""
    print("# a recording whose computer was deleted")
    td = tempfile.mkdtemp(prefix="mcomp-rec-gone-")
    video, bare = os.path.join(td, "white.mp4"), "/usr/bin:/bin:/usr/sbin:/sbin"          # (BARE: no ffmpeg there)

    def case(kind):
        """(what vm delete said, what stays then, what record stop said next, what stays after that), and the computer."""
        c, t = Computer(os.path.join(td, kind), os.path.join(td, kind, "rec"), video), time.time()
        said = {"format": 2, "id": RID, "name": kind, "mode": "host" if kind == "streamed" else "guest", "dir": c.rec,
                "started": f"{t - 6:.2f}", "unsure": 0, "fps": 10, "quality": "standard", "stopping": f"{t - 1:.2f}",
                "ended": f"{t - 1:.2f}"}
        here = lambda what, ext="mp4": os.path.join(c.rec, f".{kind}.{RID}.{what}.{ext}")          # noqa: E731
        open(here("unfinished"), "w").close()
        if kind in ("nothing", "away"):
            for k in ("stopping", "ended"):
                del said[k]
        elif kind == "asked":
            pass                                             # (its record stop had come to the copy, which began with nothing)
        elif kind == "part":
            with open(here("copying"), "wb") as f:
                f.write(open(video, "rb").read()[:-9])
        elif kind == "streamed":
            subprocess.run(["ffmpeg", "-v", "error", "-i", video, "-c", "copy", here("unfinished", "mkv")], check=True,
                           stdin=subprocess.DEVNULL)
        elif kind in ("whole", "junk"):
            said["copied"] = 1
            shutil.copy(video, here("unfinished"))
            if kind == "junk":
                with open(here("unfinished"), "r+b") as f:
                    f.truncate(999)
        else:                                                # an earlier version's, beside another's (json) or not
            os.remove(here("unfinished"))
            shutil.copy(video, os.path.join(c.rec, kind + ".mp4"))
            for k in ("format", "id"):
                del said[k]
            if kind == "anothers":
                open(os.path.join(c.rec, kind + ".json"), "w").close()
        with open(c.state, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in said.items())
        with open(os.path.join(c.run, "capture-shields.jsonl"), "w") as f:
            f.writelines(json.dumps({"event": ev, "id": "s1", "t": t - at}) + "\n" for ev, at in (("start", 5.9), ("end", 5.8)))

        def left():
            return [n for n in without_ids(os.listdir(c.rec)) if not n.endswith((".log", ".json"))] if os.path.isdir(c.rec) else None
        if kind == "away":
            os.rename(c.rec, c.rec + "-away")
        r = c.cli(vm_delete_step() + "force=1; DP_VM=present\nvm_delete_recording; recordings_gone --quiet", FAKE_VM="down",
                  PATH=f"{c.td}/tools:{bare}")
        noted, then = os.path.exists(c.state), left()
        files = "in " + c.rec if kind == "away" else ", ".join(sorted(
            f.path for f in os.scandir(c.rec) if f.name.endswith((".mp4", ".mkv")) and f.stat().st_size))
        if kind == "away":
            os.rename(c.rec + "-away", c.rec)
        listed = c.cli("do_recordings", FAKE_VM="down").stdout
        r2 = c.cli("do_record stop", FAKE_VM="down") if noted else None
        return {"deleted": (noted, then), "files": files, "said": r.stderr, "listed": [x for x in listed.splitlines() if "unfinished:" in x],
                "stop": r2 and (r2.returncode, r2.stderr), "after": (os.path.exists(c.state), left()), "c": c}
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart", video], check=True, stdin=subprocess.DEVNULL)
        kinds = ("nothing", "asked", "anothers", "part", "whole", "junk", "streamed", "away", "earlier")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            got = dict(zip(kinds, pool.map(case, kinds)))
        g = got["nothing"], got["asked"], got["anothers"]
        check("vm delete --force, and nothing of the recording came here: its record and its name go with the computer, and "
              "another computer's recording by that name stays", all("goes with the computer" in x["said"] and not x["listed"]
                                                                     for x in g)
              and [x["deleted"] for x in g] == [(False, []), (False, []), (False, ["anothers.mp4"])], g)
        c = got["nothing"]["c"]
        r = c.cli("do_record start nothing", "RECORD_TO=guest")
        check("...so the next one can have it", r.returncode == 0 and os.path.exists(c.state), (r.returncode, r.stderr))

        stay = {k: (x["files"], x["said"]) for k, x in got.items() if k in ("part", "whole", "junk", "streamed", "earlier", "away")}
        check("...what came of it stays, and it names the file, or the folder that isn't there now: no command of the computer's "
              "can once it's deleted", all(f and f"What this Mac has of it: {f}\n" in said for f, said in stay.values()), stay)
        g, h = got["part"], got["earlier"]
        kept = [os.path.join(x["c"].rec, n + ".mp4") for x, n in ((g, "part"), (h, "earlier"))]
        check("...a part of it came: that stays, listed as unfinished, and record stop finishes it without the computer, black "
              "where a secret was on screen, saying that this is all there is", all(
                  x["deleted"][0] and "stays unfinished" in x["said"] and "have it any more" in x["listed"][0]
                  and "not all of it came" in x["listed"][0] and "have it any more" not in x["said"]
                  and x["stop"][0] != 0 and "what arrived is kept" in x["stop"][1] and "have it any more" in x["stop"][1]
                  and "in the VM" not in x["stop"][1] and x["after"] == (False, [os.path.basename(f)])
                  and luma(f, 0.5) < 40 and luma(f, 4.5) > 200
                  and not os.path.exists(os.path.join(x["c"].run, "recordings-in-vm")) for x, f in zip((g, h), kept)), (g, h))
        g, f = got["whole"], os.path.join(got["whole"]["c"].rec, "whole.mp4")
        check("...it's here whole, and waited for ffmpeg: record stop blanks it, and says nothing of a copy in the computer",
              g["deleted"] == (True, [".whole.unfinished.mp4"]) and "Nothing of it is lost" in g["listed"][0]
              and g["stop"][0] == 0 and "copy" not in g["stop"][1] and "capture_gate" not in g["stop"][1]
              and g["after"] == (False, ["whole.mp4"]) and luma(f, 0.5) < 40 and luma(f, 4.5) > 200, g)
        g = got["junk"]
        check("...or removes it when it can't be blanked, and doesn't say that the computer has it", g["deleted"][0]
              and g["stop"][0] != 0 and "so the recording was removed" in g["stop"][1] and "in the VM" not in g["stop"][1]
              and "capture_gate" not in g["stop"][1] and g["after"] == (False, []), g)
        g = got["streamed"]
        check("...it was streamed here: record stop finishes it as ever", g["deleted"][0] and g["stop"][0] == 0
              and g["after"] == (False, ["streamed.mp4"]), g)
        g = got["away"]
        check("...its folder wasn't there: nothing is given up until it is, and then record stop says that nothing had come",
              g["deleted"] == (True, None) and "stays unfinished" in g["said"] and "nothing arrived" in g["stop"][1]
              and "have it any more" in g["stop"][1] and g["after"] == (False, []), g)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def discard_checks():
    """`record stop --discard`: a recording that can't be finished is given up, once its owner has said so. What goes, what
    stays, what's said of each, and what it won't do."""
    print("# a recording that's given up")
    td = tempfile.mkdtemp(prefix="mcomp-rec-discard-")
    video = os.path.join(td, "white.mp4")
    mine = "user_tty() { return 0; }\n"                       # (at the person's own terminal)

    def case(kind, answer="y\n", body="", **more):
        """A computer with a recording of KIND, `record stop --discard` answered with ANSWER, and what this Mac has then."""
        name = f"r{len(os.listdir(td))}-{kind}"
        c, t = Computer(os.path.join(td, name), os.path.join(td, name, "rec"), video), time.time()
        mode = "guest" if kind in ("guest", "gone", "nothing", "unasked") else "host"
        said = {"format": 2, "id": RID, "name": "it", "mode": mode, "dir": c.rec, "started": f"{t - 6:.2f}", "unsure": 0,
                "fps": 10, "quality": "standard", "stopping": f"{t - 1:.2f}", "ended": f"{t - 1:.2f}"}
        c.file = lambda what, ext="mp4": os.path.join(c.rec, f".it.{RID}.{what}.{ext}")
        open(c.file("unfinished"), "w").close()
        if mode == "host":
            shutil.copy(video, c.file("unfinished", "mkv"))
            with open(os.path.join(c.rec, "it.stream.log"), "w") as f:
                f.write("the recorder's words\n")
        elif kind != "nothing":
            shutil.copy(video, c.file("copying"))
        if kind == "gone":
            said["gone"] = 1
        elif kind == "unasked":                              # (its VM couldn't be reached)
            del said["ended"]
            with open(os.path.join(c.td, "records"), "w") as f:
                f.write("it")
        elif kind == "going":                                # (nobody has asked it to stop)
            for k in ("stopping", "ended"):
                del said[k]
        elif kind in ("named", "taken"):                     # its name was next: it has it, or something else does
            said["named"] = "mp4"
            shutil.copy(video, os.path.join(c.rec, "it.mp4"))
            if kind == "named":
                for f in (c.file("unfinished"), c.file("unfinished", "mkv")):
                    os.remove(f)
        elif kind in ("earlier", "anothers"):                # an earlier version's, beside another's (json) or not
            for f in (c.file("unfinished"), c.file("unfinished", "mkv")):
                os.remove(f)
            for k in ("format", "id"):
                del said[k]
            shutil.copy(video, os.path.join(c.rec, "it.mkv"))
            if kind == "anothers":
                open(os.path.join(c.rec, "it.json"), "w").close()
        # What another computer records into that folder, by a name that begins alike, and by the same one.
        for other in (".it.0badcafe.unfinished.mkv", ".it-2.1a2b3c4d.unfinished.mp4", "it-2.mp4"):
            shutil.copy(video, os.path.join(c.rec, other))
        if kind != "none":
            with open(c.state, "w") as f:
                f.writelines(f"{k}={v}\n" for k, v in said.items())
        if kind == "away":
            os.rename(c.rec, c.rec + "-away")
        elif kind == "stuck":
            os.chmod(c.rec, 0o500)
        before = tree(c)
        try:
            r = c.cli((mine if answer is not None else "") + (body or "do_record stop --discard; echo RC=$?"),
                      answer=answer or "", **more)
        finally:
            for d in (c.rec, c.rec + "-away"):
                if os.path.isdir(d):
                    os.chmod(d, 0o700)
        noted = os.path.join(c.run, "recordings-in-vm")
        calls = os.path.join(c.td, "calls")
        return {"c": c, "rc": r.returncode, "out": r.stdout, "err": r.stderr, "same": tree(c) == before,
                "state": os.path.exists(c.state), "left": left(c), "noted": open(noted).read() if os.path.exists(noted) else "",
                "asked": open(calls).read() if os.path.exists(calls) else ""}

    def tree(c):
        """Every file of the computer's recordings and its record, with what's in each."""
        out = {}
        for d in (c.rec, c.rec + "-away", c.run):
            for n in os.listdir(d) if os.path.isdir(d) else ():
                if os.path.isfile(os.path.join(d, n)):
                    out[os.path.join(d, n)] = open(os.path.join(d, n), "rb").read()
        return out

    def left(c):
        """What's there of what was this computer's."""
        d = c.rec if os.path.isdir(c.rec) else c.rec + "-away"
        return sorted(n.replace(RID, "ID") for n in os.listdir(d) if n not in (
            ".it.0badcafe.unfinished.mkv", ".it-2.1a2b3c4d.unfinished.mp4", "it-2.mp4"))
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", video], check=True, stdin=subprocess.DEVNULL)

        # Who may, and when.
        g = case("host", None)
        check("record stop --discard not at the user's own terminal: refused, saying whose it is, and nothing changes",
              g["rc"] == 9 and "in your own terminal (not through an agent)" in g["err"] and g["same"] and not g["asked"], g)
        g = case("none")
        check("...with no unfinished recording it says so, and asks nothing", g["rc"] == 0 and "nothing to give up" in g["out"]
              and "[y/N]" not in g["out"] and g["same"], g)
        g = case("going")
        check("...one that's being recorded isn't given up: record stop comes first", g["rc"] == 9 and g["same"]
              and "metacomputer record stop ends it and saves it" in g["err"] and "[y/N]" not in g["out"], g)
        got = {a: case("host", a) for a in ("n\n", "\n", "", "y", "yes\n")}
        got["env"] = case("host", "", ASSUME_YES="1")
        check("...anything but y and Return (no, Return alone, a terminal that's gone, ASSUME_YES in the environment) changes nothing",
              all(g["rc"] == 9 and "cancelled: nothing was changed" in g["err"] and g["same"] and "[y/N]" in g["out"]
                  for g in got.values()), got)

        # What goes, and what stays.
        g = case("host")
        check("a streamed one: it names the file and its size and asks; then its files, its log and its record are gone, and "
              "no other recording's", g["rc"] == 0 and "RC=0" in g["out"] and not g["state"] and g["left"] == []
              and f"deleted for good: {g['c'].file('unfinished', 'mkv')} (" in g["out"] and "gave up the recording 'it'" in g["out"]
              and len(os.listdir(g["c"].rec)) == 3 and not g["noted"] and "the VM's own video" not in g["out"], g)
        check("...the VM isn't asked for anything, and no event is sent", not g["asked"], g["asked"])
        r = g["c"].cli("do_record start it-3", "RECORD_TO=guest")
        check("...and the next recording can start", r.returncode == 0 and os.path.exists(g["c"].state), (r.returncode, r.stderr))
        g = case("guest")
        check("one the VM has: what came of it here goes, the VM's own video stays, and this Mac notes that only the VM has it",
              g["rc"] == 0 and not g["state"] and g["left"] == [] and g["noted"] == "yes it\n" and not g["asked"]
              and "the VM's own video of it, if it has one: /home/u/metacomputer-runs/manual/it.mp4" in g["out"], g)
        check("...it doesn't say that the VM may still be recording: that one had ended", "may still be recording" not in g["out"], g)
        g = case("unasked", body="FAKE_VM=down; do_record stop --discard; echo RC=$?")
        c = g["c"]
        on = os.path.exists(os.path.join(c.td, "records"))
        os.remove(os.path.join(c.rec, ".it.0badcafe.unfinished.mkv"))          # (another computer's, by the same name)
        r = c.cli("do_record stop")
        check("...one whose VM couldn't be asked to stop: it says that the VM may still be recording, and what ends that",
              g["rc"] == 0 and "RC=0" in g["out"] and not g["state"] and "the VM may still be recording: it couldn't be asked to "
              "stop. Once it can be reached, metacomputer record stop ends that and copies the video" in g["out"], g)
        check("...and record stop does", on and r.returncode == 0 and not os.path.exists(os.path.join(c.td, "records"))
              and left(c) == ["it.mp4"], (on, r.returncode, r.stdout, r.stderr, left(c)))
        g = case("gone")
        check("...not once the VM doesn't have it any more", g["rc"] == 0 and not g["state"] and g["left"] == [] and not g["noted"]
              and "the VM's own video" not in g["out"], g)
        g = case("nothing")
        check("...and with nothing of it here it says that", g["rc"] == 0 and not g["state"] and g["left"] == []
              and "nothing of its video is on this Mac" in g["out"] and "deleted for good" not in g["out"], g)
        g = case("named")
        check("one that was checked and has its name keeps it: only this Mac's record goes", g["rc"] == 0 and not g["state"]
              and g["left"] == ["it.mp4", "it.stream.log"] and f"stays: {g['c'].rec}/it.mp4, which was checked" in g["out"], g)
        g = case("taken")
        check("...and what else is called that when it couldn't have it stays, and isn't taken for it", g["rc"] == 0
              and not g["state"] and g["left"] == ["it.mp4", "it.stream.log"] and "which was checked" not in g["out"]
              and "deleted for good" in g["out"], g)
        g, h = case("earlier"), case("anothers")
        check("an earlier version's goes by its own name; one with a description file is another computer's, and stays",
              g["rc"] == h["rc"] == 0 and not g["state"] and not h["state"] and g["left"] == [] and "it.mkv (" in g["out"]
              and h["left"] == ["it.json", "it.mkv", "it.stream.log"] and "deleted for good" not in h["out"], (g, h))

        # Its folder isn't there: the reason to have this.
        g = case("away", body="do_record stop")
        check("a recording whose folder isn't there: record stop says how to give it up", g["rc"] == 9 and g["same"]
              and "metacomputer record stop --discard gives the recording up, in your own terminal" in g["err"], g)
        g = case("away", body="do_record start next")
        check("...and so does record start, which waits for it", g["rc"] == 9 and g["state"]
              and "metacomputer record stop --discard gives it up, in your own terminal" in g["err"], g)
        g = case("away")
        c = g["c"]
        check("...given up, its record goes and nothing in that folder does, and it says that what was on screen can't be "
              "checked any more", g["rc"] == 0 and not g["state"] and g["left"] == [".it.ID.unfinished.mkv", ".it.ID.unfinished.mp4",
                                                                                     "it.stream.log"]
              and f"stays: what's in its folder, {c.rec}, which can't be read now" in g["out"]
              and "can't be checked any more" in g["out"] and "deleted for good" not in g["out"]
              and f"what's in {c.rec} stays as it is" in g["out"], g)
        elsewhere = os.path.join(c.td, "elsewhere")
        r = run_bash(cli_script(c.td, record_funcs(), STREAMING_VM + function(open(LIB_SH).read(), "daemonize")
                                + f'mkdir -p "{elsewhere}"; do_record start it; do_record stop',
                                cfg=f'RECORD_DIR="{elsewhere}"; RECORD_TO=guest; IMPORT_MIN_FREE_GB=0'), c.env, timeout=120)
        check("...so the next one can be made in another folder", r.returncode == 0 and "it.mp4" in os.listdir(elsewhere),
              (r.returncode, r.stderr))
        os.rename(c.rec + "-away", c.rec)
        r = c.cli("do_recordings")
        check("...and once the folder is there again, recordings names the file nothing here has a record of",
              f"{c.file('unfinished', 'mkv')}. No computer of this checkout has a record of it" in r.stdout, r.stdout)

        # What can't be deleted; a stream that goes on.
        g = case("stuck")
        check("a file that can't be deleted is named, the recording is given up all the same, and the command fails",
              g["rc"] == 9 and not g["state"] and "couldn't be deleted" in g["err"] and g["c"].file("unfinished", "mkv") in g["err"]
              and g["left"] == [".it.ID.unfinished.mkv", ".it.ID.unfinished.mp4", "it.stream.log"], g)
        # (The saver writes what it still has when it's asked to stop, as recording.py save does.)
        with open(os.path.join(td, "saver.py"), "w") as f:
            f.write("import fcntl, os, signal, sys, time\n"
                    "def last(*_):\n    open(sys.argv[3], 'ab').write(b'its last bytes')\n    os._exit(0)\n"
                    "signal.signal(signal.SIGTERM, last)\n"
                    "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\nfcntl.flock(fd, fcntl.LOCK_EX)\n"
                    "os.write(fd, str(os.getpid()).encode())\nopen(sys.argv[2], 'w').close()\n"
                    "time.sleep(60)\n")
        g = case("host", body=f'"$PY" "{td}/saver.py" "$RUN_DIR/manual-recording.stream" "$TD/on" "$RECORD_DIR/.it.{RID}.unfinished.mkv" >/dev/null 2>&1 &'
                 ' saver=$!; until [ -e "$TD/on" ]; do sleep 0.05; kill -0 $saver || break; done; do_record stop --discard; echo RC=$?;'
                 ' ! kill -0 $saver 2>/dev/null || echo STILL-SAVING')
        check("a stream that's still being saved is ended first, and nothing it wrote last is left", "RC=0" in g["out"]
              and "STILL-SAVING" not in g["out"] and not g["state"] and g["left"] == [], g)
    finally:
        shutil.rmtree(td, ignore_errors=True)


# lib/remote.py, as bin/metacomputer runs it for a computer of WHERE (a provider, or mac-host), whose answer to a restore is
# ANSWER: back; refused; gone (it failed, though what the computer had is gone); stuck (it's back, and the next step fails);
# unnoted (it's back, and noting that fails).
ELSEWHERE = r"""
import os, sys
lab, where, answer, run, did, *argv = sys.argv[1:]
sys.path.insert(0, os.path.join(lab, "lib"))
import recording, remote
from cloud.adapter import AdapterError
from hostkit import computer


def asked(vm, label):
    with open(did, "a") as f:
        f.write(f"RESTORE {vm} {label}\n")


class Stand:
    name, snapshot, delete_snapshot = where, None, None

    def restore(self, vm, label):
        asked(vm, label)
        if answer in ("refused", "gone"):
            e = AdapterError("it wasn't restored")
            e.replaced = answer == "gone"
            raise e
        return {"label": label}


def ask(s, verb, vm, action, label, **_):
    asked(vm, label)
    if answer == "refused":
        raise computer.Refused("it wasn't restored")
    return {}


def next_step(*_):
    if answer == "stuck":
        raise AdapterError("the step after it failed")


def broken(*_):
    raise OSError("a stand-in's")


remote.changes_computer = lambda a: False               # (the handoff's gate has its own suite, test_acting)
remote.settings_for = lambda vm: {"VM_NAME": vm, "RUN_DIR": run, "PROVIDER": where, "SSH_HOST": "mac1"}
remote.adapter_for, remote.check_recorded = (lambda s, st=None: Stand()), (lambda *a: None)
remote.read_state = lambda rd, *a: {"instance": "i-1"}
computer.ask = ask
if answer == "unnoted":
    recording.vm_gone = broken
for step in ("start_broker", "restart"):
    if hasattr(remote.hooks_for(where), step):
        setattr(remote.hooks_for(where), step, next_step)
sys.exit(remote.main(argv))
"""


def replaced_checks():
    """A recording that isn't finished when its VM is put back to its baseline, or its recordings are deleted in the VM for a
    new one: what stays of it then, what's said, and what `record stop` makes of it beside the VM there is now."""
    print("# a recording whose VM was replaced")
    td = tempfile.mkdtemp(prefix="mcomp-rec-replaced-")
    video, other, stream = (os.path.join(td, x) for x in ("white.mp4", "black.mp4", "white.mkv"))
    callers = "".join(function(open(CLI).read(), f) for f in ("finish_recording", "save_and_stop", "restore_from", "do_baseline"))
    # A VM that can't be asked (its SSH is gone), on a Mac whose runner says it runs: what `reset --discard-unsynced` is for.
    around = callers + r"""
vm_lock_or_die() { :; }; vm_change_lock() { :; }; expect_guard() { :; }; owners_check() { :; }
confirm() { printf '%s\n' "$1" >> "$TD/asked"; }; handoff_hold_unless_override() { :; }; stopped_or_die() { :; }; storage_release() { :; }; storage_py() { :; }
events_watcher_stop() { :; }; mc_clone_args() { :; }; build_over() { :; }; parse_flags() { :; }
vm_running() { return 0; }; vm_stop() { FAKE_VM=up; }
vm_exists() { [ "$1" != t ] || [ ! -e "$TD/no-vm" ]; }
runner_delete() { [ ! -e "$TD/undeletable" ] || return 1; : > "$TD/no-vm"; echo "DELETED $1" >> "$TD/did"; }
clone() { [ ! -e "$TD/uncloneable" ] || return 1; rm -f "$TD/no-vm"; echo "CLONED $2 $3" >> "$TD/did"; }; LUME=clone
do_start() { echo STARTED; }
sync_or_stop() { [ ! -e "$TD/came" ] || { mkdir -p "$LAB_ROOT/recordings/guest-runs/manual"
  cp "$TD/came" "$LAB_ROOT/recordings/guest-runs/manual/$(record_state name).mp4"; }; }
BASELINE_NAME=t-baseline
"""

    def computer(name, kind):
        """One with a recording called NAME that can't be finished now: KIND of its video is here."""
        c, t = Computer(os.path.join(td, name), os.path.join(td, name, "rec"), other), time.time()
        c.name, c.synced = name, os.path.join(c.td, "lab", "recordings", "guest-runs", "manual", name + ".mp4")
        said = {"format": 2, "id": RID, "name": name, "mode": "host" if kind == "streamed" else "guest", "dir": c.rec,
                "started": f"{t - 6:.2f}", "unsure": 0, "fps": 10, "quality": "standard", "stopping": f"{t - 1:.2f}",
                "ended": f"{t - 1:.2f}"}
        c.file = lambda what, ext="mp4": os.path.join(c.rec, f".{name}.{RID}.{what}.{ext}")
        open(c.file("unfinished"), "w").close()
        whole = open(video, "rb").read()
        if kind == "nothing":                                # (nobody has asked for its end yet)
            for k in ("stopping", "ended"):
                del said[k]
        elif kind == "part":
            with open(c.file("copying"), "wb") as f:
                f.write(whole[:-9])
        elif kind == "whole":                                # (it waits for ffmpeg)
            said["copied"] = 1
            with open(c.file("unfinished"), "wb") as f:
                f.write(whole)
        elif kind == "streamed":
            shutil.copy(stream, c.file("unfinished", "mkv"))
        with open(c.state, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in said.items())
        with open(os.path.join(c.run, "recordings-in-vm"), "w") as f:
            f.write("yes earlier\n")
        with open(os.path.join(c.run, "capture-shields.jsonl"), "w") as f:
            f.writelines(json.dumps({"event": ev, "id": "s1", "t": t - at}) + "\n" for ev, at in (("start", 5.9), ("end", 5.8)))
        return c

    def run(c, body, cfg="", **more):
        """BODY's exit status and words, what it did to VMs, and what this Mac keeps of the recording then."""
        did, asked = (os.path.join(c.td, x) for x in ("did", "asked"))
        for f in (did, asked):
            with contextlib.suppress(FileNotFoundError):
                os.remove(f)
        r = c.cli(around + body, cfg, **{"FAKE_VM": "down", "PATH": f"{c.td}/tools:/usr/bin:/bin:/usr/sbin:/sbin", **more})
        said = dict(x.split("=", 1) for x in open(c.state).read().splitlines()) if os.path.exists(c.state) else None
        return {"rc": r.returncode, "said": r.stderr, "went_on": "STARTED" in r.stdout, "stopped": "HUB-STOPPED" in r.stdout,
                "did": open(did).read().split("\n")[:-1] if os.path.exists(did) else [], "state": said, "left": files(c),
                "asked": open(asked).read() if os.path.exists(asked) else "",
                "noted": os.path.exists(os.path.join(c.run, "recordings-in-vm"))}

    def files(c):
        return [n for n in without_ids(os.listdir(c.rec)) if not n.endswith((".log", ".json"))]

    def finish(c):
        """What `metacomputer recordings` says of it now, and what `record stop` makes of it, with the VM there is now (whose
        video by that name is another one)."""
        listed = [x for x in c.cli("do_recordings").stdout.splitlines() if "unfinished:" in x]
        r = c.cli("do_record stop")
        calls = os.path.join(c.td, "calls")
        return {"listed": listed, "rc": r.returncode, "said": r.stderr, "state": os.path.exists(c.state), "left": files(c),
                "asked": os.path.exists(calls) and "desktop-record" in open(calls).read()}
    reset, baseline = "restore_from t-baseline baseline reset", "do_baseline"
    gone = "the VM doesn't have it any more"
    try:
        for path, colour in ((video, "white"), (other, "black"), (stream, "white")):
            subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", f"color={colour}:s=64x64:d=5:r=10", "-c:v", "libx264",
                            "-pix_fmt", "yuv420p", path], check=True, stdin=subprocess.DEVNULL)
        cleared = 'gssh() { case "$*" in *"rm -rf"*) return 0 ;; esac; return 255; }\n' + baseline

        def case(how, kind):
            c = computer(f"{how}-{kind}", kind)
            if how != "reset":                               # the copy before it brought the whole of it
                shutil.copy(video, os.path.join(c.td, "came"))
            first = run(c, {"reset": reset, "copied": reset, "cleared": cleared}[how])
            before = open(c.state, "rb").read() if os.path.exists(c.state) else None
            again = c.cli("recordings_gone")
            same = (again.returncode, again.stdout, again.stderr) == (0, "", "") and before == (
                open(c.state, "rb").read() if os.path.exists(c.state) else None)
            return c, first, same, finish(c) if first["state"] else None
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            wanted = [(how, kind) for how in ("reset", "copied", "cleared") for kind in ("nothing", "part", "whole", "streamed")]
            got = dict(zip(wanted, pool.map(lambda w: case(*w), wanted)))
        check("reset, and baseline, go on with a recording that can't be finished now", all(
            f["rc"] == 0 and f["went_on"] and "could not finish the recording" in f["said"]
            and (f["did"] == ["DELETED t", "CLONED t-baseline t"] if how != "cleared"
                 else "DELETED t" not in f["did"] and f["did"][-1] == "CLONED t t-baseline")
            for (how, _), (_, f, _, _) in got.items()), {k: v[1] for k, v in got.items()})
        some = {k: got[k] for k in got if k[1] == "nothing"}
        check("...nothing of it had come here: its record and its name are free again, and it says that, or where the copy is "
              "that was made just before", all(f["state"] is None and f["left"] == [] and not f["noted"] and gone in f["said"]
                                               and "wasn't finished" in f["said"] and (
                                                   c.synced in f["said"] if how != "reset" else "nothing of it came" in f["said"])
                                               for (how, _), (c, f, _, _) in some.items()), {k: v[1] for k, v in some.items()})
        c = got["reset", "nothing"][0]
        r = c.cli(f"do_record start {c.name}", "RECORD_TO=guest")
        check("...so the next one can have it", r.returncode == 0 and os.path.exists(c.state), (r.returncode, r.stderr))
        some = {k: got[k] for k in got if k[1] == "part"}
        check("...a part of it had: that stays, and it says how to finish it", all(
            f["state"] and f["state"].get("gone") == "1" and f["state"]["ended"] and not f["noted"]
            and f["left"] == [f".{c.name}.copying.mp4", f".{c.name}.unfinished.mp4"] and gone in f["said"]
            and "`metacomputer record stop` finishes it with what came here" in f["said"] and (c.synced in f["said"]) == (how != "reset")
            for (how, _), (c, f, _, _) in some.items()), {k: v[1] for k, v in some.items()})
        check("...and record stop finishes it with that, never with what the VM there is now has by that name, black where a "
              "secret was on screen", all(
                  "have it any more, and not all of it came here" in z["listed"][0] and z["rc"] != 0 and not z["asked"]
                  and "what arrived is kept" in z["said"] and gone in z["said"] and "in the VM" not in z["said"]
                  and not z["state"] and z["left"] == [c.name + ".mp4"]
                  and luma(os.path.join(c.rec, c.name + ".mp4"), 0.5) < 40 and luma(os.path.join(c.rec, c.name + ".mp4"), 4.5) > 200
                  for c, _, _, z in some.values()), {k: v[3] for k, v in some.items()})
        some = {k: got[k] for k in got if k[1] in ("whole", "streamed")}
        check("...all of it had, or it was streamed here: nothing is lost, so it isn't mentioned, and record stop finishes it",
              all(f["state"] and gone not in f["said"] and "nothing of it came" not in f["said"] and not f["noted"]
                  and "Nothing of it is lost" in z["listed"][0] and z["rc"] == 0 and not z["state"] and z["left"] == [c.name + ".mp4"]
                  and luma(os.path.join(c.rec, c.name + ".mp4"), 4.5) > 200 for c, f, _, z in some.values()),
              {k: (v[1], v[3]) for k, v in some.items()})
        check("...and asked again, it changes nothing and says nothing", all(v[2] for v in got.values()),
              {k: v[2] for k, v in got.items()})

        # A computer elsewhere is put back to a checkpoint by its provider, or by the Mac it's on.
        from cloud import registry
        there = {f: (os.path.basename(os.path.dirname(path)), path)
                 for path in sorted(glob.glob(os.path.join(LAB, "providers", "*", "cli.sh")))
                 for f in re.findall(r"^(pv_\w+_snapshot)\(\) \{", open(path).read(), re.M)}
        can = {p for p in registry.PROVIDERS if "checkpoint" in getattr(registry.hooks(p), "COMMANDS", {})}
        then = {p for p in can if any(hasattr(registry.hooks(p), step) for step in ("start_broker", "restart"))}
        there["hosted_snapshot"] = "mac-host", CLI
        cli = open(CLI).read()

        def hooked(hook, c, remote_py, call, **env):
            """HOOK's CALL, with REMOTE_PY (bash) for what it asks lib/remote.py."""
            return run(c, function(cli, "unsynced_note") + function(open(there[hook][1]).read(), hook)
                       + hook.replace("_snapshot", "_wait_desktop") + """() { :; }
MC_REMOTE=1; mc_cmd() { echo "metacomputer --vm t"; }; hub_stop() { echo HUB-STOPPED; }; view_tunnel_close() { :; }
remote_can_ask() { :; }; remote_where() { echo there; }; ckpt_name() { :; }; parse_flags() { REST=("$@"); }
""" + f"remote_py() {{ {remote_py}; }}\n{hook} {call} && echo STARTED", **env)

        def away(hook, answer, kind="nothing", named=False):
            where = there[hook][0]
            c = computer(f"{where}-{answer}-{kind}", kind)
            lab = os.path.join(c.td, "lab")
            own = os.path.join(lab, "config", "vms", "t.env")
            os.makedirs(os.path.dirname(own))
            os.symlink(os.path.join(LAB, "providers"), os.path.join(lab, "providers"))
            for path_, text in ((own, "VM_NAME=t\n"), (os.path.join(c.td, "elsewhere.py"), ELSEWHERE)):
                with open(path_, "w") as f:
                    f.write(text)
            return hooked(hook, c, f'"$PY" "$TD/elsewhere.py" "$LAB_ROOT" {where} {answer} "$RUN_DIR" "$TD/did" "$@"',
                          "restore before", **({"MCOMP_CONFIG": own} if named else {}))
        wanted = [(h, answer) for h in there for answer in ("back", "refused", "gone", "stuck")
                  if (answer != "gone" or there[h][0] in can) and (answer != "stuck" or there[h][0] in then)]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            got = dict(zip(wanted, pool.map(lambda w: away(*w), wanted)))
        check("a computer elsewhere is asked for its recording first, then put back", len(can) >= 3 and len(then) >= 2
              and {w for w, _ in there.values()} == can | {"mac-host"} and all(
                  f["did"] == ["RESTORE t before"] and "could not finish the recording" in f["said"] for f in got.values()),
              (can, then, there, got))
        some = {k: f for k, f in got.items() if k[1] != "refused"}
        check("...once it's back, the same is noted and said, though the next step fails, or the restore itself did after what "
              "the computer had was gone", all(f["state"] is None and gone in f["said"] and not f["noted"]
                                               and f["went_on"] == (answer == "back") for (_, answer), f in some.items()), some)
        some = {k: f for k, f in got.items() if k[1] == "refused"}
        check("...and not when it isn't put back: it still has what it had", len(some) == len(there) and all(
            f["state"] and "gone" not in f["state"] and f["noted"] and gone not in f["said"] and not f["went_on"]
            for f in some.values()), some)
        f, g = away("hosted_snapshot", "back", "part", named=True), away("hosted_snapshot", "unnoted")
        check("...what it says to run is that computer's command, and a note that can't be made doesn't stop the restore",
              f["state"]["gone"] == "1" and f["went_on"] and "`metacomputer --vm t record stop` finishes it with what came here"
              in f["said"] and g["went_on"] and g["state"] and "couldn't note that t doesn't have its recordings any more (OSError)"
              in g["said"] and "a stand-in's" not in g["said"], (f, g))

        # What isn't copied before a computer is replaced is in the question. (What is: the sync checks, reset().)
        def here(command, runs):
            c = computer(f"asks-{command.replace(' ', '-')}-{runs}", "nothing")
            return run(c, "".join(function(cli, f) for f in ("unsynced_note", command.split()[0])) + f"""
vm_running() {{ return {int(not runs)}; }}; restore_from() {{ :; }}; ckpt_name() {{ :; }}; parse_flags() {{ REST=("$@"); }}
mc_cmd() {{ echo "metacomputer --vm t"; }}; CKPT_PREFIX=t-ckpt-
{command}""")["asked"]
        asks = {(command, runs): here(command, runs) for command in ("do_reset", "do_restore before") for runs in (True, False)}
        asks.update({(hook, False): f["asked"] for (hook, answer), f in got.items() if answer == "back"})
        check("the question says which recordings aren't copied first, and what copies them: a stopped VM's, and those of any "
              "computer elsewhere", len(asks) == 4 + len(there) and all(
                  "are kept" in q and q.count("\n") == 1 and all((words in q) != runs for words in (
                      "recordings still inside it are not copied", "run metacomputer --vm t recordings --sync first"))
                  for (_, runs), q in asks.items()), asks)

        def taken(hook, call):
            """CALL makes a checkpoint there while a desktop recording runs."""
            c = computer(f"{there[hook][0]}-{call.split()[0]}", "streamed")
            return hooked(hook, c, """[ "$4" != create ] || { echo '{"seconds": 1}'
  echo "CREATE $5$([ ! -s "$RUN_DIR/manual-recording" ] || echo ', and it records')" >> "$TD/did"; }""", call,
                          FAKE_VM="up", PATH=os.environ["PATH"])
        wanted = [(hook, call) for hook in there if there[hook][0] in can for call in ("checkpoint before", "baseline")]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            got = dict(zip(wanted, pool.map(lambda w: taken(*w), wanted)))
        check("where making a checkpoint or a baseline stops the computer, its desktop recording is finished first; where the "
              "computer goes on, so does the recording", any(f["stopped"] for f in got.values()) and all(
                  f["went_on"] and (f["state"] is None) == f["stopped"] and f["did"] == [
                      f"CREATE {call.split()[-1]}" + ("" if f["stopped"] else ", and it records")]
                  for (_, call), f in got.items()), got)

        # What stops it, or keeps the VM's recordings where they are.
        got = {}
        for what, body, mark in (("undeletable", reset, "undeletable"), ("uncleared", baseline, None),
                                 ("uncloneable", reset, "uncloneable")):
            for kind in ("nothing", "part"):
                c = computer(f"{what}-{kind}", kind)
                before = open(c.state).read()
                if mark:
                    open(os.path.join(c.td, mark), "w").close()
                f = run(c, body)
                got[what, kind] = f, before
        kept = {k: v for k, v in got.items() if k[0] != "uncloneable"}
        check("a VM that isn't deleted, or keeps its recordings when it's asked to delete them, still has them: this Mac's record "
              "says so as before", all(f["state"] and "gone" not in f["state"] and f["noted"] and gone not in f["said"]
                                       and f["rc"] == (0 if what == "uncleared" else 9) for (what, _), (f, _) in kept.items()), kept)
        f, g = got["uncloneable", "nothing"][0], got["uncloneable", "part"][0]
        check("...and one that's deleted before its copy can't be made is gone all the same", f["rc"] == g["rc"] == 9
              and f["did"] == g["did"] == ["DELETED t"] and f["state"] is None and g["state"]["gone"] == "1"
              and gone in f["said"] and gone in g["said"], (f, g))

        # The folder of the recording isn't there (its drive); and a record this Mac can't write.
        c = computer("away", "nothing")
        os.rename(c.rec, c.rec + "-away")
        r = c.cli("recordings_gone")
        os.rename(c.rec + "-away", c.rec)
        said = open(c.state).read()
        check("a recording whose folder isn't there may have come: its record stays", "gone=1" in said and "late=1" in said
              and "`metacomputer record stop` finishes it" in r.stderr and files(c) == [".away.unfinished.mp4"], (r.stderr, said))
        c = computer("named", "part")
        r = c.cli("recordings_gone", MCOMP_CONFIG=os.path.join(c.td, "lab", "config", "vms", "t.env"))
        w = computer("waits", "nothing").cli('mc_cmd() { echo "metacomputer --vm t"; }\ndo_record stop', FAKE_VM="down")
        check("what it says to run is this computer's command, as in record stop's own words",
              "`metacomputer --vm t record stop` finishes it with what came here" in r.stderr
              and "(metacomputer --vm t status says why). Once it can, metacomputer --vm t record stop finishes it" in w.stderr,
              (r.stderr, w.stderr))
        c = computer("locked", "part")
        before = open(c.state).read()
        os.chmod(c.run, 0o500)
        try:
            f = subprocess.run([sys.executable, REC, "vm-gone", c.state, "--copies", c.td], capture_output=True, text=True)
            r = c.cli("recordings_gone; echo WENT-ON")
        finally:
            os.chmod(c.run, 0o700)
        check("a record that can't be written: it says so, and the reset goes on", f.returncode == 1 and "can't write" in f.stderr
              and not f.stdout and "WENT-ON" in r.stdout and "can't write" in r.stderr and open(c.state).read() == before,
              (f, r.stdout, r.stderr))

        # Every command after which a VM doesn't have its recordings any more says so to lib/recording.py.
        lost = {}
        for path in [CLI, os.path.join(LAB, "scripts", "vm-commands.sh"), os.path.join(LAB, "scripts", "build-vm.sh"),
                     *sorted(glob.glob(os.path.join(LAB, "providers", "*", "cli.sh")))]:
            lines = open(path).read().splitlines()
            for i, line in enumerate(lines):
                if re.search(r'runner_delete "\$(VM_NAME|v|vm)"|gssh ops \'rm -rf ~/metacomputer-runs/\*\' ', line) and (
                        not line.lstrip().startswith("#")):
                    lost[f"{os.path.relpath(path, LAB)}: {line.strip()[:70]}"] = any("recordings_gone" in x for x in lines[i:i + 14])
        check("reset, restore, baseline, build --replace and vm delete note it for a VM on this Mac", len(lost) >= 4
              and all(lost.values()), lost)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def last_steps_checks():
    """What `record stop`'s last steps leave when one of them goes wrong (lib/recording.py blank, publish)."""
    print("# a recording's last steps, when one goes wrong")
    import argparse
    import errno
    import recording
    td = tempfile.mkdtemp(prefix="mcomp-rec-last-")
    rec, away, tools, shields = (os.path.join(td, x) for x in ("rec", "away", "tools", "shields.jsonl"))
    for d in (rec, tools):
        os.makedirs(d)
    video, now = os.path.join(td, "white.mp4"), time.time()
    env = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "run"), PATH=tools + os.pathsep + os.environ["PATH"])

    def stand_in(tool, text):
        with open(os.path.join(tools, tool), "w") as f:
            f.write("#!/bin/bash\n" + text)
        os.chmod(f.name, 0o755)

    def program(patch=""):
        """recording.py, for a command line (PATCH: with this done to it first)."""
        return [REC] if not patch else ["-c", "import sys; sys.path.insert(0, sys.argv.pop(1)); import capture_gate, "
                                        f"recording\n{patch}\nsys.exit(recording.main())", os.path.join(LAB, "lib")]

    def blank(name, again=False, patch=""):
        """A five-second recording a secret was on screen during, blanked (AGAIN: what's left of it, once more): its exit
        status, what it said, what's left."""
        f = private(rec, name, ext="mp4")
        if not again:
            shutil.copy(video, f)
        r = subprocess.run([sys.executable, *program(patch), "blank", f, "--shields", shields, "--started", f"{now - 6:.2f}",
                            "--ended", f"{now - 1:.2f}", "--min-free-gb", "0"], capture_output=True, text=True, env=env,
                           timeout=120)
        return r.returncode, r.stderr, sorted(n for n in os.listdir(rec if os.path.isdir(rec) else away) if name in n)
    try:
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=5:r=10", "-c:v", "libx264",
                        "-pix_fmt", "yuv420p", video], check=True, stdin=subprocess.DEVNULL)
        with open(shields, "w") as f:
            for ev, t in (("start", now - 5), ("end", now - 4)):
                f.write(json.dumps({"event": ev, "id": "s1", "t": t}) + "\n")

        stand_in("ffmpeg", 'printf "not a video" > "${!#}"\n')
        got = blank("bad")
        check("a blanked copy that isn't a video when ffmpeg is done: nothing of it is left, whatever becomes of the recording",
              got[0] == 5 and got[2] == [], got)
        os.remove(os.path.join(tools, "ffmpeg"))

        # A program that's here and doesn't run (an upgrade that broke it) says nothing about the recording: it waits, as it
        # does without one. One that runs, and fails on this recording, does.
        real = {tool: shutil.which(tool) for tool in ("ffmpeg", "ffprobe")}
        aborts, killed, fails = "kill -ABRT $$\n", "kill -KILL $$\n", "exit 1\n"
        only = lambda when, text, tool: f'case "$*" in {when}) {text.strip()} ;; esac\nexec "{real[tool]}" "$@"\n'     # noqa: E731
        got = {}
        for name, how in (("both", {"ffmpeg": aborts, "ffprobe": aborts}), ("ffmpeg-aborts", {"ffmpeg": aborts}),
                          ("ffmpeg-killed", {"ffmpeg": killed}), ("ffmpeg-fails", {"ffmpeg": fails}),
                          ("ffprobe-fails", {"ffprobe": fails}),
                          ("ffprobe-later", {"ffprobe": only("*blanking*|-version", aborts, "ffprobe")})):
            for tool, text in how.items():
                stand_in(tool, text)
            got[name] = blank(name)
            for tool in how:
                os.remove(os.path.join(tools, tool))
        check("ffmpeg or ffprobe is here and doesn't run: the recording stays as it is, to be blanked once it does, and it "
              "says what to do", all(v[0] == 3 and v[2] == [f".{n}.{RID}.unfinished.mp4"] and "brew reinstall ffmpeg" in v[1]
                                     and os.path.getsize(os.path.join(rec, v[2][0])) == os.path.getsize(video)
                                     for n, v in got.items()), got)
        got = {}
        for name, tool, how in (("no-video", "ffprobe", fails), ("no-blanking", "ffmpeg", fails),
                                ("nothing-made", "ffmpeg", "exit 0\n")):
            stand_in(tool, only("*unfinished*", how, tool))
            got[name] = blank(name)
            os.remove(os.path.join(tools, tool))
        check("...one that runs and fails on this recording: it couldn't be blanked, and it's removed",
              all(v[0] == 5 and v[2] == [] for v in got.values()), got)
        stand_in("ffprobe", only("*blanking*", "exec sleep 60\n", "ffprobe"))
        got = blank("slow", patch="recording.PROBE_S = 1")
        check("...and one that takes too long over the blanked copy: it waits too", got[0] == 3
              and got[2] == [f".slow.{RID}.unfinished.mp4"], got)
        os.remove(os.path.join(tools, "ffprobe"))

        # Its drive goes away meanwhile, with all that's on it: that says nothing about the recording, whichever step it's at.
        # (Once ffmpeg is done, for certain: until then its folder is looked at every FINALIZE_POLL seconds.)
        leaves, got, once_done = f'mv "{rec}" "{away}"', {}, "recording.FINALIZE_POLL = 60"
        made = f'"{real["ffmpeg"]}" "$@" && {leaves}\n'
        for name, tool, how, patch in (("drive-read", "ffprobe", only("*unfinished*", leaves + "; exit 1", "ffprobe"), ""),
                                       ("drive-runs", "ffmpeg", leaves + " && exec sleep 60\n", ""),
                                       ("drive-made", "ffmpeg", made, once_done),
                                       ("drive-look", "ffprobe", only("*blanking*", leaves + "; exit 1", "ffprobe"), "")):
            stand_in(tool, how)
            first, left = blank(name, patch=patch), os.path.isdir(away)
            os.remove(os.path.join(tools, tool))
            if left:
                os.rename(away, rec)
            got[name] = first, left, blank(name, again=True)
        check("its drive goes away as ffprobe reads it, as ffmpeg runs or is done, or as the blanked copy is looked at: it "
              "waits, and says why", all(left and first[0] == 3 and f".{n}.{RID}.unfinished.mp4" in first[2]
                              and "is the drive connected?" in first[1] and "removed" not in first[1]
                              for n, (first, left, _) in got.items()), got)
        check("...and it's blanked once that's back", all(again[0] == 0 and again[2] == [f".{n}.{RID}.unfinished.mp4"]
                                                          for n, (_, _, again) in got.items()), got)
        got = blank("io", patch="was = capture_gate.media_kind\ndef media_kind(p):\n    if 'blanking' in p:\n"
                                f"        raise OSError({errno.EIO}, 'the drive')\n    return was(p)\n"
                                "capture_gate.media_kind = media_kind")
        check("...so does one whose blanked copy the drive can't read", got[0] == 3 and got[2] == [f".io.{RID}.unfinished.mp4"]
              and "is the drive connected?" in got[1], got)
        shutil.copy(video, private(rec, "locked", ext="mp4"))
        os.chmod(rec, 0o500)
        try:
            got = blank("locked", again=True)
        finally:
            os.chmod(rec, 0o700)
        check("one that couldn't be blanked and can't be removed either isn't said to be, and it waits", got[0] == 3
              and got[2] == [f".locked.{RID}.unfinished.mp4"] and "removed" not in got[1], got)
        mkv, mp4, got = private(rec, "made"), private(rec, "made", ext="mp4"), {}
        subprocess.run(["ffmpeg", "-v", "error", "-i", video, "-c", "copy", mkv], check=True, stdin=subprocess.DEVNULL)
        for tool in ("ffprobe", "ffmpeg"):
            stand_in(tool, aborts)
            r = subprocess.run([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], capture_output=True, text=True,
                               env=env, timeout=120)
            got[tool] = r.returncode, "brew reinstall ffmpeg" in r.stderr, os.path.exists(mkv), os.path.exists(mp4)
            os.remove(os.path.join(tools, tool))
        check("...and with either, the stream isn't made into an MP4: the .mkv is kept, and it says why",
              got["ffprobe"] == got["ffmpeg"] == (1, True, True, False), got)
        got = {}
        for when, how, patch in (("runs", leaves + " && exec sleep 60\n", ""), ("done", made, once_done)):
            stand_in("ffmpeg", how)
            r = subprocess.run([sys.executable, *program(patch), "finalize", mkv, mp4, "--min-free-gb", "0"],
                               capture_output=True, text=True, env=env, timeout=120)
            os.remove(os.path.join(tools, "ffmpeg"))
            os.rename(away, rec)
            got[when] = r.returncode, r.stderr, os.path.getsize(mkv) > 1000
            with contextlib.suppress(FileNotFoundError):
                os.remove(mp4)
        check("...or its drive goes away as ffmpeg runs or is done: it says so, and nothing of files it can't see",
              all(v[0] == 1 and "is the drive connected?" in v[1] and "deleted" not in v[1] and "kept" not in v[1] and v[2]
                  for v in got.values()), got)

        # macOS doesn't let ffmpeg read or write a file (its privacy settings, a locked folder): ffmpeg ends as it does for a
        # signal it caught, so it's run once more, and then it says that, not "interrupted", which would come back each time.
        def finalized():
            r = subprocess.run([sys.executable, REC, "finalize", mkv, mp4, "--min-free-gb", "0"], capture_output=True, text=True,
                               env=env, timeout=120)
            left = os.path.exists(mkv), os.path.exists(mp4)
            with contextlib.suppress(FileNotFoundError):
                os.remove(mp4)
            return r.returncode, r.stderr, left

        def allowed(got, rc):
            return got[0] == rc and "Files and Folders" in got[1] and "interrupted" not in got[1]
        once, got = os.path.join(td, "once"), {}
        for name, how in (("denied", "exit 255"), ("a-signal", f'[ -e "{once}" ] || {{ : > "{once}"; exit 255; }}')):
            stand_in("ffmpeg", only("*unfinished*", how, "ffmpeg"))
            got[name] = [finalized()]
            with contextlib.suppress(FileNotFoundError):
                os.remove(once)
            got[name].append(blank(name))
            os.remove(os.path.join(tools, "ffmpeg"))
        denied, signalled = got["denied"], got["a-signal"]
        check("ffmpeg isn't allowed to read or write a file: the .mkv is kept, a recording to blank waits, and both say so",
              allowed(denied[0], 1) and denied[0][2] == (True, False) and allowed(denied[1], 3)
              and denied[1][2] == [f".denied.{RID}.unfinished.mp4"], denied)
        check("...and one that a signal ended is run again at once", signalled[0][0] == 0 and signalled[0][2] == (True, True)
              and signalled[1][0] == 0 and signalled[1][2] == [f".a-signal.{RID}.unfinished.mp4"], signalled)
        os.remove(once)
        # (By a clock that says that each run took 550 seconds.)
        twice, late, clock, path = os.path.join(td, "twice"), os.path.join(td, "late.mp4"), recording.time, os.environ["PATH"]
        stand_in("ffmpeg", f'[ "$1" != -version ] || exit 0\n[ -e "{once}" ] || {{ : > "{once}"; exit 255; }}\n: > "{twice}"\n'
                 'sleep 0.6\n: > "${@: -1}"\n')
        recording.time = argparse.Namespace(monotonic=lambda: clock.monotonic() + 550 * sum(map(os.path.exists, (once, twice))))
        os.environ["PATH"] = tools + os.pathsep + path
        try:
            got = recording.run_ffmpeg([], late, 0, recording.Interrupts(), seconds=600), os.path.exists(late)
        finally:
            recording.time, os.environ["PATH"] = clock, path
            os.remove(os.path.join(tools, "ffmpeg"))
        check("...with the whole time it may take, however late in its own the signal came", got == (None, True), got)
        shutil.copy(video, private(rec, "shut", ext="mp4"))
        os.chflags(rec, stat.UF_IMMUTABLE)
        try:
            got = finalized(), blank("shut", again=True)
        finally:
            os.chflags(rec, 0)
        check("...so does the real ffmpeg in a locked folder", allowed(got[0], 1) and got[0][2] == (True, False)
              and got[1][0] == 3 and got[1][2] == [f".shut.{RID}.unfinished.mp4"] and "interrupted" not in got[1][1], got)

        # A drive that keeps no rights: the recording gets its name all the same.
        real, f = os.chmod, private(rec, "plain", ext="mp4")
        shutil.copy(video, f)

        def refuses(*_a, **_k):
            raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
        os.chmod = refuses
        try:
            rc = recording.cmd_publish(argparse.Namespace(file=f, out=os.path.join(rec, "plain.mp4")))
        finally:
            os.chmod = real
        check("a drive that refuses to set a file's rights: the recording gets its name all the same", rc == 0
              and [n for n in os.listdir(rec) if "plain" in n] == ["plain.mp4"], (rc, os.listdir(rec)))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def probe_checks():
    """What ffprobe and ffmpeg are asked about a video, which may be the VM's to write, for `recordings`, `task finish`, a
    contact sheet and the steps of `record stop`: only about what is a video by its first bytes, told its format, given that
    file only, and what they answer is looked at."""
    print("# what ffprobe and ffmpeg are asked about a video")
    import recording
    td = tempfile.mkdtemp(prefix="mcomp-rec-probe-")
    tools, vids, asked = (os.path.join(td, x) for x in ("tools", os.path.join("lab", "recordings", "guest-runs"), "asked"))
    for d in (tools, vids):
        os.makedirs(d)
    clip, clip_mkv, other = (os.path.join(vids, n) for n in ("clip.mp4", "clip.mkv", "list.mp4"))
    path = os.environ["PATH"]

    def stand_in(tool, text):
        with open(os.path.join(tools, tool), "w") as f:
            f.write("#!/bin/bash\n" + text)
        os.chmod(f.name, 0o755)

    def questions():
        """What was asked since the last time, a line each."""
        got = open(asked).read().splitlines() if os.path.exists(asked) else []
        with contextlib.suppress(FileNotFoundError):
            os.remove(asked)
        return got

    def bounded(line, tool, fmt, file):
        """Whether a question to TOOL names the format and the one file it may open."""
        return line.startswith(tool) and f" -protocol_whitelist file -f {fmt} " in line and f" file:{file}" in line + " "

    def about(p):
        return (recording.probe_duration(p), recording.probe_audio(p), recording.probe_video(p), recording.probe_has_audio(p))
    try:
        for out in (clip, clip_mkv):
            subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=2:r=5", "-f", "lavfi", "-i",
                            "sine=duration=2", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", out], check=True,
                           stdin=subprocess.DEVNULL)
        with open(other, "w") as f:                        # (ffprobe and ffmpeg read this as the video it names)
            f.write("ffconcat version 1.0\nfile clip.mp4\n")
        for tool in ("ffprobe", "ffmpeg"):
            stand_in(tool, f'echo "{tool} $*" >> "{asked}"\nexec "{shutil.which(tool)}" "$@"\n')
        os.environ["PATH"] = tools + os.pathsep + path

        got, q = about(clip), questions()
        got_mkv, q_mkv = about(clip_mkv), questions()
        check("each question about a video names its format and that file, the only one ffprobe may open", all(
              g[0] and 1.8 <= g[0] <= 2.2 and g[1] and g[1]["codec"] == "aac" and g[1]["channels"] == 1 and g[2:] == (True, True)
              for g in (got, got_mkv)) and len(q) == len(q_mkv) == 4 and all(bounded(x, "ffprobe", "mov", clip) for x in q)
              and all(bounded(x, "ffprobe", "matroska", clip_mkv) for x in q_mkv), (got, got_mkv, q, q_mkv))
        got, q = about(other), questions()
        check("a file that isn't a video by its first bytes, whatever its name: ffprobe is never asked, and nothing is known "
              "of it", got == (None, None, False, None) and q == [], (got, q))

        # `recordings`, a contact sheet and the steps of record stop.
        r = run_bash(cli_script(td, ("do_recordings",), "do_recordings"))
        rows = {n: line for line in r.stdout.splitlines() for n in ("clip.mp4", "list.mp4") if line.endswith(n + "  ")}
        q = questions()
        check("recordings: a length for the video, none for the other file, and one question", r.returncode == 0
              and "2.0s" in rows.get("clip.mp4", "") and " ? " in rows.get("list.mp4", "") and len(q) == 1
              and bounded(q[0], "ffprobe", "mov", clip), (r.returncode, r.stdout, r.stderr, q))
        sheet = lambda f: run_bash(cli_script(td, ("abs_host_path", "do_contact_sheet"), f'do_contact_sheet "{f}"'))  # noqa: E731
        r, q = sheet(clip), questions()
        check("contact-sheet: ffmpeg is told the format and given that file only too", r.returncode == 0
              and open(clip[:-4] + "-contact.png", "rb").read(4) == b"\x89PNG" and len(q) == 2
              and bounded(q[0], "ffprobe", "mov", clip) and bounded(q[1], "ffmpeg", "mov", clip), (r.stderr, q))
        r, q = sheet(other), questions()
        check("...and a file that isn't a video goes to neither", r.returncode == 9 and "unreadable video" in r.stderr
              and q == [] and not os.path.exists(other[:-4] + "-contact.png"), (r.returncode, r.stderr, q))
        env = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "run"), MCOMP_STORAGE_HOME=os.path.join(td, "storage"))

        def step(*args):
            r = subprocess.run([sys.executable, REC, *args, "--min-free-gb", "0"], capture_output=True, text=True, env=env,
                               timeout=120)
            return r.returncode, [x for x in questions() if x.startswith("ffmpeg")], r.stderr
        made = private(vids, "made", ext="mp4")
        rc, q, err = step("finalize", clip_mkv, made)
        check("record stop: ffmpeg is told the stream's format and given that file only", rc == 0 and len(q) == 1
              and bounded(q[0], "ffmpeg", "matroska", clip_mkv) and os.path.getsize(made) > 1000, (rc, q, err))
        shutil.copy(other, os.path.join(vids, "fake.mkv"))
        os.remove(made)
        rc, q, err = step("finalize", os.path.join(vids, "fake.mkv"), made)
        check("...so a stream that is a list of other files doesn't become a video of theirs", rc == 1
              and not os.path.exists(made) and os.path.exists(os.path.join(vids, "fake.mkv")), (rc, q, err))
        shutil.copy(clip, made)
        now, shields = time.time(), os.path.join(td, "shields.jsonl")
        with open(shields, "w") as f:
            f.writelines(json.dumps({"event": ev, "id": "s1", "t": t}) + "\n" for ev, t in (("start", now - 2), ("end", now - 1)))
        rc, q, err = step("blank", made, "--shields", shields, "--started", f"{now - 2:.2f}", "--ended", f"{now:.2f}")
        check("...and so is one that's blanked", rc == 0 and len(q) == 1 and bounded(q[0], "ffmpeg", "mov", made), (rc, q, err))

        # What ffprobe answers may be the VM's to choose.
        got = {}
        for answer, rc in (("nan", 0), ("inf", 0), ("-3", 0), ("0", 0), ("1e999", 0), ("N/A", 0), ("", 0), ("5", 1)):
            stand_in("ffprobe", f"echo '{answer}'\nexit {rc}\n")
            got[answer] = recording.probe_duration(clip)
        check("a length that isn't a number above 0, or that ffprobe gives with an error, is no length",
              set(got.values()) == {None}, got)
        stand_in("ffprobe", "exec sleep 60\n")
        saved, recording.LENGTHS_S, t0 = recording.LENGTHS_S, 1, time.monotonic()
        try:
            length = recording.lengths()
            got = [length(clip) for _ in range(4)]
        finally:
            recording.LENGTHS_S = saved
        cli = open(CLI).read()
        check("the lengths of a list of videos have one time limit together: those past it aren't known, and that's all",
              got == [None] * 4 and time.monotonic() - t0 < 10 and recording.LENGTHS_S == 60
              and cli.count("recording.lengths()") == 2 and "probe_duration(" not in cli, (got, time.monotonic() - t0))
    finally:
        os.environ["PATH"] = path
        shutil.rmtree(td, ignore_errors=True)


def description_checks():
    """What a description file (.json beside a video; the VM's to write in what's synced from it) can cost: one that's too
    big, too deep or no description at all is a recording without one, for the listing, `record moments` and the listing
    `reset`, `restore` and `baseline` run before they delete anything."""
    print("# description files that aren't")
    import recording
    import tracemalloc
    td = tempfile.mkdtemp(prefix="mcomp-rec-desc-")
    lab, vm = os.path.join(td, "lab"), os.path.join(td, "vm", "run")
    runs = os.path.join(lab, "recordings", "guest-runs", "run")
    most = getattr(recording, "DESCRIPTION_MAX", 4 << 20)
    try:
        clip = os.path.join(td, "clip.mp4")
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "color=blue:s=32x32:d=1:r=5", clip], check=True)
        os.makedirs(vm)
        said = {"good": b'{"task": "SAID GOOD", "result": "PASS", "moments": [{"t": 1.5, "tool": "click", "what": "x=1"}, 7]}',
                "words": b'{"task": {"SAID": ["WORDS"]}, "result": [1], "moments": {"t": 1}}',
                "big": b'{"task": "SAID BIG", "x": "' + b" " * most + b'"}',
                "many": b'{"task": "SAID MANY", "x": [' + b"[]," * 1_100_000 + b"[]]}",
                "deep": b'{"task": "SAID DEEP", "x": ' + b"[" * 100_000 + b"]" * 100_000 + b"}",
                "long": b'{"task": "SAID LONG", "x": ' + b"9" * 5000 + b"}",
                "list": b'["SAID LIST"]', "utf8": b'{"task": "SAID \xff\xfe"}', "none": None}
        for name, text in said.items():
            shutil.copy(clip, os.path.join(vm, name + ".mp4"))
            if text is not None:
                with open(os.path.join(vm, name + ".json"), "wb") as f:
                    f.write(text)
        stubs = ('vm_running() { return 0; }\nvm_tar_copy() { mkdir -p "$1"; cp -R "$TD/vm/." "$1/"; }\n'
                 'vm_answer() { :; }\ncapture_excludes() { CAPTURE_EXCLUDES=""; }\ncapture_sweep() { :; }\ncapture_sweep_flag() { SWEEP_MEDIA=(); }\n')
        script = lambda body: cli_script(td, ("do_recordings", "sync_or_stop", "do_record"), stubs + body)     # noqa: E731
        env = {"MCOMP_EVENTS_DIR": os.path.join(td, "events")}
        r = run_bash(script("sync_or_stop reset; echo WENT-ON"), env, timeout=120)
        check("the copy before a reset goes on whatever the VM's description files hold", r.returncode == 0
              and "WENT-ON" in r.stdout and "Traceback" not in r.stderr, (r.returncode, r.stdout[-200:], r.stderr[-500:]))
        # In a folder of the Mac's, whatever put it there: a link and a pipe are never followed or waited for.
        with open(os.path.join(td, "elsewhere.json"), "w") as f:
            f.write('{"task": "SAID LINK"}')
        for name in ("link", "pipe", "folder"):
            shutil.copy(clip, os.path.join(runs, name + ".mp4"))
        os.symlink(os.path.join(td, "elsewhere.json"), os.path.join(runs, "link.json"))
        os.mkfifo(os.path.join(runs, "pipe.json"))
        os.mkdir(os.path.join(runs, "folder.json"))
        try:
            r = run_bash(script("do_recordings 50"), env, timeout=60)
            lines = {os.path.basename(m[1])[:-4]: line for line in r.stdout.splitlines()
                     if (m := re.search(r"  (\S+\.mp4)  ", line + "  "))}
            why = (r.returncode, r.stdout[-1500:], r.stderr[-500:])
        except subprocess.TimeoutExpired:
            lines, why = {}, "the listing never ended"
        bad = [n for n in (*said, "link", "pipe", "folder") if n not in ("good", "words")]
        check("the listing names every recording, with a good description's words", "SAID GOOD [PASS]" in lines.get("good", "")
              and set(lines) == {*said, "link", "pipe", "folder"}, why)
        for name in bad:
            check(f"...and shows one whose description is {name} as one without", name in lines and "SAID" not in lines[name],
                  lines.get(name, why))
        for name in ("good", "words", *bad):
            try:
                r = subprocess.run([sys.executable, REC, "moments", os.path.join(runs, name + ".json")], capture_output=True,
                                   text=True, timeout=20)
                got = (r.returncode, r.stdout, r.stderr[-400:])
            except subprocess.TimeoutExpired:
                got = (None, "", "it never ended")
            if name in bad:
                check(f"record moments, a description that's {name}: said in a line", got[0] == 1 and got[1] == ""
                      and got[2].count("\n") == 1 and "no description" in got[2], got)
            else:
                check(f"record moments, {name}: what can be read of it", got[0] == 0 and got[2] == ""
                      and ("0:01  click  x=1" in got[1] if name == "good" else "no key moments" in got[1]), got)
        r = run_bash(script(f'do_record moments "{runs}/good.json"; do_record moments "{runs}/good.mp4"'), env)
        check("record moments takes the video or its description file", r.stdout.count("0:01  click  x=1") == 2,
              (r.stdout, r.stderr[-300:]))
        many = os.path.join(runs, "many.json")
        tracemalloc.start()
        side, peak = recording.read_description(many), tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        check("a small file of a million values is refused before it's parsed (what it would take is never taken)",
              side is None and peak < 3 * os.path.getsize(many), (peak, os.path.getsize(many)))
    finally:
        shutil.rmtree(td, ignore_errors=True)


# The stand-in VM's side of a screenshot: what it sends is $SHOT_DIR/mode's.
SHOT_SSH = r"""#!/bin/bash
echo "$*" >> "$SHOT_DIR/asked"
here() { echo $$ > "$SHOT_DIR/pid.new"; mv "$SHOT_DIR/pid.new" "$SHOT_DIR/pid"; }
case "$(cat "$SHOT_DIR/mode")" in
  whole) cat "$SHOT_DIR/new.png" ;;
  nothing) exit 1 ;;
  words) echo "import: unable to open X server" ;;
  part) head -c 300 "$SHOT_DIR/new.png" ;;
  more) cat "$SHOT_DIR/new.png" "$SHOT_DIR/new.png" ;;
  endless) exec dd if=/dev/zero bs=1048576 count=200 2>/dev/null ;;
  stall) head -c 300 "$SHOT_DIR/new.png"; here; exec sleep 600 ;;
  wait) head -c 300 "$SHOT_DIR/new.png"; here
    while [ ! -e "$SHOT_DIR/go" ]; do sleep 0.1; done
    tail -c +301 "$SHOT_DIR/new.png" ;;
esac
"""


def png(w=64, h=48, first=b"IHDR", last=b"IEND"):
    """A whole PNG of noise (its first and last chunk under other names: not one)."""
    chunk = lambda kind, d: struct.pack(">I", len(d)) + kind + d + struct.pack(">I", zlib.crc32(kind + d))      # noqa: E731
    rows = b"".join(b"\0" + os.urandom(3 * w) for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(first, struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(last, b""))


def shot_checks():
    """`metacomputer shot`: a whole picture takes its place in one step, or what was there stays as it was, whatever the
    VM sends and whatever ends the command; at most so much, in so long, above the Mac's reserve."""
    print("\n# a screenshot: a whole picture in its place, or nothing changed")
    td = tempfile.mkdtemp(prefix="mcomp-shot-")
    pics, tools, run = (os.path.join(td, d) for d in ("pics", "tools", "run"))
    for d in (pics, tools, run):
        os.makedirs(d)
    with open(os.path.join(tools, "ssh"), "w") as f:
        f.write(SHOT_SSH)
    os.chmod(f.name, 0o755)
    new, before = png(), b"the picture that was there"
    with open(os.path.join(td, "new.png"), "wb") as f:
        f.write(new)
    out, shields = os.path.join(pics, "desk.png"), os.path.join(run, "capture-shields.jsonl")
    here = {"SHOT_DIR": td, "MCOMP_RUN_DIR": run, "MCOMP_MCP_HUB": "on", "PATH": tools + os.pathsep + os.environ["PATH"]}

    def gone(name):
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(td, name))

    def begin(mode, path=out, earlier=True, cfg="", **env):
        """`metacomputer shot PATH`, begun: the VM in MODE, a picture there already (or not)."""
        for n in ("pid", "go", "asked"):
            gone(n)
        with open(os.path.join(td, "mode"), "w") as f:
            f.write(mode)
        for n in os.listdir(pics):
            os.remove(os.path.join(pics, n))
        if earlier:
            with open(out, "wb") as f:
                f.write(before)
            os.chmod(out, 0o640)
        body = ('ssh_base() { SSH_ARGS=(x); }\ngssh() { shift; ssh -T x "$@"; }\numask 022\n'
                f'do_shot "{path}"; echo WENT-ON')
        script = cli_script(td, ["abs_host_path", "capture_gate", "dest_mkdir", "do_shot"], body, cfg=cfg)
        with open(os.path.join(td, "said"), "w") as said, open(os.path.join(td, "out"), "w") as o:
            return subprocess.Popen([sys.executable, "-c", "import os, signal, sys; signal.signal(signal.SIGINT, "
                                     "signal.SIG_DFL); os.execv('/bin/bash', ['/bin/bash', '-c', sys.argv[1]])", script],
                                    stdin=subprocess.DEVNULL, stdout=o, stderr=said, start_new_session=True,
                                    env=dict(os.environ, **here, **env))

    def end(p, seconds=60):
        """Its exit status (None: it was still at it after so long, and was stopped), its words, and its output."""
        try:
            rc = p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = None
        with contextlib.suppress(OSError, ValueError):
            pid = int(open(os.path.join(td, "pid")).read())
            if rc is None or not _ended(pid, 10):
                os.kill(pid, signal.SIGKILL)
                rc = None                            # (the VM's side went on by itself)
        return rc, open(os.path.join(td, "said")).read(), open(os.path.join(td, "out")).read()

    def untouched():
        """The picture that was there, as it was, and nothing beside it."""
        try:
            return os.listdir(pics) == ["desk.png"] and open(out, "rb").read() == before \
                and os.stat(out).st_mode & 0o777 == 0o640
        except OSError:
            return False
    try:
        rc, said, printed = end(begin("whole", earlier=False))
        check("shot: the picture, whole, with the rights any new file of yours gets", rc == 0 and out in printed
              and os.listdir(pics) == ["desk.png"] and open(out, "rb").read() == new and os.stat(out).st_mode & 0o777 == 0o644,
              (rc, said, os.listdir(pics)))
        rc, said, printed = end(begin("whole"))
        check("...in place of an earlier one, which keeps the rights it had", rc == 0 and os.listdir(pics) == ["desk.png"]
              and open(out, "rb").read() == new and os.stat(out).st_mode & 0o777 == 0o640, (rc, said, os.listdir(pics)))
        got = {}
        for mode in ("nothing", "words", "part", "more"):
            for earlier in (True, False):
                rc, said, printed = end(begin(mode, earlier=earlier))
                got[mode, earlier] = (bool(rc), untouched() if earlier else os.listdir(pics) == [], "DIE" in said, out in printed)
        check("what isn't one whole picture (nothing, an error's words, half of one, one and more) isn't saved: the command "
              "fails, the picture that was there is as it was, and nothing is left",
              all(v == (True, True, True, False) for v in got.values()), got)
        rc, said, printed = end(begin("endless"))
        check("a VM that sends without end is stopped at a limit; the picture that was there is as it was", rc and untouched()
              and "MiB" in said, (rc, said, os.listdir(pics)))
        t0 = time.monotonic()
        rc, said, printed = end(begin("stall", MCOMP_SHOT_WAIT="2"), 30)
        check("one that sends a part and then nothing is given up on after a while, the same way", rc and untouched()
              and time.monotonic() - t0 < 30, (rc, said, os.listdir(pics)))
        rc, said, printed = end(begin("whole", cfg="IMPORT_MIN_FREE_GB=100000000"))
        check("with too little free space left on this Mac nothing is asked of the VM, and it says which setting", rc
              and untouched() and "IMPORT_MIN_FREE_GB" in said and not os.path.exists(os.path.join(td, "asked")), (rc, said))

        # While it comes, and stopped then in every way there is.
        got = {}
        for how in ("INT", "TERM", "HUP", "KILL"):
            p = begin("wait")
            up = _until(lambda: os.path.exists(os.path.join(td, "pid")) or p.poll() is not None) and p.poll() is None
            rest = [n for n in os.listdir(pics) if n != "desk.png"]
            private = [n.startswith(".") and os.stat(os.path.join(pics, n)).st_mode & 0o777 == 0o600 for n in rest] == [True]
            kept = os.path.exists(out) and open(out, "rb").read() == before
            if up:
                (os.killpg if how in ("INT", "HUP") else os.kill)(p.pid, getattr(signal, "SIG" + how))
            rc, said, printed = end(p)
            got[how] = (up, private, kept, rc not in (0, None), _until(untouched, 20), "WENT-ON" in printed)
        check("until it's whole it's in a private file of yours alone; the command stopped meanwhile (Ctrl-C, SIGTERM, its "
              "terminal closed, a kill) leaves nothing of it, nor anything of the VM's side running",
              all(v == (True, True, True, True, True, False) for v in got.values()), got)

        # A secret on screen while it's taken, though none was before.
        got = {}
        for name, events in (("on screen now", ("start",)), ("on screen for a moment", ("start", "end"))):
            p = begin("wait")
            _until(lambda: os.path.exists(os.path.join(td, "pid")) or p.poll() is not None)
            with open(shields, "w") as f:
                for event in events:
                    f.write(json.dumps({"event": event, "id": "s1", "t": time.time(), "window_id": 7}) + "\n")
            open(os.path.join(td, "go"), "w").close()
            rc, said, printed = end(p)
            got[name] = (bool(rc), untouched(), "secret" in said, out in printed)
            os.remove(shields)
        check("a secret a site made that comes on screen while it's taken: refused, nothing saved",
              all(v == (True, True, True, False) for v in got.values()), got)

        # A path you name: a link leads to the file that gets the picture, as writing to it does; what isn't a file is
        # refused, before anything is asked of the VM.
        real, link = os.path.join(td, "elsewhere.png"), os.path.join(td, "link.png")
        with open(real, "wb") as f:
            f.write(before)
        os.symlink(real, link)
        rc, said, printed = end(begin("whole", path=link))
        ok = rc == 0 and os.readlink(link) == real and open(real, "rb").read() == new
        os.remove(real)
        rc2, said2, printed2 = end(begin("whole", path=link))
        check("a link: the file it points at gets the picture (made if it isn't there), and the link stays", ok and rc2 == 0
              and os.path.islink(link) and open(real, "rb").read() == new, (ok, rc, said, rc2, said2))
        os.mkfifo(os.path.join(td, "pipe.png"))
        os.mkdir(os.path.join(td, "folder.png"))
        ro, dangling = os.path.join(td, "ro.png"), os.path.join(td, "dangling.png")
        with open(ro, "wb") as f:
            f.write(before)
        os.chmod(ro, 0o444)
        os.symlink(os.path.join(td, "no-folder", "x.png"), dangling)
        got = {}
        for name in ("pipe.png", "folder.png", "ro.png", "dangling.png"):
            rc, said, printed = end(begin("whole", path=os.path.join(td, name)), 20)
            got[name] = (bool(rc), "DIE" in said, name in printed, os.path.exists(os.path.join(td, "asked")))
        check("a pipe, a folder, a file you may not write to and a link to nowhere: refused before the VM is asked, and left as "
              "they are", all(v == (True, True, False, False) for v in got.values()) and open(ro, "rb").read() == before
              and stat.S_ISFIFO(os.lstat(os.path.join(td, "pipe.png")).st_mode) and os.listdir(os.path.join(td, "folder.png")) == [],
              got)

        # One that was killed where nothing can clean up leaves its private file: the next in that folder removes it.
        dead = subprocess.Popen(["/usr/bin/true"])
        dead.wait()
        p = begin("wait", earlier=False)
        for n in (f".metacomputer-shot-{dead.pid}-0123abcd", f".metacomputer-shot-{os.getpid()}-0123abcd", ".mine"):
            open(os.path.join(pics, n), "w").close()
        _until(lambda: os.path.exists(os.path.join(td, "pid")) or p.poll() is not None)
        open(os.path.join(td, "go"), "w").close()
        end(p)
        left = os.listdir(pics)
        q = begin("whole", earlier=False)
        end(q)
        for n in left:
            open(os.path.join(pics, n), "w").close()
        sys.path.insert(0, os.path.join(LAB, "lib"))
        r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "shot.py"), out, "--min-free-gb", "0", "--",
                            "/bin/cat", os.path.join(td, "new.png")], capture_output=True, text=True, env=dict(os.environ, **here))
        check("the private file of one that was killed is removed by the next in that folder; one still at work's isn't, nor "
              "any other file", r.returncode == 0 and sorted(os.listdir(pics)) == [
                  f".metacomputer-shot-{os.getpid()}-0123abcd", ".mine", "desk.png"], (r.returncode, r.stderr, os.listdir(pics)))
        import shot
        whole = lambda b: shot.whole_png(io.BytesIO(b), len(b))         # noqa: E731
        at = new.index(b"IDAT") + 40
        got = {"whole": whole(new), "one pixel wide": whole(png(1, 1)), "a byte changed": whole(new[:at] + bytes([new[at] ^ 1]) + new[at + 1:]),
               "no end": whole(new[:-12]), "more after it": whole(new + b"\0"), "no header": whole(png(first=b"teXt")),
               "another end": whole(png(last=b"teXt")), "no picture": whole(new[:33] + new[-12:]), "no width": whole(png(0, 1)),
               "a chunk past the end": whole(new[:33] + b"\xff\xff\xff\xff" + new[37:]), "a JPEG": whole(b"\xff\xd8\xff" * 200),
               "empty": whole(b"")}
        check("a whole PNG is told from a cut, a changed and any other file", got == {k: k in ("whole", "one pixel wide") for k in got}, got)
    finally:
        os.chmod(os.path.join(td, "ro.png"), 0o644) if os.path.exists(os.path.join(td, "ro.png")) else None
        shutil.rmtree(td, ignore_errors=True)


def main():
    if not shutil.which("ffmpeg"):
        print("SKIP: ffmpeg is not installed")
        return 0
    tmp = tempfile.mkdtemp(prefix="mcomp-rec-")
    try:
        mp4 = os.path.join(tmp, "clip.mp4")
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=10",
                        "-t", "3", "-pix_fmt", "yuv420p", mp4], check=True)
        started = float(int(time.time()) - 30)   # the log keeps whole seconds
        ended = started + 20
        actions = os.path.join(tmp, "actions")
        day = time.strftime("%Y-%m-%d", time.localtime(started))
        write_log(os.path.join(actions, day, "100000-1.jsonl"), "showvm", [
            (ts(started - 60), "call", "list_windows", {}),                       # before: left out
            (ts(started + 2), "call", "launch_app", {"name": "inkscape"}),
            (ts(started + 5), "result", "launch_app", {}),                        # results: left out
            (ts(started + 7), "call", "type_text", {"text": {"redacted": True, "chars": 12}}),
            (ts(started + 9), "refused", "set_value", {"value": "x"}),
            (ts(started + 11), "call", "run_steps", {"steps": [{}, {}, {}]}),
            (ts(started + 13), "call", "vm_claude", {"action": "keys", "keys": {"redacted": True, "count": 3}}),
            (ts(ended + 60), "call", "list_windows", {}),                         # after: left out
        ])
        write_log(os.path.join(actions, day, "100001-2.jsonl"), "othervm", [
            (ts(started + 3), "call", "launch_app", {"name": "firefox"}),         # another VM: left out
        ])
        out = subprocess.run([sys.executable, REC, "sidecar", mp4, "--name", "clip", "--started", str(started),
                              "--ended", str(ended), "--fps", "30", "--quality", "high", "--mode", "host",
                              "--vm", "showvm", "--actions-dir", actions], capture_output=True, text=True)
        check("sidecar runs", out.returncode == 0, out.stderr)
        side = json.load(open(os.path.join(tmp, "clip.json")))
        check("file, settings and mode recorded",
              (side["file"], side["fps"], side["quality"], side["mode"], side["vm"]) == ("clip.mp4", 30, "high", "host", "showvm"))
        check("length from ffprobe", side["duration_s"] and abs(side["duration_s"] - 3.0) < 0.3, side["duration_s"])
        check("size and sha256", side["bytes"] == os.path.getsize(mp4) and len(side["sha256"]) == 64)
        ms = side["moments"]
        check("only this VM's calls inside the recording", [m["tool"] for m in ms] ==
              ["launch_app", "type_text", "set_value", "run_steps", "vm_claude"], [m["tool"] for m in ms])
        check("times are offsets into the video", [m["t"] for m in ms] == [2.0, 7.0, 9.0, 11.0, 13.0], [m["t"] for m in ms])
        check("summaries", ms[0]["what"] == "name=inkscape" and ms[1]["what"] == "text=<12 chars>"
              and ms[3]["what"] == "3 steps" and "keys=<3 items>" in ms[4]["what"], [m["what"] for m in ms])
        check("refused calls are marked", ms[2].get("refused") is True)
        check("log file listed for verification", side["action_log"]["files"] == [f"{day}/100000-1.jsonl"])
        listing = subprocess.run([sys.executable, REC, "moments", os.path.join(tmp, "clip.json")],
                                 capture_output=True, text=True).stdout
        check("moments listing", "0:02  launch_app  name=inkscape" in listing and "(refused)" in listing, listing)

        # A call the log records as sent and then ended without running: Cua Driver refusing it in bounded mode
        # (an error result), a shell run refused after its call was logged (status refused). Its moment says so,
        # as `actions show` does; a call that worked, or whose result came after the recording, stays plain.
        actions2 = os.path.join(tmp, "actions2")
        recs = [{"type": "start", "session": {"vm": "showvm"}},
                {"type": "call", "id": "c9.12", "tool": "launch_app", "args": {"name": "xfce4-terminal"}, "t": 2},
                {"type": "result", "id": "c9.12", "tool": "launch_app", "result": {"error": True, "images": 0}, "t": 2},
                {"type": "call", "id": "c10.13", "tool": "launch_app", "args": {"launch_path": "/usr/bin/mousepad"}, "t": 4},
                {"type": "result", "id": "c10.13", "tool": "launch_app", "result": {"error": False, "images": 0}, "t": 4},
                {"type": "call", "id": "c11.14", "tool": "click", "args": {"x": 1, "y": 2}, "t": 6},
                {"type": "result", "id": "c11.14", "tool": "click", "rpc_error": "the driver went away", "t": 6},
                {"type": "call", "id": "c12.15", "tool": "list_windows", "args": {}, "t": 8},
                {"type": "result", "id": "c12.15", "tool": "list_windows", "result": {"error": False}, "t": 30},
                {"type": "call", "id": "c13.16", "tool": "get_window_state", "args": {}, "t": 9}]   # no result yet
        write_raw = os.path.join(actions2, day, "100003-4.jsonl")
        os.makedirs(os.path.dirname(write_raw), exist_ok=True)
        with open(write_raw, "w") as f:
            for i, r in enumerate(recs):
                f.write(json.dumps(dict({k: v for k, v in r.items() if k != "t"}, seq=i,
                                        ts=ts(started + r.get("t", 0)))) + "\n")
        shell = os.path.join(actions2, day, "100004-5.jsonl")    # lib/vm_shell.py's records, its id always 1
        with open(shell, "w") as f:
            for i, r in enumerate([{"type": "start", "session": {"vm": "showvm"}},
                                   {"type": "call", "id": 1, "tool": "vm_shell", "args": {"script": {"redacted": True, "chars": 9}}},
                                   {"type": "result", "id": 1, "tool": "vm_shell",
                                    "result": {"status": "refused", "kind": "log", "error": True}}]):
                f.write(json.dumps(dict(r, seq=i, ts=ts(started + 10))) + "\n")
        out = subprocess.run([sys.executable, REC, "sidecar", mp4, "--name", "clip2", "--started", str(started),
                              "--ended", str(ended), "--fps", "30", "--quality", "high", "--mode", "host",
                              "--vm", "showvm", "--actions-dir", actions2], capture_output=True, text=True)
        side = json.load(open(os.path.join(tmp, "clip.json")))
        by = {(m["tool"], m["what"]): m for m in side["moments"]}
        term, mouse = by.get(("launch_app", "name=xfce4-terminal"), {}), by.get(("launch_app", ""), {})
        check("a call the driver refused (an error result) is marked, not listed as if it ran",
              out.returncode == 0 and term.get("error") is True and not term.get("refused"), side["moments"])
        check("…a call whose result is an RPC error too",
              by.get(("click", "x=1 y=2"), {}).get("error") is True, side["moments"])
        check("…a shell run refused after its call was logged is marked refused",
              by.get(("vm_shell", "script=<9 chars>"), {}).get("refused") is True, side["moments"])
        check("…while calls that worked, or have no result yet, stay plain",
              not any(m.get("error") or m.get("refused") for m in (mouse, by.get(("list_windows", ""), {}),
                                                                    by.get(("get_window_state", ""), {})))
              and len(side["moments"]) == 6, side["moments"])
        listing = subprocess.run([sys.executable, REC, "moments", os.path.join(tmp, "clip.json")],
                                 capture_output=True, text=True).stdout
        check("…and the listing shows each one's outcome",
              "launch_app (error)  name=xfce4-terminal" in listing and "vm_shell (refused)" in listing
              and "0:04  launch_app\n" in listing + "\n", listing)

        out = subprocess.run([sys.executable, REC, "sidecar", mp4, "--name", "clip", "--started", str(started),
                              "--ended", str(ended), "--fps", "20", "--quality", "standard", "--mode", "guest",
                              "--vm", "showvm"], capture_output=True, text=True)
        side = json.load(open(os.path.join(tmp, "clip.json")))
        check("without an action log: no moments, says why", out.returncode == 0 and side["moments"] == []
              and isinstance(side["action_log"], str))
        check("a silent video has no sound track", side.get("audio") is None, side.get("audio"))
        loud = os.path.join(tmp, "loud.mp4")
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=10",
                        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000", "-t", "2", "-ac", "2",
                        "-pix_fmt", "yuv420p", "-c:a", "aac", loud], check=True)
        subprocess.run([sys.executable, REC, "sidecar", loud, "--name", "loud", "--started", str(started),
                        "--ended", str(ended), "--fps", "10", "--quality", "high", "--mode", "host",
                        "--vm", "showvm"], capture_output=True, text=True)
        a = json.load(open(os.path.join(tmp, "loud.json"))).get("audio") or {}
        check("a video with sound: its track is described", (a.get("codec"), a.get("sample_rate"), a.get("channels"))
              == ("aac", 48000, 2), a)
        check("probe: a video has a length", subprocess.run([sys.executable, REC, "probe", mp4],
                                                         capture_output=True).returncode == 0)
        bad = os.path.join(tmp, "bad.mp4")
        open(bad, "wb").write(b"not a video")
        check("probe: not a video", subprocess.run([sys.executable, REC, "probe", bad],
                                                   capture_output=True).returncode == 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # The no-VM checks' free-space claims (finalize) go to a folder of their own, not this Mac's.
    claims = tempfile.mkdtemp(prefix="mcomp-rec-claims-")
    before = os.environ.get("MCOMP_STORAGE_HOME")
    os.environ["MCOMP_STORAGE_HOME"] = claims
    try:
        variant_checks()
        where_checks()
        save_checks()
        finalize_guard_checks()
        sync_guard_checks()
        record_cli_checks()
        stop_cut_short_checks()
        own_name_checks()
        starting_checks()
        two_computers_checks()
        only_in_vm_checks()
        deleted_with_checks()
        replaced_checks()
        discard_checks()
        last_steps_checks()
        probe_checks()
        description_checks()
        shot_checks()
        task_sync_checks()
    finally:
        if before is None:
            os.environ.pop("MCOMP_STORAGE_HOME", None)
        else:
            os.environ["MCOMP_STORAGE_HOME"] = before
        shutil.rmtree(claims, ignore_errors=True)
    if "--vm" in sys.argv:
        vm_tests()
        if "--wipe" in sys.argv:
            wipe_tests()
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(_RUN, ignore_errors=True)
    sys.exit(rc)
