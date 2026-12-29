#!/usr/bin/env python3
"""Desktop recordings on the Mac (`metacomputer record`): description files, streams, where they go.

The description file written beside each recording, the Mac's half of a streamed one, and what
`status` and `security` say about where recordings go.

  recording.py sidecar MP4 --name NAME --started EPOCH --ended EPOCH --fps N
                       --quality Q --mode guest|host --vm VM [--actions-dir DIR] [--ended-early] [--ended-late]
  recording.py moments MP4.json          print a recording's key moments
  recording.py probe FILE                print its length in seconds and its format, by its first bytes (exit 1 if it isn't
                                         a video, or can't be read)
  recording.py save OUT [--min-free-gb G] [--max-bytes N] [--idle-timeout S] [--timeout S]
                    [--running FILE] [--caller PID] -- CMD...
                                         run CMD (the SSH command that streams from the VM,
                                         RECORD_TO=host, or copies its video, RECORD_TO=guest) and
                                         save its output to OUT as it arrives
  recording.py starting STATE            whether the recording STATE describes is only starting: its `record start` is
                                         still at work, and the VM's recorder hasn't answered it (exit 0), or not (1)
  recording.py streaming STATE           whether the stream of the recording STATE describes is still being
                                         saved (exit 0) or not (1)
  recording.py end-stream STATE [--wait S] [--caller PID]
                                         wait S seconds for that stream to end, then end it (exit 1: it's still there)
  recording.py finalize MKV MP4 [--min-free-gb G] [--caller PID]
                                         the streamed .mkv as an MP4 (no re-encoding), only if
                                         the Mac keeps its reserve; exit 3 (MKV kept) if it can't
  recording.py unsynced DEST LISTING      what the VM's listing names that DEST doesn't have whole
                                         (before reset, restore or baseline deletes it)
  recording.py blank FILE --shields JSONL (--started EPOCH | --from-duration) --ended EPOCH [--uncertain S]
                    [--min-free-gb G] [--caller PID]
                                         the time ranges a capture shield covered (a secret on screen, the
                                         hub's record), blanked black in FILE; 5 if it can't be (FILE removed),
                                         3 if it can't be yet (no room, no ffmpeg that runs: FILE kept as it is)
  recording.py publish FILE OUT          FILE, checked, gets its own name OUT; never in place of another file (4)
  recording.py note STATE [--new] KEY=VALUE...
                                         what `record start` and `record stop` keep about a recording until
                                         it's finished, written whole (--new: a new one)
  recording.py here STATE                whether any of the video of the recording STATE describes is on this
                                         Mac, or may be (exit 0), or not (1)
  recording.py vm-gone STATE --copies DIR
                                         the VM doesn't have its recordings any more (it was deleted or replaced, or
                                         they were deleted in it): what's kept about them says so from then on.
                                         Prints what that means for one that wasn't finished (DIR: where
                                         recordings --sync copies to)
  recording.py files STATE [--delete]    the files there are of the recording STATE describes, which isn't finished, a
                                         line each; --delete: deletes them, and prints those that are still there.
                                         Exit 3: their folder can't be read
  recording.py capture [--max-bytes N] [--timeout S] -- CMD...
                                         CMD's output (a VM's answer), at most N bytes within S
                                         seconds: past either, CMD is stopped and nothing is printed

The sidecar (MP4 with .json in place of .mp4) says what the file is: when it
started and ended, its settings, size, length, sound track (if any) and SHA-256. When the signed action
log is on (ACTION_LOG=on), it also lists the log files that cover the recording
and its key moments: every tool call made on this VM while it was recording, with
its time in the video, so a moment can be found without watching it all
("0:42 launch_app inkscape"). Times are the Mac's clock, to about a second. A call
that didn't run is marked as the action log records it: `refused` (refused by a
guard on the Mac, or a shell run refused) or `error` (it came back as an error,
which includes Cua Driver's own refusals in bounded mode).

A recording has a private name (PRIVATE: .NAME.ID.unfinished.mkv and so on, 0600) beside where it will be until it
has been checked against what was on screen and blanked where needed: the stream, the copy from the VM, the MP4 and
the blanked one are all made there, and `publish` is the one step that gives it its own name. `save` (a copy),
`finalize` and `blank` stop when they're asked to, or when the command that runs them is gone however it ended
(--caller), and no ffmpeg outlives them (LEASH): they exit 7 with the private files kept, and `record stop` run again
goes on from there.

`save` is the Mac's half of a streamed recording (RECORD_TO=host, the default). What
arrives is on the Mac at once, out of reach of anything in the VM; the VM decides
how much it sends, so the copy stops, keeping what arrived, before the Mac's free
space falls below --min-free-gb (IMPORT_MIN_FREE_GB, as for every copy from the VM,
beside the space other operations have claimed) or past --max-bytes, or, with
--idle-timeout and --timeout (a guest-mode copy), when the VM goes quiet or takes too
long. `finalize` turns the stream into an MP4 only when the copy fits above that
reserve too (the VM chose the stream's size), claims that space while ffmpeg writes,
and stops ffmpeg if the free space nears the reserve anyway or its output passes its
limit; whatever stops it, the .mkv is kept as it is. `capture` reads the VM's short
answers (a listing, the recorder's reply) with a byte limit and a deadline, so a VM
that sends without end, or never answers, can't grow or stall the command.
"""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

GIB = 1 << 30
PROBE_S = 60                    # the longest ffprobe gets for a question about a recording that's being finished...
LENGTHS_S = 60                  # ...and for the lengths of all the videos of a listing or a task (lengths)
SAVE_CHECK_EVERY = 64 << 20     # bytes saved between free-space checks (and one before the first)
INTERRUPTED = 7                 # stopped before the end (a signal, the command that ran it gone): what there was is kept
STARTING_S = 600                # the longest a `record start` is taken to be at work (starting)
DESCRIPTION_MAX = 4 << 20       # a description file is some kB (a day of calls: a few MB); one from the VM can be anything
# A recording until it has been checked against what was on screen: a file of its owner's alone, beside where it will be.
# ID is the recording's own (id= in its computer's record of it): the computers whose recordings go to one folder never
# touch each other's files, whatever their names.
#   .NAME.ID.unfinished.EXT  the stream as it arrives (mkv), the MP4 made from it, or the VM's video once it's here whole
#                            (an empty .mp4 from its start on: the name is taken)
#   .NAME.ID.copying.mp4     the VM's video on its way here
#   .NAME.ID.blanking.EXT    the blanked video ffmpeg is writing
PRIVATE = re.compile(r"\.(?P<name>[A-Za-z0-9._-]{1,128})\.(?P<id>[0-9a-f]{8})\.(?P<what>unfinished|copying|blanking)"
                     r"\.(?P<ext>mkv|mp4)")

# Arguments worth showing in a moment, in order; the rest of a call is in the action log.
SHOW = ("app", "name", "bundle_id", "title", "url", "key", "keys", "action", "path", "role",
        "x", "y", "text", "value", "script")
STEP_LIST = ("steps", "actions")


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


def is_private(fn):
    """Whether a file's name says it's a recording that isn't finished (PRIVATE): never listed or described as one."""
    return PRIVATE.fullmatch(fn) is not None


def private_beside(path, what):
    """The private name for WHAT is being made of the video PATH, in its folder (.NAME.ID.blanking.mp4)."""
    folder, fn = os.path.split(path)
    m = PRIVATE.fullmatch(fn)
    name, ext = (f"{m['name']}.{m['id']}", "." + m["ext"]) if m else os.path.splitext(fn)
    return os.path.join(folder, f".{name}{'' if m else '.' + os.urandom(4).hex()}.{what}{ext}")


def settle(path):
    """What's in a file (or a folder: its names) is on the disk when this returns, as far as its file system can say:
    before anything else that held the same goes, so the Mac going down never leaves neither."""
    import secretmask
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            secretmask.on_disk(fd)
        finally:
            os.close(fd)


def watch_end(pid):
    """A kqueue that has an event once process PID has ended (the kernel's word: never about another process that got
    the same pid later), or None when it already has."""
    import select
    kq = select.kqueue()
    try:
        kq.control([select.kevent(pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                  fflags=select.KQ_NOTE_EXIT)], 0)
    except OSError:
        kq.close()
        return None
    return kq


class Interrupts:
    """What asks a program to stop while it works on a recording: a signal, or the end of the command that runs it
    (--caller PID, the shell's own pid: killed, it can't pass anything on). now() says whether one came; stopped: called
    at a signal, from its handler. leave(rc) is how the program ends: when it stopped for Ctrl-C, by that signal itself
    once everything is put away, so the shell that ran it ends too instead of going on with the next step."""

    def __init__(self, caller=0, stopped=None):
        self.caller, self.stopped = caller or 0, stopped
        self.signal, self.gone, self.kq, self.old = None, False, None, {}

    def __enter__(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            if signal.getsignal(sig) is not signal.SIG_IGN:      # (ignored: started to go on without its terminal)
                self.old[sig] = signal.signal(sig, self.came)
        if self.caller > 0:
            self.kq = watch_end(self.caller)
            self.gone = self.kq is None
        return self

    def came(self, sig, _frame=None):
        self.signal = self.signal or sig
        if self.stopped:
            self.stopped()

    def now(self):
        if self.kq is not None and not self.gone:
            self.gone = bool(self.kq.control(None, 1, 0))
        return self.gone or self.signal is not None

    def __exit__(self, *_):
        for sig, handler in self.old.items():
            signal.signal(sig, handler)
        if self.kq is not None:
            self.kq.close()

    def leave(self, rc):
        if rc == INTERRUPTED and self.signal == signal.SIGINT:
            end_by_sigint()
        return rc


def end_by_sigint():
    """This program ends as one that Ctrl-C ended (a shell goes on after one that exits by itself, whatever it says)."""
    with contextlib.suppress(OSError, ValueError):
        sys.stdout.flush()
        sys.stderr.flush()
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGINT)


# Runs the command after its first argument, a pipe's end nothing is ever written to: once whoever holds the other end
# is gone, however it ended (a kill it can't catch, too), the command is killed, and this with it: they're a process
# group of their own. What the command makes is its owner's alone.
LEASH = r"""
import _thread, os, signal, sys
fd = int(sys.argv[1])
os.set_inheritable(fd, False)
def held():
    try:
        while os.read(fd, 1):
            pass
    finally:
        os.killpg(0, signal.SIGKILL)
_thread.start_new_thread(held, ())
os.umask(0o077)
try:
    pid = os.posix_spawnp(sys.argv[2], sys.argv[2:], os.environ)
except OSError:
    os._exit(127)
rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
os._exit(rc if rc >= 0 else 128 - rc)
"""
# ffmpeg's exit status when a signal ended it, and the one it gives itself both for a signal it caught and for a file that
# macOS doesn't let it read or write ("Operation not permitted": its privacy settings, a locked file).
ENDED_BY_SIGNAL = {128 + s for s in (signal.SIGHUP, signal.SIGINT, signal.SIGKILL, signal.SIGTERM)}
CAUGHT_OR_DENIED = 255


def run_ffmpeg(args, out, min_free, stop, limit=None, seconds=None, quiet=False):
    """ffmpeg ARGS OUT, watched every FINALIZE_POLL seconds. None once it made OUT; else why there's none (OUT is
    deleted): "interrupted" (STOP: Interrupts; or something ended ffmpeg), "denied" (it isn't allowed to read or write one
    of its files), "space" (the Mac's free space came within FINALIZE_GUARD of MIN_FREE: writes nobody claimed),
    "unchecked" (it can't be read: a drive gone), "size" (OUT past LIMIT), "time" (a run took more than SECONDS),
    "missing" (no ffmpeg, or one that doesn't run) or "failed". Nothing of it runs once this returns, nor once this program
    is gone (LEASH)."""
    why = ffmpeg_once(args, out, min_free, stop, limit, seconds, quiet)
    if why == "denied" and not os.path.lexists(out):        # (or a signal it caught: that one is over, so it's run again)
        why = ffmpeg_once(args, out, min_free, stop, limit, seconds, quiet)
    return why


def ffmpeg_once(args, out, min_free, stop, limit, seconds, quiet):
    """One run of run_ffmpeg's, with SECONDS of its own. "denied": or a signal ffmpeg caught."""
    folder = os.path.dirname(os.path.abspath(out))
    until = time.monotonic() + seconds if seconds else None

    def room():
        try:
            return None if free_bytes(folder) >= min_free + FINALIZE_GUARD else "space"
        except OSError:
            return "unchecked"      # stop rather than write blind

    def look():
        if stop.now():
            return "interrupted"
        why = room()
        if why is None and limit is not None:
            with contextlib.suppress(OSError):
                why = "size" if os.lstat(out).st_size > limit else None
        return why or ("time" if until is not None and time.monotonic() >= until else None)

    held, end = os.pipe()
    proc, why = None, None
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", LEASH, str(held), "ffmpeg", *args, out],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL if quiet else None,
                                stderr=subprocess.DEVNULL if quiet else None, pass_fds=(held,), start_new_session=True)
        while proc.poll() is None and why is None:
            why = look()
            if why is None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=FINALIZE_POLL)
        if why is None and proc.returncode:
            # (One that doesn't run fails in many ways, a kill among them: macOS ends a program whose signature is broken.)
            import capture_gate
            why = ("interrupted" if stop.now() else
                   "missing" if proc.returncode == 127 or not capture_gate.runs("ffmpeg") else
                   "denied" if proc.returncode == CAUGHT_OR_DENIED else
                   "interrupted" if proc.returncode < 0 or proc.returncode in ENDED_BY_SIGNAL else room() or "failed")
        return why
    finally:
        os.close(held)
        os.close(end)
        if proc is not None and (proc.returncode is None or proc.returncode < 0):
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        if why is not None or proc is None or proc.returncode != 0:
            with contextlib.suppress(OSError):
                os.unlink(out)


def not_allowed():
    """What to say of an ffmpeg that ended twice as it does when macOS doesn't let it read or write a file."""
    return ("ffmpeg ended as it does when macOS doesn't let it read or write a file: System Settings > Privacy & Security > "
            "Files and Folders, or a locked file or folder")


def no_ffmpeg():
    """What to say of an ffmpeg (or the ffprobe that comes with it) that isn't here, or is and doesn't run."""
    return ("ffmpeg doesn't run on this Mac: brew reinstall ffmpeg" if shutil.which("ffmpeg") and shutil.which("ffprobe")
            else "ffmpeg isn't installed: brew install ffmpeg")


def unusable(made, source, stop):
    """Why a video ffmpeg has just made of SOURCE isn't taken for one: None when ffprobe reads its length, "failed" when it
    can't or there's none, "unread" when the file can't be read, or SOURCE is gone too (the drive they're on went away),
    "missing" when ffprobe isn't here or doesn't run, "slow" when it takes too long to tell, "interrupted" (STOP)."""
    import capture_gate
    why = "failed"
    try:
        kind = capture_gate.media_kind(made) if stat.S_ISREG(os.stat(made).st_mode) else None
        if capture_gate.video_length(made, kind, most=PROBE_S):
            return None
    except capture_gate.NotNow as e:
        why = "slow" if e.slow else "missing"
    except FileNotFoundError:
        pass
    except OSError:
        why = "unread"
    if why == "failed" and not os.path.exists(source):
        why = "unread"
    return "interrupted" if stop.now() else why


def ask_ffprobe(path, *show):
    """What ffprobe says of a recording (lib/capture_gate.py ask_ffprobe: told its format, given that file only), or None
    when it can't read it. capture_gate.NotNow when it couldn't tell."""
    import capture_gate
    return capture_gate.ask_ffprobe(path, capture_gate.media_kind(path), *show, most=PROBE_S)


def probe_duration(path, until=None, most=PROBE_S):
    """A video's length in seconds, or None when it can't be told: one that isn't a video by its first bytes, or that
    ffprobe can't read, or not in time (MOST seconds; UNTIL: when the time for several ends)."""
    import capture_gate
    try:
        length = capture_gate.video_length(path, capture_gate.media_kind(path), until=until, most=most)
    except (OSError, capture_gate.NotNow):
        return None
    return None if length is None else round(length, 2)


def lengths():
    """probe_duration for the videos of a list (a listing, a task's folder): each in capture_gate's PROBE_S, all of them in
    LENGTHS_S."""
    import capture_gate
    until = time.monotonic() + LENGTHS_S
    return lambda path: probe_duration(path, until, capture_gate.PROBE_S)


def probe_audio(path):
    """The first sound track's codec, rate and channels, or None for a silent video."""
    import capture_gate
    try:
        out = ask_ffprobe(path, "-select_streams", "a:0", "-show_entries", "stream=codec_name,sample_rate,channels", "-of", "json")
        st = (json.loads(out or "{}").get("streams") or [None])[0]
        if not st:
            return None
        return {"codec": st.get("codec_name"), "sample_rate": int(st.get("sample_rate") or 0),
                "channels": st.get("channels"), "source": "the VM's virtual sound card (VIRTUAL_AUDIO=on)"}
    except (OSError, ValueError, capture_gate.NotNow):
        return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_ts(ts):
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").timestamp() if ts else None
    except ValueError:
        return None


def describe(args):
    """A short, readable summary of a call's arguments (redacted text stays redacted)."""
    if not isinstance(args, dict):
        return ""
    parts = []
    for k in SHOW:
        v = args.get(k)
        if v is None or v == "":
            continue
        if isinstance(v, dict) and v.get("redacted"):
            v = f"<{v['count']} items>" if "count" in v and "chars" not in v else f"<{v.get('chars', '?')} chars>"
        v = str(v).replace("\n", " ")
        parts.append(f"{k}={v[:60] + '…' if len(v) > 60 else v}")
    for k in STEP_LIST:
        if isinstance(args.get(k), list):
            parts.append(f"{len(args[k])} {k}")
    return " ".join(parts)[:200]


def moments(actions_dir, vm, started, ended):
    """Tool calls on this VM between started and ended, from the action log."""
    found, files = [], []
    if not actions_dir or not os.path.isdir(actions_dir):
        return found, files
    days = {time.strftime("%Y-%m-%d", time.localtime(t)) for t in (started, ended)}
    for day in sorted(days):
        d = os.path.join(actions_dir, day)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".jsonl"):
                continue
            path = os.path.join(d, fn)
            if os.path.getmtime(path) < started - 2:
                continue
            used = False
            open_calls = {}   # call id -> its moment, until the call's result says how it ended
            try:
                with open(path, encoding="utf-8") as f:
                    for i, line in enumerate(f):
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(rec, dict):
                            continue
                        if i == 0:
                            if rec.get("type") != "start" or (rec.get("session") or {}).get("vm") != vm:
                                break
                            continue
                        if rec.get("type") == "result":
                            # The log's own record of how a call ended, as `actions show` reads it: refused (the
                            # shell refusing after the call was logged) or an error (the driver refusing it, in
                            # bounded mode for one, or failing). Such a call is never shown as one that ran.
                            m = open_calls.pop(json.dumps(rec.get("id")), None)
                            if m is not None:
                                res = rec.get("result") if isinstance(rec.get("result"), dict) else {}
                                if res.get("status") == "refused":
                                    m["refused"] = True
                                elif rec.get("rpc_error") or res.get("error"):
                                    m["error"] = True
                            continue
                        if rec.get("type") not in ("call", "refused"):
                            continue
                        t = parse_ts(rec.get("ts"))
                        if t is None or t < started - 1 or t > ended + 1:
                            continue
                        used = True
                        m = {"t": round(max(0.0, t - started), 1), "at": rec["ts"],
                             "tool": rec.get("tool"), "what": describe(rec.get("args")),
                             **({"refused": True} if rec["type"] == "refused" else {}),
                             "log": f"{day}/{fn}", "seq": rec.get("seq")}
                        found.append(m)
                        if rec["type"] == "call":
                            open_calls[json.dumps(rec.get("id"))] = m
            except OSError:
                continue
            if used:
                files.append(f"{day}/{fn}")
    found.sort(key=lambda m: (m["t"], m["log"], m["seq"] or 0))
    return found, files


def fmt_t(t):
    t = int(t)
    return f"{t // 3600}:{t // 60 % 60:02d}:{t % 60:02d}" if t >= 3600 else f"{t // 60}:{t % 60:02d}"


def cmd_sidecar(a):
    out = a.mp4[:-4] + ".json" if a.mp4.endswith(".mp4") else a.mp4 + ".json"
    length = probe_duration(a.mp4)
    if a.ended_late and length:
        a.ended = min(a.ended, a.started + length)
    found, files = moments(a.actions_dir, a.vm, a.started, a.ended)
    side = {
        "name": a.name,
        "kind": "desktop recording (metacomputer record)",
        "file": os.path.basename(a.mp4),
        "vm": a.vm,
        "mode": a.mode,
        "fps": a.fps,
        "quality": a.quality,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(a.started)),
        "ended_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(a.ended)),
        "duration_s": length,
        "audio": probe_audio(a.mp4),
        "bytes": os.path.getsize(a.mp4),
        "sha256": sha256(a.mp4),
        "clock": "the Mac's; moments are within about a second",
        **({"stream_ended_early": "the VM stopped sending before record stop (its recorder ended or was "
                                  "stopped, the VM went away, or the Mac's disk reached its reserve); the "
                                  "video covers what arrived until then"} if a.ended_early else {}),
        # (Said here, so nothing takes it for a time this Mac's clock measured: lib/events.py recording_event.)
        **({"end_estimated": "record stop had been interrupted, so this Mac's clock doesn't say when the recording ended: "
                             "ended_at is its start and the video's own length, or when record stop ran again"}
           if a.ended_late else {}),
        "action_log": ({"files": files, "verify": "metacomputer actions verify " + " ".join(files)} if files
                       else "none (ACTION_LOG=off, or no tool calls on this VM while recording)"),
        "moments": found,
    }
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(side, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, out)
    print(out)


def cmd_probe(a):
    import capture_gate
    d = probe_duration(a.file, most=capture_gate.PROBE_S)
    if d is None or d <= 0:
        return 1
    print(d, capture_gate.media_kind(a.file))


def settings_summary(env=None):
    """Where recordings go, for `metacomputer status` and `security` (bin/metacomputer record_env sets these)."""
    env = os.environ if env is None else env
    to = env.get("MCOMP_RECORD_TO") or "host"
    every = env.get("MCOMP_TASK_SYNC_INTERVAL") or "15"
    name = lambda v: v if v and len(v) <= 128 and all(c.isalnum() or c in "._-" for c in v) else None    # noqa: E731
    left = name(env.get("MCOMP_RECORDING_LEFT") or "")
    return {"desktop_to": to if to in ("host", "guest") else "invalid",
            "desktop_recording": name(env.get("MCOMP_RECORDING_NOW") or ""),
            **({"desktop_unfinished": left} if left else {}),        # one whose record stop was cut short
            # seconds between copies of a task's finished recording turns; 0 = only at task finish; None = not a number
            "task_sync_interval_s": int(every) if every.isdigit() and len(every) <= 5 else None}


def status_line(d):
    """One line for `metacomputer status`."""
    now = f"   recording now: {d['desktop_recording']}" if d.get("desktop_recording") else ""
    if d.get("desktop_unfinished"):
        import secretmask
        how = secretmask.for_this_computer("`metacomputer record stop` finishes it")
        now = f"   \033[33munfinished: {d['desktop_unfinished']}\033[0m ({how})"
    if d["desktop_to"] == "host":
        return f"recordings    desktop ones stream to this Mac as they record (RECORD_TO=host){now}"
    if d["desktop_to"] == "guest":
        return ("recordings    \033[33mdesktop ones stay in the VM until record stop\033[0m (RECORD_TO=guest): anything "
                f"running there can delete them first{now}")
    return "recordings    \033[31mRECORD_TO isn't host or guest\033[0m: record start refuses"


def security_lines(d):
    """The recordings section of `metacomputer security`."""
    y = "\033[33m{}\033[0m".format
    lines = ['Recordings (SECURITY.md, "Recordings")']
    if d["desktop_to"] == "host":
        lines.append("  desktop      to this Mac as it records (RECORD_TO=host): what arrived is out of the VM's reach")
    elif d["desktop_to"] == "guest":
        lines.append(f"  desktop      {y('in the VM until record stop')} (RECORD_TO=guest): anything running there can "
                     "delete it first; RECORD_TO=host streams it to this Mac")
    else:
        lines.append(f"  desktop      {y('RECORD_TO is not host or guest')}: record start refuses")
    n = d.get("task_sync_interval_s")
    if n:
        lines.append(f"  per task     Cua Driver's, in the VM: finished turns copied to this Mac every {n} s while a task "
                     "folder is open (TASK_SYNC_INTERVAL), the video at task finish")
    elif n == 0:
        lines.append(f"  per task     Cua Driver's, in the VM: {y('copied only at task finish')} (TASK_SYNC_INTERVAL=0)")
    else:
        lines.append(f"  per task     {y('TASK_SYNC_INTERVAL is not a number of seconds')}: copied only at task finish")
    return lines


def free_bytes(path_or_fd):
    st = os.fstatvfs(path_or_fd) if isinstance(path_or_fd, int) else os.statvfs(path_or_fd)
    return st.f_bavail * st.f_frsize


FINALIZE_GUARD = 512 << 20        # finalize stops ffmpeg this far above the reserve (what it can write between looks)
FINALIZE_POLL = 0.2               # seconds between finalize's looks at the free space and the MP4's size
STOP_GRACE = 10                   # seconds save waits for a stopped stream's last bytes
HOLD_MAX_S = 20                   # seconds save keeps a --hold-fd lock at most, waiting for the stream's first bytes


def chunk_claim(path, what):
    """This copy's claim on the next stretch it writes (guest_import.ChunkClaim, the claims every copy shares)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import guest_import
    return guest_import.ChunkClaim(path, what)


@contextlib.contextmanager
def space_claim(path, nbytes, reserve, what):
    """Claim nbytes of free space on the disk holding path (lib/storage.py's claims, which S3 syncs and every copy
    from the VM count against the reserve), if that much is free above the reserve and what others hold. Yields
    True when claimed, False when there isn't room; the claim goes when the block ends."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import storage
    import uuid
    pool = storage.space_pool(path)
    f = None
    try:
        with storage.GlobalLock():
            if free_bytes(path) - reserve - storage.claims_on(pool) >= nbytes:
                f = os.path.join(storage.space_dir(), f"{what}-{os.getpid()}-{uuid.uuid4().hex[:8]}.json")
                storage.atomic_json(f, {"pool": pool, "bytes": int(nbytes), **storage.own_mark(), "what": what,
                                        "since": storage.now()})
        yield f is not None
    finally:
        if f:
            with contextlib.suppress(OSError):
                os.unlink(f)


def bytes_waiting(fd):
    """How many bytes a pipe has waiting to be read (FIONREAD): 0 when none, at its end (EOF is no bytes), or when it
    can't be told."""
    import fcntl
    import struct
    import termios
    try:
        return struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0\0\0\0"))[0]
    except (OSError, ValueError):
        return 0


def end_stream(proc, grace=5):
    """The stream's command ended for good: asked (SIGTERM), then made to (SIGKILL), and waited for."""
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        proc.wait()


def save_hold(a, cmd):
    """The dispatch lock this save keeps until its stream is up (it starts a recording in the guest: lib/handoff_gate.py),
    for the computer its command reaches (owners_dir_for: the SSH folder that command names, else MCOMP_RUN_DIR): the
    descriptor --hold-fd N only when it really is a hold handed on (handoff_gate.inherited_hold: that very lock file, a
    description that has taken it, held shared), never on the number alone; otherwise this program looks for itself
    (take_hold: exit 4 while a handoff is open, but at the user's own terminal) before anything is launched or written."""
    import handoff_gate
    where = handoff_gate.owners_dir_for(name=os.environ.get("MCOMP_VM_NAME") or None,
                                        run_dir=os.environ.get("MCOMP_RUN_DIR"), transport=cmd)
    handoff_gate.use(where)
    if 3 <= a.hold_fd <= 255 and handoff_gate.inherited_hold(only=(a.hold_fd,)) is not None:
        return a.hold_fd
    return handoff_gate.take_hold(where)


def cmd_save(a):
    """--hold-fd N: a descriptor on the VM's dispatch lock that whoever started this held (bin/metacomputer's
    record_stream_start: record start's handoff check), checked to be one (save_hold; else this looks for itself),
    kept until the stream is up, so no handoff opens between that
    check and the stream: closed at the first bytes or the stream's end; at HOLD_MAX_S without either, the stream is
    ended first (it never starts: exit 6, nothing saved) and then the lock let go. Never passed to the stream's
    command, and not kept for the recording (a handoff may open while it records, as for any other).
    --running FILE: locked for as long as this saves (streaming, end-stream), with this process's id in it once OUT is
    its own. --caller PID: a copy that a command waits for; one that didn't come whole never ends with 0: INTERRUPTED
    when it was stopped by a signal or its caller's end."""
    cmd = a.command
    if not cmd:
        print("recording.py save: no command after --", file=sys.stderr)
        return 2
    hold = [save_hold(a, cmd)]
    hold_until = time.monotonic() + HOLD_MAX_S

    def let_go():
        while hold:
            with contextlib.suppress(OSError):
                os.close(hold.pop())
    min_free = int(max(0.0, a.min_free_gb) * GIB)
    max_bytes = a.max_bytes if a.max_bytes and a.max_bytes > 0 else None
    idle = a.idle_timeout if a.idle_timeout and a.idle_timeout > 0 else None
    deadline = time.monotonic() + a.timeout if a.timeout and a.timeout > 0 else None
    running = None
    if a.running:
        running = lock_running(a.running)
        if running is None:
            let_go()
            print("metacomputer: can't start the stream: an earlier one of this computer's is still being saved",
                  file=sys.stderr)
            return 1
    try:
        # A new file only: never an existing one, never through a link. Its owner's alone: it isn't checked yet.
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
    except OSError as e:
        let_go()
        print(f"metacomputer: can't save the recording as {a.out}: {e.strerror}", file=sys.stderr)
        return 1
    if running is not None:
        os.pwrite(running, b"%d\n" % os.getpid(), 0)
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, close_fds=True)
    except OSError as e:
        let_go()
        os.close(fd)
        os.unlink(a.out)
        print(f"metacomputer: can't start the stream: {e.strerror}", file=sys.stderr)
        return 1
    stopped, unstarted = [], False

    def stop(why):
        stopped.append(time.monotonic())
        try:
            proc.terminate()      # the stream ends; what arrived stays
        except OSError:
            pass

    asked = Interrupts(a.caller, stopped=lambda: stop("signal"))
    asked.__enter__()
    rc, since, total = 0, SAVE_CHECK_EVERY, 0
    claim = chunk_claim(a.out, "stream")     # the next SAVE_CHECK_EVERY bytes, claimed before they're written
    import selectors
    sel = selectors.DefaultSelector()
    try:
        src = proc.stdout.fileno()
        sel.register(src, selectors.EVENT_READ)
        last = time.monotonic()
        while True:
            if not stopped and asked.now():
                stop("caller")
            if since >= SAVE_CHECK_EVERY:
                since = 0
                if not claim.take(SAVE_CHECK_EVERY, min_free, lambda: free_bytes(fd))[0]:
                    print(f"metacomputer: the recording stopped saving here: the Mac would have less than "
                          f"{min_free / GIB:g} GiB free (IMPORT_MIN_FREE_GB, with what other copies have claimed); "
                          "what arrived before is kept", file=sys.stderr, flush=True)
                    stop("space")
                    rc = 3
                    break
            now_ = time.monotonic()
            if hold and now_ >= hold_until and bytes_waiting(src) > 0:
                let_go()                   # bytes already waiting (this reader was late): the stream is up
            elif hold and now_ >= hold_until:
                # The stream isn't up after HOLD_MAX_S: it never starts. The stream's command (ssh, and the recorder
                # it starts in the VM) is ended first, and only then the lock let go, so no recording begins once a
                # handoff can open (record start may be gone by now).
                print(f"metacomputer: the recording's stream didn't start within {HOLD_MAX_S:g} s; it was stopped "
                      "before it began (nothing saved)", file=sys.stderr, flush=True)
                end_stream(proc)
                let_go()
                rc, unstarted = 6, True
                break
            if deadline is not None and now_ >= deadline or idle is not None and now_ - last >= idle:
                print("metacomputer: stopped saving: the VM " + ("took too long" if deadline is not None
                      and now_ >= deadline else f"sent nothing for {idle:g} s") + "; what arrived before is kept",
                      file=sys.stderr, flush=True)
                stop("time")
                rc = 5
                break
            if stopped and now_ - stopped[0] > STOP_GRACE:
                break           # stopped (a signal) and the stream still hasn't ended: what arrived is kept
            waits = [w for w in (deadline - now_ if deadline is not None else None,
                                 idle - (now_ - last) if idle is not None else None) if w is not None]
            if not sel.select(timeout=max(0.0, min(waits + [1.0]))):
                continue
            b = os.read(src, min(1 << 20, SAVE_CHECK_EVERY - since))
            let_go()                       # the stream is up (its first bytes), or it ended
            if not b:
                break
            last = time.monotonic()
            if max_bytes is not None and total + len(b) > max_bytes:
                b = b[:max_bytes - total]
                stop("size")
                rc = 4
            view = memoryview(b)
            while view:
                view = view[os.write(fd, view):]
            since += len(b)
            total += len(b)
            if rc == 4:
                print(f"metacomputer: stopped saving at {max_bytes:,} bytes (more than the VM's disk holds); "
                      "what arrived before is kept", file=sys.stderr, flush=True)
                break
    finally:
        let_go()
        claim.release()
        sel.close()
        os.close(fd)
        if unstarted and total == 0:
            with contextlib.suppress(OSError):
                os.unlink(a.out)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        asked.__exit__()
    if rc:
        return rc
    if stopped:
        return asked.leave(INTERRUPTED) if a.caller else 0
    # (Ended by a signal: 128 and its number, as a shell says it. The copy may be cut short.)
    return proc.returncode if proc.returncode >= 0 else 128 - proc.returncode


def lock_running(path):
    """--running FILE: a descriptor on it with its lock, which this process alone holds until it ends, however it ends;
    None when another has it. Empty until its file is known to be this one's (cmd_save)."""
    import fcntl
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
    until = time.monotonic() + 2         # (one that only looks, running_free, holds it for a moment)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.ftruncate(fd, 0)
            return fd
        except OSError:
            if time.monotonic() >= until:
                os.close(fd)
                return None
            time.sleep(0.05)


def running_free(path):
    """Whether nobody holds the lock on FILE (save --running)."""
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def read_state(path):
    """What `record start` and `record stop` keep about a recording until it's finished (RUN_DIR/manual-recording):
    {key: value}, in order; {} with none."""
    out = {}
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            for line in f.read(65536).splitlines():
                k, eq, v = line.partition("=")
                if eq:
                    out.setdefault(k, v)
    except FileNotFoundError:
        pass
    return out


def starting(said):
    """Whether a recording (read_state) is only starting: the `record start` that noted it is still at work, and the VM's
    recorder hasn't answered it. Not once that command is gone, however it ended, nor after STARTING_S (its pid may be
    another program's by then)."""
    pid = said.get("starting", "")
    if "stopping" in said or not pid.isdigit():
        return False
    try:
        if not 0 <= time.time() - float(said.get("started", "")) < STARTING_S:
            return False
        os.kill(int(pid), 0)
    except (ValueError, OSError, OverflowError):
        return False
    return True


def cmd_starting(a):
    return 0 if starting(read_state(a.state)) else 1


class Stream:
    """The stream of the recording STATE describes: over() says whether it's no longer being saved. The process that
    saves it holds STATE.stream's lock as long as it lives (save --running), so a pid that was given to another process
    is never waited for or ended. (A state an earlier version wrote has the pid alone.)"""

    def __init__(self, state):
        said = read_state(state)
        self.lock = state + ".stream" if said.get("format") else None
        self.pid = int(said["pid"]) if said.get("pid", "").isdigit() else 0
        self.kq = watch_end(self.pid) if self.lock is None and self.pid > 0 else None

    def over(self):
        if self.lock is None:
            if self.kq is not None and self.kq.control(None, 1, 0):
                self.kq.close()
                self.kq = None
            return self.kq is None
        return running_free(self.lock)

    def end(self, sig):
        pid = self.pid
        if self.lock is not None:
            with contextlib.suppress(OSError, ValueError):
                with open(self.lock, encoding="ascii") as f:
                    pid = int(f.read(32))
        if pid > 1 and not self.over():
            with contextlib.suppress(OSError):
                os.kill(pid, sig)


def cmd_streaming(a):
    return 1 if Stream(a.state).over() else 0


def cmd_end_stream(a):
    """The stream of STATE's recording, waited for (it ends by itself once the VM's recorder has), then ended: asked
    (SIGTERM: it saves what arrived), then made to. 0: over; 1: it's still there; INTERRUPTED."""
    with Interrupts(a.caller) as stop:
        stream, rc = Stream(a.state), 1
        for sig, seconds in ((None, max(0.0, a.wait)), (signal.SIGTERM, 2 * STOP_GRACE + 5), (signal.SIGKILL, 5)):
            if sig is not None:
                stream.end(sig)
            until = time.monotonic() + seconds
            while not stream.over() and time.monotonic() < until and not stop.now():
                time.sleep(0.1)
            if stream.over() or stop.now():
                rc = 0 if stream.over() else INTERRUPTED
                break
    return stop.leave(rc)


def cmd_finalize(a):
    """The streamed .mkv as an MP4, the same video in a container players and editors open at once (no
    re-encoding). The MP4 is about the MKV's size plus a little; the stream's size is the VM's choice, so:
    - the space is claimed first (lib/storage.py's claims), so every copy from the VM, the task copier's included,
      and every S3 sync counts it against the reserve while ffmpeg writes;
    - while ffmpeg runs, the free space and the MP4's size are watched every FINALIZE_POLL seconds (run_ffmpeg): ffmpeg
      is stopped when the free space comes within FINALIZE_GUARD of the reserve (writes nobody claimed: another
      program, a copy started before) or the MP4 passes its limit (ffmpeg's own -fs is only advice);
    - whatever stops ffmpeg (that, a failure, a signal, the command that ran this gone), the partial MP4 is deleted and
      the MKV kept.
    0: made (the caller removes the MKV); 3: no room, before or during (the MKV kept); INTERRUPTED (the MKV kept: again
    later); 1: ffmpeg isn't there, failed or ran past its limit, or the drive went away (the MKV kept)."""
    with Interrupts(getattr(a, "caller", 0)) as stop:
        rc = finalize(a.mkv, a.mp4, int(max(0.0, a.min_free_gb) * GIB), stop)
    return stop.leave(rc)


def finalize(mkv, mp4, min_free, stop):
    try:
        st = os.stat(mkv, follow_symlinks=False)
    except OSError as e:
        print(f"metacomputer: no stream to convert ({e.strerror})", file=sys.stderr)
        return 1
    limit = st.st_size + max(16 << 20, st.st_size // 50)        # container overhead, generously
    folder = os.path.dirname(os.path.abspath(mp4))
    if os.path.lexists(mp4):
        print(f"metacomputer: {mp4} exists; not writing over it", file=sys.stderr)
        return 1
    no_room = (f"metacomputer: not converting to MP4: a copy of {st.st_size / GIB:.1f} GiB would leave this Mac "
               f"less than {min_free / GIB:g} GiB free (IMPORT_MIN_FREE_GB, with what other copies have claimed); "
               "the .mkv is kept and plays as it is")
    try:
        claim = space_claim(folder, limit + 2 * FINALIZE_GUARD, min_free, "recording-finalize")
        got = claim.__enter__()
    except Exception as e:      # the claims can't be read or written: don't convert, keep the MKV
        print(f"metacomputer: not converting to MP4 (free-space claims unavailable: {type(e).__name__}); "
              "the .mkv is kept and plays as it is", file=sys.stderr)
        return 1
    try:
        if not got:
            print(no_room, file=sys.stderr)
            return 3
        import capture_gate
        why = run_ffmpeg(["-hide_banner", "-loglevel", "error", "-nostdin", "-n", *capture_gate.only_file(mkv, "matroska"),
                          "-c", "copy", "-movflags", "+faststart", "-fs", str(limit)], mp4, min_free, stop, limit=limit)
        if why is None:
            try:
                made = os.lstat(mp4)
                size = made.st_size if stat.S_ISREG(made.st_mode) else -1
            except OSError:              # (gone, or its drive is: unusable says which)
                size = -1
            # (At its limit, -fs ended it early: not the whole video.)
            why = "limit" if size >= limit - (1 << 20) else unusable(mp4, mkv, stop)
            if why is None:
                settle(mp4)                               # (the caller removes the MKV next)
                return 0
            with contextlib.suppress(OSError):
                os.unlink(mp4)
        if why == "space":
            print("metacomputer: stopped converting to MP4: this Mac's free space came within "
                  f"{FINALIZE_GUARD >> 20} MiB of the reserve (IMPORT_MIN_FREE_GB) while it ran; the partial MP4 is "
                  "deleted and the .mkv is kept and plays as it is", file=sys.stderr)
            return 3
        if why in ("unread", "unchecked"):
            # (A drive gone: what became of either file can't be told, and the next steps of record stop wait for it.)
            print("metacomputer: not converted to MP4: it can't be read (is the drive connected?)", file=sys.stderr)
            return 1
        words = {"interrupted": "it was interrupted", "size": "it grew past its size limit",
                 "limit": "it reached its size limit", "slow": "ffprobe took too long to check it",
                 "missing": no_ffmpeg(), "denied": not_allowed()}.get(why, "ffmpeg failed")
        print(f"metacomputer: not converted to MP4 ({words}); the partial MP4 is deleted and the .mkv is kept"
              + ("" if why == "interrupted" else " and plays as it is"), file=sys.stderr)
        return INTERRUPTED if why == "interrupted" else 1
    finally:
        claim.__exit__(None, None, None)


def cmd_blank(a):
    """A saved recording with the time ranges a capture shield covered blanked (SECURITY.md, "Keys a site makes
    (capture)"): the hub records when a secret was on screen (lib/secretmask.py: RUN_DIR/capture-shields.jsonl, and its
    own record, asked through lib/capture_gate.py), and pixels can't be masked, so the whole frame goes black and the
    sound silent for those ranges (a margin on each side), re-encoded into a private file beside it that then takes its
    place. When it can't be told what was covered (covered), all of it is. 0: done, or no range falls inside the
    recording (the file untouched); 5: it couldn't be blanked, and the file, which holds a secret's pixels, is removed
    (said on stderr); 3: it can't be yet (no room for it above --min-free-gb, no ffmpeg that runs, a drive gone) and
    INTERRUPTED: the file is as it was, not blanked (the caller keeps it private and does this again)."""
    with Interrupts(a.caller) as stop:
        rc = blank(a, stop)
    return stop.leave(rc)


def covered(a):
    """What of the recording A describes a shield covered: ([(from, to)] in seconds from its start, whole). whole: all
    of it is, or may be: the hub runs and doesn't say, the record can't be read or doesn't reach back to the recording's
    start (secretmask.recorded_since), its times make no sense, or its length can't be read and it's needed."""
    import capture_gate  # noqa: E402  (only here: the other subcommands don't need them)
    import secretmask    # noqa: E402
    length = None
    if a.from_duration:
        # A recording this Mac has no record of (started some other way): its start from its length; one whose
        # length can't be read is blanked whole wherever a shield was on in the day before it ended.
        length = probe_duration(a.file)
        a.started = a.ended - length if length else a.ended - 86400.0
    margin = 2.0 + max(0.0, a.uncertain)
    if not a.ended > a.started:
        return [], True
    try:
        extra = capture_gate.spans(a.started - margin)
    except Exception:   # noqa: BLE001  (capture_gate.Unknown: the hub runs and can't say; anything else alike)
        return [], True
    try:
        ranges = secretmask.intervals(a.shields, a.started, a.ended, extra=extra, margin=margin)
        whole = secretmask.recorded_since(a.shields) > a.started - margin
    except OSError:     # a record that exists and can't be read
        return [], True
    return ranges, whole or bool(ranges and a.from_duration and not length)


def blank(a, stop):
    ranges, whole = covered(a)
    if stop.now():
        return INTERRUPTED
    if not (ranges or whole):
        return 0
    folder, min_free = os.path.dirname(os.path.abspath(a.file)), int(max(0.0, a.min_free_gb) * GIB)
    out = private_beside(a.file, "blanking")
    try:
        video = probe_video(a.file)
        why = "failed" if video is False else "missing" if video is None or shutil.which("ffmpeg") is None else None
        if stop.now():
            return INTERRUPTED
        if why is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(out)                       # one that was cut short
            size = os.path.getsize(a.file)
            with blank_room(folder, size, min_free) as room:
                why = blank_into(a, out, ranges, whole, min_free, stop) if room else "space"
        if why is None:
            settle(out)
            os.replace(out, a.file)
            settle(folder)
    except OSError:
        why = "unread"
    if why is None:
        print("metacomputer: blanked " + ("the whole recording (when a secret was on screen can't be told)" if whole else
              f"{len(ranges)} stretch(es) of the recording where a secret was on screen "
              f"({', '.join(f'{x:.0f}-{y:.0f} s' for x, y in ranges)})") + ", picture and sound", file=sys.stderr)
        print("blanked")                 # (bin/metacomputer: the VM's own copy of a guest recording goes too)
        return 0
    if why == "interrupted":
        print("metacomputer: interrupted before the recording was blanked where a secret was on screen", file=sys.stderr)
        return INTERRUPTED
    later = {"space": f"there isn't room for that above the {min_free / GIB:g} GiB this Mac keeps free (IMPORT_MIN_FREE_GB)",
             "unchecked": "its folder's free space can't be read (is the drive connected?)",
             "unread": "it can't be read or changed (is the drive connected?)",
             "slow": "ffprobe took too long to check the blanked one", "missing": no_ffmpeg(), "denied": not_allowed()}
    if why not in later:
        try:
            os.unlink(a.file)
        except OSError:         # (still there, or its drive isn't, which may be all that was wrong: not given up)
            why = "unread"
    if why in later:
        print(f"metacomputer: the recording isn't blanked yet where a secret was, or may have been, on screen: {later[why]}",
              file=sys.stderr)
        return 3
    print("metacomputer: a secret was on screen during this recording and it couldn't be blanked, so the recording was "
          "removed (it held the secret's pixels)", file=sys.stderr)
    return 5


@contextlib.contextmanager
def blank_room(folder, size, min_free):
    """Room for a blanked copy of about SIZE bytes, claimed while it's made (space_claim); where the claims can't be
    kept, only looked for."""
    need = size + 2 * FINALIZE_GUARD
    claim = space_claim(folder, need, min_free, "recording-blank")
    try:
        got = claim.__enter__()
    except Exception:       # noqa: BLE001  (the claims' folder or lock: this copy still has to be blanked)
        claim, got = None, False
        with contextlib.suppress(OSError):
            got = free_bytes(folder) - min_free >= need
    try:
        yield got
    finally:
        if claim is not None:
            claim.__exit__(None, None, None)


def blank_into(a, out, ranges, whole, min_free, stop):
    """OUT: the recording with RANGES (or all of it) black and silent. None once it's there, else why it isn't (nothing of
    it is left then)."""
    import capture_gate
    when = "" if whole else ":enable='" + "+".join(f"between(t,{x:.3f},{y:.3f})" for x, y in ranges) + "'"
    # The sound too: a page can read a key aloud. Silent over the same ranges (re-encoded), or none when it can't be
    # told whether there is any.
    audio = probe_has_audio(a.file)
    args = ["-hide_banner", "-loglevel", "error", "-nostdin", "-n",
            *capture_gate.only_file(a.file, capture_gate.media_kind(a.file)),
            "-vf", f"drawbox=x=0:y=0:w=iw:h=ih:color=black:t=fill{when}",
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p",
            *(["-af", f"volume=volume=0{when}", "-c:a", "aac", "-b:a", "128k"] if audio else ["-an"]),
            *(["-movflags", "+faststart"] if out.lower().endswith(".mp4") else [])]
    length = max(a.ended - a.started, probe_duration(a.file) or 0.0)
    why = run_ffmpeg(args, out, min_free, stop, seconds=max(600.0, length * 4), quiet=True)
    if why is None:
        why = unusable(out, a.file, stop)
        if why is not None:
            with contextlib.suppress(OSError):
                os.unlink(out)
    return why


def probe_video(path):
    """Whether the file has a picture ffmpeg can read (one that takes too long to tell: ffmpeg finds out); None when
    ffprobe can't be run."""
    import capture_gate
    try:
        said = ask_ffprobe(path, "-select_streams", "v:0", "-show_entries", "stream=index", "-of", "csv=p=0")
    except capture_gate.NotNow as e:
        return True if e.slow else None
    return bool(said and said.strip())


def probe_has_audio(path):
    """True when the file has a sound stream, False when it has none, None when it can't be told (ffprobe)."""
    import capture_gate
    try:
        said = ask_ffprobe(path, "-select_streams", "a:0", "-show_entries", "stream=index", "-of", "csv=p=0")
    except capture_gate.NotNow:
        return None
    return None if said is None else bool(said.strip())


def cmd_publish(a):
    """FILE, a recording that has been checked, gets its own name OUT in the same folder: one rename, which never takes
    another file's place. Its rights are then those of any file you make (your umask); a private name's stay yours
    alone. 0: done; 4: OUT is there (FILE stays as it is); 1: it couldn't be."""
    import errno
    import storage
    folder, new = os.path.split(os.path.abspath(a.out))
    try:
        if not stat.S_ISREG(os.lstat(a.file).st_mode):
            raise OSError(errno.EINVAL, "not a plain file")
        settle(a.file)
        mask = os.umask(0o077)
        os.umask(mask)
        dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with contextlib.suppress(OSError):       # (a drive without them)
                os.chmod(a.file, 0o600 if is_private(new) else 0o666 & ~mask)
            try:
                storage.rename_excl(dfd, os.path.basename(a.file), dfd, new)
            except OSError as e:
                if e.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
                    raise
                if os.path.lexists(a.out):           # (a drive whose file system has no such rename)
                    raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST)) from None
                os.rename(a.file, a.out)
        finally:
            os.close(dfd)
        settle(folder)
    except FileExistsError:
        with contextlib.suppress(OSError):
            os.chmod(a.file, 0o600)
        print(f"metacomputer: {a.out} exists; not writing over it", file=sys.stderr)
        return 4
    except OSError as e:
        with contextlib.suppress(OSError):
            os.chmod(a.file, 0o600)
        print(f"metacomputer: can't name the recording {a.out}: {e.strerror}", file=sys.stderr)
        return 1
    return 0


def write_state(path, said):
    """SAID as what's kept about a recording (read_state) at PATH: the file is replaced whole and is on the disk when this
    returns, so whatever ends the Mac or the command, what was noted holds. False, and why on stderr, when it can't be."""
    import tempfile
    folder, tmp = os.path.dirname(os.path.abspath(path)), None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".manual-recording.", dir=folder)      # (0600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.writelines(f"{k}={v}\n" for k, v in said.items())
        settle(tmp)
        os.replace(tmp, path)
    except OSError as e:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        print(f"metacomputer: can't write {path}: {e.strerror}", file=sys.stderr)
        return False
    settle(folder)
    return True


def cmd_note(a):
    """KEY=VALUE... in STATE, what `record start` and `record stop` keep until a recording is finished (write_state).
    Without --new, only in one that's there."""
    said = {} if a.new else read_state(a.state)
    if not (a.new or said):
        print("recording.py note: no recording's state there", file=sys.stderr)
        return 1
    for word in a.words:
        k, eq, v = word.partition("=")
        if not (eq and re.fullmatch(r"[a-z]{1,16}", k)) or "\n" in v or "\r" in v:
            print("recording.py note: KEY=VALUE, on one line", file=sys.stderr)
            return 2
        said[k] = v
    return 0 if write_state(a.state, said) else 1


def private_files(said):
    """The private files (PRIVATE) that the recording SAID describes (read_state) can have."""
    names = [f".{said.get('name', '')}.{said.get('id', '')}.{what}.{ext}"
             for what in ("unfinished", "copying", "blanking") for ext in ("mkv", "mp4")]
    return [os.path.join(said.get("dir", ""), n) for n in names if PRIVATE.fullmatch(n)]


def unfinished_files(said):
    """The files that the recording SAID describes can have while it isn't finished: its private ones, and an earlier
    version's under the recording's own name, which those had from the start (one with a description file is another
    computer's)."""
    own = os.path.join(said.get("dir", ""), said.get("name", ""))
    early = not (said.get("format") or said.get("named") or os.path.exists(own + ".json"))
    return private_files(said) + [f"{own}.{ext}" for ext in ("mkv", "mp4") if early]


def holds(path):
    """Whether there's a file there with something in it."""
    with contextlib.suppress(OSError):
        return os.path.getsize(path) > 0
    return False


def video_here(said):
    """Whether any of the video of the recording SAID describes is on this Mac, or may be (its folder can't be read)."""
    folder, named = said.get("dir", ""), said.get("named", "")
    try:
        os.listdir(folder)
    except OSError:
        return True
    own = [os.path.join(folder, f"{said.get('name', '')}.{named}")] if named else []
    return any(holds(f) for f in unfinished_files(said) + own)


def cmd_here(a):
    said = read_state(a.state)
    return 0 if said and video_here(said) else 1


def cmd_files(a):
    """The files there are of STATE's recording, which isn't finished, a line each (unfinished_files); with --delete, those
    that are still there once they were deleted (`record stop --discard`). 3 when their folder isn't there, or can't be
    read."""
    said = read_state(a.state)
    try:
        os.listdir(said.get("dir", ""))
    except OSError:
        return 3
    for f in unfinished_files(said):
        if a.delete:
            with contextlib.suppress(OSError):
                os.unlink(f)
        if os.path.lexists(f):
            print(f)
    return 0


def vm_gone(state, copies, env=None):
    """The VM doesn't have its recordings any more: it was deleted or replaced, or they were deleted in it once they had
    been copied. Nothing waits for it from then on: this Mac's notes of what only the VM had (bin/metacomputer
    record_in_vm) go, and so do the record and the name of a recording nothing of which is here. Of one that is, in part or
    whole, both stay, and `record stop` finishes it with that. Asked again, it changes nothing and says nothing.
    Returns what to say of it, fit for a terminal, its commands naming ENV's computer (else this process's), or "". None:
    it can't be noted, which is said on standard error."""
    with contextlib.suppress(OSError):
        os.unlink(os.path.join(os.path.dirname(os.path.abspath(state)), "recordings-in-vm"))
    said = read_state(state)
    here = bool(said) and video_here(said)
    if not said or here and (said.get("mode") != "guest" or said.get("gone")):
        return ""
    name, now = said.get("name", ""), f"{time.time():.2f}"
    copy = os.path.join(copies, "manual", f"{name}.mp4")
    copy = f"what `metacomputer recordings --sync` has copied by that name is {copy}" if holds(copy) else ""
    if here:
        if not said.get("ended"):               # (it ended with the VM, if it hadn't before)
            said.update(stopping=said.get("stopping") or now, ended=now, late="1")
        if not write_state(state, {**said, "gone": "1"}):
            return None
        words = "" if said.get("copied") else (
            f"the recording '{name}' isn't finished, and the VM doesn't have it any more: `metacomputer record stop` "
            "finishes it with what came here" + (f"; {copy}" if copy else ""))
    else:
        for f in private_files(said):           # (empty: what kept its name for it)
            with contextlib.suppress(OSError):
                os.unlink(f)
        try:
            os.unlink(state)
        except OSError as e:
            print(f"metacomputer: can't remove {state}: {e.strerror}", file=sys.stderr)
            return None
        words = "" if said.get("named") else (  # (it had its own name already, and was moved or deleted since)
            f"the recording '{name}' wasn't finished, and the VM doesn't have it any more: "
            + (copy or "nothing of it came to this Mac"))
    if not words:
        return ""
    import secretmask
    from termsafe import escape_for_terminal as esc
    return esc(secretmask.for_this_computer(words, env))


def cmd_vm_gone(a):
    """vm_gone, with its words printed. 1 when it can't be noted."""
    words = vm_gone(a.state, a.copies)
    if words:
        print(words)
    return 1 if words is None else 0


def cmd_capture(a):
    """CMD's stdout, at most --max-bytes within --timeout seconds, printed only when it fits both. Past either,
    CMD and anything it started are stopped and the exit status says which (2 too much, 124 too slow); otherwise
    it's CMD's own. Its stderr is dropped."""
    cmd = a.command
    if not cmd:
        print("recording.py capture: no command after --", file=sys.stderr)
        return 2
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    except OSError:
        return 1
    deadline = time.monotonic() + max(0.1, a.timeout)
    got, why = bytearray(), None
    fd = proc.stdout.fileno()
    import selectors
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            why = 124
            break
        if not sel.select(timeout=min(left, 1.0)):
            continue
        b = os.read(fd, 65536)
        if not b:
            break
        got += b
        if len(got) > a.max_bytes:
            why = 2
            break
    sel.close()
    if why is not None:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        return why
    try:
        rc = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        return 124
    sys.stdout.buffer.write(bytes(got))
    sys.stdout.flush()
    return rc if rc >= 0 else 1


def read_description(path):
    """A recording's description file (.json), or None when it has none to go by: no such file, a link or anything but a
    plain file (never waited for), more than DESCRIPTION_MAX bytes, or not one JSON object of an ordinary depth and
    size. Files synced from the VM are the VM's to write, so a bad one is a recording without a description."""
    import wirelimits
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > DESCRIPTION_MAX:
                return None
            data = f.read(DESCRIPTION_MAX + 1)
        side = wirelimits.loads(data) if len(data) <= DESCRIPTION_MAX else None
    except (OSError, ValueError, RecursionError, MemoryError):
        return None
    return side if isinstance(side, dict) else None


def cmd_moments(a):
    side = read_description(a.json)
    if side is None:
        print("no description for this recording (none is there, or it can't be read as one)", file=sys.stderr)
        return 1
    # A description file can come from the VM (recordings --sync): each moment is taken only as what it should be, and
    # its words are escaped.
    ms = [m for m in side["moments"] if isinstance(m, dict)] if isinstance(side.get("moments"), list) else []
    if not ms:
        print("no key moments (the action log was off or nothing was called while recording)")
        return 0
    from termsafe import escape_for_terminal as esc
    word = lambda v: v if isinstance(v, str) else ""     # noqa: E731
    for m in ms:
        t = m.get("t")
        at = fmt_t(t) if isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= t < 1e9 else "?"
        how = " (refused)" if m.get("refused") else " (error)" if m.get("error") else ""
        print(esc(f"{at:>8}  {word(m.get('tool'))[:200]}{how}  {word(m.get('what'))[:400]}".rstrip()))
    return 0


def unfinished(run_dir, folder):
    """What `metacomputer recordings` says of recordings that aren't finished, a line each: every computer's here (this
    one's run folder is RUN_DIR) whose stop was cut short or whose stream has ended (or, where the VM keeps the video, whose
    start was cut short), and a private file in FOLDER, where recordings go, that no computer here has a record of. One
    that's still being recorded, or only starting, isn't said."""
    import secretmask
    from termsafe import escape_for_terminal as esc
    out, known, here = [], set(), [(run_dir, None)]
    # The folder before the records: a recording's is there before its first file and until after its last one.
    try:
        left = [m for m in map(PRIVATE.fullmatch, sorted(os.listdir(folder))) if m]
    except OSError:
        left = []
    try:
        import labconfig
        here += [(c["run_dir"], c["name"]) for c in labconfig.computers()
                 if os.path.realpath(c["run_dir"] or "") != os.path.realpath(run_dir)]
    except (OSError, ValueError):
        here.append((None, None))                # another computer's settings can't be read: nor can its record
    for where, name in here:
        state = os.path.join(where or "", secretmask.RECORDING_STATE)
        try:
            said = read_state(state) if where else {}
            over = "stopping" in said or not starting(said) and (
                Stream(state).over() if said.get("mode") == "host" else bool(said.get("starting")))
        except OSError:
            where = None
        if not where:
            known = None
            continue
        if known is not None:
            known.add(said.get("id"))
        if said.get("name") and over:
            how = "`metacomputer record stop`" if name is None else f"`metacomputer --vm {name} record stop`"
            away = said.get("mode") == "guest" and not said.get("copied")
            out.append(f"unfinished: '{said['name']}' ({said.get('dir')}). "
                       + ("Nothing of it is lost: " if not away else "The VM doesn't have it any more, and not all of it came here: "
                          if said.get("gone") else "Its video is still in the VM: ")
                       + (secretmask.for_this_computer(how) if name is None else how) + " finishes it")
    for m in left if known is not None else ():
        path = os.path.join(folder, m.string)
        if m["id"] not in known and os.path.lexists(path):
            out.append(f"unfinished: {path}. No computer of this checkout has a record of it. Unless another checkout records "
                       "into that folder, what was on screen can't be checked any more: it's yours to look at or delete")
    return [esc(line) for line in out]


def spelled_by_disk(root, rel, seen):
    """The path under root of what the Mac's disk finds at rel, as the disk spells it (lib/guest_import.py Names: it finds
    a name in another case too), or None when nothing is there or its spelling can't be told. seen: the folders looked at
    so far."""
    from guest_import import Names
    out = []
    for part in rel.split("/"):
        folder = os.path.join(root, *out)
        try:
            if folder not in seen:
                seen[folder] = Names(folder)
            if part not in seen[folder].inodes:
                part = seen[folder].spelled(part, os.lstat(os.path.join(folder, part)))
        except OSError:
            return None
        if part is None:
            return None
        out.append(part)
    return "/".join(out)


def cmd_unsynced(a):
    """What the VM's ~/metacomputer-runs holds that DEST doesn't have whole, from the VM's own listing in a.listing
    ("SIZE\tPATH" records ending in NUL, as `find . -type f -printf '%s\t%P\0'` writes them; empty: no such folder
    or nothing in it). A file on the Mac counts for one path of the VM's: the one spelled like it, or else the first
    that its disk finds it by (in a folder the Mac has in another case, say). It goes by names and sizes: whether the copy
    itself was whole (a file left out because another has its name) is the caller's other check (bin/metacomputer
    sync_or_stop asks both). Prints a count and up to 20 names (the VM's: secrets masked, escaped).
    Exit 0: everything is on the Mac; 1: something isn't, or the listing couldn't be had (a.listing missing)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from capture_gate import quoted
    try:
        with open(a.listing, "rb") as f:
            data = f.read(8 << 20)
    except OSError:
        print("  the VM couldn't be asked what its ~/metacomputer-runs holds (it may be unreachable, or its listing "
              "was over 4 MB): treat everything in it as not copied", file=sys.stderr)
        return 1
    root = os.path.realpath(a.dest)
    listed, missing, size = [], [], 0
    for rec in data.split(b"\0"):
        if not rec:
            continue
        n, _, name = rec.partition(b"\t")
        try:
            want = int(n)
        except ValueError:
            want = -1
        listed.append((want, name.decode("utf-8", "surrogateescape")))
    names, seen, counted = {rel for _, rel in listed}, {}, set()
    for want, rel in listed:
        path = os.path.normpath(os.path.join(root, rel))
        try:
            st = os.lstat(path) if path.startswith(root + os.sep) else None
        except OSError:
            st = None
        there = spelled_by_disk(root, rel, seen) if st is not None else None
        if there is None or (there != rel and there in names) or there in counted \
                or not os.path.isfile(path) or os.path.islink(path) or st.st_size != want:
            missing.append(rel)
            size += max(0, want)
        else:
            counted.add(there)
    if not missing:
        return 0
    amount = f"{size / GIB:.1f} GiB" if size >= GIB else f"{size / (1 << 20):.1f} MiB"
    print(f"  not on this Mac ({len(missing)} file(s), {amount}, as the VM lists them):", file=sys.stderr)
    for rel in quoted(missing[:20]):
        print(f"    {rel[:300]}{' ...' if len(rel) > 300 else ''}", file=sys.stderr)
    if len(missing) > 20:
        print(f"    ... and {len(missing) - 20} more", file=sys.stderr)
    return 1


def main():
    p = strictargs.Parser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sidecar")
    s.add_argument("mp4")
    s.add_argument("--name", required=True)
    s.add_argument("--started", type=float, required=True)
    s.add_argument("--ended", type=float, required=True)
    s.add_argument("--fps", type=int, required=True)
    s.add_argument("--quality", required=True)
    s.add_argument("--mode", required=True, choices=("guest", "host"))
    s.add_argument("--vm", required=True)
    s.add_argument("--actions-dir", default="")
    s.add_argument("--ended-early", action="store_true", help="the stream ended before record stop")
    s.add_argument("--ended-late", action="store_true", help="it had ended by --ended: its length says when")
    sv = sub.add_parser("save")
    sv.add_argument("out")
    sv.add_argument("--min-free-gb", type=float, default=10.0)
    sv.add_argument("--max-bytes", type=int, default=0)
    sv.add_argument("--idle-timeout", type=float, default=0)
    sv.add_argument("--timeout", type=float, default=0)
    sv.add_argument("--hold-fd", type=int, default=-1)
    sv.add_argument("--running", default="")
    sv.add_argument("--caller", type=int, default=0)
    st = sub.add_parser("starting")
    st.add_argument("state")
    sg = sub.add_parser("streaming")
    sg.add_argument("state")
    es = sub.add_parser("end-stream")
    es.add_argument("state")
    es.add_argument("--wait", type=float, default=0.0)
    es.add_argument("--caller", type=int, default=0)
    fz = sub.add_parser("finalize")
    fz.add_argument("mkv")
    fz.add_argument("mp4")
    fz.add_argument("--min-free-gb", type=float, default=10.0)
    fz.add_argument("--caller", type=int, default=0)
    bl = sub.add_parser("blank")
    bl.add_argument("file")
    bl.add_argument("--shields", required=True)
    bl.add_argument("--started", type=float, default=0.0)
    bl.add_argument("--ended", type=float, required=True)
    bl.add_argument("--from-duration", action="store_true")
    bl.add_argument("--uncertain", type=float, default=0.0)
    bl.add_argument("--min-free-gb", type=float, default=10.0)
    bl.add_argument("--caller", type=int, default=0)
    pb = sub.add_parser("publish")
    pb.add_argument("file")
    pb.add_argument("out")
    nt = sub.add_parser("note")
    nt.add_argument("state")
    nt.add_argument("--new", action="store_true")
    nt.add_argument("words", nargs="+")
    he = sub.add_parser("here")
    he.add_argument("state")
    vg = sub.add_parser("vm-gone")
    vg.add_argument("state")
    vg.add_argument("--copies", required=True)
    un = sub.add_parser("files")
    un.add_argument("state")
    un.add_argument("--delete", action="store_true")
    cp = sub.add_parser("capture")
    cp.add_argument("--max-bytes", type=int, default=1 << 20)
    cp.add_argument("--timeout", type=float, default=30.0)
    m = sub.add_parser("moments")
    m.add_argument("json")
    pr = sub.add_parser("probe")
    pr.add_argument("file")
    us = sub.add_parser("unsynced")
    us.add_argument("dest")
    us.add_argument("listing")
    argv, command = sys.argv[1:], []
    if argv[:1] in (["save"], ["capture"]) and "--" in argv:   # their command: everything after the first --
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
    a.command = command
    return {"sidecar": cmd_sidecar, "moments": cmd_moments, "probe": cmd_probe, "save": cmd_save,
            "starting": cmd_starting, "streaming": cmd_streaming, "end-stream": cmd_end_stream, "finalize": cmd_finalize,
            "blank": cmd_blank, "publish": cmd_publish, "note": cmd_note, "here": cmd_here, "vm-gone": cmd_vm_gone,
            "files": cmd_files, "capture": cmd_capture, "unsynced": cmd_unsynced}[a.cmd](a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        end_by_sigint()
