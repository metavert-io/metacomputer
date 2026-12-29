#!/usr/bin/env python3
"""Keys a site made, for the commands that reach a computer outside the hub (SECURITY.md, "Keys a site makes
(capture)"): `metacomputer sh` and `inspect` (their output masked), `claude` (the inner Claude's screens) and `task
verify` (what a check prints) likewise, `shot`, `get` and `task finish` (refused while the hub holds a value or a window
shows one), `record stop` (the stretches to blank) and the copies of recordings (the driver recordings a shield stopped
left out).

The hub (lib/mcp_hub.py, metacomputer/capture's state and mask) is the authority: it holds the values and knows which
windows show one. A command asks it over its socket, as a status connection, and never starts it: no hub running means
no value is held (they live only in its memory) and the shields' record (RUN_DIR/capture-shields.jsonl) says the rest.
A hub that runs but can't answer, or a record that can't be read, refuses (fails closed), never passes as "nothing".

  capture_gate.py check [--what WORDS] [--no-record]
                                         exit 0 nothing held or shown; 3 refused (a value held or a window showing
                                         one: says why on stderr); 4 refused (it can't be told). --no-record: a
                                         check that repeats by itself (the task watcher's), not a refusal of a
                                         command: kept out of the action log
  capture_gate.py mask [--max-bytes N]   standard input to standard output with every value the hub holds and every
                                         key the detectors find masked; 4 (nothing printed) when it can't be checked
  capture_gate.py spans --since EPOCH    the hub's own record of shielded stretches (JSON), for recording.py blank;
                                         4 when the hub runs and can't say
  capture_gate.py quarantined [--json]   the driver recordings' folders a shield stopped (one per line); 4 on error
  capture_gate.py quarantine PATH        record a file or folder in the computer as quarantined (a recording that
                                         couldn't be deleted there)
  capture_gate.py in-quarantine PATH --home H
                                         exit 3 when PATH (in the computer) is a quarantined folder, inside one or
                                         holds one (each relative or ~ path taken from the home H); 0 when not
  capture_gate.py excludes BASE --home H  what a copy of BASE (a folder in the computer, archived as ".") leaves out:
                                         tar --exclude= arguments, one per line; "ALL" when nothing of it may be copied
  capture_gate.py media-sweep DIR [--remove [--all-if-unknown]]
                                         the pictures and videos under DIR (a copy from the computer: their times are
                                         the computer's) made while a window showed a secret: exit 3 and listed, or
                                         with --remove removed (they stay, quarantined, in the computer), each named
                                         with why on stderr; 4 when it can't be told, after removing every one with
                                         --all-if-unknown. (A video whose length ffprobe can't read in time is listed.
                                         With --remove, which is for files this Mac has already, it stays and is named,
                                         the rest goes on, and it's a 4)
"""
import json
import os
import posixpath
import re
import shutil
import stat
import sys
import time

LIB = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LIB)
import secretmask  # noqa: E402
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use; MCOMP_PARSE_ONLY)

REFUSED, UNKNOWN = 3, 4


class Unknown(Exception):
    """The hub runs and couldn't answer, or its record can't be read: the caller refuses."""


def ask(params, env=None, timeout=20.0, refusals=False):
    """The hub's answer to metacomputer/capture params (a dict), or None when no hub runs for this computer (nothing is
    held then). Unknown when it runs and doesn't answer, or refuses (refusals: its refusal is returned instead). Never
    starts a hub, nor restarts one that runs with other settings."""
    env = dict(os.environ if env is None else env)
    if not os.path.lexists(os.path.join(run_dir(env), "hub", "hub.pid")):
        return None                      # no hub has run for this computer (lib/mcp_hub.py paths: its lock file)
    import mcp_hub  # noqa: E402  (only when a hub may run: sh and inspect import this module)
    if mcp_hub.mode(env) == "off":
        return None                      # no hub: each client's values live in its own process (SECURITY.md)
    held, _rec = mcp_hub._hub_lock_state(env)
    if held is False:
        return None
    try:
        sock = mcp_hub.connect_or_start(env, timeout=5, start=False)
    except mcp_hub.HubError as e:
        if held is None:
            raise Unknown(f"the metacomputer hub's state can't be read ({e})")
        held2, _r = mcp_hub._hub_lock_state(env)
        if held2 is False:
            return None                  # it ended meanwhile
        raise Unknown(f"the metacomputer hub runs and doesn't answer ({e})")
    except OSError as e:
        raise Unknown(f"the metacomputer hub runs and doesn't answer ({type(e).__name__})")
    import mcomp_sdk  # noqa: E402
    conn = mcomp_sdk.Connection(sock)
    try:
        hello = {"jsonrpc": "2.0", "id": "mcomp-hello", "method": "metacomputer/hello",
                 "params": {"protocol": mcp_hub.PROTOCOL, "kind": "status", "session": None, "cwd": os.getcwd(),
                            "settings": mcp_hub.settings_of(env), "tools_hash": None, "pid": os.getpid(),
                            "lessons": mcp_hub.lessons_of(env), "host": mcp_hub.host_of(env)}}
        if not conn.send(hello):
            raise Unknown("the metacomputer hub closed the connection")
        r = conn.read_one(timeout)
        if not (isinstance(r, dict) and "result" in r):
            raise Unknown("the metacomputer hub refused the connection")
        if not conn.send({"jsonrpc": "2.0", "id": "gate-1", "method": "metacomputer/capture", "params": params}):
            raise Unknown("the metacomputer hub closed the connection")
        for _ in range(256):
            m = conn.read_one(timeout)
            if m is None:
                raise Unknown("the metacomputer hub closed the connection")
            if isinstance(m, dict) and m.get("id") == "gate-1":
                res = m.get("result")
                if not isinstance(res, dict) or not (res.get("ok") or refusals):
                    raise Unknown((res or {}).get("reason") if isinstance(res, dict) else "no answer from the hub")
                return res
        raise Unknown("no answer from the metacomputer hub")
    except (OSError, ValueError) as e:
        raise Unknown(f"no answer from the metacomputer hub ({type(e).__name__})")
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_dir(env=None):
    """This computer's run folder (as lib/mcp_hub.py run_dir: MCOMP_RUN_DIR, else the checkout's .run)."""
    return (env or os.environ).get("MCOMP_RUN_DIR") or os.path.join(os.path.dirname(LIB), ".run")


def live(env=None):
    """(held, shielded): whether the hub holds a value, and whether a window shows one (or a --begin shield is on).
    With no hub, the shields' record decides the second (an open shield there: True). Unknown when it can't be told."""
    held, shielded, _why = live_why(env)
    return held, shielded


def live_why(env=None):
    """(held, shielded, why): live()'s answer, and the hub's words for what holds it (each handle's kind, the rule that
    found it, its age and when it ends, and the owner's commands: secretmask why()); with no hub, the record's."""
    st = ask({"action": "state"}, env)
    if st is not None:
        why = st.get("why") if isinstance(st.get("why"), str) else ""
        return bool(st.get("held")), bool(st.get("shielded")), why[:2000]
    path = os.path.join(run_dir(env), secretmask.SHIELDS_FILE)
    if os.path.exists(path) and not os.access(path, os.R_OK):
        raise Unknown("the shields' record can't be read")
    shown = secretmask.open_shields(run_dir(env))
    return False, shown, ("What holds it: the shields' record says a window showed a secret, and no hub runs to say "
                          "more; it ends at most " f"{secretmask.BEAT_GRACE_S + secretmask.PREROLL_S} s after the hub "
                          "last said it was open." if shown else "")


STALE_HUB = ("the metacomputer hub for this computer runs older code than this install (it was started before an update "
             "or a pull): run `metacomputer hub stop`, then `metacomputer hub start` (a hub holding a key a site made "
             "drops it), or `metacomputer update`, which restarts an idle one")


def stale_hint(env=None):
    """STALE_HUB when this computer's hub runs older code than this checkout (mcp_hub.runs_other_code), else ""."""
    try:
        import mcp_hub  # noqa: E402
        return secretmask.for_this_computer(STALE_HUB, env) if mcp_hub.runs_other_code(env) else ""
    except Exception:       # noqa: BLE001  (the hint is extra)
        return ""


def unknown_words(e, env=None):
    """Why it can't be told, with what to do when the hub runs older code than this checkout (mcp_hub.runs_other_code):
    it may not know what this version asks."""
    hint = stale_hint(env)
    return f"{e}; {hint}" if hint else str(e)


def record_refusal(what, held, shielded, why):
    """A refusal outside the hub (get, task finish, shot), in the signed action log when ACTION_LOG=on: what was refused
    and why (neither held nor shown: it couldn't be told), never a value (why() has none). Never fails the command."""
    try:
        import actionlog  # noqa: E402
        actionlog.record_event("capture_refused", {"ok": False, "status": "refused", "what": str(what)[:120],
                                                   "reason": ("held" if held else "shown" if shielded else
                                                              "can't be told") + ": " + why[:280],
                                                   "vm": os.environ.get("MCOMP_VM_NAME", "")})
    except Exception:       # noqa: BLE001
        pass


def cant_tell(e):
    """What's said on stderr when it can't be told, or the check fails (E); returns why, for the action log."""
    if isinstance(e, Unknown):
        why = unknown_words(e)
        print(f"refused: whether a secret a site made is held or shown on this computer can't be told ({why})",
              file=sys.stderr)
    else:
        why = f"the check failed ({type(e).__name__})"
        print(f"refused: the check for secrets a site made failed ({type(e).__name__})", file=sys.stderr)
    return why


def check(what, record=True, since=None):
    """Whether a command that hands out pixels or files (WHAT) may go on: 0 when nothing is held or shown, nor was shown at
    any time since SINCE (a picture is checked again once it's taken: lib/shot.py); REFUSED, or UNKNOWN when it can't be
    told, with why on stderr and, with RECORD, in the action log."""
    held = shielded = False
    try:
        held, shielded, why = live_why()
        if since is not None and not shielded and any(b >= since for _a, b in all_spans()):
            shielded, why = True, "A window showed one in the meantime."
    except Exception as e:      # noqa: BLE001  (fail closed)
        rc, why = UNKNOWN, cant_tell(e)
    else:
        if not (held or shielded):
            return 0
        rc, shows = REFUSED, ("a window shows a secret a site made (or a `secrets capture --begin` shield is on)" if shielded
                              else "the hub holds a secret a site made (a live handle)")
        print(f"{what} is refused while {shows} on this computer: pixels and files can't be masked. Capture "
              "the handle, close the key's dialog or leave the page and read the window again (a whole read); "
              "once no window shows one and no handle is live, it works again." + (" " + why if why else ""),
              file=sys.stderr)
    if record:
        record_refusal(what, held, shielded, why)
    return rc


# What one mask request takes: the hub refuses more than 64 texts (lib/hubguards/capture_requests.py), and a message over
# mcp_hub.MAX_CLIENT_MSG (8 MB, as JSON).
ASK_TEXTS, ASK_BYTES = 64, 6 << 20


def _wire(text):
    return len(json.dumps(text)) + 1


def _portions(texts):
    """texts in lists that one request takes each (a text too long for any is alone: the hub refuses that one)."""
    out, size = [[]], 0
    for t in texts:
        n = _wire(t)
        if out[-1] and (len(out[-1]) == ASK_TEXTS or size + n > ASK_BYTES):
            out.append([])
            size = 0
        out[-1].append(t)
        size += n
    return out


def mask_text(texts, env=None, info=None):
    """texts (a list of str) masked: the hub's own (every value it holds, every key found, every long random string
    while one is held or shown); with no hub, the detectors alone (every long random string while the record shows a
    shield). (texts, how many). info (a dict): gets "strong" (whether every long random string was masked) and "why"
    (what holds the computer, in words). Unknown when the hub runs and can't do it."""
    parts = _portions(texts)
    # (a secret that one text gives away is masked in all of them, whichever request each is in)
    found = secretmask.find_values(list(texts), words_ok=True) if len(parts) > 1 else {}
    done, hidden, strong, why = [], 0, False, ""
    for part in parts:
        res = ask({"action": "mask", "texts": part}, env, timeout=60)
        if res is None:      # (no hub, or it ended meanwhile)
            break
        out = res.get("texts")
        if not (isinstance(out, list) and len(out) == len(part) and all(isinstance(t, str) for t in out)):
            raise Unknown("the metacomputer hub's answer wasn't the texts it was given")
        done += out
        hidden += int(res.get("hidden") or 0)
        if res.get("strong"):
            strong, why = True, res["why"][:2000] if isinstance(res.get("why"), str) else ""
    rest = list(texts[len(done):])
    if rest:
        shown = secretmask.open_shields(run_dir(env))
        _v, n = secretmask.mask_value(rest, strong=shown, words_ok=True)
        done, hidden, strong = done + rest, hidden + n, strong or bool(shown)
        why = why or ("the shields' record says a window showed a secret" if shown else "")
    if found:
        hidden += secretmask.replace_values(done, found, lambda _v: secretmask.MASK, neutralize=False)     # (the hub's handles stay)
    if isinstance(info, dict):
        info["strong"], info["why"] = strong, why
    return done, hidden


def mask_bytes(data, env=None):
    """Bytes masked as mask_text does, whatever they hold (bytes that aren't UTF-8 stay as they are around what's
    masked). (bytes, how many)."""
    text = data.decode("utf-8", "surrogateescape")
    try:
        texts, n = mask_text([text], env)
    except UnicodeEncodeError:
        raise Unknown("output that isn't text couldn't be sent to the hub to check")
    out = texts[0]
    return (out.encode("utf-8", "surrogateescape") if out != text else data), n


def spans(since, env=None):
    """The hub's own record of shielded stretches since a time ([[from, to|None]...]); [] with no hub."""
    st = ask({"action": "state", "since": since}, env)
    if st is None:
        return []
    out = st.get("spans")
    if not isinstance(out, list):
        raise Unknown("the metacomputer hub's answer had no record")
    if st.get("record_ok") is False:
        # The file missed something: the hub's own record holds it all (it's what's returned here).
        pass
    return out


def all_spans(env=None):
    """Every shielded stretch both records know ([from, to] in seconds since the epoch; an open one to now), the hub's
    and the file's. Unknown when either can't be read."""
    now = time.time()
    out = [[float(a), float(b) if b is not None else now] for a, b in spans(0, env)]
    try:
        recs = secretmask._read_shields(os.path.join(run_dir(env), secretmask.SHIELDS_FILE))
    except FileNotFoundError:
        recs = {}
    except OSError as e:
        raise Unknown(f"the shields' record can't be read ({type(e).__name__})")
    for a, b, last, kind in recs.values():
        if kind == secretmask.LIVE_KEY:
            continue
        out.append([a, b if b is not None else min(now, last + secretmask.BEAT_GRACE_S + secretmask.PREROLL_S)])
    return out


# Pictures and videos (a screenshot, a recording) by what they start with, never by their names. A video's word is the
# format its length is read as (ffprobe is told it, so a file from the computer doesn't pick the reader it gets); "" is a
# kind that doesn't say how long it is.
PICTURE = "picture"
_PICTURES = (b"\x89PNG", b"\xff\xd8\xff", b"BM")
_STILLS = (b"heic", b"heix", b"heim", b"heis", b"mif1", b"avif")        # (one picture in a video's kind of file)
_VIDEOS = ((b"\x1aE\xdf\xa3", "matroska"), (b"GIF8", "gif"), (b"FLV\x01", "flv"), (b"OggS", "ogg"),
           (b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "asf"), (b"\0\0\x01\xba", "mpeg"), (b"DKIF", "ivf"),
           (b"YUV4MPEG2 ", "yuv4mpegpipe"), (b"\0\0\x01\xb3", ""), (b"\0\0\0\x01\x67", ""), (b"\0\0\0\x01\x40\x01", ""))
PROBE_S = 10                    # the longest ffprobe gets to read one video's length...
PROBE_ALL_S = 120               # ...and those of a whole copy
LAST_WRITE = 64 << 20           # bytes a second: a recording is written once more when it ends (an MP4's index moved first)
GIF_PIECES = 1 << 16            # the most pieces (of up to 255 bytes) of a GIF gone through to see whether it's one picture


class NotNow(Exception):
    """ffprobe couldn't be asked about a video, or didn't answer in time (slow): that says nothing about the video."""

    def __init__(self, why, slow=False):
        super().__init__(why)
        self.slow = slow


def _one_picture(f):
    """Whether a GIF holds one picture, and gives no time to show it: ffprobe says no length of such a file, which would
    count as a video of any length. Gone through block by block to its end; one that can't be, or not within GIF_PIECES,
    isn't one."""
    pieces, pictures = 0, 0

    def take(n):
        got = f.read(n)
        if len(got) != n:
            raise ValueError("cut short")
        return got

    def colours(flags):                 # (the table of colours that these flags say follows)
        take(3 << ((flags & 7) + 1) if flags & 0x80 else 0)

    def block():                        # its first piece; all of them passed over, to the empty one
        nonlocal pieces
        first = None
        while True:
            pieces += 1                 # (the empty one too: a file can be made of nothing but those)
            if pieces > GIF_PIECES:
                raise ValueError("too long")
            piece = take(take(1)[0])
            first = piece if first is None else first
            if not piece:
                return first
    f.seek(0)
    try:
        colours(take(13)[10])
        while True:
            what = f.read(1)
            if what in (b"", b"\x3b"):                      # its end
                return pictures == 1
            if what == b"\x21":                             # something about it: 0xf9, how the next picture is shown
                label, first = take(1), block()
                if label == b"\xf9" and first[1:3] != b"\0\0":
                    return False
            elif what == b"\x2c" and not pictures:
                pictures = 1
                colours(take(9)[8])
                take(1)
                block()
            else:
                return False
    except ValueError:
        return False


def media_kind(path):
    """PICTURE, a video's format (_VIDEOS), or None for a file that's neither."""
    with open(path, "rb") as f:
        head = f.read(4096)
        if head.startswith(b"GIF8") and _one_picture(f):
            return PICTURE
    if head.startswith(b"\x89PNG") and b"acTL" in head.split(b"IDAT")[0]:
        return ""                       # (a PNG that moves says so before its first frame)
    if head.startswith(_PICTURES):
        return PICTURE
    if head[4:8] == b"ftyp":
        return PICTURE if head[8:12] in _STILLS else "mov"
    if head[:4] == b"RIFF":
        moves = head[12:16] == b"VP8X" and head[20:21] and head[20] & 2
        return {b"AVI ": "avi", b"WEBP": "" if moves else PICTURE}.get(head[8:12])
    if b"GGGGG" in (head[0:940:188], head[4:964:192]):
        return "mpegts"                 # (a mark at the start of each of its packets)
    return next((fmt for start, fmt in _VIDEOS if head.startswith(start)), None)


def only_file(path, fmt):
    """The words that hand a video to ffprobe or ffmpeg as what it is: a file of that format, and no other file or address,
    whatever it says (left to itself, each takes one that lists others, or names a stream to join, at its word)."""
    return ["-protocol_whitelist", "file", "-f", fmt, "-i", "file:" + os.path.abspath(path)]


def runs(tool, most=None):
    """Whether one of ffmpeg's programs runs on this Mac at all. Asked once it has failed: one that an upgrade broke, say,
    fails whatever it's given, and that says nothing about the file."""
    import boundedrun  # noqa: E402
    try:
        return boundedrun.run([tool, "-version"], max_out=1 << 20, max_err=1 << 20, timeout=most or PROBE_S)[0] == 0
    except (OSError, boundedrun.Overflow, boundedrun.Timeout):
        return False


def ask_ffprobe(path, fmt, *show, until=None, most=None):
    """What ffprobe says of a video of this format (media_kind; SHOW: what to show of it, and how), as text: None when it
    can't read the file, or the file makes it say too much. NotNow when it couldn't tell: it takes MOST seconds at the most
    (PROBE_S), and none once the time for several files ends (UNTIL)."""
    if not fmt or fmt == PICTURE:
        return None
    import boundedrun  # noqa: E402
    exe, left = shutil.which("ffprobe"), PROBE_S if most is None else most
    if until is not None:
        left = min(left, until - time.monotonic())
    if not exe:
        raise NotNow("ffprobe, which reads how long a video is, isn't on this Mac (brew install ffmpeg)")
    if left <= 0:
        raise NotNow("reading how long the videos are took too long", slow=True)
    end = time.monotonic() + left
    try:
        rc, out, _err = boundedrun.run([exe, "-v", "quiet", *show, *only_file(path, fmt)], max_out=4096, timeout=left)
    except boundedrun.Overflow:
        return None
    except boundedrun.Timeout:
        raise NotNow("reading how long it is took too long", slow=True)
    except OSError as e:
        raise NotNow(f"ffprobe, which reads how long a video is, doesn't start ({type(e).__name__})")
    if rc == 0:
        return out.decode("utf-8", "replace")
    if not runs(exe, max(1.0, min(PROBE_S, end - time.monotonic()))):
        raise NotNow("ffprobe, which reads how long a video is, doesn't run on this Mac (brew reinstall ffmpeg)")
    return None


def video_length(path, fmt, until=None, most=None):
    """How long a video is, in seconds, by ffprobe (ask_ffprobe); None when the file doesn't say. NotNow when ffprobe
    couldn't tell."""
    try:
        seconds = float(ask_ffprobe(path, fmt, "-show_entries", "format=duration", "-of", "csv=p=0", until=until, most=most)
                        or "")          # ("N/A" when the file doesn't say)
    except ValueError:
        return None
    return seconds if 0 < seconds < float("inf") else None


def media_files(top, unread):
    """(path, its lstat, media_kind) of every picture and video under top, no link followed. unread(error) is called for a
    folder or a file that can't be read; a file it returns for counts as a picture."""
    def folder(e):
        if not isinstance(e, FileNotFoundError):
            unread(e)
    for d, dirs, files in os.walk(top, onerror=folder, followlinks=False):
        dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))]
        for f in files:
            p, st = os.path.join(d, f), None
            try:
                st = os.lstat(p)
                kind = media_kind(p) if stat.S_ISREG(st.st_mode) else None
            except FileNotFoundError:
                continue                # (gone since its folder was read)
            except OSError as e:
                unread(e)
                kind = PICTURE
            if kind is not None:
                yield p, st, kind


def media_in_spans(top, env=None, margin=5.0, why=None, untold=None):
    """The pictures and videos under top made during a shielded stretch (both records'), as paths: a picture by its time, a
    video by the whole time it was recorded, from its length before its time to it. One whose length can't be read counts
    when any stretch began before it ended. why (a dict) gets each one's reason. One that ffprobe couldn't be asked about,
    or not in time, counts too: a new copy goes on without it. With untold (a dict; for files this Mac has already, which
    may be all that's left of them) it isn't among the paths but in there, with the reason: nothing is deleted because
    ffprobe is slow or missing. Unknown when a folder or a file can't be read."""
    def unread(e):
        raise Unknown(f"part of the copy can't be read ({type(e).__name__})")
    sp, hits, until = all_spans(env), [], time.monotonic() + PROBE_ALL_S
    for p, st, kind in media_files(top, unread):
        end = st.st_mtime
        begun = [(a, b) for a, b in sp if a - margin <= end]
        if any(end <= b + margin for _a, b in begun):
            reason = "made while a window showed a secret"
        elif kind == PICTURE or not begun:
            continue
        else:
            reason = "its length can't be read, and a window had shown a secret before it ended"
            try:
                length = video_length(p, kind, until)
            except NotNow as e:
                if untold is not None:
                    untold[p] = str(e)
                    continue
                length, reason = None, f"{e}, and a window had shown a secret before it ended"
            if length is not None:
                started = end - length - st.st_size / LAST_WRITE
                if not any(started <= b + margin for _a, b in begun):
                    continue
                reason = "a window showed a secret while it was being recorded"
        hits.append(p)
        if why is not None:
            why[p] = reason
    return hits


NOT_SHOWN = "(not shown: whether it holds a secret can't be told now)"


def quoted(texts, most=None, env=None):
    """The computer's own words (an error it sent, its files' names) as a message on this Mac may show them: secrets masked
    as in `metacomputer sh`'s output, then the last `most` characters, escaped for a terminal. Where that can't be told,
    NOT_SHOWN for each, and for a text by itself that's too long to ask about: the words are never passed on unchecked."""
    from termsafe import escape_for_terminal  # noqa: E402
    texts = [str(t) for t in texts]
    if not texts:
        return []
    fits = [_wire(t) <= ASK_BYTES for t in texts]
    try:
        masked, _n = mask_text([t for t, ok in zip(texts, fits) if ok], env)
    except Exception:      # noqa: BLE001  (Unknown, or whatever else kept it from being checked)
        return [NOT_SHOWN] * len(texts)
    masked = iter(masked)
    texts = [next(masked) if ok else None for ok in fits]
    return [NOT_SHOWN if t is None else escape_for_terminal(t if most is None else t[-most:]) for t in texts]


def left_out(rows, most=20):
    """Lines for a person: each (name, why) of what a copy leaves out, the names as quoted gives them."""
    rows = list(rows)
    lines = [f"  {name} ({why})" for name, (_name, why) in zip(quoted(name for name, _why in rows[:most]), rows)]
    return "\n".join(lines + ([f"  ... and {len(rows) - most} more"] if len(rows) > most else []))


def guest_norm(path, home):
    """A path in the computer, absolute and normalised: ~/x and x are taken from its home."""
    p = path.strip()
    if p == "~" or p.startswith("~/"):
        p = home.rstrip("/") + p[1:]
    elif not p.startswith("/"):
        p = home.rstrip("/") + "/" + p
    return posixpath.normpath(p)


def quarantine_places(home, env=None):
    """The folders in the computer that no copy takes, normalised: each quarantined driver recording's, and the whole run
    folder (home/metacomputer-runs) once one's folder isn't known: it can be anywhere there, by any name."""
    dirs, unknown = secretmask.quarantined(run_dir(env))
    return [guest_norm(x, home) for x in dirs + (["~/metacomputer-runs"] if unknown else [])]


def in_quarantine(path, home, env=None):
    """Whether a path in the computer is in one of those folders, is one, or holds one."""
    p = guest_norm(path, home)
    for q in quarantine_places(home, env):
        if p == q or p.startswith(q.rstrip("/") + "/") or q.startswith(p.rstrip("/") + "/") or p == "/":
            return True
    return False


SAFE_PATH = re.compile(r"[A-Za-z0-9._/@+,:=-]{1,1024}")


def excludes(base, home, env=None):
    """What a copy of the folder base (in the computer, archived as ".") leaves out: [tar --exclude= argument], or None
    when nothing of it may be copied (it's in one of those folders, or one can't be named safely)."""
    b = guest_norm(base, home)
    out = []
    for q in quarantine_places(home, env):
        if b == q or b.startswith(q.rstrip("/") + "/") or q == "/":
            return None
        if q.startswith(b.rstrip("/") + "/"):
            rel = "./" + q[len(b.rstrip("/")) + 1:]
            if not SAFE_PATH.fullmatch(rel):
                return None
            out.append(f"--exclude={rel}")
    return out


def say_unknown():
    """Why a copy is refused when it isn't known where a quarantined recording is (stderr), once."""
    if secretmask.quarantined(run_dir())[1]:
        print("a secret a site made stopped one of the driver's recordings, and its folder isn't known: nothing of "
              "~/metacomputer-runs is copied, except at your own terminal", file=sys.stderr)


def main(argv):
    p = strictargs.Parser(prog="capture_gate.py", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--what", default="this")
    c.add_argument("--no-record", action="store_true")
    m = sub.add_parser("mask")
    m.add_argument("--max-bytes", type=int, default=64 << 20)
    s = sub.add_parser("spans")
    s.add_argument("--since", type=float, required=True)
    q = sub.add_parser("quarantined")
    q.add_argument("--json", action="store_true")
    qa = sub.add_parser("quarantine")
    qa.add_argument("path")
    iq = sub.add_parser("in-quarantine")
    iq.add_argument("path")
    iq.add_argument("--home", required=True)
    ex = sub.add_parser("excludes")
    ex.add_argument("base")
    ex.add_argument("--home", required=True)
    ms = sub.add_parser("media-sweep")
    ms.add_argument("dir")
    ms.add_argument("--remove", action="store_true")
    ms.add_argument("--all-if-unknown", action="store_true")
    a = p.parse_args(argv)
    try:
        if a.cmd == "check":
            return check(a.what, record=not a.no_record)
        if a.cmd == "mask":
            data = sys.stdin.buffer.read(a.max_bytes + 1)
            if len(data) > a.max_bytes:
                print("capture_gate.py: too much to check", file=sys.stderr)
                return UNKNOWN
            out, _n = mask_bytes(data)
            sys.stdout.buffer.write(out)
            sys.stdout.buffer.flush()
            return 0
        if a.cmd == "spans":
            print(json.dumps(spans(a.since)))
            return 0
        if a.cmd == "quarantined":
            dirs, unknown = secretmask.quarantined(run_dir())
            if a.json:
                print(json.dumps({"dirs": dirs, "unknown": unknown}))
            else:
                for d in dirs:
                    print(d)
                if unknown:
                    print("*")
            return 0
        if a.cmd == "quarantine":
            st = secretmask.CaptureState("", run_dir(), None)
            st.quarantine([a.path])
            return 0 if st.record_ok else UNKNOWN
        if a.cmd == "excludes":
            ex = excludes(a.base, a.home)
            if ex is None:
                say_unknown()
            print("ALL" if ex is None else "\n".join(ex))
            return 0
        if a.cmd == "in-quarantine":
            if not in_quarantine(a.path, a.home):
                return 0
            say_unknown()
            return REFUSED
        if a.cmd == "media-sweep":
            unknown, why, untold = None, {}, {}
            try:
                # (The computer chooses how long ffprobe takes over a video, and so how many are left once the time is up:
                # none of those this Mac has already goes for that. A new copy's do, before it lands: lib/guest_import.py.)
                hits = media_in_spans(a.dir, why=why, untold=untold if a.remove else None)
            except Exception as e:      # noqa: BLE001  (any failure of the check: it can't be told)
                if not (a.remove and a.all_if_unknown):
                    raise
                # It can't be told which were made while a secret showed: every picture and video goes (withheld).
                unknown = e if isinstance(e, Unknown) else Unknown(f"the check failed ({type(e).__name__})")
                hits, untold = [p for p, _st, _kind in media_files(a.dir, lambda _e: None)], {}

            def stay():
                """4, naming the videos that stay because it can't be told now; 0 with none."""
                if untold:
                    print(f"{len(untold)} video(s) couldn't be checked for a secret a window showed while they were being "
                          "recorded. They stay here; don't open or share them until this check has passed (run it again):\n"
                          + left_out((os.path.relpath(p, a.dir), untold[p]) for p in untold), file=sys.stderr)
                return UNKNOWN if untold else 0
            if not hits:
                if unknown is not None:
                    raise unknown
                return stay()
            named = left_out((os.path.relpath(h, a.dir), why.get(h, "")) for h in hits)
            if a.remove:
                # Through lib/safedelete.py (the one way a walk deletes on this Mac): the folder checked, its files
                # unlinked through descriptors, never through a link.
                import safedelete  # noqa: E402
                rels = {os.path.relpath(h, a.dir) for h in hits}
                try:
                    safedelete.prune_files(a.dir, lambda files: [rel for _m, _s, rel in files if rel in rels])
                except Exception:   # noqa: BLE001  (safedelete.Refused, an OSError: fail closed)
                    return UNKNOWN
                if any(os.path.lexists(h) for h in hits):
                    return UNKNOWN
                if unknown is not None:
                    print(f"removed every picture and video under {a.dir} ({len(hits)}): whether they were made while a "
                          "window showed a secret a site made can't be told now (they stay in the computer)",
                          file=sys.stderr)
                    raise unknown
                print(f"removed {len(hits)} picture(s) or video(s) made, or maybe made, while a window showed a secret a "
                      f"site made (they stay in the computer, quarantined):\n{named}", file=sys.stderr)
                return stay()
            for h in hits[:50]:
                print(h)
            print(f"made, or maybe made, while a window showed a secret a site made:\n{named}", file=sys.stderr)
            return REFUSED
    except Exception as e:      # noqa: BLE001  (fail closed)
        cant_tell(e)
    return UNKNOWN


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
