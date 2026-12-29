"""The live view's server, unstuck before a person takes over. Python 3 stdlib only.

Runs INSIDE the guest as the desktop user: lib/live_view_reset.py pipes this file to `python3 -I -` over the ops SSH
key (as `metacomputer inspect` sends guest_inspect.py), so a VM built before it gets it too.

A viewer's input (pointer motion, keys, update requests) has to reach the desktop as it comes. session-init starts
x11vnc with FLAGS for that: with -threads each viewer has threads of its own, and with -rfbwait one that takes nothing
for 20 s is dropped (until then the others' picture stands still, not their clicks and keys). An x11vnc started
otherwise falls short. Without -threads it reads a viewer's input more slowly than a viewer can send it, so one left
connected for days builds a backlog in its socket's receive queue, and each click or key waits behind hours of old
input, which still lands later in whatever window is in front. With -allinput (VMs built before) it reads all of it
between two pictures, so a click's press and release can land in the same instant, and a viewer that stops reading
holds up everyone's input. And without -sb 0 a person who connects after a quiet minute waits up to 4 s for a picture.

This reads the largest receive queue of the established connections on the live view's port (`ss`), whether the running
x11vnc has FLAGS, how many connections it still holds that have ended (with -threads, one that ends while x11vnc reads
the screen leaves a thread and two open files behind; it would run out of files at about 500), and whether it stands
still: its main thread, which reads the screen and hands out the picture, hasn't run for STILL_S. When the queue is over
--limit bytes, x11vnc stands still, or (with --upgrade) it lacks FLAGS or holds HELD_LIMIT ended connections, it stops
x11vnc and starts it again the way session-init does (through session-run, only when the live-view password file is
there, on the address /etc/metacomputer/vnc-listen names). Restarting drops every viewer and the input queued for it.
With --upgrade it also starts WATCH, as session-init does, when it doesn't run yet: it looks after x11vnc from then on.
--check only reads.

It prints one line, which the Mac parses with a size limit and takes only numbers and fixed words from:
    live-view backlog BYTES|unknown settings current|old|none held N|unknown still yes|no result WORD
(settings: the x11vnc running before: with FLAGS, without them, or none runs. held: the ended connections it held.
still: whether it stood still. WORD: ok, nothing needed; needed, --check found it needed; restarted; started, none ran
and --upgrade started one (a person is about to look); failed, it was stopped or not there and didn't come up; cannot,
it was needed but the password file, the session or session-run isn't there, so nothing was stopped.)

    python3 -I - [--check] [--upgrade] [--limit BYTES]
"""
import fcntl
import os
import signal
import subprocess
import sys
import time

PORT = 5900
HOME = os.path.expanduser("~")
PASSWD = os.path.join(HOME, ".config", "metacomputer", "vnc-pass")
LOG = os.path.join(HOME, ".cache", "metacomputer", "x11vnc.log")
RUN = f"/run/user/{os.getuid()}/metacomputer"
SESSION_ENV = os.path.join(RUN, "session.env")
SESSION_RUN = "/opt/metacomputer/bin/session-run"
LISTEN_FILE = "/etc/metacomputer/vnc-listen"
PROC = "/proc"
# x11vnc's own flags, as session-init starts it (tests/test_guests.py checks the two stay the same): -threads takes each
# viewer's input as it comes; -sb 0 turns off its rests of 2 to 4 s at a time once nothing has moved for a minute (with
# -threads a new viewer can't get in before the end of one); -rfbwait drops a viewer that takes nothing for that long
# (with -threads alone: a week).
FLAGS = ("-forever", "-shared", "-repeat", "-noxdamage", "-quiet", "-threads", "-sb", "0", "-rfbwait", "20000")
# With -threads, x11vnc 0.9.16 stands still for good when the screen's size changes while someone watches (it waits for a
# lock it holds itself), and a connection that ends can leave a thread and two open files behind. So this goes on in the
# desktop session, with x11vnc's command line as "$@", and starts x11vnc again (its viewers are dropped and can connect
# again):
#   - when the screen's size isn't the one it was started at any more ($was; the size is read before the start);
#   - every 5 minutes, when none runs, when its main thread hasn't run since the last look (its context switches), or when
#     it holds 100 ended connections, 300 while someone is connected (held(), below).
# again: this user's x11vnc is ended (killed after 3 s) and started, at most three times, each given 8 s. Without $was it
# begins with that (session-init), and returns once the server has started; it ends with the session. The lock is main()'s:
# waited for 5 s at most (the look every 5 minutes doesn't wait: whoever has it sees to the server), and not kept by x11vnc.
# The same text is in session-init (tests/test_guests.py checks it).
WATCH = r'''me="-u $(id -u) -x x11vnc"; lock="$XDG_RUNTIME_DIR/metacomputer/live-view-reset.lock"
again() {
  pkill $me; n=0
  while pgrep $me && [ $((n+=1)) -le 40 ]; do [ $n -ne 30 ] || pkill -KILL $me; sleep 0.1; done
  for n in 1 2 3; do timeout -k 1 8 "$@" </dev/null 9>&- && break; sleep 1; done
}
worn() {
  v=$(ss -Htn state established "( sport = :5900 )" | wc -l); t=$(ps -o nlwp= -p $p)
  [ -z "$s" ] || [ "$s" = "$last" ] || [ $((t-2-2*v)) -ge $((v ? 300 : 100)) ]
}
[ "${was+set}" ] || { was=$(timeout 2 xprop -root _NET_DESKTOP_GEOMETRY); ( flock -w 5 9; again "$@" ) 9>"$lock"; }
while timeout 300 xprop -root -spy _NET_DESKTOP_GEOMETRY; [ $? -eq 124 ]; do echo; done | while read -r now; do
  case $now in
    "") { flock -n 9 && { p=$(pgrep $me); s=$(grep ctxt /proc/$p/status); worn && again "$@"; last=$s; }; } 9>"$lock" ;;
    *=*) case $was in "$now") ;; *=*) ( flock -w 5 9; again "$@" ) 9>"$lock" ;; esac; was=$now ;;
  esac
done &'''
DEFAULT_LIMIT = 65536
HELD_LIMIT = 100              # ended connections still held (two open files each, of the 1,024 it may have)
STILL_S = 2.0                 # an x11vnc whose main thread hasn't run for this long stands still (it rests 0.25 s at most)
SS_MAX_LINES = 1024
STOP_WAIT_S = 3.0             # SIGTERM, then SIGKILL and 1 s more
START_RUN_S = 8.0
START_WAIT_S = 2.0            # after session-run returns
SS_TIMEOUT_S = 2.0
SIZE_TIMEOUT_S = 2.0
LOCK_WAIT_S = 5.0             # (tests/test_guests.py adds these up: within lib/live_view_reset.py GUEST_WORST_S)
USAGE = "usage: live_view_reset.py [--check] [--upgrade] [--limit BYTES]   (in the VM, as python3 -I -)"


def x11vnc_argv(display, loopback, home=HOME):
    """x11vnc's command line, exactly as session-init builds it (with its password file and log under home)."""
    return (["x11vnc", "-display", display or ":0", "-rfbport", str(PORT), "-listen", "127.0.0.1" if loopback else "0.0.0.0",
             "-noipv6"] + (["-rfbportv6", "-1"] if loopback else []) + list(FLAGS)
            + ["-passwdfile", os.path.join(home, ".config", "metacomputer", "vnc-pass"),
               "-o", os.path.join(home, ".cache", "metacomputer", "x11vnc.log"), "-bg"])


def loopback_only():
    """Whether the live view listens on 127.0.0.1 only (session-init reads the first line of the same file)."""
    try:
        with open(LISTEN_FILE) as f:
            return f.readline().rstrip("\n") == "127.0.0.1"
    except OSError:
        return False


def session_display():
    """The desktop session's DISPLAY, from the environment session-init publishes (session-run reads the same)."""
    try:
        with open(SESSION_ENV) as f:
            for line in f:
                if line.startswith("DISPLAY="):
                    return line[len("DISPLAY="):].strip() or ":0"
    except OSError:
        pass
    return ":0"


def queues():
    """The receive queues (bytes) of the established TCP connections on the live view's port, one for each viewer; None
    when `ss` can't say."""
    try:
        p = subprocess.run(["ss", "-Htn", "state", "established", f"( sport = :{PORT} )"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=SS_TIMEOUT_S)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    got = []
    for line in p.stdout.decode("ascii", "replace").splitlines()[:SS_MAX_LINES]:
        t = line.split()
        if t and not t[0].isdigit():         # a State column (some versions print it with one state asked for)
            t = t[1:]
        if len(t) >= 4 and t[0].isdigit() and t[2].endswith(f":{PORT}"):
            got.append(int(t[0]))
    return got


def own(comm):
    """This account's processes of that name: [(pid, its command line's words)]."""
    out, uid = [], os.getuid()
    for d in os.listdir(PROC):
        if not d.isdigit():
            continue
        try:
            if os.stat(f"{PROC}/{d}").st_uid != uid:
                continue
            with open(f"{PROC}/{d}/comm") as f:
                if f.read().strip() != comm:
                    continue
            with open(f"{PROC}/{d}/cmdline", "rb") as f:
                out.append((int(d), f.read().split(b"\0")))
        except OSError:
            continue
    return out


def status(pid, field):
    """The numbers in the lines of a process's main thread's status whose name ends in field, added up; None when it can't be
    read."""
    try:
        with open(f"{PROC}/{pid}/task/{pid}/status") as f:
            return sum(int(x.split()[1]) for x in f if x.split(":")[0].endswith(field))
    except (OSError, ValueError, IndexError):
        return None


def servers():
    """The x11vnc processes of this account: [(pid, runs with FLAGS, its threads)]."""
    flags = {w.encode() for w in FLAGS}
    return [(pid, b"-allinput" not in argv and flags <= set(argv), status(pid, "Threads") or 1)
            for pid, argv in own("x11vnc")]


def stands_still(procs):
    """Whether one of them has a main thread that doesn't run (its context switches stay the same) for STILL_S."""
    left, end = {pid: status(pid, "ctxt_switches") for pid, *_ in procs}, time.monotonic() + STILL_S
    while True:
        left = {pid: n for pid, n in left.items() if n is not None and status(pid, "ctxt_switches") == n}
        if not left or time.monotonic() > end:
            return bool(left)
        time.sleep(0.05)


def held(procs, viewers):
    """How many ended connections the running x11vnc still holds a thread for: with -threads it has two of its own and
    two for each viewer. 0 for one without FLAGS, None when the number of viewers isn't known."""
    if not all(current for _, current, _ in procs):
        return 0
    return None if viewers is None else max(0, sum(n - 2 for _, _, n in procs) - 2 * viewers)


def stop(procs):
    for pid, *_ in procs:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    end = time.monotonic() + STOP_WAIT_S
    while servers() and time.monotonic() < end:
        time.sleep(0.1)
    for pid, *_ in servers():
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    end = time.monotonic() + 1.0
    while servers() and time.monotonic() < end:
        time.sleep(0.1)


def start():
    """x11vnc started as session-init starts it: True once one with FLAGS runs."""
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    try:
        subprocess.run([SESSION_RUN] + x11vnc_argv(session_display(), loopback_only()), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=START_RUN_S,
                       start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        pass
    end = time.monotonic() + START_WAIT_S
    while time.monotonic() < end:
        if any(current for _, current, _ in servers()):
            return True
        time.sleep(0.2)
    return False


def watched():
    """Whether WATCH runs already, as this version starts it: an earlier one's would start the server its own way again."""
    line = [w.encode() for w in ("sh", "-c", WATCH, "live-view-size", *x11vnc_argv(session_display(), loopback_only()), "")]
    return any(argv == line for _, argv in own("sh"))


def size():
    """The screen's size in WATCH's words; "" when it can't be read."""
    try:
        p = subprocess.run([SESSION_RUN, "xprop", "-root", "_NET_DESKTOP_GEOMETRY"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=SIZE_TIMEOUT_S)
        return p.stdout.decode("ascii", "replace").strip() if p.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def watch(was):
    """WATCH, for the server that runs now and was started at the size was. An earlier one ends with its xprop."""
    for pid, argv in own("xprop"):
        if argv[1:3] == [b"-root", b"-spy"]:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
    try:
        subprocess.Popen([SESSION_RUN, "env", "was=" + was, "sh", "-c", WATCH, "live-view-size"]
                         + x11vnc_argv(session_display(), loopback_only()), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def take(lock):
    """The lock, waited for LOCK_WAIT_S at most: someone is waiting for this, and it does no harm without it."""
    end = time.monotonic() + LOCK_WAIT_S
    while time.monotonic() < end:
        try:
            return fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            time.sleep(0.05)


def can_start():
    return (os.path.isfile(PASSWD) and os.path.getsize(PASSWD) > 0 and os.path.isfile(SESSION_ENV)
            and os.path.getsize(SESSION_ENV) > 0 and os.access(SESSION_RUN, os.X_OK))


def parse_args(argv):
    """(check, upgrade, limit), or None when the line isn't one this takes."""
    check = upgrade = False
    limit, seen, it = DEFAULT_LIMIT, set(), iter(argv)
    for a in it:
        if a in seen:
            return None
        seen.add(a)
        if a == "--check":
            check = True
        elif a == "--upgrade":
            upgrade = True
        elif a == "--limit":
            v = next(it, "")
            if not (v.isdigit() and 1 <= len(v) <= 12):
                return None
            limit = int(v)
        else:
            return None
    return check, upgrade, limit


def main(argv):
    # Its command line, by metacomputer's rules (lib/strictargs.py; this runs in the VM on its own): -h or --help shows
    # the usage; each option once; anything else is refused before anything is read.
    if argv in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    got = parse_args(argv)
    if got is None:
        print(USAGE, file=sys.stderr)
        return 2
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print('parse-only: live_view_reset.py: taken {"flags": ["--check", "--upgrade"], "values": ["--limit"], '
              '"words": 0, "max_words": 0}')
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    check, upgrade, limit = got
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    # One at a time (opening a handoff and `view --open` may come together): the second waits, then sees the first's.
    lock = os.open(os.path.join(RUN, "live-view-reset.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    take(lock)
    procs = servers()
    waiting = queues() if procs else []
    queued = None if waiting is None else max(waiting, default=0)
    settings = "none" if not procs else "current" if all(current for _, current, _ in procs) else "old"
    kept, still = held(procs, None if waiting is None else len(waiting)), stands_still(procs)
    needed = bool(procs) and ((queued is not None and queued > limit) or still
                              or (upgrade and (settings == "old" or (kept is not None and kept >= HELD_LIMIT))))
    unwatched = upgrade and not check and can_start() and not watched()
    was = size() if unwatched else ""         # (before the server starts: a change from then on is for WATCH to see)
    if not procs and upgrade and not check and can_start():
        result = "started" if start() else "failed"       # a person is about to look: a live view that isn't there
    elif not needed:
        result = "ok"
    elif check:
        result = "needed"
    elif not can_start():
        result = "cannot"
    else:
        stop(procs)
        result = "restarted" if start() else "failed"
    if unwatched:
        watch(was)
    print(f"live-view backlog {'unknown' if queued is None else queued} settings {settings} "
          f"held {'unknown' if kept is None else kept} still {'yes' if still else 'no'} result {result}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
