"""The live view's server, unstuck before a person takes over. Python 3 stdlib only.

Runs INSIDE the guest as the desktop user: lib/live_view_reset.py pipes this file to `python3 -I -` over the ops SSH
key (as `metacomputer inspect` sends guest_inspect.py), so a VM built before it gets it too.

x11vnc reads a viewer's input (pointer motion, keys, update requests) more slowly than a viewer can send it unless it's
started with -allinput. Without it, a viewer left connected for days builds a backlog in its socket's receive queue:
each click or key then waits behind hours of old input, which still lands later in whatever window is in front. This
reads the largest receive queue of the established connections on the live view's port (`ss`), and whether the running
x11vnc has -allinput. When the queue is over --limit bytes, or (with --upgrade) the running x11vnc lacks -allinput, it
stops x11vnc and starts it again the way session-init does, with -allinput (through session-run, only when the
live-view password file is there, on the address /etc/metacomputer/vnc-listen names). Restarting drops every viewer and
the input queued for it. --check only reads.

It prints one line, which the Mac parses with a size limit and takes only numbers and fixed words from:
    live-view backlog BYTES|unknown allinput yes|no|none result ok|needed|restarted|started|failed|cannot
(allinput: the x11vnc running before; none: no x11vnc runs. result: ok, nothing needed; needed, --check found it
needed; started, none ran and --upgrade started one (a person is about to look); cannot, it was needed but the password
file, the session or session-run isn't there, so nothing was stopped.)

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
# x11vnc's own flags, as session-init starts it (tests/test_guests.py checks the two stay the same): -allinput reads
# all of a viewer's input before each screen update, so its socket never falls behind.
FLAGS = ("-forever", "-shared", "-repeat", "-noxdamage", "-quiet", "-allinput")
DEFAULT_LIMIT = 65536
SS_MAX_LINES = 1024
STOP_WAIT_S = 3.0             # SIGTERM, then SIGKILL and 1 s more
START_WAIT_S = 6.0            # after session-run returns (at most START_RUN_S)
START_RUN_S = 8.0
SS_TIMEOUT_S = 5.0            # all of it within lib/live_view_reset.py GUEST_WORST_S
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


def backlog():
    """The largest receive queue (bytes) of the established TCP connections on the live view's port, 0 with none,
    None when `ss` can't say."""
    try:
        p = subprocess.run(["ss", "-Htn", "state", "established", f"( sport = :{PORT} )"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=SS_TIMEOUT_S)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    best = 0
    for line in p.stdout.decode("ascii", "replace").splitlines()[:SS_MAX_LINES]:
        t = line.split()
        if t and not t[0].isdigit():         # a State column (some versions print it with one state asked for)
            t = t[1:]
        if len(t) >= 4 and t[0].isdigit() and t[2].endswith(f":{PORT}"):
            best = max(best, int(t[0]))
    return best


def servers():
    """The x11vnc processes of this account: [(pid, has -allinput)]."""
    out, uid = [], os.getuid()
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if os.stat(f"/proc/{d}").st_uid != uid:
                continue
            with open(f"/proc/{d}/comm") as f:
                if f.read().strip() != "x11vnc":
                    continue
            with open(f"/proc/{d}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        out.append((int(d), b"-allinput" in argv))
    return out


def stop(procs):
    for pid, _ in procs:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    end = time.monotonic() + STOP_WAIT_S
    while servers() and time.monotonic() < end:
        time.sleep(0.1)
    for pid, _ in servers():
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    end = time.monotonic() + 1.0
    while servers() and time.monotonic() < end:
        time.sleep(0.1)


def start():
    """x11vnc started as session-init starts it: True once one with -allinput runs."""
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    try:
        subprocess.run([SESSION_RUN] + x11vnc_argv(session_display(), loopback_only()), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=START_RUN_S,
                       start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        pass
    end = time.monotonic() + START_WAIT_S
    while time.monotonic() < end:
        if any(allin for _, allin in servers()):
            return True
        time.sleep(0.2)
    return False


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
    fcntl.flock(lock, fcntl.LOCK_EX)
    procs = servers()
    queued = backlog() if procs else 0
    allin = "none" if not procs else "yes" if all(a for _, a in procs) else "no"
    needed = bool(procs) and ((queued is not None and queued > limit) or (upgrade and allin == "no"))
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
    print(f"live-view backlog {'unknown' if queued is None else queued} allinput {allin} result {result}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
