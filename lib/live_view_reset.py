"""The live view's server, unstuck before a person takes over (docs/guide.md, "When Claude needs you"; SECURITY.md,
"The live view").

A live view whose server reads a viewer's input more slowly than the viewer sends it (pointer motion, update requests)
falls behind: a viewer left connected for days leaves megabytes in its socket's receive queue, and each click or key
then waits behind hours of old input, which still lands later in whatever window is in front. One that reads it in lumps
can turn a click's press and release into one instant, which some pages ignore. A guest whose live view can do either
declares a program for it (its manifest's parts.live_view_reset), which this sends over the ops SSH command (`python3 -I
-`, as `metacomputer inspect` sends its snapshot program): it isn't part of the image, so a VM built before it gets it
too. In the guest it reads the largest receive queue on the live view's port, how the server runs, how many ended
connections it still holds and whether it stands still (it no longer reads the screen, so nobody gets a new picture),
and restarts the server when the queue is over LIMIT_BYTES, it stands still or (upgrade) it lacks the settings that pass
a viewer's input on as it comes, or holds too many. Restarting drops every viewer and the input queued for it.

Who runs it (each for a guest that declares it; failing to run it is a note, never a refusal):
  - opening a handoff (lib/handoff.py), with upgrade: once the announcement is out and the exclusive dispatch lock
    let go (it doesn't touch the driver), before the dialog, the panel and the instructions (so the person has nothing
    to click while it runs, and the time limit counts from when it ends); under the dispatch lock held shared, and only
    while that handoff is still the open one;
  - `metacomputer view --open`, before Screen Sharing opens (lib/input_reset.py view), with upgrade: at the user's own
    terminal always; anyone else (an agent, the dialog's button) under the dispatch lock held shared from its look to
    the guest's answer, and only when no handoff is open (opening it saw to the server; then nothing is run) and no
    other controller is active (then it only reads, and says what the person can run), as view --open's input reset;
  - `metacomputer input-reset` (lib/input_reset.py reset): at the user's own terminal it restarts, with upgrade;
    anyone else (an agent) only reads, and is told the person's ways; `--check` only reads. While a handoff is open,
    only the user's own terminal gets this far (exit 4 before anything), and after the devices' part's exit 3 (not
    now: the dispatch lock, an agent call running) nobody does; it looks again itself, under the dispatch lock held
    shared from that look to the guest's answer.

The VM is untrusted: the guest's answer is read with a size limit and a deadline, and only numbers and fixed words are
taken from it (PARSE). Shared code: no guest is named here; the program is the guest's part.
"""
import os
import re
import select
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

LIMIT_BYTES = 64 * 1024       # a receive queue over this restarts the server (minutes of input at the rate seen)
GUEST_WORST_S = 25.0          # the guest's program at its slowest: its lock (5 s), ss (2 s), whether x11vnc stands still
                              # (2 s), the screen's size (2 s), stopping it (4 s), starting it (10 s)
MARGIN_S = 5.0
CONNECT_DEFAULT_S = 15        # SSH's ConnectTimeout when the transport doesn't say (a computer elsewhere's)
LOCK_BUDGET_S = 35.0          # the most view --open or input-reset holds the dispatch lock for it (a handoff
                              # opening waits 40 s)
HANDOFF_S = CONNECT_DEFAULT_S + GUEST_WORST_S + MARGIN_S   # the most opening a handoff waits for the guest's answer
OUT_MAX = 256                 # the guest prints one line
PROGRAM_MAX = 64 * 1024       # the guest's program, sent on stdin
PARSE = re.compile(rb"live-view backlog ([0-9]{1,12}|unknown) settings (current|old|none) held ([0-9]{1,6}|unknown) "
                   rb"still (yes|no) result (ok|needed|restarted|started|failed|cannot)\n?")
RESULTS = ("ok", "needed", "restarted", "started", "failed", "cannot")
TRY = "run `metacomputer input-reset` in your own terminal"
LATE = "late"                 # run_guest's why when the answer didn't come in time after the program was sent
NOT_NOW, REFUSED = "not now", "refused"   # for_cli: nothing was sent (the dispatch lock, the user has the computer)


def guest_program(environ=None):
    """The program of the computer's guest (MCOMP_GUEST, as scripts/lib.sh exports it), or None when its guest has
    none (or can't be told: then nothing is sent)."""
    try:
        from guestkit import manifests, registry
        return manifests.part(registry.of_env(environ), "live_view_reset")
    except (ImportError, KeyError, TypeError, ValueError, OSError):
        return None


def parse(out):
    """The guest's answer (bytes) -> {"backlog": int or None, "settings": word, "held": int or None, "still": bool,
    "result": word}, or None when it isn't exactly the one line the program prints."""
    m = PARSE.fullmatch(out or b"")
    if not m:
        return None
    b, held = (None if x == b"unknown" else int(x) for x in m.group(1, 3))
    return {"backlog": b, "settings": m.group(2).decode(), "held": held, "still": m.group(4) == b"yes",
            "result": m.group(5).decode()}


def _kill(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        try:
            p.kill()
        except OSError:
            pass
    try:
        p.wait(5)
    except (subprocess.TimeoutExpired, OSError):
        pass


def deadline_for(transport):
    """How long the guest's answer is waited for over transport: SSH's own ConnectTimeout there (5 s on this Mac, 15 s
    for a computer elsewhere; the default when it doesn't say), the program's worst case and a margin."""
    connect, words = CONNECT_DEFAULT_S, list(transport or [])
    for i, w in enumerate(words):
        v = w[len("ConnectTimeout="):] if w.startswith("ConnectTimeout=") else None
        if v is None and w.startswith("-oConnectTimeout="):
            v = w[len("-oConnectTimeout="):]
        if v is not None and v.isdigit() and 0 < int(v) <= 300 and (i == 0 or words[i - 1] == "-o" or w.startswith("-o")):
            connect = int(v)
    return connect + GUEST_WORST_S + MARGIN_S


def run_guest(transport, check=False, upgrade=False, timeout=None, program=None, env=None):
    """The guest's program over transport (an SSH command line without the remote command). Returns (answer, None),
    or (None, why) when it couldn't be run or its answer isn't the line it prints (then whether it restarted anything
    isn't known; LATE as why: no answer within the deadline, deadline_for's unless TIMEOUT is given, after the program
    was sent: it may have restarted the server). Only stdout is read (a size limit, a deadline); its stderr is dropped:
    it's the VM's text. Interrupted (a signal, Ctrl-C), it ends its SSH command's process group before going on."""
    timeout = deadline_for(transport) if timeout is None else timeout
    if not transport:
        return None, "no connection to the virtual computer was given"
    path = program or guest_program(env)
    if not path:
        return None, "this computer's guest has no live view to check"
    try:
        with open(path, "rb") as f:
            code = f.read(PROGRAM_MAX + 1)
    except OSError as e:
        return None, f"couldn't read its program ({e.strerror or e})"
    if len(code) > PROGRAM_MAX:
        return None, "its program is too large to send"
    words = ["python3", "-I", "-", "--limit", str(LIMIT_BYTES)] + (["--check"] if check else []) \
        + (["--upgrade"] if upgrade else [])
    try:
        p = subprocess.Popen(list(transport) + words, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, start_new_session=True, env=env)
    except OSError as e:
        return None, f"couldn't start ssh ({e.strerror or e})"
    out, too_long, deadline = b"", False, time.monotonic() + timeout
    try:
        try:
            p.stdin.write(code)          # smaller than a pipe's buffer: never blocks on a command that doesn't read
        except (BrokenPipeError, OSError):
            pass
        try:
            p.stdin.close()
        except OSError:
            pass
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                _kill(p)
                return None, LATE if not check else f"no answer within {int(timeout)} s"
            if not select.select([p.stdout], [], [], min(left, 0.5))[0]:
                continue
            chunk = os.read(p.stdout.fileno(), 4096)
            if not chunk:
                break
            if len(out) + len(chunk) > OUT_MAX:
                too_long = True
                _kill(p)
                break
            out += chunk
        try:
            rc = p.wait(max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _kill(p)
            return None, LATE if not check else f"no answer within {int(timeout)} s"
    except BaseException:           # interrupted: its SSH command doesn't outlive it
        _kill(p)
        raise
    finally:
        try:
            p.stdout.close()
        except OSError:
            pass
    if too_long:
        return None, "the VM's answer was too long"
    got = parse(out)
    if rc != 0 or got is None:
        return None, ("couldn't reach the VM over SSH" if rc == 255 else
                      f"the VM's check failed (exit {rc})" if rc != 0 else "the VM's answer wasn't the expected line")
    return got, None


def kb(n):
    return max(1, round(n / 1024)) if n else 0


def say(ans):
    """What happened, in one plain line for the person, or None when there's nothing to say."""
    r, b, still = ans["result"], ans["backlog"], ans["still"]
    behind, old = b is not None and b > LIMIT_BYTES, ans["settings"] == "old"
    held = f"{ans['held']:,} connections" if ans["held"] else "connections"
    waiting = f"{kb(b):,} KB of old clicks and keys waiting" if b is not None else "old clicks and keys waiting"
    if r == "restarted" and behind:
        return (f"The live view's server had fallen behind ({waiting}), so it was restarted and that input dropped; "
                "reconnect if your viewer was open.")
    if r == "restarted" and still:
        return ("The live view's server had stopped passing on the screen, so it was restarted; reconnect if your viewer "
                "was open.")
    if r == "restarted" and old:
        return ("The live view's server was restarted with settings that pass your clicks and keys on as they come; "
                "reconnect if your viewer was open.")
    if r == "restarted":
        return (f"The live view's server still held {held} that had ended, so it was restarted; reconnect if your "
                "viewer was open.")
    if r == "started":
        return "The live view's server wasn't running, so it was started."
    if r == "failed" and ans["settings"] == "none":
        return f"Note: the live view's server wasn't running, and it couldn't be started: {TRY} to try again."
    if r == "failed":
        return (f"Note: the live view's server was stopped to restart it{f' ({waiting})' if behind else ''}, but it "
                f"didn't come back: {TRY} to try again.")
    if r == "cannot":
        why = (f"has fallen behind ({waiting})" if behind else
               "has stopped passing on the screen" if still else
               "runs without the settings that pass your clicks and keys on as they come" if old else
               f"still holds {held} that have ended")
        return (f"Note: the live view's server {why}, but it couldn't be restarted (its password file or the desktop "
                "session isn't there); if the live view ignores your mouse or keyboard, restart the computer "
                "(`metacomputer restart`).")
    if r == "needed" and (behind or still):
        what = (f"has fallen behind ({waiting}): each click or key waits behind them" if behind else
                "has stopped passing on the screen: the picture stands still")
        return (f"The live view's server {what}. It's restarted when a handoff opens, at `metacomputer view --open`, or "
                "when the user runs `metacomputer input-reset` in their own terminal (restarting drops the live view's "
                "viewers).")
    return None


def failed_line(why):
    if why == LATE:
        return ("Note: the live view's server didn't answer in time, after it was asked to restart if it had fallen "
                "behind: it may have restarted (reconnect if your viewer was open). If the live view ignores your mouse "
                f"or keyboard, {TRY}.")
    return (f"Note: metacomputer couldn't check the live view's server ({why}). If the live view ignores your mouse or "
            f"keyboard, {TRY}.")


def handoff_wait(transport):
    """How long opening a handoff waits for the guest's answer over transport: deadline_for's, at most HANDOFF_S (what
    lib/handoff.py CHECKS_S counts on)."""
    return min(deadline_for(transport), HANDOFF_S)


def at_handoff(transport, hid=None):
    """Opening a handoff (lib/handoff.py, once the announcement is out and the exclusive dispatch lock let go, before
    the dialog, the panel and the instructions): restart the live view's server when it needs it (upgrade). Under the
    dispatch lock held shared from its look until the guest has answered, as view --open's (no other handoff can open
    meanwhile), and only while handoff hid is still the open one: once it has ended, nothing is sent. Returns (status,
    line): ("skipped", None) for a guest that has none, without a transport or once the handoff ended, ("said", line or
    None) after it ran, or ("failed", line). Never raises: the handoff is open whatever this does."""
    try:
        if not transport or not guest_program():
            return "skipped", None
        import owners
        with owners.dispatch(shared=True, timeout=owners.DISPATCH_WAIT_S):
            h = owners.open_handoff()
            if hid is not None and (not h or h.get("id") != hid):
                return "skipped", None
            ans, why = run_guest(transport, upgrade=True, timeout=handoff_wait(transport))
    except (TimeoutError, OSError):
        return "failed", failed_line("another command held the virtual computer's dispatch lock")
    except Exception as e:  # the handoff goes on whatever happens here
        return "failed", failed_line(f"unexpected error: {type(e).__name__}")
    if ans is None:
        return "failed", failed_line(why)
    return "said", say(ans)


def for_view(transport, user, out=print):
    """`metacomputer view --open`, before Screen Sharing opens (lib/input_reset.py view_open calls it). At the user's
    own terminal: checked and restarted when it needs it (upgrade), handoff or not. Anyone else (an agent, the dialog's
    button), as view --open's input reset: under the dispatch lock held shared from its look until the guest has
    answered (so a handoff can't open between them; LOCK_BUDGET_S at most), nothing while a handoff is open (opening it
    saw to the server, and the person may be watching), only a read while another controller is active (and what the
    person can run), else the same as the user's. Says what it did in one line (nothing when there was nothing to do).
    Never raises."""
    try:
        if not transport or not guest_program():
            return
        if user:
            ans, why = run_guest(transport, upgrade=True)
        else:
            import owners
            with owners.dispatch(shared=True, timeout=owners.DISPATCH_WAIT_S):
                if owners.open_handoff():
                    return
                if [o for o in owners.others() if o["active"]]:
                    ans, why = run_guest(transport, check=True, timeout=min(deadline_for(transport), LOCK_BUDGET_S))
                else:
                    ans, why = run_guest(transport, upgrade=True, timeout=min(deadline_for(transport), LOCK_BUDGET_S))
    except (TimeoutError, OSError):
        out("Left the live view's server as it is: an action was on its way to the virtual computer, or a handoff is "
            f"being opened. If the live view ignores your mouse or keyboard, {TRY}.")
        return
    except Exception as e:  # view --open goes on whatever happens here
        out(failed_line(f"unexpected error: {type(e).__name__}"))
        return
    line = failed_line(why) if ans is None else say(ans)
    if line:
        out(line)


def for_cli(transport, check, user):
    """`metacomputer input-reset [--check]`'s part (lib/input_reset.py cli calls it once the devices' part or its
    handoff rule let it through, holding no lock): at the user's own terminal (and not --check) it restarts the server
    when it needs it (upgrade); anyone else, and --check, only read. It looks at the handoff again itself, under the
    dispatch lock held shared from that look until the guest has answered (LOCK_BUDGET_S at most), as at_handoff's and
    view --open's: while one is open only the user's own terminal (or a --check, which reads) goes on. Returns (ok,
    answer or None, line or None): ok False when it couldn't be checked; NOT_NOW when the lock wasn't let go in time and
    REFUSED while the user has the computer, nothing sent (the line says why); None for all three when the computer's
    guest has none."""
    if not guest_program():
        return None, None, None
    import owners
    act = user and not check
    try:
        with owners.dispatch(shared=True, timeout=owners.DISPATCH_WAIT_S):
            h = owners.open_handoff()
            if h and not (user or check):
                return REFUSED, None, owners.handoff_refusal(h)
            ans, why = run_guest(transport, check=not act, upgrade=act,
                                 timeout=min(deadline_for(transport), LOCK_BUDGET_S))
    except (TimeoutError, OSError):
        return NOT_NOW, None, ("not now: an action is on its way to the virtual computer, or a handoff is being "
                               "opened. Try again.")
    except Exception as e:
        return False, None, failed_line(f"unexpected error: {type(e).__name__}")
    if ans is None:
        return False, None, failed_line(why)
    return ans["result"] not in ("failed", "cannot"), ans, say(ans)
