"""The live view's server, unstuck before a person takes over (docs/guide.md, "When Claude needs you"; SECURITY.md,
"The live view").

A live view whose server reads a viewer's input more slowly than the viewer sends it (pointer motion, update requests)
falls behind: a viewer left connected for days leaves megabytes in its socket's receive queue, and each click or key
then waits behind hours of old input, which still lands later in whatever window is in front. A guest whose live view
can fall behind like that declares a program for it (its manifest's parts.live_view_reset), which this sends over the
ops SSH command (`python3 -I -`, as `metacomputer inspect` sends its snapshot program): it isn't part of the image, so a
VM built before it gets it too. In the guest it reads the largest receive queue on the live view's port and how the
server runs, and restarts the server when the queue is over LIMIT_BYTES or (upgrade) the server lacks the setting that
keeps it from falling behind. Restarting drops every viewer and the input queued for it.

Who runs it (each for a guest that declares it; failing to run it is a note, never a refusal):
  - opening a handoff (lib/handoff.py, after the input reset, outside the dispatch lock: it doesn't touch the driver),
    with upgrade;
  - `metacomputer view --open`, before Screen Sharing opens (lib/input_reset.py view), with upgrade; while a handoff
    is open, only at the user's own terminal (opening it restarted the server already);
  - `metacomputer input-reset` (lib/input_reset.py reset): at the user's own terminal it restarts, with upgrade;
    anyone else (an agent) only reads, and is told the person's ways; `--check` only reads. While a handoff is open,
    only the user's own terminal gets this far (exit 4 before anything).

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
TIMEOUT_S = 45.0              # SSH (5 s to connect), ss, stopping the server and starting it again
OUT_MAX = 256                 # the guest prints one line
PROGRAM_MAX = 64 * 1024       # the guest's program, sent on stdin
PARSE = re.compile(rb"live-view backlog ([0-9]{1,12}|unknown) allinput (yes|no|none) "
                   rb"result (ok|needed|restarted|started|failed|cannot)\n?")
RESULTS = ("ok", "needed", "restarted", "started", "failed", "cannot")
TRY = "run `metacomputer input-reset` in your own terminal"


def guest_program(environ=None):
    """The program of the computer's guest (MCOMP_GUEST, as scripts/lib.sh exports it), or None when its guest has
    none (or can't be told: then nothing is sent)."""
    try:
        from guestkit import manifests, registry
        return manifests.part(registry.of_env(environ), "live_view_reset")
    except (ImportError, KeyError, TypeError, ValueError, OSError):
        return None


def parse(out):
    """The guest's answer (bytes) -> {"backlog": int or None, "allinput": word, "result": word}, or None when it isn't
    exactly the one line the program prints."""
    m = PARSE.fullmatch(out or b"")
    if not m:
        return None
    b = m.group(1)
    return {"backlog": None if b == b"unknown" else int(b), "allinput": m.group(2).decode(),
            "result": m.group(3).decode()}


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


def run_guest(transport, check=False, upgrade=False, timeout=TIMEOUT_S, program=None, env=None):
    """The guest's program over transport (an SSH command line without the remote command). Returns (answer, None),
    or (None, why) when it couldn't be run or its answer isn't the line it prints (then whether it restarted anything
    isn't known). Only stdout is read (a size limit, a deadline); its stderr is dropped: it's the VM's text."""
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
                return None, f"no answer within {int(timeout)} s"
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
            return None, f"no answer within {int(timeout)} s"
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
    r, b = ans["result"], ans["backlog"]
    behind = b is not None and b > LIMIT_BYTES
    waiting = f"{kb(b):,} KB of old clicks and keys waiting" if b is not None else "old clicks and keys waiting"
    if r == "restarted" and behind:
        return (f"The live view's server had fallen behind ({waiting}), so it was restarted and that input dropped; "
                "reconnect if your viewer was open.")
    if r == "restarted":
        return ("The live view's server was restarted with a setting that keeps it from falling behind on your clicks "
                "and keys; reconnect if your viewer was open.")
    if r == "started":
        return "The live view's server wasn't running, so it was started."
    if r == "failed":
        return (f"Note: the live view's server was stopped to restart it{f' ({waiting})' if behind else ''}, but it "
                f"didn't come back: {TRY} to try again.")
    if r == "cannot":
        return (f"Note: the live view's server has fallen behind ({waiting}), but it couldn't be restarted (its "
                "password file or the desktop session isn't there); if the live view ignores your mouse or keyboard, "
                "restart the computer (`metacomputer restart`).")
    if r == "needed" and behind:
        return (f"The live view's server has fallen behind ({waiting}): each click or key waits behind them. It's "
                "restarted when a handoff opens, at `metacomputer view --open`, or when the user runs `metacomputer "
                "input-reset` in their own terminal (restarting drops the live view's viewers).")
    return None


def failed_line(why):
    return (f"Note: metacomputer couldn't check the live view's server ({why}). If the live view ignores your mouse or "
            f"keyboard, {TRY}.")


def at_handoff(transport):
    """Opening a handoff (lib/handoff.py, once the input reset is done and the dispatch lock let go): restart the
    live view's server when it has fallen behind or lacks the setting that keeps it from it. Returns (status, line):
    ("skipped", None) for a guest that has none or without a transport, ("said", line or None) after it ran, or
    ("failed", line). Never raises: the handoff is open whatever this does."""
    try:
        if not transport or not guest_program():
            return "skipped", None
        ans, why = run_guest(transport, upgrade=True)
    except Exception as e:  # the handoff goes on whatever happens here
        return "failed", failed_line(f"unexpected error: {type(e).__name__}")
    if ans is None:
        return "failed", failed_line(why)
    return "said", say(ans)


def for_view(transport, user, handoff_open, out=print):
    """`metacomputer view --open`, before Screen Sharing opens (lib/input_reset.py for_view calls it). While a handoff
    is open only at the user's own terminal (opening it restarted the server); otherwise for anyone, since the live
    view is about to open. Says what it did in one line (nothing when there was nothing to do). Never raises."""
    try:
        if not transport or not guest_program() or (handoff_open and not user):
            return
        ans, why = run_guest(transport, upgrade=True)
    except Exception as e:  # view --open goes on whatever happens here
        out(failed_line(f"unexpected error: {type(e).__name__}"))
        return
    line = failed_line(why) if ans is None else say(ans)
    if line:
        out(line)


def for_cli(transport, check, user):
    """`metacomputer input-reset [--check]`'s part (lib/input_reset.py reset calls it once the handoff check let it
    through): at the user's own terminal (and not --check) it restarts the server when it has fallen behind or lacks
    the setting; anyone else, and --check, only read. Returns (ok, answer or None, line or None): ok False when it
    couldn't be checked; None for all three when the computer's guest has none."""
    if not guest_program():
        return None, None, None
    act = user and not check
    try:
        ans, why = run_guest(transport, check=not act, upgrade=act)
    except Exception as e:
        return False, None, failed_line(f"unexpected error: {type(e).__name__}")
    if ans is None:
        return False, None, failed_line(why)
    return ans["result"] not in ("failed", "cannot"), ans, say(ans)
