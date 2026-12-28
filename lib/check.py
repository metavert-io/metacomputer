"""Checks run in the guest: the benchmark's (bench/bench.py) and a task's contract (`metacomputer task verify`,
lib/tasks.py). One runner for both.

Each check is one SSH call as the desktop user (the `ops` role, the path bench always used). In the guest it makes a
fresh private folder (`mktemp -d`, removed when the check ends), and `python3 -I` (isolated: no PYTHON* variables, no
user site-packages, neither the current folder nor a script's own folder on its path) writes what the check needs
there and runs it, with a deadline of its own:
  - a snippet: Python with bench's helpers (bench/guest/checklib.py, copied into that folder only, never a fixed one
    another process could have planted files in), ending with the Checks object's report;
  - a script: the file as it is, run by its #! line (by /bin/sh without one).
What comes back is untrusted (the guest's word, from the account the agent's desktop uses too): read with a byte limit
and a deadline (lib/boundedrun.py), and only one marker line of it is taken.

    raw = run(transport, "snippet", code, timeout)    # {"ran", "rc", "timed_out", "seconds", "out", "err", "error"}
    outcome(raw, "snippet", mask)                     # ("passed" | "failed" | "inconclusive", exit, detail)
    bench_result(raw)                                 # bench's own result dict, as its check_task always made it

A transport is a function (remote_command, stdin_bytes, timeout_s) -> (rc, stdout_bytes, stderr_bytes), raising
TransportTimeout past its deadline: bench's goes through `metacomputer ssh ops`, a task's through the ssh command
bin/metacomputer hands lib/tasks.py (ssh_transport). Stdlib only.
"""
import json
import os
import shlex
import sys

LIB = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(LIB)
CHECKLIB = os.path.join(LAB, "bench", "guest", "checklib.py")
DETAIL_MAX = 200                    # characters of a check's detail kept in a verdict (untrusted text)
ITEM_MAX = 200                      # ...of one item's detail that a snippet's report has: checklib.py's DETAIL_MAX
CUT = "…"                           # ...at the end of a detail that was longer
NO_RESULT = "the guest gave no result"
TIMEOUT_DEFAULT, TIMEOUT_MAX = 60, 300
MARKER = "MCOMP-CHECK "
MAX_OUT, MAX_ERR = 2 << 20, 64 << 10          # what the Mac reads of one check's answer (a report up to 256 KB, whole)
GRACE_S = 30                        # the Mac's deadline is the guest's plus this (connecting, starting Python)
# A snippet's program: bench's helpers from the fresh folder the check runs in (python3 -I puts no folder on the path,
# so the program names its own), a Checks object, the snippet, its report.
CHECK_HEAD = ("import os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
              "from checklib import *\nC = Checks()\n")
CHECK_TAIL = "\nC.report()\n"

# Runs in the guest (python3 -I -c BOOT FOLDER), its payload on standard input: writes the check's files into the
# fresh FOLDER (never following a link, never over a file), runs the check there in a process group of its own,
# ends that group at the deadline, and prints one marker line: the exit status, whether it timed out, the ends of
# what the check printed, and a snippet's report line whole (up to 256 KB: a report can be longer than the kept end).
BOOT = r'''
import json, os, signal, subprocess, sys, time
d = sys.argv[1]
p = json.loads(sys.stdin.read(8 << 20) or "{}")
t = min(max(float(p.get("timeout") or 60), 1.0), 300.0)
def put(name, text, mode):
    fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return os.path.join(d, name)
if p.get("kind") == "snippet":
    put("checklib.py", p.get("checklib") or "", 0o600)
    cmd = [sys.executable, "-I", put("check.py", p.get("program") or "", 0o600)]
else:
    s = put("check", p.get("program") or "", 0o700)
    cmd = [s] if (p.get("program") or "").startswith("#!") else ["/bin/sh", s]
t0, rc, timed, out, err = time.time(), None, False, b"", b""
try:
    q = subprocess.Popen(cmd, cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    try:
        out, err = q.communicate(timeout=t)
        rc = q.returncode
    except subprocess.TimeoutExpired:
        timed = True
        try:
            os.killpg(q.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = q.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
except OSError as e:
    err = str(e).encode()
rep = None                          # a snippet's report: its last line that is a JSON object with a score, whole
for ln in reversed(out.splitlines() if p.get("kind") == "snippet" else []):
    if len(ln) > 262144:            # past what's kept whole: it may be the last report, so no earlier one stands in
        break
    try:
        j = json.loads(ln.decode("utf-8", "replace"))
    except ValueError:
        continue
    if isinstance(j, dict) and "score" in j:
        rep = ln.decode("utf-8", "replace")
        break
print("MCOMP-CHECK " + json.dumps({"rc": rc, "timed_out": timed, "seconds": round(time.time() - t0, 2),
                                   "out": out[-16384:].decode("utf-8", "replace"),
                                   "err": err[-4096:].decode("utf-8", "replace"), "report": rep,
                                   "cut": {"out": len(out) > 16384, "err": len(err) > 4096}}))
'''


class TransportTimeout(Exception):
    pass


def remote_command():
    """The command the guest's shell runs for one check: a fresh private folder, removed when the shell ends, and the
    bootstrap in it under python3 -I (sh-compatible: bash and zsh read it alike)."""
    return ("d=$(mktemp -d) || exit 97; trap 'rm -rf \"$d\"' EXIT; "
            f"python3 -I -c {shlex.quote(BOOT)} \"$d\"")


def checklib_source():
    with open(CHECKLIB, encoding="utf-8") as f:
        return f.read()


def snippet_program(snippet):
    return CHECK_HEAD + snippet + CHECK_TAIL


def clamp_timeout(t):
    try:
        t = float(t)
    except (TypeError, ValueError):
        return float(TIMEOUT_DEFAULT)
    return min(max(t, 1.0), float(TIMEOUT_MAX))


def run(transport, kind, code, timeout=TIMEOUT_DEFAULT):
    """One check in the guest. kind: "snippet" (code: the snippet, run with bench's helpers) or "script" (code: the
    script's text). Returns the raw result: ran (the guest's bootstrap answered), rc (the check's exit status; None
    when it was ended at its deadline or never started), timed_out, seconds, out and err (the ends of what the check
    printed: untrusted), cut (whether each is only an end), error (why there's no answer from the guest, or None: err is
    then what came back instead, whole)."""
    t = clamp_timeout(timeout)
    payload = {"kind": kind, "timeout": t,
               "program": snippet_program(code) if kind == "snippet" else code}
    if kind == "snippet":
        payload["checklib"] = checklib_source()
    raw = {"ran": False, "rc": None, "timed_out": False, "seconds": None, "out": "", "err": "", "error": None,
           "report": None}
    try:
        rc, out, err = transport(remote_command(), json.dumps(payload).encode(), t + GRACE_S)
    except TransportTimeout as e:
        raw.update(timed_out=True, error=f"no answer from the guest within {int(t + GRACE_S)} s ({e})")
        return raw
    except OSError as e:
        raw["error"] = f"couldn't reach the guest ({e.strerror or e})"
        return raw
    out = out.decode("utf-8", "replace") if isinstance(out, (bytes, bytearray)) else str(out or "")
    err = err.decode("utf-8", "replace") if isinstance(err, (bytes, bytearray)) else str(err or "")
    for line in reversed(out.splitlines()):
        if line.startswith(MARKER):
            try:
                got = json.loads(line[len(MARKER):])
            except ValueError:
                break
            if not isinstance(got, dict):
                break
            rc_ = got.get("rc")
            raw.update(ran=True, rc=rc_ if isinstance(rc_, int) and not isinstance(rc_, bool) else None,
                       timed_out=got.get("timed_out") is True,
                       seconds=got.get("seconds") if isinstance(got.get("seconds"), (int, float)) else None,
                       out=str(got.get("out") or ""), err=str(got.get("err") or ""),
                       cut={k: not (isinstance(got.get("cut"), dict) and got["cut"].get(k) is False) for k in ("out", "err")},
                       report=got.get("report") if isinstance(got.get("report"), str) else None,
                       report_sent="report" in got)
            return raw
    raw.update(error=f"{NO_RESULT} (exit {rc})", err=(err or out).strip())
    return raw


def report_of(text):
    """The Checks object's report in a snippet's output: its last line that is a JSON object with a score."""
    for line in reversed((text or "").strip().split("\n")):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict) and "score" in r:
            return r
    return None


def report_in(raw):
    """A snippet's report: the line the guest's bootstrap picked (its last report-like line, kept whole up to 256 KB;
    none when that last line is longer), never one from the output's kept end instead, which could be an earlier one
    or a piece of a longer line. An answer without that field (not this bootstrap's) is read from the kept end."""
    if raw.get("report_sent"):
        return report_of(raw.get("report")) if raw.get("report") else None
    return report_of(raw.get("out"))


def bench_result(raw):
    """What bench's check_task always returned: the check's report, or a failed result with the end of what went
    wrong (an erroring or timed-out check scores as not passed there; bench's scoring is its own)."""
    if raw.get("ran"):
        r = report_in(raw)
        if r is not None:
            return r
        said = (raw.get("err") or raw.get("out") or "")
        if raw.get("timed_out"):
            said = "the check didn't finish within its time in the guest" + (": " + said if said else "")
        return {"pass": False, "score": 0.0, "checks": [], "error": said[-400:]}
    return {"pass": False, "score": 0.0, "checks": [], "error": no_answer(raw, raw.get("err") or "")[-400:]}


def no_answer(raw, said):
    """Why there's no answer from the guest, with the end of what came back instead (said)."""
    return (raw.get("error") or "no answer from the guest") + (": " + said[-300:] if said else "")


def clean_detail(text, limit=DETAIL_MAX):
    """At most `limit` characters of untrusted text on one line: control and formatting characters shown as '?'."""
    s = " ".join(str(text or "").split())
    s = "".join("?" if (ord(c) < 32 or 0x7f <= ord(c) <= 0x9f or 0x202a <= ord(c) <= 0x202e
                        or 0x2066 <= ord(c) <= 0x2069 or 0x200e <= ord(c) <= 0x200f or 0xd800 <= ord(c) <= 0xdfff)
                else c for c in s)
    return s if len(s) <= limit else s[:limit - 1] + CUT


def saved_pieces(detail):
    """A detail a verdict holds, as its mask takes it (outcome). One that was cut to DETAIL_MAX can end inside a secret,
    and what came back instead of an answer began wherever its last 300 characters did."""
    s, head = str(detail or ""), ""
    if len(s) < DETAIL_MAX or not s.endswith(CUT):
        return [(s, False, False)]
    s = s[:-len(CUT)]
    if s.startswith(NO_RESULT) and "): " in s:
        n = s.index("): ") + 3
        head, s = s[:n], s[n:]
    return [(head, False, False), (s, bool(head), True)]


def outcome(raw, kind, mask=None):
    """(result, exit, detail) of one check: passed, failed or inconclusive (exit: the check's status, or None).
    A script: exit 0 passed, 1 failed, anything else inconclusive. A snippet: its report passed or failed, when it then
    ended with exit 0; no report (an error), one with no items, or an exit other than 0 inconclusive. A deadline
    passed, an error or no answer from the guest: inconclusive.
    mask(pieces), for a detail that's kept: the guest's words with the secrets in them hidden. The pieces are one text in
    parts, each (text, whether the guest cut its start off, whether it cut its end off): a piece of a secret isn't
    recognised as one, so what may be one at such a cut is left out. It gets all of them, before one line is taken and
    cut to DETAIL_MAX, so that what says a value is a secret can stand on another line and no half of one is left. The
    result and the exit never depend on it."""
    def shown(*pieces):
        return mask(pieces) if mask and any(p[0] for p in pieces) else "".join(p[0] for p in pieces)

    def said(name):
        return shown((raw.get(name) or "", (raw.get("cut") or {}).get(name, False), False))
    if not raw.get("ran"):
        return "inconclusive", None, clean_detail(no_answer(raw, said("err")))
    rc = raw.get("rc")
    if raw.get("timed_out"):
        tail = said("out").strip().splitlines()
        return "inconclusive", rc, clean_detail("timed out in the guest" + (": " + tail[-1] if tail else ""))
    if kind == "snippet":
        r = report_in(raw)
        if r is None:
            tail = said("err" if raw.get("err") else "out").strip().splitlines()
            return "inconclusive", rc, clean_detail("no report: " + (tail[-1] if tail else f"exit {rc}"))
        if rc != 0:                     # a report, then an error (or a report-shaped line the snippet printed): unsure
            tail = said("err").strip().splitlines()
            return "inconclusive", rc, clean_detail(f"the snippet ended with exit {rc} after its report"
                                                    + (": " + tail[-1] if tail else ""))
        listed = r.get("checks")
        if not isinstance(listed, list) or not all(isinstance(i, dict) for i in listed) \
                or not isinstance(r.get("pass"), bool):     # the guest's own text: never trusted to be a report
            return "inconclusive", rc, "the report isn't a Checks report (its items aren't a list of checks)"
        items = listed
        if not items:                   # a snippet that checked nothing passes nothing
            return "inconclusive", rc, "the snippet added no items (C.add), so it checked nothing"
        pieces = []
        for i in items:
            d = str(i.get("detail") or "")
            pieces.append((("; " if pieces else "") + f"{i.get('name')}: {'ok' if i.get('ok') else 'no'}", False, False))
            if d:
                pieces += [(" (", False, False), (d, False, len(d) >= ITEM_MAX), (")", False, False)]
        detail = clean_detail(shown(*pieces) or f"score {r.get('score')}")
        return ("passed" if r.get("pass") is True else "failed"), rc, detail
    lines = said("out").strip().splitlines() or said("err").strip().splitlines()
    detail = clean_detail(lines[-1] if lines else f"exit {rc}")
    if rc == 0:
        return "passed", rc, detail
    if rc == 1:
        return "failed", rc, detail
    return "inconclusive", rc, detail


def ssh_transport(ssh):
    """A transport through an SSH command (a list: the program and its options, the guest's address last): the remote
    command appended, its answer read with byte limits and the deadline (lib/boundedrun.py)."""
    sys.path.insert(0, LIB)
    import boundedrun

    def transport(cmd, data, timeout):
        try:
            return boundedrun.run(list(ssh) + [cmd], stdin=data, max_out=MAX_OUT, max_err=MAX_ERR, timeout=timeout)
        except boundedrun.Timeout as e:
            raise TransportTimeout(str(e))
        except boundedrun.Overflow as e:
            return 255, b"", f"the guest's answer was too long ({e}); it was cut off".encode()
    return transport
