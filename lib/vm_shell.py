#!/usr/bin/env python3
"""`metacomputer sh`: run a bash script in the virtual computer and get its result.

bin/metacomputer runs this as

  vm_shell.py --transport N WORD... [user arguments]

where the N words are the command that reaches the VM (`ssh -T ...`, the
same path, key and account as `metacomputer ssh ops`) and the rest are the
user's. The script goes over SSH's stdin together with the VM's half
(vm_shell_guest.py), so nothing is quoted or expanded on the Mac. See
docs/shell.md for the design and SECURITY.md for what it can reach.

The VM is untrusted, including other programs running as its desktop user.
Whatever comes back, this side:
- reads at most a fixed number of bytes per stream (set from --max-output),
  under one deadline that starts before ssh does, and closes the connection
  past either;
- accepts only a reply that fits a strict schema, and shows nothing of one
  that doesn't;
- escapes control characters before they reach a terminal (--raw opts out);
- logs only sizes and keyed hashes (HMAC-SHA256 under the action log's per-install results key) of the script and
  the VM's free text unless ACTION_LOG_TEXT=keep: an unkeyed hash of short output could be reversed by guessing.

Settings (config/defaults.env, passed in by bin/metacomputer):
  VM_SHELL   auto | on | off     auto = on, except off while DRIVER_MODE=bounded
  SHELL_LOG  auto | off          auto = every run goes in the signed action log
                                 when ACTION_LOG=on; off = never logged
MCOMP_SH_GRACE_S (tests only) shortens how long the Mac waits past --timeout.
"""
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import select
import selectors
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import owners  # noqa: E402
import vm_shell_guest  # noqa: E402  (its header limits: the Mac checks the same before sending)
from termsafe import UNSAFE, escape_for_terminal  # noqa: E402,F401
import secretmask  # noqa: E402  (keys a site made, masked in what's printed: SECURITY.md)
import capture_gate  # noqa: E402  (...with what the hub holds: lib/capture_gate.py)

LAB = owners.LAB
GUEST_PART = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vm_shell_guest.py")
# The fixed remote command: read a length, then that much Python (the VM's half), and run it.
BOOTSTRAP = ("python3 -I -c 'import sys;b=sys.stdin.buffer;n=int(b.readline());"
             "exec(compile(b.read(n),\"metacomputer-sh\",\"exec\"))'")

TOOL = "vm_shell"
DEFAULT_TIMEOUT, MAX_TIMEOUT = 120, 3600
DEFAULT_OUTPUT, MIN_OUTPUT, MAX_OUTPUT = 65536, 1024, 1048576
MAX_SCRIPT = 1048576


def _grace():
    try:
        return min(300, max(1, int(os.environ.get("MCOMP_SH_GRACE_S") or 30)))
    except ValueError:
        return 30


GRACE_S = _grace()      # the Mac waits this much longer than the VM's own timeout
CLAIM_EVERY_S = 60      # a long run keeps its claim on the computer fresh
CHUNK = 1 << 16
STDERR_WIRE = 65536     # ssh's and the VM's own diagnostics
REPLY_OVERHEAD = 16384  # the reply's JSON around the two streams
MAX_MESSAGE = 1000      # the VM's error text, in characters
REMOTE_SHOWN = 400      # how much of the VM's diagnostics a terminal shows

# This command's exit codes when the script's own can't be given.
EXIT_USAGE, EXIT_TIMEOUT, EXIT_REFUSED, EXIT_FAILED, EXIT_INTERRUPTED = 2, 124, 125, 255, 130
# The VM runner doesn't say it runs while the VM's own run process does (scripts/lib.sh vm_status: "unknown").
VM_UNKNOWN = ("can't tell whether the virtual computer is running: the VM runner doesn't see it run, "
              "but its run process is still there (metacomputer status)")

USAGE = """usage: metacomputer sh -c 'COMMANDS' | --file SCRIPT | -   [options] [-- ARGS...]

Runs bash in the virtual computer as its desktop user, with the desktop
session's environment (DISPLAY, the session bus, XDG variables). The script
goes over SSH's stdin: nothing is quoted or expanded on the Mac (~ is the
VM's home). Output comes back when the script ends.

  -c 'COMMANDS'        the script as one argument
  --file SCRIPT        a script file on the Mac
  -                    the script on stdin (the script's own stdin is empty)
  --cwd DIR            folder in the VM to run in (default: the desktop user's home)
  --timeout SECONDS    stop the script after this long (default 120, at most 3600)
  --max-output BYTES   keep at most this much of stdout and of stderr
                       (default 65536, at most 1048576; the start and end are kept)
  --read-only          for checks that change nothing: runs without the desktop's
                       environment and doesn't take over the computer, so it works
                       while another session uses it. Where the computer's guest
                       confines it (docs/guests.md), the script can't reach the
                       desktop (no display, session or accessibility bus, no
                       local TCP port, no signal or ptrace to another process),
                       write outside its scratch folder ($TMPDIR, removed after),
                       change a file's mode, owner or times (chmod, touch, cp -p,
                       tar x without -m: not even in $TMPDIR) or leave anything
                       running; it still reads files and reaches web ports (80,
                       443) and DNS. Signals reach only its own process group
                       (`kill 0`, as `timeout` sends them): `kill PID` and job
                       control can't stop one child by itself. Elsewhere it's a
                       promise, not a sandbox.
  --override           run even though another session is using the computer
                       (ask the user first)
  --json               the result as one JSON object
  --raw                print the output exactly as it came, even to a terminal
                       (otherwise control characters are shown escaped there)
  -- ARGS              $1, $2, ... for the script

To leave a program running (a GUI app), start it detached:
  setsid -f APP ARGS </dev/null >/tmp/APP.log 2>&1

Exit status: the script's own; 124 timed out; 125 refused (VM_SHELL, the
bounded driver, another session, the action log); 255 couldn't run or finish
(VM off, SSH, no such folder, a malformed answer, a log that couldn't be
signed); 130 interrupted; 2 usage.
Settings: VM_SHELL=auto|on|off, SHELL_LOG=auto|off (metacomputer security)."""


class Usage(Exception):
    pass


class Protocol(Exception):
    """The VM's answer doesn't fit the schema. Messages are fixed text, never the VM's."""


# --- settings ------------------------------------------------------------------
def settings(env=None):
    env = os.environ if env is None else env
    return {"vm_shell": env.get("MCOMP_VM_SHELL", "auto") or "auto",
            "shell_log": env.get("MCOMP_SHELL_LOG", "auto") or "auto",
            "action_log": env.get("MCOMP_ACTION_LOG", "off") or "off",
            "action_log_text": env.get("MCOMP_ACTION_LOG_TEXT", "redact") or "redact",
            "driver_mode": env.get("MCOMP_DRIVER_MODE", "standard") or "standard"}


def shell_allowed(vm_shell, driver_mode):
    """(True/False/None for an invalid value, explanation)."""
    if vm_shell == "on":
        return True, "VM_SHELL=on"
    if vm_shell == "off":
        return False, "VM_SHELL=off"
    if vm_shell == "auto":
        if driver_mode == "bounded":
            return False, "VM_SHELL=auto and DRIVER_MODE=bounded"
        return True, "VM_SHELL=auto"
    return None, f"VM_SHELL={vm_shell!r} isn't one of auto, on, off"


def logging_on(shell_log, action_log):
    """True/False, or None for an invalid SHELL_LOG."""
    if shell_log not in ("auto", "off"):
        return None
    return shell_log == "auto" and action_log == "on"


def describe_settings(s=None):
    """What `metacomputer security` shows: the effective shell and logging settings."""
    s = s or settings()
    allowed, why = shell_allowed(s["vm_shell"], s["driver_mode"])
    logged = logging_on(s["shell_log"], s["action_log"])
    problems = []
    if allowed is None:
        problems.append(why + "; metacomputer sh refuses to run")
    if logged is None:
        problems.append(f"SHELL_LOG={s['shell_log']!r} isn't one of auto, off; metacomputer sh refuses to run")
    return {"setting": s["vm_shell"], "effective": "on" if allowed else "off", "why": why,
            "log": s["shell_log"], "logged": bool(logged),
            "text": s["action_log_text"] if logged else None, "problems": problems}


# --- arguments -----------------------------------------------------------------
def _int(opt, v, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise Usage(f"{opt} needs a whole number")
    if not lo <= n <= hi:
        raise Usage(f"{opt} must be between {lo} and {hi}")
    return n


def _help_shaped(s):
    """A request for usage, or a word shaped like one (lib/strictargs.py is_help_word: this file runs alone too)."""
    return s in ("-h", "--help", "--h", "--he", "--hel") or s.startswith("--help=") or (s.startswith("-h") and not s.startswith("--"))


# Its options, declared once (parse() reads exactly these; tests/test_help.py makes its rows from them).
SHELL_FLAGS = ("--json", "--raw", "--read-only", "--override")
SHELL_VALUES = ("-c", "--command", "--file", "--cwd", "--timeout", "--max-output")


def _parsed_end(argv):
    """MCOMP_PARSE_ONLY=1 (tests/test_help.py): the command line is taken; say what it declares, exit 0."""
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import strictargs
        strictargs.parsed("metacomputer sh", {"flags": list(SHELL_FLAGS), "values": ["--file", "--cwd",
                          "--timeout", "--max-output"], "words": 0, "max_words": None if "--" in argv else 0})


def parse(argv):
    o = {"source": None, "command": None, "file": None, "cwd": None, "timeout": DEFAULT_TIMEOUT,
         "max_output": DEFAULT_OUTPUT, "json": False, "raw": False, "read_only": False, "override": False,
         "args": [], "help": False}

    def source(kind):
        if o["source"]:
            raise Usage("give the script one way: -c, --file or -")
        o["source"] = kind

    i, given = 0, set()
    while i < len(argv):
        a = argv[i]
        opt, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")

        def value():
            nonlocal i
            if opt in given:                    # one value per option: a second is refused, never let through
                raise Usage(f"{opt} given twice (one value, please)")
            given.add(opt)
            if eq:
                v = val
            else:
                if i + 1 >= len(argv):
                    raise Usage(f"{opt} needs a value")
                i += 1
                v = argv[i]
            if _help_shaped(v):                 # a request for usage is never a value (`--file --help`)
                raise Usage(f"{opt} needs a value, not a request for usage")
            if v.startswith("-") and opt not in ("-c", "--command"):   # nor an option in its place (./-name); a
                raise Usage(f"{opt} needs a value, not an option ({v[:40]!r})")    # script's text may start with '-'
            return v

        def flag():
            if a in given:                      # a flag once: a second is refused, as a second value is
                raise Usage(f"{a} given twice")
            given.add(a)
            return True

        if a == "--":
            o["args"] = argv[i + 1:]
            break
        elif opt in ("-c", "--command"):
            source("command")
            o["command"] = value()
        elif opt == "--file":
            source("file")
            o["file"] = value()
        elif a == "-":
            source("stdin")
        elif opt == "--cwd":
            o["cwd"] = value()
        elif opt == "--timeout":
            o["timeout"] = _int("--timeout", value(), 1, MAX_TIMEOUT)
        elif opt == "--max-output":
            o["max_output"] = _int("--max-output", value(), MIN_OUTPUT, MAX_OUTPUT)
        elif a == "--json":
            o["json"] = flag()
        elif a == "--raw":
            o["raw"] = flag()
        elif a == "--read-only":
            o["read_only"] = flag()
        elif a == "--override":
            o["override"] = flag()
        elif a in ("-h", "--help"):
            o["help"] = True
        elif _help_shaped(a):
            raise Usage(f"{a[:40]!r} isn't a request for usage: -h or --help")
        else:
            raise Usage(f"unknown argument {a!r}")
        i += 1
    if not o["help"] and not o["source"]:
        raise Usage("no script: give -c 'COMMANDS', --file SCRIPT or - (stdin)")
    if o["read_only"] and o["override"]:
        raise Usage("--read-only doesn't take over the computer, so --override has nothing to do")
    return o


def guest_homes():
    """The folder the guest's homes are in (its manifest's homes: MCOMP_GUEST's guest; lib/guestkit)."""
    from guestkit import manifests as _gm, registry as _gr
    return _gm.manifest(_gr.of_env())["homes"]


def guest_cwd(p, user):
    home = f"{guest_homes()}/{user}"
    if not p or p == "~":
        return home
    if p.startswith("~/"):
        return home + "/" + p[2:]
    if p.startswith("/"):
        return p
    return home + "/" + p


def read_script(o, stdin=None):
    if o["source"] == "command":
        data = o["command"].encode("utf-8", "surrogateescape")
    elif o["source"] == "file":
        try:
            with open(o["file"], "rb") as f:
                data = f.read(MAX_SCRIPT + 1)
        except OSError as e:
            raise Usage(f"can't read {o['file']}: {e.strerror}")
    else:
        data = (stdin or sys.stdin.buffer).read(MAX_SCRIPT + 1)
    if len(data) > MAX_SCRIPT:
        raise Usage(f"the script is over {MAX_SCRIPT // 1024} KB; put it in the VM (metacomputer put) and run it from there")
    return data


# --- the VM's answer -------------------------------------------------------------
GUEST_ERRORS = {"bad_request": "the virtual computer's side couldn't read the request",
                "no_such_folder": "no such folder in the virtual computer: {cwd}",
                "internal": "the virtual computer's side failed",
                "confine_failed": "this computer can't confine a --read-only run: {step}; nothing ran. Run it without "
                                  "--read-only, which takes the computer."}
# The steps a guest's --read-only confinement reports when it can't confine a run (lib/vm_shell_guest.py
# confine_failed; a guest's parts.read_only_confine), in this Mac's own words: the VM's text is never the message.
CONFINE_STEPS = {
    "arch": "its processor architecture isn't one the confinement knows",
    "scratch": "it couldn't make the run's scratch folder",
    "process": "it couldn't set up the run's processes",
    "descriptors": "it couldn't close the descriptors the script would inherit",
    "no_new_privs": "it couldn't turn on no_new_privs",
    "landlock_abi": "its kernel has no Landlock, or it's turned off",
    "landlock_old": "its kernel's Landlock is too old (ABI 3, Linux 6.2, or later is needed)",
    "landlock": "its Landlock rules couldn't be applied",
    "seccomp": "its seccomp filter couldn't be applied",
    "check": "the confinement didn't check out before the script was to start",
    "no_report": "its confinement program ended without saying it had confined the script",
}
CONFINE_NETWORKS = ("web", "none")
CONFINE_ENDS = ("clean", "left", "kept", "unknown")
# A confined run whose end didn't finish, in this Mac's own words (never silently: a note on every answer).
CONFINE_END_NOTES = {
    "kept": "the confined run's processes all ended, but its scratch folder couldn't all be removed in time: what's "
            "left of it stays in the computer until a day-old sweep removes it",
    "left": "processes the confined run started were still there when its end ran out of time: some may still be "
            "running in the computer (confined as they were), and its scratch folder was kept",
    "unknown": "the confinement didn't say it had ended the processes the run started: some may still be running in "
               "the computer (confined as they were)",
}
STATUSES = ("exited", "timeout", "cancelled")
OK_KEYS = {"metacomputer_sh", "status", "exit_code", "duration_s", "desktop", "held_open", "stdout", "stderr"}
STREAM_KEYS = {"bytes", "sha256", "truncated", "head"}
SHA256_RE = re.compile(r"[0-9a-f]{64}")
MAX_STREAM_BYTES = 1 << 50


def b64len(n):
    return 4 * ((n + 2) // 3)


def wire_limit(cap):
    """The most a well-formed reply can be: each stream's kept bytes as base64, plus the JSON around them."""
    return 2 * (b64len(cap // 2) + b64len(cap - cap // 2)) + REPLY_OVERHEAD


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise Protocol("a key appears twice")
        d[k] = v
    return d


def _no_constant(_c):
    raise Protocol("NaN or Infinity in the answer")


def _b64(s, n, what):
    """Exactly n bytes from base64 text; the length is checked before anything is decoded."""
    if not isinstance(s, str) or len(s) != b64len(n):
        raise Protocol(f"{what}: wrong length")
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise Protocol(f"{what}: not base64")
    if len(b) != n:
        raise Protocol(f"{what}: wrong length")
    return b


def check_stream(d, cap, what):
    if not isinstance(d, dict) or type(d.get("truncated")) is not bool:
        raise Protocol(f"{what}: not a stream summary")
    t = d["truncated"]
    if set(d) != STREAM_KEYS | ({"tail"} if t else set()):
        raise Protocol(f"{what}: unexpected fields")
    n, sha = d["bytes"], d["sha256"]
    if type(n) is not int or not 0 <= n <= MAX_STREAM_BYTES:
        raise Protocol(f"{what}: bad size")
    if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        raise Protocol(f"{what}: bad sha256")
    if t:
        if n <= cap:
            raise Protocol(f"{what}: marked truncated but within the cap")
        head, tail = _b64(d["head"], cap // 2, what), _b64(d["tail"], cap - cap // 2, what)
    else:
        if n > cap:
            raise Protocol(f"{what}: over the cap but not marked truncated")
        head, tail = _b64(d["head"], n, what), b""
        if hashlib.sha256(head).hexdigest() != sha:       # all of it is here: its SHA-256 must be what it is
            raise Protocol(f"{what}: its sha256 isn't the output's")
    return {"bytes": n, "sha256": sha, "truncated": t, "head": head, "tail": tail}


def check_confined(c, status):
    """A confined run's "confined": {landlock: ABI, network: web|none, end: clean|left|unknown (how the end of the
    run's processes went)}; null only for a run stopped before it could say (timeout, cancelled)."""
    if c is None and status in ("timeout", "cancelled"):
        return None
    if (not isinstance(c, dict) or set(c) != {"landlock", "network", "end"} or type(c["landlock"]) is not int
            or not 1 <= c["landlock"] <= 999 or c["network"] not in CONFINE_NETWORKS
            or not isinstance(c["end"], str) or c["end"] not in CONFINE_ENDS):
        raise Protocol("confined: not what a confined run reports")
    return {"landlock": c["landlock"], "network": c["network"], "end": c["end"]}


def parse_reply(raw, cap, timeout, confine=False):
    """The VM's answer as checked data, or Protocol. raw is already bounded by wire_limit. confine: the run was sent
    to be confined, so a finished answer must say it was ("confined"), and only such a run may be refused by its
    confinement (confine_failed, with its step)."""
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise Protocol("not exactly one line")
    try:
        d = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Protocol("not JSON")
    if not isinstance(d, dict) or type(d.get("metacomputer_sh")) is not int or d["metacomputer_sh"] != 1:
        raise Protocol("not a metacomputer sh answer")
    st = d.get("status")
    if st == "error":
        step = d.get("code") == "confine_failed"
        allowed = {"metacomputer_sh", "status", "code", "message"} | ({"step"} if step else set())
        if not {"metacomputer_sh", "status", "code"} | ({"step"} if step else set()) <= set(d) <= allowed:
            raise Protocol("unexpected fields")
        if not isinstance(d["code"], str) or d["code"] not in GUEST_ERRORS:
            raise Protocol("unknown error code")
        if step and not confine:
            raise Protocol("a confinement's refusal for a run that wasn't to be confined")
        if step and (not isinstance(d["step"], str) or d["step"] not in CONFINE_STEPS):
            raise Protocol("unknown confinement step")
        msg = d.get("message", "")
        if not isinstance(msg, str) or len(msg) > MAX_MESSAGE:
            raise Protocol("bad error message")
        return {"status": "error", "code": d["code"], "message": msg, **({"step": d["step"]} if step else {})}
    if not isinstance(st, str) or st not in STATUSES:
        raise Protocol("unknown status")
    if set(d) != OK_KEYS | ({"confined"} if confine else set()):
        raise Protocol("unexpected fields")
    ec = d["exit_code"]
    if st == "exited":
        if type(ec) is not int or not 0 <= ec <= 255:
            raise Protocol("exit code out of range")
    elif ec is not None:
        raise Protocol("an exit code without an exit")
    dur = d["duration_s"]
    if type(dur) not in (int, float) or not math.isfinite(dur) or not 0 <= dur <= timeout + 600:
        raise Protocol("bad duration")
    for k in ("desktop", "held_open"):
        if type(d[k]) is not bool:
            raise Protocol(f"{k}: not true or false")
    out = {"status": st, "exit_code": ec, "duration_s": float(dur), "desktop": d["desktop"],
           "held_open": d["held_open"], "stdout": check_stream(d["stdout"], cap, "stdout"),
           "stderr": check_stream(d["stderr"], cap, "stderr")}
    if confine:
        out["confined"] = check_confined(d["confined"], st)
    return out


# --- output ----------------------------------------------------------------------
def utf8_cut_end(b):
    """b without a partial UTF-8 character at its end."""
    for k in range(1, min(4, len(b)) + 1):
        c = b[-k]
        if c & 0xC0 == 0x80:
            continue
        need = 2 if c & 0xE0 == 0xC0 else 3 if c & 0xF0 == 0xE0 else 4 if c & 0xF8 == 0xF0 else 1
        return b if need <= k else b[:-k]
    return b


def utf8_cut_start(b):
    """b without the continuation bytes of a character cut off at its start."""
    i = 0
    while i < min(3, len(b)) and b[i] & 0xC0 == 0x80:
        i += 1
    return b[i:]


def shown_bytes(st, label):
    """What a terminal or --json shows of one checked stream."""
    if not st["truncated"]:
        return st["head"]
    head, tail = utf8_cut_end(st["head"]), utf8_cut_start(st["tail"])
    left_out = st["bytes"] - len(head) - len(tail)
    note = (f"\n[metacomputer sh: {left_out:,} bytes of {label} left out here; it was {st['bytes']:,} bytes in all. "
            f"Use --max-output, or write it to a file in the VM and copy it with metacomputer get.]\n").encode()
    return head + note + tail


# Terminal escaping lives in termsafe.py (shared with inspect and web): control
# characters but newline and tab, DEL, C1 controls and bidi controls are shown escaped.
clean = escape_for_terminal


def clean_bytes(b):
    return clean(b.decode("utf-8", "backslashreplace")).encode("utf-8")


# --- the action log --------------------------------------------------------------
def session_info(s):
    agent = owners.claude_of(os.getpid(), owners.ps_table())
    e = os.environ.get
    return {"bridge_pid": os.getpid(), "claude_pid": agent, "claude_start": owners._session_start(agent) if agent else None,
            "cwd": os.getcwd(), "via": "shell", "vm": e("MCOMP_VM_NAME", ""), "driver_mode": s["driver_mode"],
            "driver_profile": e("MCOMP_DRIVER_PROFILE", ""), "ssh_auth": e("MCOMP_SSH_AUTH", "key"),
            "vm_shell": s["vm_shell"]}


def keyed(mac_key, sha_hex):
    """A keyed fingerprint of a SHA-256 digest (HMAC-SHA256 under the action log's per-install results key,
    actionlog.result_mac_key): whoever has the text and that key can check it (keyed(key, sha256(text))), but the log
    alone can't be used to try candidates, as an unkeyed hash of a short output (a code, a number) would allow."""
    return hmac.new(mac_key, b"sha256:" + sha_hex.encode("ascii"), hashlib.sha256).hexdigest()


def call_args(o, script, cwd, keep_text, mac_key=None):
    """The call record's arguments. The script and its arguments are kept only
    with ACTION_LOG_TEXT=keep, like typed text; their size always, and a keyed hash
    (keyed) when the log is on (mac_key). The guest folder and the --file name are
    paths, kept like a driver call's paths."""
    text = script.decode("utf-8", "replace")
    args = {"script": text if keep_text else {"redacted": True, "chars": len(text)},
            "script_bytes": len(script),
            "source": o["source"], "cwd": cwd, "timeout_s": o["timeout"], "max_output": o["max_output"],
            "read_only": o["read_only"], "override": o["override"]}
    if mac_key:
        args["script_hmac"] = keyed(mac_key, hashlib.sha256(script).hexdigest())
    if o["source"] == "file":
        args["file"] = os.path.basename(o["file"])
    if o["args"]:
        args["script_args"] = list(o["args"]) if keep_text else {
            "redacted": True, "count": len(o["args"]), "chars": sum(len(a) for a in o["args"])}
    return args


def result_fields(res, keep_text, mac_key=None):
    """The result record. Only fixed text written here and checked values; what the
    VM said in its own words (output, diagnostics) only as size and keyed hash (keyed,
    under mac_key) unless keep."""
    out = {"status": res["status"], "kind": res.get("kind"), "exit_code": res.get("exit_code"),
           "error": res["status"] != "exited" or res.get("exit_code") != 0 or bool(res.get("kind")),
           "desktop": res.get("desktop"), "held_open": res.get("held_open")}
    if "confined" in res:
        out["confined"] = res["confined"]
    if res.get("message"):
        out["message"] = res["message"][:300]
    for k in ("stdout", "stderr"):
        st = (res.get("_streams") or {}).get(k)
        if st:
            out[k] = {"bytes": st["bytes"], "truncated": st["truncated"]}
            if mac_key:
                out[k]["hmac"] = keyed(mac_key, st["sha256"])
            # (kept text is masked as what's printed is, the hub's values too: masked_streams)
            if keep_text:
                out[k]["text"] = masked_streams(None, {k: st})[0][k].decode("utf-8", "replace")
    remote = res.get("_remote") or b""
    if remote:
        if keep_text:
            out["remote_text"] = mask_words([remote[-2000:].decode("utf-8", "replace")])[0]
        else:
            out["remote"] = {"bytes": len(remote)}
            if mac_key:
                out["remote"]["hmac"] = keyed(mac_key, hashlib.sha256(remote).hexdigest())
    return out


class Log:
    """One action-log file per run, when logging applies (else every method does nothing)."""

    def __init__(self, s, tool=TOOL):
        self.log = None
        self.keep = s["action_log_text"] == "keep"
        self.s = s
        self.tool = tool

    def open(self):
        import actionlog
        cfg = actionlog.settings()
        cfg["keep_text"] = self.keep
        self.log = actionlog.ActionLog(session_info(self.s), cfg)
        return self.log

    def name(self):
        return self.log.name if self.log else None

    def mac_key(self):
        """The per-install secret results are fingerprinted under (beside the log's signing key, 0600, made on first
        use: actionlog.result_mac_key, the hub's and the relay's too). Only asked for when the log is on."""
        import actionlog
        return actionlog.result_mac_key(actionlog.settings()["key"])

    def refused(self, args, reason):
        if self.log:
            self.log.refused(self.tool, args, reason)

    def call(self, args):
        if self.log:
            self.log.call(1, self.tool, args)

    def sign_now(self):
        return self.log.sign_now() if self.log else True

    def result(self, ms, fields):
        if self.log:
            self.log.event("result", id=1, tool=self.tool, ms=ms, result=fields)

    def close(self):
        """True when the log (if any) ended with a good final signature."""
        if not self.log:
            return True
        self.log.close()
        return self.log.sign_error is None


# --- the connection --------------------------------------------------------------
STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def give_back(handlers):
    """Each signal of handlers (signal.getsignal's answers) at the handler it had. None is one Python didn't set, which
    it can't put back: the system's default."""
    for sig, handler in handlers.items():
        signal.signal(sig, signal.SIG_DFL if handler is None else handler)


def stop_like_ctrl_c():
    """SIGTERM (an agent's time limit) and SIGHUP (a closed terminal) end a command as Ctrl-C does: a KeyboardInterrupt,
    wherever it is. One that's ignored, as under nohup, stays ignored."""
    for sig in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(sig) == signal.SIG_DFL:
            signal.signal(sig, signal.default_int_handler)


@contextlib.contextmanager
def deferred_signals():
    """While cleanup runs, SIGINT, SIGTERM and SIGHUP are only noted (the list it
    yields), so a repeated Ctrl-C can't cut short killing, reaping and closing."""
    late = []

    def note(signum, _frame):
        late.append(signum)

    old = {sig: signal.getsignal(sig) for sig in STOPS}
    try:
        for sig in STOPS:
            signal.signal(sig, note)
        yield late
    finally:
        give_back(old)


def run_remote(transport, payload, deadline, limits, on_tick=None, gate=None):
    """Send the payload and read the answer, never past the deadline or a stream's limit.
    The transport's stdin stays open until the end: the VM's half stops the script if it
    closes first. Returns (stdout, stderr, problem), problem being None, "timeout",
    "overflow:stdout", "overflow:stderr" or "spawn". gate: a context manager held from before the
    transport starts until the whole payload (the script) has been handed to it, or the run ends
    sooner (the last look for a handoff, main()); what it raises goes to the caller."""
    out = {"stdout": bytearray(), "stderr": bytearray()}
    held = contextlib.ExitStack()
    if gate:
        held.enter_context(gate())
    try:
        p = subprocess.Popen(transport + [BOOTSTRAP], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    except OSError as e:
        held.close()
        return b"", str(e).encode(), "spawn"
    try:
        return _exchange(p, payload, deadline, limits, on_tick, out, held)
    finally:
        held.close()


def _exchange(p, payload, deadline, limits, on_tick, out, held):
    """run_remote's conversation with the started transport; held is released once all of payload is written."""
    problem = None
    sel = selectors.DefaultSelector()
    try:
        fin = p.stdin.fileno()
        for f in (p.stdin, p.stdout, p.stderr):
            os.set_blocking(f.fileno(), False)
        sel.register(fin, selectors.EVENT_WRITE, "stdin")
        sel.register(p.stdout.fileno(), selectors.EVENT_READ, "stdout")
        sel.register(p.stderr.fileno(), selectors.EVENT_READ, "stderr")
        view, sent, reading = memoryview(payload), 0, 2
        next_tick = time.monotonic() + CLAIM_EVERY_S
        while reading and not problem:
            now = time.monotonic()
            if on_tick and now >= next_tick:
                on_tick()                    # a claim refresh: a file write, no process table
                now = time.monotonic()       # it took time: check the deadline from now
                next_tick = now + CLAIM_EVERY_S
            if now >= deadline:
                problem = "timeout"
                break
            wait = min(1.0, deadline - now, (next_tick - now) if on_tick else 1.0)
            for key, _ in sel.select(max(0.0, wait)):
                if key.data == "stdin":
                    try:
                        sent += os.write(fin, view[sent:sent + CHUNK])
                    except BlockingIOError:
                        continue
                    except OSError:          # the VM's side closed it
                        sel.unregister(fin)
                        continue
                    if sent >= len(payload):
                        sel.unregister(fin)  # all sent; it stays open
                        held.close()         # the script is on its way: a handoff from now on doesn't stop it
                    continue
                try:
                    data = os.read(key.fd, CHUNK)
                except BlockingIOError:
                    continue
                if not data:
                    sel.unregister(key.fd)
                    reading -= 1
                    continue
                buf = out[key.data]
                if len(buf) + len(data) > limits[key.data]:
                    problem = "overflow:" + key.data
                    break
                buf += data
        if not problem:
            try:
                p.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                problem = "timeout"
    finally:
        # Closing stdin tells the VM's half to stop the script. Give the connection a moment
        # to end by itself (none for a VM that misbehaved), then end it, reap it and close
        # its pipes; interrupts meanwhile are noted, not acted on, so nothing is skipped.
        with deferred_signals() as late:
            sel.close()
            try:
                try:
                    p.stdin.close()
                except OSError:
                    pass
                if p.poll() is None:
                    try:
                        p.wait(timeout=0.5 if problem else 5)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                for f in (p.stdout, p.stderr):
                    try:
                        f.close()
                    except OSError:
                        pass
        if late:
            raise KeyboardInterrupt
    return bytes(out["stdout"]), bytes(out["stderr"]), problem


def execute(o, transport, header, script, deadline, base, on_tick, gate=None, confine=None):
    """Run it and turn whatever came back into (result, exit code). confine: the guest's confinement program (bytes),
    sent after the header (whose confine and confine_bytes say so) for a --read-only run to go through."""
    guest = open(GUEST_PART, "rb").read()
    if confine is not None:
        header = {**header, "confine": True, "confine_bytes": len(confine)}
    payload = (str(len(guest)).encode() + b"\n" + guest + json.dumps(header).encode() + b"\n" + (confine or b"")
               + script)
    cap = o["max_output"]
    limits = {"stdout": wire_limit(cap), "stderr": STDERR_WIRE}
    raw, remote, problem = run_remote(transport, payload, deadline, limits, on_tick, gate)
    err = {**base, "status": "error", "exit_code": None, "_remote": remote}
    if problem == "timeout":
        return {**err, "status": "timeout", "kind": "timeout", "message":
                f"no complete answer from the virtual computer within {o['timeout'] + GRACE_S} s; the connection was "
                "closed, which stops the script"}, EXIT_TIMEOUT
    if problem and problem.startswith("overflow:"):
        which = problem.split(":", 1)[1]
        return {**err, "_remote": b"", "kind": "protocol", "message":
                f"the virtual computer sent more on {which} than a reply can hold ({limits[which]:,} bytes); "
                "the connection was closed and nothing from it is shown"}, EXIT_FAILED
    if problem == "spawn":
        return {**err, "kind": "connection", "message": "couldn't start ssh (metacomputer status)"}, EXIT_FAILED
    if not raw:
        return {**err, "kind": "connection", "message": "no answer from the virtual computer (metacomputer status)"}, EXIT_FAILED
    try:
        rep = parse_reply(raw, cap, o["timeout"], confine=confine is not None)
    except Protocol as e:
        return {**err, "kind": "protocol", "message":
                f"the virtual computer's answer was malformed ({e}); nothing from it is shown"}, EXIT_FAILED
    if rep["status"] == "error":
        said = rep["message"].encode() + (b"\n" + remote if remote else b"")
        if rep["code"] == "confine_failed":       # its confinement couldn't be made: refused, and nothing ran
            return {**err, "status": "refused", "kind": "confine", "step": rep["step"], "_remote": said, "message":
                    GUEST_ERRORS["confine_failed"].format(step=CONFINE_STEPS[rep["step"]])}, EXIT_REFUSED
        return {**err, "kind": "guest", "message": GUEST_ERRORS[rep["code"]].format(cwd=base["cwd"]),
                "_remote": said}, EXIT_FAILED
    res = {**base, "status": rep["status"], "exit_code": rep["exit_code"], "duration_s": rep["duration_s"],
           "desktop": rep["desktop"], "held_open": rep["held_open"],
           "_streams": {k: rep[k] for k in ("stdout", "stderr")}, "notes": []}
    if confine is not None:
        res["confined"] = rep["confined"]
        if rep["confined"] and rep["confined"]["network"] == "none":
            res["notes"].append(f"this computer's kernel can't limit TCP to web ports (Landlock ABI "
                                f"{rep['confined']['landlock']}), so the confined run had no network at all")
        if rep["confined"] and rep["confined"]["end"] != "clean":
            res["notes"].append(CONFINE_END_NOTES[rep["confined"]["end"]])
    if rep["status"] == "exited":
        code = rep["exit_code"]
        if not o["read_only"] and not rep["desktop"]:
            res["notes"].append("the desktop session isn't up, so this ran without DISPLAY and the session bus "
                                "(metacomputer status)")
    elif rep["status"] == "timeout":
        code = EXIT_TIMEOUT
        res["message"] = (f"stopped after {o['timeout']} s (--timeout); the script and the processes it started in "
                          "its group were ended")
    else:
        code = EXIT_FAILED
        res["message"] = "the connection closed before the script finished; it was stopped"
    if rep["held_open"]:
        res["notes"].append("a program the script left running still had its output open; anything more it prints "
                            "is discarded (start it with: setsid -f APP ... </dev/null >/tmp/APP.log 2>&1)")
    return res, code


# --- printing ----------------------------------------------------------------------
WITHHELD = b"[output withheld: metacomputer couldn't check it for secrets a site made]\n"
MASK_INFO = {}      # the last masking's "strong" and "why" (capture_gate.mask_text), for the note under the output;
#                     "withheld" when it couldn't be checked


def shown_parts(st):
    """The parts of one checked stream a terminal or --json shows: [whole] or [head, tail] of an output cut in two,
    each with what may be part of a secret at the cut withheld (secretmask.trim_cut): a key that crosses the cut can't
    be told from either side."""
    if not st["truncated"]:
        return [st["head"]]
    head, tail = secretmask.trim_cut(utf8_cut_end(st["head"]), utf8_cut_start(st["tail"]))
    return [head, tail]


def masked_streams(o, streams):
    """{stdout|stderr: the bytes shown, masked} (SECURITY.md, "Keys a site makes (capture)"): every value the hub
    holds (a key a page showed, as its handle) and every key the detectors find, in each part before it's put together,
    whatever the bytes are (output that isn't UTF-8 is checked all the same: lib/capture_gate.py). Output that can't be
    checked is withheld. Each stream gets "hidden": whether what's shown of it was changed. (shown, how many hidden)."""
    names = [k for k in ("stdout", "stderr") if streams.get(k)]
    parts = {k: shown_parts(streams[k]) for k in names}
    flat = [p.decode("utf-8", "surrogateescape") for k in names for p in parts[k]]
    MASK_INFO.clear()
    try:
        texts, hid = capture_gate.mask_text(flat, info=MASK_INFO) if flat else ([], 0)
        it = iter(t.encode("utf-8", "surrogateescape") for t in texts)
        masked = {k: [next(it) for _ in parts[k]] for k in names}
    except Exception:       # noqa: BLE001  (capture_gate.Unknown, anything else: fail closed)
        MASK_INFO["withheld"] = True
        hint = capture_gate.stale_hint()
        for k in names:
            streams[k]["hidden"] = True
        return {k: (WITHHELD[:-1] + f" ({hint})\n".encode() if hint else WITHHELD) for k in names}, 1
    out = {}
    for k in names:
        st = streams[k]
        st["hidden"] = masked[k] != parts[k]
        if st["truncated"]:
            left_out = st["bytes"] - len(st["head"]) - len(st["tail"])
            note = (f"\n[metacomputer sh: {left_out:,} bytes of {k} left out here; it was {st['bytes']:,} bytes in all. "
                    f"Use --max-output, or write it to a file in the VM and copy it with metacomputer get.]\n").encode()
            out[k] = masked[k][0] + note + masked[k][1]
        else:
            out[k] = masked[k][0]
    return out, hid


def mask_words(obj):
    """Every string in a JSON value of the VM's (an answer's fields, a diagnostic line) masked as the output is, in
    place; a value that can't be checked is withheld. Returns the value."""
    strings = []

    def walk(v, path):
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, path + [k])
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, path + [i])
        elif isinstance(v, str):
            strings.append((path, v))
    walk(obj, [])
    if not strings:
        return obj
    try:
        texts, _n = capture_gate.mask_text([v for _p, v in strings])
    except Exception:       # noqa: BLE001
        texts = ["[withheld: metacomputer couldn't check it for secrets]"] * len(strings)
    for (path, _v), t in zip(strings, texts):
        if not path:
            return t
        holder = obj
        for k in path[:-1]:
            holder = holder[k]
        holder[path[-1]] = t
    return obj


def hidden_notes(hid, where="in the output"):
    """The lines under an output (or a screen: vm_claude.py) in which masked_streams hid some: how many, and why every
    long random string is masked when it is."""
    if not hid:
        return []
    lines = [f"hid {hid} secret(s) a site made {where} ({secretmask.MASK} or a handle); capture one in the "
             "browser with `metacomputer secrets capture`, never by reading it here"]
    if MASK_INFO.get("strong"):
        lines.append(f"every long random string {where} is masked while a secret a site made is held or shown "
                     "on the computer (a file's name, a slug or a version isn't). " + (MASK_INFO.get("why") or ""))
    return lines


def finish(o, res, exit_code):
    """Print the result (plain or JSON) and return the exit code."""
    streams = res.get("_streams") or {}
    remote = (res.get("_remote") or b"")[-2000:].decode("utf-8", "replace")
    shown, hid = masked_streams(o, streams)
    if o.get("json"):
        # (_streams, _remote, _late: this program's own, never shown)
        out = {k: v for k, v in res.items() if not k.startswith("_")}
        out["exit"] = exit_code
        if remote:
            out["remote"] = remote
        # Every field of the answer, the VM's own (its message, notes, warnings) included, masked as the output is.
        out = mask_words(out)
        for k in ("stdout", "stderr"):
            st = streams.get(k)
            out[k] = shown[k].decode("utf-8", "replace") if st else ""
            if st:
                out[k + "_bytes"], out[k + "_truncated"] = st["bytes"], st["truncated"]
                # (It would tell a right guess at what was hidden, or at a secret in the part that was left out.)
                if not st["hidden"] and not st["truncated"]:
                    out[k + "_sha256"] = st["sha256"]
        if hid:
            out["secrets_hidden"] = hid
        o["showing"] = True
        print(json.dumps(out, indent=1, ensure_ascii=sys.stdout.isatty()), flush=True)
        return exit_code
    for k, f in (("stdout", sys.stdout), ("stderr", sys.stderr)):
        if k in shown:
            data = shown[k]
            f.buffer.write(data if o.get("raw") or not f.isatty() else clean_bytes(data))
            f.buffer.flush()
    lines = ([res["message"]] if res.get("message") else []) + list(res.get("notes") or [])
    if remote and res.get("status") != "exited":
        lines.append("the virtual computer said: " + remote.strip()[-REMOTE_SHOWN:])
    for k in ("stdout", "stderr"):
        st = streams.get(k)
        if st and st["truncated"]:
            lines.append(f"{k} was {st['bytes']:,} bytes; kept its first and last {o['max_output'] // 2:,} (--max-output)")
    lines += [f"warning: {w}" for w in res.get("warnings") or []]
    lines = mask_words(lines + hidden_notes(hid))
    for line in lines:   # diagnostics are always escaped: they can carry the VM's words
        sys.stderr.write(f"metacomputer sh: {clean(line)}\n")
    return exit_code


def interrupted(o, res):
    """Say what a stop (Ctrl-C, SIGTERM, SIGHUP) ended here: the command before its script was sent (RES None), or the
    showing of its result, RES. run_guarded answers one that comes in between. Nothing here waits for whoever reads the
    output: what's left of it is dropped, and another stop ends the command at once."""
    for sig in STOPS:
        if signal.getsignal(sig) == signal.default_int_handler:
            signal.signal(sig, signal.SIG_DFL)
    status = (res or {}).get("status")
    if not o.get("started") or status == "refused":
        msg = "interrupted; the script wasn't run"
    elif status == "exited":
        msg = "interrupted before all of its output was shown; the script had already ended"
    elif status == "cancelled":          # the run was stopped, and this is another stop as that was said
        msg = res["message"]
    else:
        msg = "interrupted before its result was shown; the run was already over"
    f, line = sys.stderr, f"metacomputer sh: {msg}"
    if o.get("json") and not o.get("showing"):
        f, line = sys.stdout, json.dumps({"status": "cancelled", "kind": "interrupted", "exit": EXIT_INTERRUPTED,
                                          "message": msg})
    try:
        if select.select([], [f], [], 1)[1]:
            os.write(f.fileno(), line.encode() + b"\n")
    except (OSError, ValueError, TypeError):     # a terminal that's gone, or an output that was closed
        pass
    null = os.open(os.devnull, os.O_WRONLY)      # where the exit flushes what its buffers still hold
    for fd in (1, 2):
        os.dup2(null, fd)
    return EXIT_INTERRUPTED


# --- main ----------------------------------------------------------------------------
def main(argv):
    transport = []
    if argv[:1] == ["--transport"]:
        try:
            n = int(argv[1])
        except (IndexError, ValueError):
            print("vm_shell.py: --transport N WORD...", file=sys.stderr)
            return EXIT_USAGE
        transport, argv = argv[2:2 + n], argv[2 + n:]
        if any(w in ("-h", "--help") for w in transport):     # never a word of the command that reaches the VM
            print(USAGE)
            return 0
    o = {}
    stop_like_ctrl_c()
    try:
        o = parse(argv)
        if o["help"]:
            print(USAGE)
            return 0
        _parsed_end(argv)
        script = read_script(o)
    except Usage as e:
        # (Where it wasn't understood: the word anywhere before --, after which everything is the script's own.)
        if o.get("json", "--json" in (argv[:argv.index("--")] if "--" in argv else argv)):
            print(json.dumps({"status": "usage", "exit": EXIT_USAGE, "message": str(e)}))
        else:
            print(f"metacomputer sh: {clean(str(e))}\n\n{USAGE}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:        # while it read the script
        return interrupted({"json": o.get("json")}, None)
    if not transport:
        return finish(o, {"status": "error", "message": "no way to reach the VM (run it as metacomputer sh)"}, EXIT_FAILED)

    res = None
    try:
        res, code = run_guarded(o, transport, script, user_script=True)
        return finish(o, res, code)
    except KeyboardInterrupt:        # before it was sent, or while its output was checked for secrets (up to a minute) or printed
        return interrupted(o, res)


UNCONFINED_WAITS = (" A --read-only script waits too on this computer: its --read-only isn't confined (its guest has no "
                    "confinement), so the script runs as the desktop user and can still reach the desktop. Reads that "
                    "can't act still work: the desktop tools' reads, `metacomputer inspect`, `get`, `shot` and "
                    "`input-reset --check`.")


def read_only_confine():
    """The computer's guest's confinement for --read-only (its manifest's parts.read_only_confine), as the bytes the
    VM's half runs a --read-only script through, or None when its guest has none. OSError or ValueError when it names
    one that can't be read; KeyError/ValueError for a guest this checkout doesn't have."""
    from guestkit import manifests as _gm, registry as _gr
    path = _gm.part(_gr.of_env(), "read_only_confine")
    if not path:
        return None
    with open(path, "rb") as f:
        data = f.read(vm_shell_guest.MAX_CONFINE + 1)
    if not data or len(data) > vm_shell_guest.MAX_CONFINE:
        raise ValueError("its size is out of bounds")
    return data


def run_guarded(o, transport, script, tool=TOOL, log_args=None, header_extra=None, user_script=False):
    """Run a script in the VM under every rule `metacomputer sh` keeps, and return (result, exit code)
    without printing anything: VM_SHELL and the bounded driver, the one-controller check and claim (unless
    o["read_only"]), the action log (the call signed before anything runs, the result after), the deadline
    and the reply's schema. o needs cwd, timeout, max_output, read_only, override and args (and source and
    file for the default log record). vm_claude.py runs its steps through this too, under its own tool name:
    - log_args(keep_text) gives the call record's arguments, for a caller whose script and arguments
      the default record (call_args) shouldn't hold;
    - header_extra is merged into the request header the VM's half reads. It is never logged or shown:
      vm_claude.py passes a token there ("env"), which the VM's half puts in the script's environment.
    - user_script: the script is the caller's own (`metacomputer sh`), not one of metacomputer's fixed ones
      (vm_claude.py's read and status): then a --read-only run is confined where the guest confines it
      (read_only_confine) and goes ahead during a handoff; on a guest that doesn't, it waits during a handoff too,
      unless the person runs it at their own terminal, since it runs as the desktop user and nothing keeps it off the
      desktop.
    SIGINT, SIGTERM and SIGHUP stop the run (a "cancelled" result); the caller's own handlers are back when this returns.
    One that comes after the run, while its result is logged, is named in the result's _late: a caller with more to do
    ends there instead of going on."""
    s = settings()
    user = os.environ.get("MCOMP_GUEST_USER") or "cua"
    cwd = guest_cwd(o["cwd"], user)
    base = {"cwd": cwd, "read_only": o["read_only"], "max_output": o["max_output"], "logged": None}
    warnings = []
    # The VM's half refuses these too; here they're refused before anything is claimed, logged or sent.
    extra = dict(header_extra or {})
    if set(extra) - {"env"} or ("env" in extra and not vm_shell_guest.env_ok(extra["env"])):
        return {**base, "status": "error", "kind": "usage", "message":
                "the request's env takes at most 16 MCOMP_CLAUDE_*, CLAUDE_* or ANTHROPIC_* names with text values"}, EXIT_USAGE
    if len(json.dumps({"cwd": cwd, "args": o["args"], **extra}).encode()) > vm_shell_guest.MAX_HEADER - 4096:
        return {**base, "status": "error", "kind": "usage", "message":
                f"the request header would be over {vm_shell_guest.MAX_HEADER // 1024} KB (arguments, env)"}, EXIT_USAGE

    log_on = logging_on(s["shell_log"], s["action_log"])
    if log_on is None:
        return {**base, "status": "refused", "message":
                f"SHELL_LOG={s['shell_log']!r} isn't one of auto, off; refusing to run without knowing "
                "whether it should be logged (fix it in the config)"}, EXIT_REFUSED
    log = Log(s, tool)
    mac_key = None
    if log_on:
        try:
            mac_key = log.mac_key()
        except Exception as e:  # never run unlogged, nor logged with an unkeyed hash, by accident
            return {**base, "status": "refused", "message": f"the action log is on but its results key couldn't be read "
                    f"or made ({type(e).__name__}); not running unlogged"}, EXIT_REFUSED
    args = log_args(log.keep) if log_args else call_args(o, script, cwd, log.keep, mac_key)

    def open_log():
        """None, or why the log (required here) couldn't be opened."""
        if not log_on or log.log:
            return None
        try:
            log.open()
        except Exception as e:  # never run unlogged by accident
            return f"the action log is on but couldn't be opened ({type(e).__name__}); not running unlogged"
        base["logged"] = log.name()
        return None

    def refuse(msg):
        if open_log() is None:
            with contextlib.suppress(OSError):      # (no room for it on the disk: refused all the same)
                log.refused(args, msg)
                log.close()
        return {**base, "status": "refused", "message": msg}, EXIT_REFUSED

    allowed, why = shell_allowed(s["vm_shell"], s["driver_mode"])
    if allowed is None:
        return refuse(f"{why}; refusing (fix it in the config)")
    if not allowed:
        if s["vm_shell"] == "off":
            return refuse("the shell channel is off (VM_SHELL=off in this virtual computer's config). That's the "
                          "user's setting: use the desktop tools, or ask the user to turn it on. Don't use "
                          "`metacomputer ssh` to get around it.")
        return refuse("the driver is in bounded mode (DRIVER_MODE=bounded), which turns the shell channel off unless "
                      "VM_SHELL=on: the shell isn't limited by the driver's manifest. That's the user's setting; "
                      "ask them if you need it, and don't use `metacomputer ssh` to get around it.")
    if os.environ.get("MCOMP_VM_STATE", "running") == "unknown":       # bin/metacomputer vm_state_word
        return {**base, "status": "error", "kind": "vm_unknown", "message": VM_UNKNOWN}, EXIT_FAILED
    if os.environ.get("MCOMP_VM_STATE", "running") != "running":
        return {**base, "status": "error", "kind": "vm_off",
                "message": "the virtual computer is off (metacomputer start)"}, EXIT_FAILED
    # A --read-only script of the caller's own (`metacomputer sh --read-only`) runs confined on a guest whose manifest
    # names a confinement (parts.read_only_confine): the VM's half runs it only through that program, which refuses to
    # run it unconfined (confine_failed: refused here). Confined, it can't reach the desktop or change the computer, so
    # an agent's goes ahead while the user has the computer too: nothing it does acts, so there's no handoff to check
    # again under the dispatch lock either (the decision is the guest's manifest, which nothing changes meanwhile).
    # Without one, --read-only is a promise, not a sandbox: the script runs as the desktop user and can still reach
    # the desktop (DISPLAY, the X cookie, the session bus are that user's). While the user has the computer, an agent's
    # waits like any acting run, here and once more under the dispatch lock right before it starts (gate, below); the
    # person at their own terminal keeps theirs: their terminal on stdin, or on stderr when stdin brings the script
    # (`sh --read-only - <<'SCRIPT'`), with the same check that no agent session is above this process.
    # metacomputer's own fixed read-only steps (vm_claude.py's read and status: not user_script) aren't confined.
    confine = None
    if o["read_only"] and user_script:
        try:
            confine = read_only_confine()
        except (OSError, ValueError, KeyError) as e:
            return refuse(f"this computer's --read-only confinement couldn't be read ({type(e).__name__}); not running "
                          "it unconfined")
    agent_read = (o["read_only"] and user_script
                  and not (owners.at_user_terminal((0,)) or owners.at_user_terminal((2,))))
    if agent_read and confine is None:
        handoff = owners.open_handoff()
        if handoff:
            return refuse(owners.handoff_refusal(handoff) + UNCONFINED_WAITS)

    # One controller at a time: look for others and claim the computer as one step.
    who = None
    if not o["read_only"]:
        busy = []
        try:
            with owners.lock():
                # The user has the computer (metacomputer handoff): --override doesn't take it from them.
                handoff = owners.open_handoff()
                if not handoff and not o["override"]:
                    busy = [x for x in owners.others() if x["active"]]
                if not busy and not handoff:
                    who = owners.claim_for_shell(tool)
        except (OSError, TimeoutError) as e:
            return refuse(f"couldn't record that this session is using the virtual computer ({e}); not running")
        if handoff:
            return refuse(owners.handoff_refusal(handoff))
        if busy:
            return refuse("the virtual computer is in use by another session:\n" +
                          "\n".join("  - " + owners.describe(x) for x in busy) +
                          "\nOnly one session should control it at a time. Ask the user before taking over; if they "
                          "agree, run again with --override (or run `metacomputer release`). --read-only runs checks "
                          "that change nothing without taking over.")

    def refresh():   # the holder found above: no process table, so it can't stall the run
        try:
            owners.claim_for_shell(tool, who)
        except OSError as e:
            w = f"couldn't refresh this session's claim on the virtual computer ({e.strerror or e})"
            if w not in warnings:
                warnings.append(w)

    err = open_log()
    if err:
        return {**base, "status": "refused", "message": err}, EXIT_REFUSED
    msg = None
    try:
        log.call(args)
        if not log.sign_now():
            msg = "the action log couldn't be signed (ACTION_LOG_KEY); not running unsigned"
            log.result(0, {"status": "refused", "kind": "log", "error": True, "message": msg})
            log.close()
    except OSError as e:
        msg = msg or f"the action log couldn't be written ({e.strerror or type(e).__name__}); not running unlogged"
    if msg:
        return {**base, "status": "refused", "kind": "log", "message": msg}, EXIT_REFUSED

    header = {"cwd": cwd, "timeout": o["timeout"], "max_output": o["max_output"], "desktop": not o["read_only"],
              "args": o["args"], "script_bytes": len(script)}
    header.update(header_extra or {})
    t0 = time.monotonic()
    deadline = t0 + o["timeout"] + GRACE_S    # starts before ssh does

    # Interrupts (Ctrl-C, SIGTERM, SIGHUP) stop the run while it's in flight; from the moment
    # it ends they're only noted, so logging and signing the result always finish.
    sig_state, late = {"defer": False}, []

    def on_signal(signum, _frame):
        if not sig_state["defer"]:
            raise KeyboardInterrupt
        late.append(int(signum))

    @contextlib.contextmanager
    def gate():
        """The admission check above was a while ago (the log, its signer): a handoff may have opened since. One
        last look under the dispatch lock, held while the run starts, so it starts before a handoff opens or not
        at all."""
        try:
            with owners.acting():
                yield
        except (OSError, TimeoutError) as e:
            raise owners.HandoffOpen(None) from e

    callers = {sig: signal.getsignal(sig) for sig in STOPS}
    res, code = None, EXIT_FAILED
    try:
        try:
            o["started"] = True      # from here a stop is answered below, or comes once the run is over (interrupted, above)
            for sig in STOPS:
                signal.signal(sig, on_signal)
            res, code = execute(o, transport, header, script, deadline, base,
                                None if o["read_only"] else refresh,
                                gate if (not o["read_only"] or (agent_read and confine is None)) else None,
                                confine)
            if res.get("kind") == "confine" and agent_read:     # couldn't be confined: during a handoff, refused as
                handoff = owners.open_handoff()                 # an unconfined one is
                if handoff:
                    res = {**res, "message": owners.handoff_refusal(handoff) + " A --read-only script waits too "
                           "when this computer can't confine it (" + CONFINE_STEPS.get(res.get("step"), "") + ")."}
        finally:
            sig_state["defer"] = True
    except owners.HandoffOpen as e:
        res, code = {**base, "status": "refused", "message": owners.handoff_refusal(e.rec) if e.rec else (
            "couldn't check whether the user has the computer (a handoff being opened?); not running")}, EXIT_REFUSED
    except KeyboardInterrupt:
        sig_state["defer"] = True
        res, code = {**base, "status": "cancelled", "kind": "interrupted", "exit_code": None,
                     "message": "interrupted; the script in the VM is stopped too"}, EXIT_INTERRUPTED
    except Exception as e:
        sig_state["defer"] = True
        res, code = {**base, "status": "error", "kind": "internal", "exit_code": None,
                     "message": f"metacomputer sh failed on the Mac ({type(e).__name__})"}, EXIT_FAILED
    finally:
        sig_state["defer"] = True   # the result is logged and signed whatever arrives meanwhile
        try:
            if res is None:
                res = {**base, "status": "error", "kind": "internal", "exit_code": None,
                       "message": "metacomputer sh stopped unexpectedly"}
            if log.log:
                why = None
                try:
                    log.result(int((time.monotonic() - t0) * 1000), result_fields(res, log.keep, mac_key))
                    if not log.close():
                        why = "signed (ACTION_LOG_KEY)"
                except OSError as e:
                    why = f"written ({e.strerror or type(e).__name__})"
                if why:
                    res = {**res, "status": "error", "kind": "log", "message":
                           (f"the script ended ({res.get('status')}, exit code {res.get('exit_code')}) but its "
                            f"action-log record couldn't be {why}; treat this run as unlogged")}
                    code = EXIT_FAILED
            if not o["read_only"]:
                refresh()
        finally:
            give_back(callers)
    if warnings:
        res["warnings"] = warnings
    if late:
        res["_late"] = late
    return res, code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
