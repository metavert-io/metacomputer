#!/usr/bin/env python3
"""Offline checks for `metacomputer sh` (lib/vm_shell.py, lib/vm_shell_guest.py).

No VM needed. Two stand-ins for SSH:
- `bash -c` on this Mac, so the real VM half runs locally;
- a fake, hostile VM (FAKE_VM below) that floods stdout or stderr, sends one
  endless line, stops reading stdin, holds the connection without answering,
  or sends crafted answers, malformed or not.
Run:
    python3 tests/test_vm_shell.py
"""
import base64
import hashlib
import json
import os
import pty
import select
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import actionlog  # noqa: E402
import owners  # noqa: E402
import vm_shell  # noqa: E402
import vm_shell_guest  # noqa: E402
from guestkit import manifests as guest_manifests, registry as guest_registry  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runports  # noqa: E402  (this run's own port numbers)
from waits import until, written  # noqa: E402
SSH_PORT, RELAY_PORT = runports.port(), runports.port()
# The long sleeps the lifecycle checks look for with pgrep (and pkill) carry this run's own digits, so a
# second run at the same time is never found, nor killed, for this one's (sleep 31.7 -> 31.7NNNNN s).
T = f"{runports.port():05d}"

SH = os.path.join(LAB, "lib", "vm_shell.py")
GUEST_HALF = os.path.join(LAB, "lib", "vm_shell_guest.py")
results = []
# A guest that confines --read-only (its manifest's parts.read_only_confine) and one that doesn't: what a --read-only run
# sends and does depends on the computer's guest (MCOMP_GUEST; the default guest when unset).
CONFINED = next(n for n in guest_registry.GUESTS if guest_manifests.part(n, "read_only_confine"))
UNCONFINED = next(n for n in guest_registry.GUESTS if not guest_manifests.part(n, "read_only_confine"))
CONFINER = open(guest_manifests.part(CONFINED, "read_only_confine"), "rb").read()
CONFINER_MOD = guest_registry.module(CONFINED, os.path.splitext(os.path.basename(
    guest_manifests.part(CONFINED, "read_only_confine")))[0])

# A VM that misbehaves. The transport's last argument (the bootstrap) is ignored.
FAKE_VM = r'''
import json, os, sys, time
mode = sys.argv[1]
if os.environ.get("FAKE_PIDFILE"):
    open(os.environ["FAKE_PIDFILE"], "w").write(str(os.getpid()))
def read_request():
    b = sys.stdin.buffer
    n = int(b.readline()); b.read(n)
    hdr = json.loads(b.readline()); confine = b.read(hdr.get("confine_bytes", 0)); script = b.read(hdr["script_bytes"])
    return hdr, confine, script
try:
    if mode == "flood-stdout":
        while True:
            sys.stdout.buffer.write(b"A" * 65536); sys.stdout.flush()
    elif mode == "flood-stderr":
        while True:
            sys.stderr.buffer.write(b"E" * 65536); sys.stderr.flush()
    elif mode == "huge-line":
        sys.stdout.buffer.write(b'{"metacomputer_sh":1,"status":"exited","pad":"')
        while True:
            sys.stdout.buffer.write(b"A" * 65536); sys.stdout.flush()
    elif mode == "deaf":
        time.sleep(3600)
    elif mode == "stubborn":   # deaf, and ignores SIGTERM and SIGINT: only SIGKILL ends it
        import signal
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        open(os.environ["FAKE_PIDFILE"] + ".deaf", "w").write("1")
        time.sleep(3600)
    elif mode == "silent":
        read_request(); time.sleep(3600)
    elif mode == "reply":
        hdr, confine, script = read_request()
        if os.environ.get("FAKE_RECORD"):
            import hashlib
            open(os.environ["FAKE_RECORD"], "w").write(json.dumps({"header": hdr, "confine_sha256":
                hashlib.sha256(confine).hexdigest(), "confine_bytes": len(confine), "script": script.decode()}))
        if os.environ.get("FAKE_STDERR"):
            sys.stderr.buffer.write(os.environ["FAKE_STDERR"].encode()); sys.stderr.flush()
        for p in filter(None, os.environ.get("FAKE_DELETE", "").split(":")):
            os.remove(p)
        if os.environ.get("FAKE_CHMOD"):
            os.chmod(os.environ["FAKE_CHMOD"], 0o500)
        sys.stdout.buffer.write(open(os.environ["FAKE_REPLY"], "rb").read()); sys.stdout.flush()
except BrokenPipeError:
    pass
'''


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({str(detail)[:300]})" if detail and not cond else ""), flush=True)


def usage_error(argv):
    try:
        vm_shell.parse(argv)
    except vm_shell.Usage as e:
        return str(e)
    return None


def capture(data, cap):
    c = vm_shell_guest.Capture(cap)
    for i in range(0, len(data), 7000):   # in uneven pieces, as a pipe delivers them
        c.add(data[i:i + 7000])
    return c.summary()


def reply(cap=65536, out=b"hello\n", err=b"", **over):
    d = {"metacomputer_sh": 1, "status": "exited", "exit_code": 0, "duration_s": 0.25, "desktop": True,
         "held_open": False, "stdout": capture(out, cap), "stderr": capture(err, cap)}
    d.update(over)
    return (json.dumps(d) + "\n").encode()


def protocol_error(raw, cap=65536):
    try:
        vm_shell.parse_reply(raw, cap, 120)
    except vm_shell.Protocol as e:
        return str(e)
    return None


# --- pure functions ---------------------------------------------------------------
def unit_checks():
    p = vm_shell.parse
    o = p(["-c", "echo hi"])
    check("parse: -c", o["source"] == "command" and o["command"] == "echo hi" and o["timeout"] == 120
          and o["max_output"] == 65536 and not o["json"] and not o["raw"])
    o = p(["--file", "x.sh", "--cwd", "/tmp", "--timeout=5", "--max-output", "2048", "--json", "--raw", "--", "a", "-c", "--json"])
    check("parse: --file, options (both forms), --raw, arguments after --",
          o["source"] == "file" and o["file"] == "x.sh" and o["cwd"] == "/tmp" and o["timeout"] == 5
          and o["max_output"] == 2048 and o["json"] and o["raw"] and o["args"] == ["a", "-c", "--json"], o)
    o = p(["-", "--read-only"])
    check("parse: - and --read-only", o["source"] == "stdin" and o["read_only"])
    check("parse: a -c script may start with a dash", p(["-c", "-x"])["command"] == "-x")
    bad = {"no script": [], "two scripts": ["-c", "a", "-"], "unknown option": ["-c", "a", "--frob"],
           "timeout 0": ["-c", "a", "--timeout", "0"], "timeout too long": ["-c", "a", "--timeout", "3601"],
           "timeout not a number": ["-c", "a", "--timeout", "soon"], "output cap too small": ["-c", "a", "--max-output", "10"],
           "output cap too big": ["-c", "a", "--max-output", "9999999"], "-c without a value": ["-c"],
           "--read-only with --override": ["-c", "a", "--read-only", "--override"]}
    errs = {k: usage_error(v) for k, v in bad.items()}
    check("parse: usage errors", all(errs.values()), [k for k, v in errs.items() if not v])

    g = vm_shell.guest_cwd
    check("cwd: ~, ~/x, relative and absolute are guest paths",
          (g(None, "user"), g("~", "user"), g("~/a b", "user"), g("x/y", "user"), g("/tmp", "user"))
          == ("/home/user", "/home/user", "/home/user/a b", "/home/user/x/y", "/tmp"))

    a = vm_shell.shell_allowed
    check("VM_SHELL: auto is on in standard mode, off in bounded mode",
          a("auto", "standard")[0] is True and a("auto", "bounded")[0] is False)
    check("VM_SHELL: on is on even when bounded; off is off", a("on", "bounded")[0] is True and a("off", "standard")[0] is False)
    check("VM_SHELL: an unknown value is neither", a("yes", "standard")[0] is None)
    lo = vm_shell.logging_on
    check("SHELL_LOG: auto follows ACTION_LOG; off never logs; unknown is neither",
          (lo("auto", "on"), lo("auto", "off"), lo("off", "on"), lo("always", "on")) == (True, False, False, None))
    d = vm_shell.describe_settings({"vm_shell": "auto", "shell_log": "auto", "action_log": "on",
                                    "action_log_text": "keep", "driver_mode": "standard"})
    check("security summary", d["effective"] == "on" and d["logged"] and d["text"] == "keep" and not d["problems"], d)

    # the VM's capture of a stream, and the Mac's check of it
    data = bytes(range(256)) * 10
    s = capture(data, 4096)
    check("capture: under the cap comes back whole", not s["truncated"] and s["bytes"] == len(data)
          and s["sha256"] == hashlib.sha256(data).hexdigest())
    check("capture: exactly the cap is not truncated", not capture(b"x" * 4096, 4096)["truncated"])
    data = os.urandom(3000) + b"MIDDLE" + os.urandom(300000)
    s = capture(data, 2048)
    st = vm_shell.check_stream(s, 2048, "stdout")
    check("capture: over the cap keeps the first and last halves, hashes all of it",
          st["truncated"] and st["head"] == data[:1024] and st["tail"] == data[-1024:] and st["bytes"] == len(data)
          and st["sha256"] == hashlib.sha256(data).hexdigest())
    st = vm_shell.check_stream(capture(b"a" * 2050, 2048), 2048, "stdout")
    check("capture: just over the cap", st["truncated"] and st["tail"] == b"a" * 1024)
    c = vm_shell_guest.Capture(65536)
    for _ in range(200):
        c.add(os.urandom(65536))
    check("capture: memory stays bounded (13 MB in, at most 1.5 times the cap held)",
          len(c.head) + len(c.tail) <= 65536 + 32768 and c.total == 200 * 65536)
    shown = vm_shell.shown_bytes(vm_shell.check_stream(capture(("é" * 3000).encode(), 2048), 2048, "stdout"), "stdout")
    try:
        ok = "left out here" in shown.decode("utf-8")
    except UnicodeDecodeError:
        ok = False
    check("display: cuts fall on UTF-8 character boundaries", ok)
    t = vm_shell.clean("a\tb\nc\x1b]52;c;SGk=\x07\r‮⁦\x9b\x7f")
    check("display: control characters, C1, DEL and bidi controls are escaped; tab and newline kept",
          t == "a\tb\nc\\x1b]52;c;SGk=\\x07\\x0d\\u202e\\u2066\\x9b\\x7f", repr(t))

    # the reply schema
    check("schema: a good answer passes", protocol_error(reply()) is None)
    long_one = json.loads(reply(cap=2048, out=b"x" * 5000))
    check("schema: a truncated answer passes", protocol_error((json.dumps(long_one) + "\n").encode(), cap=2048) is None)
    good = json.loads(reply())
    nan = reply(duration_s=float("nan"))
    variants = {
        "a stream that's a number": reply(stdout=1),
        "exit code 256": reply(exit_code=256),
        "exit code -1": reply(exit_code=-1),
        "exit code true": reply(exit_code=True),
        "exit code as text": reply(exit_code="0"),
        "an exit code on a timeout": reply(status="timeout", exit_code=0),
        "an unknown status": reply(status="fine"),
        "NaN duration": nan,
        "a huge duration": reply(duration_s=1e12),
        "desktop as text": reply(desktop="yes"),
        "held_open missing": (json.dumps({k: v for k, v in good.items() if k != "held_open"}) + "\n").encode(),
        "an extra field": reply(note="hi"),
        "metacomputer_sh true": reply(metacomputer_sh=True),
        "sha256 not hex": reply(stdout={**good["stdout"], "sha256": "\x1b[2J" + "0" * 60}),
        "a whole stream whose sha256 isn't its own": reply(stdout={**good["stdout"], "sha256": "0" * 64}),
        "head not base64": reply(stdout={**good["stdout"], "head": "!!!!!!!!"}),
        "head longer than its size": reply(stdout={**good["stdout"], "bytes": 2}),
        "over the cap, not truncated": reply(stdout={**good["stdout"], "bytes": 70000}),
        "truncated within the cap": reply(stdout={**good["stdout"], "truncated": True, "tail": ""}),
        "a truncated stream's head of the wrong size": reply(cap=2048, out=b"x" * 5000, stdout={
            **long_one["stdout"], "head": long_one["stdout"]["head"][:-8]}),
        "a key twice": reply().replace(b'"desktop": true', b'"desktop": true, "desktop": false'),
        "two lines": reply() + reply(),
        "no final newline": reply()[:-1],
        "not JSON": b"hello\n",
        "a JSON list": b"[1, 2]\n",
        "deep nesting": b"[" * 200000 + b"\n",
        "not UTF-8": b'{"metacomputer_sh": 1, "status": "\xff"}\n',
        "an unknown error code": b'{"metacomputer_sh": 1, "status": "error", "code": "oops"}\n',
        "an over-long error message": (json.dumps({"metacomputer_sh": 1, "status": "error", "code": "internal",
                                                   "message": "x" * 5000}) + "\n").encode(),
    }
    errs = {k: protocol_error(v, cap=2048 if "truncated stream" in k else 65536) for k, v in variants.items()}
    check(f"schema: {len(variants)} malformed answers are all rejected", all(errs.values()),
          [k for k, v in errs.items() if not v])
    leaked = [k for k, v in errs.items() if v and ("\x1b" in v or "secret" in v or "oops" in v)]
    check("schema: rejection messages are fixed text, never the VM's", not leaked, leaked)
    check("wire limit: a full answer fits, with room only for the JSON around it",
          len(reply(cap=2048, out=os.urandom(5000), err=os.urandom(5000))) <= vm_shell.wire_limit(2048) < 2 * 2048 * 4 / 3 + 20000)
    confine_unit_checks()


def confined_error(**over):
    d = {"metacomputer_sh": 1, "status": "error", "code": "confine_failed", "step": "landlock_abi",
         "message": "no Landlock in this kernel"}
    d.update(over)
    return (json.dumps({k: v for k, v in d.items() if v is not None}) + "\n").encode()


def confine_unit_checks():
    """A --read-only run sent through the guest's confinement: its answer's schema, the VM half's reading of the
    confinement's status line, and where the program comes from."""
    def err(raw, confine):
        """Protocol's text when it's rejected as it should be, None when it's accepted, False when it crashed
        (neither: every check on it fails)."""
        try:
            vm_shell.parse_reply(raw, 65536, 120, confine=confine)
        except vm_shell.Protocol as e:
            return str(e)
        except Exception:       # noqa: BLE001
            return False
        return None

    web = {"landlock": 4, "network": "web", "end": "clean"}
    got = vm_shell.parse_reply(reply(confined=web), 65536, 120, confine=True)
    check("schema, confined: the answer says how it was confined (Landlock's ABI, its network, how its end went), and "
          "is kept", got.get("confined") == web
          and all(err(reply(confined={"landlock": 3, "network": "none", "end": e}), True) is None
                  for e in ("clean", "left", "kept", "unknown")), got)
    check("schema, confined: an answer that doesn't say so is rejected, and one that says so for a run that wasn't "
          "sent to be confined", err(reply(), True) and err(reply(confined=web), False))
    check("schema, confined: null only for a run stopped before it could say (timeout, cancelled)",
          err(reply(status="timeout", exit_code=None, confined=None), True) is None
          and err(reply(status="cancelled", exit_code=None, confined=None), True) is None
          and err(reply(confined=None), True))
    variants = {"ABI 0": {**web, "landlock": 0}, "ABI as text": {**web, "landlock": "4"},
                "ABI true": {**web, "landlock": True}, "ABI 1000": {**web, "landlock": 1000},
                "an unknown network": {**web, "network": "all"}, "an extra key": {**web, "seccomp": 2},
                "a key missing": {"landlock": 4}, "a list": [4, "web"], "text": "yes",
                "no end": {"landlock": 4, "network": "web"}, "an unknown end": {**web, "end": "fine"},
                "an end that isn't text": {**web, "end": 0}, "an end with escapes": {**web, "end": "clean\x1b[2J"}}
    errs = {k: err(reply(confined=v), True) for k, v in variants.items()}
    check(f"schema, confined: {len(variants)} malformed confinement reports are all rejected", all(errs.values()),
          [k for k, v in errs.items() if not v])
    got = vm_shell.parse_reply(confined_error(), 65536, 120, confine=True)
    check("schema: a confinement's refusal (confine_failed) passes with its step, for a run sent to be confined",
          got == {"status": "error", "code": "confine_failed", "message": "no Landlock in this kernel",
                  "step": "landlock_abi"}, got)
    variants = {"for a run not sent to be confined": (confined_error(), False),
                "an unknown step": (confined_error(step="frob"), True),
                "no step": (confined_error(step=None), True), "a step that isn't text": (confined_error(step=4), True),
                "escapes in the step": (confined_error(step="arch\x1b[2J"), True),
                "a step on another error": (confined_error(code="internal"), True),
                "an extra field": (confined_error(detail="x"), True)}
    errs = {k: err(raw, c) for k, (raw, c) in variants.items()}
    check(f"schema: {len(variants)} malformed confinement refusals are all rejected", all(errs.values()),
          [k for k, v in errs.items() if not v])
    check("every step the confinement program can name has the Mac's own words (and the VM half's no_report)",
          set(vm_shell.CONFINE_STEPS) == set(CONFINER_MOD.STEPS) | {"no_report"}
          and all(isinstance(v, str) and v for v in vm_shell.CONFINE_STEPS.values()),
          set(vm_shell.CONFINE_STEPS) ^ (set(CONFINER_MOD.STEPS) | {"no_report"}))
    cs = vm_shell_guest.confine_status
    w4, u = {"landlock": 4, "network": "web"}, "unknown"
    cases = {b"ok 4 web\n": (w4, None, u), b"ok 3 none\n": ({"landlock": 3, "network": "none"}, None, u),
             b"fail seccomp EINVAL: x\n": (None, ("seccomp", "EINVAL: x"), u), b"fail arch\n": (None, ("arch", ""), u),
             b"": (None, None, u), b"ok 0 web\n": (None, None, u), b"ok 4 all\n": (None, None, u),
             b"ok 4\n": (None, None, u), b"ok 1000 web\n": (None, None, u), b"ok -4 web\n": (None, None, u),
             b"fail Bad x\n": (None, None, u), b"\x1b[2J ok 4 web\n": (None, None, u),
             b"garbage\nfail arch riscv64\n": (None, ("arch", "riscv64"), u), b"fail " + b"s" * 40 + b" x\n": (None, None, u),
             b"ok 4 web\nend clean\n": (w4, None, "clean"), b"ok 4 web\nend left 3\n": (w4, None, "left"),
             b"ok 4 web\nend unknown\n": (w4, None, u), b"ok 4 web\nend left 0\n": (w4, None, u),
             b"ok 4 web\nend left x\n": (w4, None, u), b"ok 4 web\nend clean now\n": (w4, None, u),
             b"ok 4 web\nend left 99999999\n": (w4, None, u), b"ok 4 web\nend\n": (w4, None, u),
             b"ok 4 web\nend left 2\nend clean\n": (w4, None, "left"), b"ok 4 web\nend kept\n": (w4, None, "kept"),
             b"ok 4 web\nend kept 2\n": (w4, None, u),
             b"fail landlock_old Landlock ABI 2\nend clean\n": (None, ("landlock_old", "Landlock ABI 2"), "clean")}
    got = {k: cs(k) for k in cases}
    check(f"the VM half reads the confinement's status lines strictly ({len(cases)} cases: ok ABI NETWORK, fail STEP "
          "DETAIL, end clean, kept or left N (the first end line; no end line, or one it can't read, is unknown), "
          "anything else is no line)", got == cases, {k: v for k, v in got.items() if v != cases[k]})
    saved = os.environ.pop("MCOMP_SH_GRACE_S", None)
    grace = vm_shell._grace()                   # (its default: the Mac's wait past the timeout)
    if saved is not None:
        os.environ["MCOMP_SH_GRACE_S"] = saved
    check("a confined run's grace (the SIGTERM before SIGKILL) is longer than its confinement's whole end (END_S, then "
          "REMOVE_S) and still inside the Mac's wait past the timeout", vm_shell_guest.CONFINED_KILL_AFTER >
          CONFINER_MOD.END_S + CONFINER_MOD.REMOVE_S + 2 > vm_shell_guest.KILL_AFTER
          and vm_shell_guest.CONFINED_KILL_AFTER + vm_shell_guest.KILL_WAIT + vm_shell_guest.DRAIN_S + 3 <= grace,
          (vm_shell_guest.CONFINED_KILL_AFTER, CONFINER_MOD.END_S, CONFINER_MOD.REMOVE_S))
    saved = os.environ.get("MCOMP_GUEST")
    try:
        os.environ["MCOMP_GUEST"] = CONFINED
        a = vm_shell.read_only_confine()
        os.environ["MCOMP_GUEST"] = UNCONFINED
        b = vm_shell.read_only_confine()
        os.environ.pop("MCOMP_GUEST")
        c = vm_shell.read_only_confine()
    finally:
        os.environ.pop("MCOMP_GUEST", None)
        if saved is not None:
            os.environ["MCOMP_GUEST"] = saved
    check("the confinement sent is the computer's guest's own part, byte for byte (the default guest's when none is "
          "set); a guest without one has none", a == CONFINER and b is None
          and c == (CONFINER if guest_registry.DEFAULT == CONFINED else None))


# --- runs ----------------------------------------------------------------------------
def env_for(td, **extra):
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("MCOMP_") or k.startswith("FAKE_"):
            env.pop(k)
    env.update(MCOMP_RUN_DIR=os.path.join(td, "run"), MCOMP_ACTION_LOG_DIR=os.path.join(td, "actions"),
               MCOMP_ACTION_LOG_KEY=os.path.join(td, "keys", "action-log"), MCOMP_VM_NAME="testvm",
               MCOMP_GUEST_USER="cua", XDG_RUNTIME_DIR=os.path.join(td, "xdg"),
               MCOMP_SSH_PORT=str(SSH_PORT),   # this run's own: no other run's (or real) connection is this "VM"'s
               MCOMP_SESSIONS_DIR=os.path.join(td, "sessions"),   # lib/sessionvm.py's records: never the account's
               MCOMP_EVENTS_DIR=os.path.join(td, "events"))       # ...nor its event sinks
    env.pop("DISPLAY", None)
    env.update({k: str(v) for k, v in extra.items()})
    return env


def cmd(td, args, fake=None):
    work = os.path.join(td, "work")
    transport = ["2", "bash", "-c"] if fake is None else ["3", sys.executable, os.path.join(td, "fake_vm.py"), fake]
    # the test's own folder unless a check gives its own (one --cwd: a second is refused)
    cwd = [] if any(a == "--cwd" or str(a).startswith("--cwd=") for a in args) else ["--cwd", work]
    return [sys.executable, SH, "--transport", *transport, *cwd, *args]


def sh(td, *args, stdin=None, timeout=90, fake=None, **env):
    return subprocess.run(cmd(td, args, fake), input=stdin, capture_output=True, text=True, timeout=timeout,
                          env=env_for(td, **env))


def shb(td, *args, fake=None, **env):
    return subprocess.run(cmd(td, args, fake), capture_output=True, timeout=90, env=env_for(td, **env))


def js(r):
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def log_files(td):
    return actionlog.files(os.path.join(td, "actions"))


def records(path):
    return [json.loads(x) for x in open(path)]


def verifies(td, path, key=None):
    return actionlog.verify_file(path, os.path.join(td, "actions"), (key or os.path.join(td, "keys", "action-log")) + ".pub")


def pgrep(pattern):
    return subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True).stdout.split()


def gone(pidfile):
    try:
        os.kill(int(open(pidfile).read()), 0)
        return False
    except (ProcessLookupError, ValueError, OSError):
        return True


def run_checks(td):
    os.makedirs(os.path.join(td, "work"))
    r = sh(td, "-c", 'echo out; echo err >&2; exit 7')
    check("exit status is the script's, streams kept apart", r.returncode == 7 and r.stdout == "out\n"
          and "err\n" in r.stderr, (r.returncode, r.stdout, r.stderr))
    r = sh(td, "-c", 'echo "$1|$2|$(pwd)"', "--", "one", "two words")
    check("arguments after -- are $1, $2; --cwd is the folder", r.stdout.strip() ==
          "one|two words|" + os.path.realpath(os.path.join(td, "work")), r.stdout)
    r = sh(td, "-", stdin='x=$((6*7))\necho "$x"\nread -r line || echo "stdin empty"\n')
    check("script on stdin; its own stdin is empty", r.stdout == "42\nstdin empty\n", r.stdout + r.stderr)
    for name in ("stdout", ".stdout", "stderr", "script"):
        path = os.path.join(td, name)
        open(path, "w").write(f'echo "ran {name} as $(basename "$0"), folder holds: $(ls -A "$(dirname "$0")")"\n')
        r = sh(td, "--file", path)
        ok = r.returncode == 0 and r.stdout == f"ran {name} as script, folder holds: script\n"
        if not ok:
            break
    check("--file: any name runs from one fixed path, alone in its folder (stdout, .stdout, stderr, script)", ok,
          r.stdout + r.stderr)
    r = sh(td, "--json", "-c", 'printf "%s" "$1"', "--", "data")
    j = js(r)
    check("--json gives the result as data", j.get("status") == "exited" and j.get("exit") == 0 and j.get("exit_code") == 0
          and j.get("stdout") == "data" and j.get("stdout_bytes") == 4
          and j.get("stdout_sha256") == hashlib.sha256(b"data").hexdigest() and j.get("stdout_truncated") is False
          and isinstance(j.get("duration_s"), float), j)
    key = "gh" + "p_" + "DummyTokenForTests0123456789abcdefABCD"        # (made up)
    r = sh(td, "--json", "-c", f'echo "the key: {key}"; echo fine >&2')
    j = js(r)
    raw = f"the key: {key}\n".encode()
    check("--json: the SHA-256 of a stream with something hidden in it is left out, the other stream's stays",
          j.get("secrets_hidden") == 1 and key not in r.stdout and "stdout_sha256" not in j
          and hashlib.sha256(raw).hexdigest() not in r.stdout and j.get("stdout_bytes") == len(raw)
          and j.get("stderr_sha256") == hashlib.sha256(b"fine\n").hexdigest(), j)
    r = sh(td, "--json", "--max-output", "1024", "-c", "head -c 5000 /dev/zero | tr '\\0' a")
    j = js(r)
    check("--max-output caps a stream and says so", j.get("stdout_truncated") and j.get("stdout_bytes") == 5000
          and "left out here" in j.get("stdout", "") and j.get("exit") == 0, {k: j.get(k) for k in ("stdout_bytes", "exit")})
    fill = "head -c 3000 /dev/zero | tr '\\0' '\\n'"
    for where, script in (("its left-out middle", f"{fill}; echo {key}; {fill}"),
                          ("the piece at the cut", f"head -c 1000 /dev/zero | tr '\\0' '\\n'; echo {key}; {fill}")):
        r = sh(td, "--json", "--max-output", "1024", "-c", script)
        j = js(r)
        check(f"--json: a truncated stream has no SHA-256 (a secret in {where} isn't told of)", j.get("stdout_truncated")
              and j.get("exit") == 0 and key not in r.stdout and "stdout_sha256" not in j and "stderr_sha256" in j, j)
    r = sh(td, "-c", "head -c 5000 /dev/zero | tr '\\0' a", "--max-output", "1024")
    check("plain output notes the cap on stderr", "stdout was 5,000 bytes" in r.stderr, r.stderr)

    xdg = os.path.join(td, "xdg", "metacomputer")
    os.makedirs(xdg)
    open(os.path.join(xdg, "session.env"), "w").write("DISPLAY=:77\nDBUS_SESSION_BUS_ADDRESS=unix:path=/nowhere\n")
    r = sh(td, "--json", "-c", 'echo "$DISPLAY $DBUS_SESSION_BUS_ADDRESS"')
    check("the desktop session's environment is loaded", js(r).get("stdout") == ":77 unix:path=/nowhere\n"
          and js(r).get("desktop") is True, r.stdout)
    r = sh(td, "--json", "--read-only", "-c", 'echo "${DISPLAY:-none} ${DBUS_SESSION_BUS_ADDRESS:-none}"',
           MCOMP_GUEST=UNCONFINED)
    check("--read-only runs without it (a guest with no confinement: unconfined, and its answer says nothing of one)",
          js(r).get("stdout") == "none none\n" and js(r).get("desktop") is False and "confined" not in js(r), r.stdout)
    os.remove(os.path.join(xdg, "session.env"))
    r = sh(td, "-c", "true")
    check("without a desktop session it runs and says so", r.returncode == 0 and "desktop session isn't up" in r.stderr, r.stderr)

    # programs left running, timeouts, interruptions (the real VM half)
    t = time.monotonic()
    r = sh(td, "--json", "-c", f"sleep 31.7{T} & echo started")
    el = time.monotonic() - t
    check("a program left running with & doesn't hold the result back (the output drain is short)",
          r.returncode == 0 and el < 4 and js(r).get("stdout") == "started\n" and js(r).get("held_open") is True, el)
    check("... and keeps running after a normal end", bool(pgrep(f"sleep 31.7{T}")))
    subprocess.run(["pkill", "-f", f"sleep 31.7{T}"])
    ticker = os.path.join(td, "ticker.pid")
    r = sh(td, "-c", f"sh -c 'echo $$ > {ticker}; while :; do echo tick; sleep 0.1; done' & echo started")
    time.sleep(1.5)
    alive = not gone(ticker)
    check("a program that keeps printing after the run isn't killed by a closed pipe", r.returncode == 0 and alive
          and "still had its output open" in r.stderr, (alive, r.stderr[-200:]))
    try:
        os.kill(int(open(ticker).read()), signal.SIGTERM)
    except (OSError, ValueError):
        pass
    t = time.monotonic()
    r = sh(td, "--json", "-c", "head -c 30000000 /dev/zero; echo done >&2")
    j, el = js(r), time.monotonic() - t
    check("30 MB of output: counted in full, only 64 KB kept, nothing written to disk",
          j.get("stdout_bytes") == 30000000
          and j.get("stdout_truncated") and len(j.get("stdout", "")) < 70000 and j.get("stderr") == "done\n", el)
    r = sh(td, "-c", 'd=$(dirname "$0"); rm -f "$d/stdout" "$d/stderr"; ln -s /dev/zero "$d/stdout"; '
                     'mkfifo "$d/stderr"; echo swapped', timeout=30)
    check("planting a FIFO or a /dev/zero link in the run folder changes nothing", r.returncode == 0 and r.stdout == "swapped\n",
          r.stdout + r.stderr)
    t = time.monotonic()
    r = sh(td, "--timeout", "1", "-c", f"sleep 32.1{T} & sleep 32.2{T}; echo never")
    el = time.monotonic() - t
    check("--timeout: exit 124, the script's group is ended", r.returncode == 124 and "never" not in r.stdout and el < 8
          and not pgrep(f"sleep 32.1{T}") and not pgrep(f"sleep 32.2{T}"), (r.returncode, el, r.stderr))
    t = time.monotonic()
    r = sh(td, "--json", "--timeout", "1", "-c", "yes")
    j, el = js(r), time.monotonic() - t
    check("--timeout on a command that floods its output: 124, bounded, quick", j.get("status") == "timeout"
          and j.get("exit") == 124 and j.get("exit_code") is None and j.get("stdout_bytes", 0) > 65536 and el < 8, el)
    marker = os.path.join(td, "cleaned-up")
    r = sh(td, "--timeout", "1", "-c", f"(trap 'sleep 1; echo cleaned > {marker}; exit' TERM; "
                                       "while :; do sleep 0.1; done) & wait")
    check("SIGTERM grace lasts until the whole group is gone, not just bash", r.returncode == 124 and os.path.exists(marker),
          r.stderr[-200:])
    up = os.path.join(td, "script-up")
    p = subprocess.Popen(cmd(td, ["-c", f"echo up > {up}; sleep 33.4{T}; echo never"]), stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env_for(td))
    began = written(up)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    check("interrupted on the Mac: exit 130, the script is stopped too", began and p.returncode == 130
          and until(lambda: not pgrep(f"sleep 33.4{T}"), 10), (began, p.returncode))

    # settings
    marker = os.path.join(td, "ran")
    r = sh(td, "-c", f"touch {marker}", MCOMP_VM_SHELL="off")
    check("VM_SHELL=off: refused (125), nothing runs", r.returncode == 125 and not os.path.exists(marker)
          and "VM_SHELL=off" in r.stderr, r.stderr)
    r = sh(td, "-c", f"touch {marker}", MCOMP_DRIVER_MODE="bounded")
    check("bounded driver with VM_SHELL=auto: refused", r.returncode == 125 and not os.path.exists(marker), r.stderr)
    r = sh(td, "-c", "echo ok", MCOMP_DRIVER_MODE="bounded", MCOMP_VM_SHELL="on")
    check("bounded driver with VM_SHELL=on: runs", r.returncode == 0 and r.stdout == "ok\n", r.stderr)
    r = sh(td, "-c", "echo ok", MCOMP_VM_SHELL="yes")
    check("an unknown VM_SHELL value is refused", r.returncode == 125, r.stderr)
    r = sh(td, "-c", "echo ok", MCOMP_SHELL_LOG="always", MCOMP_ACTION_LOG="on")
    check("an unknown SHELL_LOG value is refused", r.returncode == 125 and "SHELL_LOG" in r.stderr, r.stderr)
    r = sh(td, "-c", "echo ok", MCOMP_VM_STATE="off")
    check("VM off: exit 255 with a hint", r.returncode == 255 and "metacomputer start" in r.stderr, r.stderr)
    r = sh(td, "-c", "echo ok", "--cwd", "/no/such/folder")
    check("a missing --cwd: exit 255", r.returncode == 255 and "no such folder" in r.stderr, r.stderr)
    r = sh(td, "--frob")
    check("usage error: exit 2", r.returncode == 2 and "usage:" in r.stderr)
    r = sh(td, "--json", "--frob")
    check("usage error in JSON", js(r).get("status") == "usage" and js(r).get("exit") == 2)
    r = sh(td, "--frob", "-c", "true", "--", "--json")
    check("...in words when --json is only the script's own (after --)", r.returncode == 2 and "usage:" in r.stderr
          and not r.stdout, (r.returncode, r.stdout[:200], r.stderr[:200]))


def hostile_checks(td):
    open(os.path.join(td, "fake_vm.py"), "w").write(FAKE_VM)
    pidfile = os.path.join(td, "fake.pid")
    big = os.path.join(td, "big.sh")
    open(big, "w").write(("# padding so the request can't fit in a pipe's buffer\n" * 8000) + "echo hi\n")

    for mode, what in (("flood-stdout", "endless stdout"), ("flood-stderr", "endless stderr"), ("huge-line", "one endless line")):
        t = time.monotonic()
        r = sh(td, "--json", "-c", "true", fake=mode, FAKE_PIDFILE=pidfile)
        j, el = js(r), time.monotonic() - t
        check(f"hostile VM, {what}: cut off at the wire limit, exit 255, the connection closed",
              r.returncode == 255 and j.get("kind") == "protocol" and el < 10 and gone(pidfile)
              and j.get("stdout") == "" and len(r.stdout) < 20000, (r.returncode, j.get("kind"), el))
    for mode, what in (("deaf", "stops reading stdin"), ("silent", "never answers")):
        t = time.monotonic()
        r = sh(td, "--json", "--timeout", "1", "--file", big, fake=mode, FAKE_PIDFILE=pidfile, MCOMP_SH_GRACE_S="2")
        j, el = js(r), time.monotonic() - t
        check(f"hostile VM {what}: given up at the deadline (124), the connection closed",
              r.returncode == 124 and j.get("status") == "timeout" and 2.5 < el < 9 and gone(pidfile), (r.returncode, el))
    os.remove(pidfile)
    p = subprocess.Popen(cmd(td, ["--file", big], fake="deaf"), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env_for(td, FAKE_PIDFILE=pidfile))
    began = written(pidfile)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    check("interrupted while the VM won't read: exit 130, the connection closed", began and p.returncode == 130
          and gone(pidfile), (began, p.returncode))

    def fake_reply(raw, *args, **env):
        path = os.path.join(td, "reply.bin")
        open(path, "wb").write(raw)
        return sh(td, "--json", "-c", "true", *args, fake="reply", FAKE_REPLY=path, **env)

    r = fake_reply(reply(out=b"faked\n", exit_code=3))
    check("a well-formed answer from the fake VM is shown", r.returncode == 3 and js(r).get("stdout") == "faked\n", r.stdout)
    n0 = len(log_files(td))
    bad = {"a stream that's a number": reply(stdout=1), "exit code 256": reply(exit_code=256),
           "not JSON": b"\x1b[2J secret\n", "two lines": reply() + reply(),
           "a key twice": reply().replace(b'"desktop": true', b'"desktop": true, "desktop": false')}
    fails = {}
    for name, raw in bad.items():
        r = fake_reply(raw, MCOMP_ACTION_LOG="on")
        j = js(r)
        recs = records(log_files(td)[-1]) if len(log_files(td)) > n0 else []
        n0 = len(log_files(td))
        res = next((x for x in recs if x["type"] == "result"), {}).get("result") or {}
        ok = (r.returncode == 255 and j.get("kind") == "protocol" and j.get("stdout") == "" and "secret" not in r.stdout
              and res.get("kind") == "protocol" and recs and recs[-1].get("final") and verifies(td, log_files(td)[-1])["ok"])
        if not ok:
            fails[name] = (r.returncode, j.get("kind"), res)
    check("malformed answers end to end: exit 255, nothing shown, logged as a protocol error and signed", not fails, fails)
    r = fake_reply(b"")
    check("no answer at all: a connection error (255)", r.returncode == 255 and js(r).get("kind") == "connection", r.stdout)

    # control characters reach a terminal only escaped
    path = os.path.join(td, "reply.bin")
    nasty = b"\x1b]52;c;SGk=\x07\x1b[2Jforged\r\n\xe2\x80\xae"
    open(path, "wb").write(reply(out=nasty))

    def on_tty(*args):
        m, s = pty.openpty()
        p = subprocess.Popen(cmd(td, args, "reply"), stdout=s, stderr=subprocess.PIPE, env=env_for(td, FAKE_REPLY=path))
        os.close(s)
        out = b""
        while True:
            try:
                chunk = os.read(m, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        p.wait()
        os.close(m)
        return out

    out = on_tty("-c", "true")
    check("on a terminal, control characters in the output are shown escaped", b"\x1b" not in out and b"\x07" not in out
          and b"\xe2\x80\xae" not in out and b"\\x1b]52;c;SGk=\\x07" in out and b"\\u202e" in out, out[:200])
    out = on_tty("--raw", "-c", "true")
    check("--raw prints them as they came", b"\x1b]52;c;SGk=\x07" in out, out[:100])
    r = shb(td, "-c", "true", fake="reply", FAKE_REPLY=path)
    check("to a pipe (not a terminal) the output is exact", r.stdout == nasty, r.stdout[:100])
    err_reply = (json.dumps({"metacomputer_sh": 1, "status": "error", "code": "internal",
                             "message": "secret-guest-diag \x1b[31m"}) + "\n").encode()
    open(path, "wb").write(err_reply)
    r = shb(td, "-c", "true", fake="reply", FAKE_REPLY=path, FAKE_STDERR="secret-ssh-diag \x1b]0;title\x07")
    check("the VM's diagnostics are always escaped in messages", r.returncode == 255 and b"\x1b" not in r.stderr
          and b"secret-guest-diag \\x1b[31m" in r.stderr, r.stderr[-300:])

    # what the log keeps of the VM's own words
    r = fake_reply(err_reply, MCOMP_ACTION_LOG="on", FAKE_STDERR="secret-ssh-diag")
    raw = open(log_files(td)[-1]).read()
    res = next((x for x in map(json.loads, raw.splitlines()) if x["type"] == "result"), {}).get("result") or {}
    check("ACTION_LOG_TEXT=redact: the VM's diagnostics only as size and keyed hash; the message is the Mac's",
          "secret" not in raw and res.get("kind") == "guest" and (res.get("remote") or {}).get("bytes", 0) > 30
          and len((res.get("remote") or {}).get("hmac", "")) == 64 and "sha256" not in (res.get("remote") or {})
          and res.get("message") == "the virtual computer's side failed", res)
    r = fake_reply(err_reply, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_TEXT="keep", FAKE_STDERR="secret-ssh-diag")
    raw = open(log_files(td)[-1]).read()
    check("ACTION_LOG_TEXT=keep: they're kept", "secret-guest-diag" in raw and "secret-ssh-diag" in raw)

    # signing
    nokey = os.path.join(td, "agentkey")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", nokey], check=True)
    os.remove(nokey)    # only the .pub is left, and no agent holds the key
    marker = os.path.join(td, "ran-unsigned")
    sign_logs = os.path.join(td, "sign-actions")   # signed with other keys: kept apart from the main check
    r = sh(td, "-c", f"touch {marker}", MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_KEY=nokey + ".pub",
           MCOMP_ACTION_LOG_DIR=sign_logs, SSH_AUTH_SOCK=os.path.join(td, "no-agent"))
    check("a log that can't be signed at the start: refused (125), nothing runs", r.returncode == 125
          and not os.path.exists(marker) and "couldn't be signed" in r.stderr, r.stderr[-300:])
    key2 = os.path.join(td, "keys2", "action-log")
    open(path, "wb").write(reply(out=b"ran\n"))
    r = sh(td, "--json", "-c", "true", fake="reply", FAKE_REPLY=path, FAKE_DELETE=key2,
           MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_KEY=key2, MCOMP_ACTION_LOG_DIR=sign_logs)
    j = js(r)
    v = actionlog.verify_file(actionlog.files(sign_logs)[-1], sign_logs, key2 + ".pub")
    check("the final signature fails: exit 255 and says the run is unlogged; the output is still shown",
          r.returncode == 255 and j.get("kind") == "log" and j.get("stdout") == "ran\n" and "unlogged" in j.get("message", "")
          and v["ok"] and v["signed_through"] >= 1 and not v["final"], (r.returncode, j.get("kind"), j.get("message"), v))


FAKE_CONFINER = r'''
import json, os, signal, sys, time
mode = os.environ.get("FAKE_CONFINE", "ok")
a = sys.argv[1:]
fd = int(a[1])
here = os.path.dirname(os.path.abspath(__file__))
open(os.environ["FAKE_ARGV"], "w").write(json.dumps({"argv": a, "isolated": sys.flags.isolated, "name":
    os.path.basename(__file__), "folder": sorted(os.listdir(here)), "script": os.path.join(here, "script")}))
cmd = a[a.index("--") + 1:]
if mode in ("ok", "left", "kept", "noend", "slow", "group"):
    os.write(fd, b"ok 4 web\n")
elif mode == "none":
    os.write(fd, b"ok 3 none\n")
elif mode == "fail":
    os.write(fd, b"fail seccomp EINVAL from the kernel\n")
    os._exit(97)
elif mode == "silent":
    os._exit(0)
elif mode == "garbage":
    os.write(fd, b"\x1b[2J ok 4 web\n")
if mode in ("noend", "silent", "garbage", "fail"):     # (no end line: an end it never reported)
    os.close(fd)
    os.execvp(cmd[0], cmd)
signal.signal(signal.SIGTERM, signal.SIG_IGN)           # (until the script is up)
by = None
if mode == "group":                                     # a process in its own group, which the VM half must not signal
    by = os.fork()
    if by == 0:
        def mark(*_):
            open(os.environ["FAKE_MARK"], "a").write("a process in the program's group got the TERM\n")
            os._exit(0)
        signal.signal(signal.SIGTERM, mark)
        while True:
            time.sleep(1)
pid = os.fork()
if pid == 0:
    os.close(fd)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.setpgid(0, 0)                                    # (the script's own group, as the real one makes)
    os.execvp(cmd[0], cmd)


def forward(*_):                                        # stopped (by its pid), it stops the script's group, as the
    try:                                                # real one does
        os.killpg(pid, signal.SIGTERM)
    except OSError:
        pass


signal.signal(signal.SIGTERM, forward)
_, st = os.waitpid(pid, 0)
if by:
    os.kill(by, signal.SIGKILL)
    os.waitpid(by, 0)
if mode == "slow":                                      # its end takes 4 s, past KILL_AFTER
    time.sleep(4)
os.write(fd, b"end left 2\n" if mode == "left" else b"end kept\n" if mode == "kept" else b"end clean\n")
os._exit(os.waitstatus_to_exitcode(st) & 0xFF)
'''


def guest_half(td, script, helper=None, timeout=30, short=False, **over):
    """The VM's half run here directly with one request (the header, the confinement program, the script), the way
    the bootstrap hands it over: (its exit code, its answer as data, what it printed). SHORT: the request is cut
    short (its input ends), as when the Mac's side is gone."""
    hdr = {"cwd": os.path.join(td, "work"), "timeout": timeout, "max_output": 65536, "desktop": False, "args": ["one"],
           "script_bytes": len(script)}
    if helper is not None:
        hdr.update(confine=True, confine_bytes=len(helper))
    hdr.update({k: v for k, v in over.items() if not k.startswith("FAKE_")})
    for k in [k for k, v in hdr.items() if v is None]:
        hdr.pop(k)
    env = dict(os.environ, TMPDIR=os.path.join(td, "guest-tmp"), **{k: v for k, v in over.items() if k.startswith("FAKE_")})
    os.makedirs(env["TMPDIR"], exist_ok=True)
    p = subprocess.Popen([sys.executable, GUEST_HALF], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    try:
        p.stdin.write(json.dumps(hdr).encode() + b"\n" + (helper or b"") + script)
        p.stdin.flush()
        if short:
            p.stdin.close()
        line = p.stdout.readline()          # stdin stays open until the answer: the Mac's side is still there
    finally:
        if not p.stdin.closed:
            p.stdin.close()
        p.wait(timeout=90)
        p.stdout.close()
        err = p.stderr.read()
        p.stderr.close()
    try:
        ans = json.loads(line)
    except ValueError:
        ans = {}
    return p.returncode, ans, err


def confine_run_checks(td):
    """A --read-only run on a guest that confines it: never unconfined there; what the Mac sends; what the VM's half
    does with the confinement program and its status line; what the Mac makes of each answer."""
    marker = os.path.join(td, "ro-confined-ran")
    r = sh(td, "--json", "--read-only", "-c", f"touch {marker}", MCOMP_GUEST=CONFINED)
    j = js(r)
    check("--read-only on a guest that confines it never runs unconfined: here (this Mac isn't Linux) the real "
          "confinement program fails closed, so it's refused (125, kind confine, its step in the Mac's words, the way "
          "to run it) and nothing ran", r.returncode == 125 and j.get("kind") == "confine" and j.get("step") == "arch"
          and j.get("message") == vm_shell.GUEST_ERRORS["confine_failed"].format(step=vm_shell.CONFINE_STEPS["arch"])
          and "without --read-only" in j.get("message", "") and not os.path.exists(marker), (r.returncode, j))
    rec = os.path.join(td, "request.json")
    conf = os.path.join(td, "confined-reply.bin")
    open(conf, "wb").write(reply(out=b"ok\n", confined={"landlock": 4, "network": "web", "end": "clean"}))
    r = sh(td, "--json", "--read-only", "-c", "echo hi", fake="reply", FAKE_REPLY=conf, FAKE_RECORD=rec,
           MCOMP_GUEST=CONFINED)
    sent = json.load(open(rec)) if os.path.exists(rec) else {}
    check("what the Mac sends for it: the header says confine (and its size), then the guest's own confinement program "
          "byte for byte, then the script; the answer says it was confined",
          sent.get("header", {}).get("confine") is True and sent["header"].get("confine_bytes") == len(CONFINER)
          and sent.get("confine_sha256") == hashlib.sha256(CONFINER).hexdigest() and sent.get("script") == "echo hi"
          and sent["header"].get("desktop") is False
          and js(r).get("confined") == {"landlock": 4, "network": "web", "end": "clean"},
          (sent.get("header"), js(r).get("confined")))
    os.remove(rec)
    plain = os.path.join(td, "plain-reply.bin")
    open(plain, "wb").write(reply(out=b"ok\n"))
    r = sh(td, "--json", "-c", "echo hi", fake="reply", FAKE_REPLY=plain, FAKE_RECORD=rec, MCOMP_GUEST=CONFINED)
    sent = json.load(open(rec)) if os.path.exists(rec) else {}
    check("...and a run that isn't --read-only sends none (no confine in the header, no program)", r.returncode == 0
          and "confine" not in sent.get("header", {}) and sent.get("confine_bytes") == 0, sent.get("header"))
    r = sh(td, "--json", "--read-only", "-c", "echo hi", fake="reply", FAKE_REPLY=plain, FAKE_RECORD=rec,
           MCOMP_GUEST=UNCONFINED)
    sent = json.load(open(rec)) if os.path.exists(rec) else {}
    check("...nor a --read-only run on a guest without one", r.returncode == 0 and "confine" not in sent.get("header", {})
          and sent.get("confine_bytes") == 0, sent.get("header"))

    def answered(raw, **env):
        open(conf, "wb").write(raw)
        return sh(td, "--json", "--read-only", "-c", "true", fake="reply", FAKE_REPLY=conf, MCOMP_GUEST=CONFINED, **env)

    r = answered(reply(confined={"landlock": 3, "network": "none", "end": "clean"}))
    check("a run confined with no network (Landlock below ABI 4) says so in a note",
          r.returncode == 0 and any("no network at all" in n and "ABI 3" in n for n in js(r).get("notes") or []), js(r))
    ends = {}
    for end in ("clean", "left", "kept", "unknown"):
        r = answered(reply(confined={"landlock": 4, "network": "web", "end": end}))
        ends[end] = (r.returncode, js(r).get("notes") or [], js(r).get("confined", {}).get("end"), r.stderr)
    check("a run whose confinement's end didn't finish (processes left, its scratch folder kept, or no end reported) "
          "says so in the Mac's own words, in --json's notes and on stderr, its exit code its script's; a clean one "
          "says nothing of it",
          all(ends[e][0] == 0 and ends[e][2] == e for e in ends) and not ends["clean"][1]
          and all(ends[e][1] == [vm_shell.CONFINE_END_NOTES[e]] for e in ("left", "kept", "unknown"))
          and all("still be running" in vm_shell.CONFINE_END_NOTES[e] for e in ("left", "unknown"))
          and "scratch folder was kept" in vm_shell.CONFINE_END_NOTES["left"]
          and "scratch folder" in vm_shell.CONFINE_END_NOTES["kept"]
          and "still be running" not in vm_shell.CONFINE_END_NOTES["kept"],
          {e: v[:3] for e, v in ends.items()})
    r = answered(confined_error(step="landlock_old", message="Landlock ABI 2; 3 (Linux 6.2) or later is needed"))
    check("a kernel whose Landlock is older than ABI 3: refused (125, kind confine) in the Mac's words for that step",
          r.returncode == 125 and js(r).get("step") == "landlock_old" and js(r).get("message") ==
          vm_shell.GUEST_ERRORS["confine_failed"].format(step=vm_shell.CONFINE_STEPS["landlock_old"])
          and "Linux 6.2" in js(r).get("message", ""), (r.returncode, js(r)))
    r = answered(confined_error(step="seccomp", message="secret-guest-words \x1b[31m"), MCOMP_ACTION_LOG="on")
    j = js(r)
    raw = open(log_files(td)[-1]).read()
    res = next((x for x in map(json.loads, raw.splitlines()) if x["type"] == "result"), {}).get("result") or {}
    check("the guest refused to run it unconfined: 125, kind confine, the Mac's words for the step (never the VM's); "
          "logged as refused with its kind", r.returncode == 125 and j.get("kind") == "confine" and j.get("step") ==
          "seccomp" and j.get("message") == vm_shell.GUEST_ERRORS["confine_failed"].format(
              step=vm_shell.CONFINE_STEPS["seccomp"]) and res.get("status") == "refused" and res.get("kind") == "confine"
          and "secret-guest-words" not in raw, (r.returncode, j.get("message"), res))
    bad = {"no confined field": reply(), "an unknown step": confined_error(step="frob"),
           "a malformed confined field": reply(confined={"landlock": 4})}
    fails = {}
    for name, raw in bad.items():
        r = answered(raw)
        if not (r.returncode == 255 and js(r).get("kind") == "protocol"):
            fails[name] = (r.returncode, js(r).get("kind"))
    check("a confined run's malformed answers: 255, a protocol error, nothing shown", not fails, fails)
    code = ("import os, sys; sys.path.insert(0, os.path.join(%r, 'lib')); import vm_shell\n"
            "def broken():\n    raise OSError(13, 'unreadable')\n"
            "vm_shell.read_only_confine = broken\nsys.exit(vm_shell.main(sys.argv[1:]))\n") % LAB
    r = subprocess.run([sys.executable, "-c", code] + cmd(td, ["--read-only", "-c", f"touch {marker}"])[2:],
                       capture_output=True, text=True, timeout=60, env=env_for(td, MCOMP_GUEST=CONFINED))
    check("the guest's confinement program can't be read: refused (125), never run unconfined",
          r.returncode == 125 and "couldn't be read" in r.stderr and not os.path.exists(marker), (r.returncode, r.stderr))

    # The VM's half, with stand-in confinement programs (the real one is tests/test_guests.py's).
    fake = FAKE_CONFINER.encode()
    argv_file = os.path.join(td, "confiner-argv.json")
    os.makedirs(os.path.join(td, "work"), exist_ok=True)
    rc, ans, raw = guest_half(td, b'printf "%s" "$1"; exit 5\n', fake, FAKE_ARGV=argv_file)
    seen = json.load(open(argv_file)) if os.path.exists(argv_file) else {}
    a = seen.get("argv") or []
    check("the VM half runs the script only through the confinement program: python3 -I, the program as confine.py "
          "beside the script in the run's private folder, --status-fd N -- bash --noprofile --norc SCRIPT ARGS; the "
          "answer carries its report and the script's own exit code and output",
          rc == 0 and ans.get("status") == "exited" and ans.get("exit_code") == 5
          and ans.get("confined") == {"landlock": 4, "network": "web", "end": "clean"} and seen.get("isolated") == 1
          and seen.get("name") == "confine.py" and seen.get("folder") == ["confine.py", "script"]
          and a[:1] == ["--status-fd"] and a[1].isdigit() and int(a[1]) > 2
          and a[2:] == ["--", "bash", "--noprofile", "--norc", seen.get("script"), "one"]
          and base64.b64decode(ans["stdout"]["head"]) == b"one", (rc, ans, seen))
    check("...and its private folder is gone after", not [f for f in os.listdir(os.path.join(td, "guest-tmp"))
                                                          if f.startswith("mcsh.")], os.listdir(os.path.join(td, "guest-tmp")))
    rc, ans, _ = guest_half(td, b"true\n", fake, FAKE_ARGV=argv_file, FAKE_CONFINE="none")
    check("...a run it confined with no network says so (network none)", ans.get("confined") ==
          {"landlock": 3, "network": "none", "end": "clean"}, ans)
    got = {mode: guest_half(td, b"exit 4\n", fake, FAKE_ARGV=argv_file, FAKE_CONFINE=mode)[1]
           for mode in ("left", "kept", "noend")}
    check("...and how its end went: processes left (end left N) is left, a scratch folder kept (end kept) is kept, no "
          "end line is unknown; the script's exit code either way", all(got[mm].get("exit_code") == 4 for mm in got)
          and {mm: got[mm].get("confined", {}).get("end") for mm in got} == {"left": "left", "kept": "kept",
                                                                             "noend": "unknown"}, got)
    vm_marker = os.path.join(td, "vm-ran")
    bad = {}
    for mode, step, ran_ok in (("fail", "seccomp", False), ("silent", "no_report", False),
                               ("garbage", "no_report", True)):
        if os.path.exists(vm_marker):
            os.remove(vm_marker)
        rc, ans, _ = guest_half(td, f"touch {vm_marker}\n".encode(), fake, FAKE_ARGV=argv_file, FAKE_CONFINE=mode)
        if not (rc == 2 and ans.get("status") == "error" and ans.get("code") == "confine_failed"
                and ans.get("step") == step and os.path.exists(vm_marker) == ran_ok
                and set(ans) == {"metacomputer_sh", "status", "code", "step", "message"}):
            bad[mode] = (rc, ans)
    check("the VM half answers confine_failed with the step when the program refuses (fail STEP), or ends without "
          "saying it confined the script (no_report: never taken for a confined run)", not bad, bad)
    rc, ans, _ = guest_half(td, b"sleep 30\n", fake, timeout=1, FAKE_ARGV=argv_file)
    check("a confined run stopped at its deadline still says how it was confined", ans.get("status") == "timeout"
          and ans.get("confined") == {"landlock": 4, "network": "web", "end": "clean"}, ans)
    mark = os.path.join(td, "group-mark")
    rc, ans, _ = guest_half(td, b"sleep 30\n", fake, timeout=1, FAKE_ARGV=argv_file, FAKE_CONFINE="group", FAKE_MARK=mark)
    check("...stopped by its pid, the confinement program alone (it leads the run's session and ends the run's "
          "processes itself): a process in its group doesn't get the VM half's TERM", ans.get("status") == "timeout"
          and ans.get("confined", {}).get("end") == "clean" and not os.path.exists(mark),
          (ans.get("status"), ans.get("confined"), os.path.exists(mark) and open(mark).read()))
    t0 = time.monotonic()
    rc, ans, _ = guest_half(td, b"sleep 30\n", fake, timeout=1, FAKE_ARGV=argv_file, FAKE_CONFINE="slow")
    took = time.monotonic() - t0
    check("...and one whose confinement takes longer than KILL_AFTER to end the run, once stopped, isn't cut off: the "
          "VM half waits CONFINED_KILL_AFTER, so its end is reported (clean)", ans.get("status") == "timeout"
          and ans.get("confined") == {"landlock": 4, "network": "web", "end": "clean"} and took >= 4.5, (round(took, 1), ans))
    bad = {}
    for what, over, helper in (("confine not true or false", {"confine": "yes"}, fake),
                               ("no size", {"confine_bytes": None}, fake), ("size 0", {"confine_bytes": 0}, fake),
                               ("over the cap", {"confine_bytes": vm_shell_guest.MAX_CONFINE + 1}, fake),
                               ("a size as text", {"confine_bytes": str(len(fake))}, fake),
                               ("fewer bytes than said", {"confine_bytes": len(fake) + 10, "script_bytes": 0}, fake)):
        if os.path.exists(vm_marker):
            os.remove(vm_marker)
        script = b"" if "fewer" in what else f"touch {vm_marker}\n".encode()
        rc, ans, _ = guest_half(td, script, helper, short="fewer" in what, FAKE_ARGV=argv_file, **over)
        if not (rc == 2 and ans.get("code") == "bad_request" and not os.path.exists(vm_marker)):
            bad[what] = (rc, ans)
    check("the VM half refuses a request whose confinement part is malformed (nothing runs)", not bad, bad)


def owner_checks(td):
    run_dir = os.path.join(td, "run", "owners")
    os.makedirs(run_dir, exist_ok=True)
    marker = os.path.join(td, "ran2")
    other = subprocess.Popen(["sleep", "60"])
    claim = os.path.join(run_dir, f"{other.pid}.json")
    try:
        now = time.time()
        json.dump({"bridge_pid": other.pid, "claude_pid": None, "cwd": "/another/project", "started": now,
                   "last_call": now, "last_tool": "click"}, open(claim, "w"))
        r = sh(td, "-c", f"touch {marker}")
        check("another session acting: refused (125), nothing runs", r.returncode == 125 and not os.path.exists(marker)
              and "/another/project" in r.stderr, r.stderr)
        before = set(os.listdir(run_dir))
        r = sh(td, "--read-only", "-c", "echo looked", MCOMP_GUEST=UNCONFINED)
        check("--read-only runs anyway and doesn't claim the computer", r.returncode == 0
              and set(os.listdir(run_dir)) == before, sorted(os.listdir(run_dir)))
        conf = os.path.join(td, "confined-reply.bin")
        open(conf, "wb").write(reply(out=b"looked\n", confined={"landlock": 4, "network": "web", "end": "clean"}))
        r = sh(td, "--read-only", "-c", "echo looked", fake="reply", FAKE_REPLY=conf)
        check("...a confined one too (its guest confines it)", r.returncode == 0 and r.stdout == "looked\n"
              and set(os.listdir(run_dir)) == before, (r.returncode, sorted(os.listdir(run_dir))))
        r = sh(td, "--override", "-c", "echo took over")
        mine = [json.load(open(os.path.join(run_dir, f))) for f in os.listdir(run_dir)
                if f.endswith(".json") and f != f"{other.pid}.json"]
        check("--override runs, and the run claims the computer for this session", r.returncode == 0 and len(mine) == 1
              and mine[0].get("last_tool") == "vm_shell", mine)
    finally:
        other.kill()
        other.wait()
        if os.path.exists(claim):
            os.remove(claim)

    holder = ("import os, sys, time; sys.path.insert(0, sys.argv[1]); import owners\n"
              "with owners.lock():\n    open(sys.argv[2], 'w').close(); time.sleep(1.5)\n")
    flag = os.path.join(td, "locked")
    p = subprocess.Popen([sys.executable, "-c", holder, os.path.join(LAB, "lib"), flag], env=env_for(td))
    while not os.path.exists(flag):
        time.sleep(0.02)
    t = time.monotonic()
    r = sh(td, "-c", "true")
    el = time.monotonic() - t
    p.wait()
    check("the check-and-claim waits for the owners lock (one step for concurrent starts)", r.returncode == 0 and el > 1.0, el)

    errors = []

    def writer(i):
        try:
            for _ in range(25):
                owners.write_claim(4242, None, "/x", f"t{i}", 0)
        except Exception as e:
            errors.append(repr(e))

    os.environ["MCOMP_RUN_DIR"] = os.path.join(td, "run2")
    try:
        import importlib
        importlib.reload(owners)
        ts = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
        for t_ in ts:
            t_.start()
        for t_ in ts:
            t_.join()
        d = os.path.join(td, "run2", "owners")
        leftovers = [f for f in os.listdir(d) if f.endswith(".tmp")]
        check("concurrent claim writes for one holder don't collide", not errors and not leftovers
              and json.load(open(os.path.join(d, "4242.json"))).get("bridge_pid") == 4242, errors[:2] + leftovers)
    finally:
        os.environ.pop("MCOMP_RUN_DIR", None)
        importlib.reload(owners)

    open(os.path.join(run_dir, ".lock"), "a").close()
    os.chmod(run_dir, 0o500)
    try:
        r = sh(td, "-c", f"touch {marker}")
        check("the claim can't be written: refused (125), nothing runs", r.returncode == 125 and not os.path.exists(marker)
              and "couldn't record" in r.stderr, r.stderr[-300:])
    finally:
        os.chmod(run_dir, 0o700)
    path = os.path.join(td, "reply.bin")
    open(path, "wb").write(reply(out=b"ok\n"))
    try:
        r = sh(td, "--json", "-c", "true", fake="reply", FAKE_REPLY=path, FAKE_CHMOD=run_dir)
        w = js(r).get("warnings") or []
        check("the claim can't be refreshed: reported as a warning", r.returncode == 0 and any("refresh" in x for x in w), w)
    finally:
        os.chmod(run_dir, 0o700)


def log_checks(td):
    n0 = len(log_files(td))
    sh(td, "-c", "echo x", MCOMP_ACTION_LOG="off")
    sh(td, "-c", "echo x", MCOMP_ACTION_LOG="on", MCOMP_SHELL_LOG="off")
    check("no log with ACTION_LOG=off, nor with SHELL_LOG=off", len(log_files(td)) == n0)
    body = 'echo secret-out-marker; echo secret-err-marker >&2; exit 3'
    r = sh(td, "--json", "-c", body, "--", "secret-arg-marker", MCOMP_ACTION_LOG="on")
    files = log_files(td)
    check("SHELL_LOG=auto with ACTION_LOG=on: one log file per run", len(files) == n0 + 1 and js(r).get("logged"), js(r).get("logged"))
    if len(files) == n0 + 1:
        raw = open(files[-1]).read()
        recs = [json.loads(x) for x in raw.splitlines()]
        kinds = [x["type"] for x in recs]
        call = next((x for x in recs if x["type"] == "call"), {})
        res = (next((x for x in recs if x["type"] == "result"), {}).get("result")) or {}
        check("records: start, a vm_shell call, a signature before running, its result, end, final signature",
              kinds == ["start", "call", "checkpoint", "result", "end", "checkpoint"] and call.get("tool") == "vm_shell"
              and recs[-1].get("final") and not recs[2].get("final") and (recs[0].get("session") or {}).get("via") == "shell", kinds)
        a = call.get("args") or {}
        # Keyed hashes: an unkeyed SHA-256 of a short output (a code, a number) could be found by trying candidates.
        kpath = os.path.join(td, "keys", "action-log.results-hmac")
        mk = actionlog.result_mac_key(os.path.join(td, "keys", "action-log"))
        check("the key results are fingerprinted under: per install, beside the log's signing key, 0600",
              os.path.isfile(kpath) and oct(os.stat(kpath).st_mode & 0o777) == "0o600" and len(mk) >= 32,
              oct(os.stat(kpath).st_mode & 0o777) if os.path.exists(kpath) else "missing")
        check("call: the script's keyed hash (HMAC) and size, cwd; script and its arguments redacted",
              a.get("script_hmac") == vm_shell.keyed(mk, hashlib.sha256(body.encode()).hexdigest())
              and "script_sha256" not in a and a.get("script_bytes") == len(body)
              and (a.get("script") or {}).get("redacted") and (a.get("script_args") or {}).get("count") == 1 and a.get("cwd"), a)
        check("result: exit code, output sizes and keyed hashes (HMAC), no unkeyed hash anywhere in the file",
              res.get("exit_code") == 3 and res.get("error") is True
              and (res.get("stdout") or {}).get("hmac") == vm_shell.keyed(mk, hashlib.sha256(b"secret-out-marker\n").hexdigest())
              and "sha256" not in (res.get("stdout") or {}) and "sha256" not in (res.get("stderr") or {})
              and (res.get("stderr") or {}).get("bytes") == len("secret-err-marker\n")
              and not any(hashlib.sha256(x).hexdigest() in raw
                          for x in (body.encode(), b"secret-out-marker\n", b"secret-err-marker\n")), res)
        check("no script, argument or output text in the file", "secret" not in raw)
        v = verifies(td, files[-1])
        check("the log verifies", v["ok"] and v["final"] and v["calls"] == 1, v)
    sh(td, "-c", body, "--", "secret-arg-marker", MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_TEXT="keep")
    raw = open(log_files(td)[-1]).read()
    check("ACTION_LOG_TEXT=keep: the script, its arguments and its output are kept",
          all(m in raw for m in ("secret-out-marker; echo", "secret-arg-marker", "secret-out-marker\\n", "secret-err-marker\\n")))
    r = sh(td, "-c", "touch /nonexistent/x", MCOMP_ACTION_LOG="on", MCOMP_VM_SHELL="off")
    recs = records(log_files(td)[-1])
    check("a refused run is logged as refused", r.returncode == 125 and any(
        x["type"] == "refused" and x.get("tool") == "vm_shell" for x in recs), [x["type"] for x in recs])
    sh(td, "-c", f"sleep 34.5{T}", "--timeout", "1", MCOMP_ACTION_LOG="on")
    res = next((x for x in records(log_files(td)[-1]) if x["type"] == "result"), {}).get("result") or {}
    check("a timeout is logged as one", res.get("status") == "timeout" and res.get("error") is True, res)
    env = env_for(td)
    v = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", "--all"],
                       capture_output=True, text=True, env=env)
    check("metacomputer actions verify --all passes", v.returncode == 0 and "TAMPERED" not in v.stdout, v.stdout[-300:])
    s = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "show", "latest"],
                       capture_output=True, text=True, env=env).stdout
    check("actions show reads a shell run", "-> vm_shell" in s and "<- vm_shell timeout" in s, s[-300:])


FAKE_KEYGEN = """#!/bin/bash
# ssh-keygen that hangs on signing after FAKE_SIGN_OK good signatures; anything else is the real one.
if [ "$2" = "-Y" ] && [ "$3" = "sign" ]; then
  n=$(cat "$FAKE_SIGN_COUNT" 2>/dev/null || echo 0)
  echo $((n + 1)) > "$FAKE_SIGN_COUNT"
  if [ "$n" -ge "${FAKE_SIGN_OK:-0}" ]; then exec sleep 61.3SLEEPTAG; fi
fi
exec REAL "$@"
"""


def lifecycle_checks(td):
    """The VM half's lifecycle (round 2): the deadline without open output, cancellation
    that waits for the whole group, and draining while a TERM handler runs."""
    t = time.monotonic()
    r = sh(td, "--json", "--timeout", "1", "-c", f"exec >/dev/null 2>&1; sleep 20.6{T}")
    el = time.monotonic() - t
    check("a script that closes its output still times out (124) on time", r.returncode == 124
          and js(r).get("status") == "timeout" and el < 6 and not pgrep(f"sleep 20.6{T}"), (r.returncode, el))

    marker = os.path.join(td, "saved-after-term")
    r = sh(td, "--json", "--timeout", "1", "--max-output", "1024", "-c",
           f"(trap 'head -c 300000 /dev/zero; echo saved > {marker}; exit' TERM; while :; do sleep 0.1; done) & wait")
    j = js(r)
    check("output is still read during the SIGTERM grace: a handler printing 300 KB finishes",
          r.returncode == 124 and os.path.exists(marker) and j.get("stdout_bytes", 0) >= 300000, (r.returncode, j.get("stdout_bytes")))

    up = os.path.join(td, "child-deaf")
    p = subprocess.Popen(cmd(td, ["-c", f"(trap '' TERM; echo up > {up}; sleep 35.1{T}) & wait"]), stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env_for(td))
    began = written(up)
    t = time.monotonic()
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    el = time.monotonic() - t
    left = pgrep(f"sleep 35.1{T}")
    check("cancelled: a child that ignores SIGTERM is killed before the VM half exits", began and p.returncode == 130
          and not left and el >= 2.5, (began, p.returncode, left, el))
    for pid in left:
        subprocess.run(["kill", "-9", pid])


def signal_checks(td):
    """Repeated interrupts while the Mac ends the connection can't skip the kill."""
    pidfile = os.path.join(td, "stubborn.pid")
    p = subprocess.Popen(cmd(td, ["-c", "true"], "stubborn"), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env_for(td, FAKE_PIDFILE=pidfile))
    deaf = written(pidfile + ".deaf")
    t = time.monotonic()
    while p.poll() is None and time.monotonic() - t < 20:
        p.send_signal(signal.SIGTERM if int((time.monotonic() - t) * 4) % 2 else signal.SIGINT)
        time.sleep(0.25)
    p.communicate(timeout=30)
    el = time.monotonic() - t
    check("interrupts arriving all through cleanup: the transport is still killed and reaped (130)",
          deaf and p.returncode == 130 and gone(pidfile) and el < 15, (deaf, p.returncode, gone(pidfile), el))


HANDLERS = r'''
import json, os, signal, sys
sys.path.insert(0, sys.argv[1])
import vm_shell
got, out = [], {}
SIGS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGTERM, lambda n, _f: got.append("TERM"))
signal.signal(signal.SIGHUP, signal.SIG_DFL)
mine = [signal.getsignal(s) for s in SIGS]
o = {"cwd": "/", "timeout": 30, "max_output": 65536, "read_only": True, "override": False, "args": [],
     "source": "command"}

def run():
    return vm_shell.run_guarded(o, ["bash", "-c"], b"echo ran", tool="probe")

def back():
    return [signal.getsignal(s) for s in SIGS] == mine

res, code = run()
out["after a run"] = [code, res.get("status"), back()]
os.kill(os.getpid(), signal.SIGTERM)
out["a later signal"] = list(got)
# One that arrives while the result is logged: the run is over, so it's kept for the caller.
log_result, log_close = vm_shell.Log.result, vm_shell.Log.close
def result(self, *a):
    os.kill(os.getpid(), signal.SIGTERM)
    return log_result(self, *a)
vm_shell.Log.result = result
got.clear()
res, code = run()
out["while it was logged"] = [code, res.get("status"), res.get("_late"), list(got), back()]
vm_shell.Log.result = log_result
def full(self):
    log_close(self)
    raise OSError("disk full")
vm_shell.Log.close = full
res, code = run()
out["a log that fails"] = [code, res.get("kind"), back()]
print(json.dumps(out))
'''

STOPPED = r'''
import os, pty, signal, sys
sys.path.insert(0, sys.argv[1])
import vm_shell
sig, when = int(sys.argv[2]), sys.argv[3]
mod, name = {"reading": (vm_shell, "read_script"), "before": (vm_shell, "settings")}.get(when, (vm_shell.capture_gate, "mask_text"))
real = getattr(mod, name)
def stopped(*a, **k):      # the signal comes as this is called: once a run is over, its output is checked for secrets (up to a minute)
    if when == "terminal gone":           # writing there fails from now on
        m, s = pty.openpty()
        os.dup2(s, 1), os.dup2(s, 2), os.close(m)
    os.kill(os.getpid(), sig)
    return real(*a, **k)
setattr(mod, name, stopped)
if when == "again":                      # the run itself was stopped, and here's another as that's said
    def execute(*a, **k):
        raise KeyboardInterrupt
    vm_shell.execute = execute
sys.exit(vm_shell.main(sys.argv[4:]))
'''
SIGNALS = (("Ctrl-C", signal.SIGINT), ("SIGTERM", signal.SIGTERM), ("SIGHUP", signal.SIGHUP))


def stopped(td, sig, when, *args, ignored=False, **env):
    """`metacomputer sh ARGS` that gets SIG at WHEN (STOPPED, above), or that IGNORED it from the start, as under nohup."""
    def signals():
        for _n, s in SIGNALS:
            signal.signal(s, signal.SIG_IGN if ignored and s == sig else signal.SIG_DFL)
    return subprocess.run([sys.executable, "-c", STOPPED, os.path.join(LAB, "lib"), str(int(sig)), when, *cmd(td, args)[2:]],
                          capture_output=True, text=True, timeout=120, env=env_for(td, **env), preexec_fn=signals)


def ended(p, seconds):
    """P's exit status, or None when it's still there after SECONDS (then it's killed)."""
    try:
        return p.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        return None


def handler_checks(td):
    """A run stops for a signal while it's in flight, and gives the caller's own handlers back: what the caller does
    next (`metacomputer claude` waits minutes for an approval) can be stopped too."""
    r = subprocess.run([sys.executable, "-c", HANDLERS, os.path.join(LAB, "lib")], capture_output=True, text=True,
                       timeout=120, env=env_for(td, MCOMP_ACTION_LOG="on"))
    d = js(r)
    check("after a run, SIGINT, SIGTERM and SIGHUP are the caller's again", d.get("after a run") == [0, "exited", True],
          (d, r.stderr[-300:]))
    check("...and one that comes later reaches the caller's handler", d.get("a later signal") == ["TERM"], d)
    check("one that comes while the result is logged doesn't cut that short; the caller is told", d.get(
        "while it was logged") == [0, "exited", [int(signal.SIGTERM)], [], True], d)
    check("...and they're the caller's again when the log fails at its end", d.get("a log that fails") == [255, "log", True], d)
    ran = os.path.join(td, "ran-stopped")
    for name, sig in SIGNALS:
        for when, says, never in (("while the output is checked", "had already ended", "wasn't run"),
                                  ("before", "wasn't run", "ended")):
            if os.path.exists(ran):
                os.remove(ran)
            r, j = (stopped(td, sig, when, *form, "-c", f"touch {ran}; echo SHOWN; exit 3") for form in ((), ("--json",)))
            d = js(j)
            check(f"{name} {when if when != 'before' else 'before the script is sent'}: exit 130, saying the script {says} "
                  "(--json too: cancelled, interrupted); nothing of the output, no traceback",
                  r.returncode == j.returncode == 130 and says in r.stderr and never not in r.stderr and r.stdout == ""
                  and (d.get("status"), d.get("kind"), d.get("exit")) == ("cancelled", "interrupted", 130)
                  and says in d.get("message", "") and "SHOWN" not in r.stderr + j.stdout + j.stderr
                  and "Traceback" not in r.stderr + j.stderr and os.path.exists(ran) == (when != "before"),
                  (r.returncode, r.stdout[-200:], r.stderr[-300:], j.returncode, j.stdout[-300:], j.stderr[-300:]))
    r = stopped(td, signal.SIGHUP, "while the output is checked", "-c", "echo SHOWN; exit 3", ignored=True)
    check("a SIGHUP the command ignores (nohup) changes nothing: the output and the script's own exit code", r.returncode == 3
          and r.stdout == "SHOWN\n" and "interrupted" not in r.stderr, (r.returncode, r.stdout, r.stderr[-300:]))
    r = stopped(td, signal.SIGHUP, "terminal gone", "-c", "echo SHOWN")
    check("a terminal that's gone, with nowhere left to say it: 130 all the same", r.returncode == 130, (r.returncode, r.stderr[-300:]))
    r = stopped(td, signal.SIGTERM, "while its words are checked", "-c", "echo SHOWN", MCOMP_VM_SHELL="off")
    check("a refused run stopped while it says so doesn't say its script had ended", r.returncode == 130 and "wasn't run" in r.stderr
          and "ended" not in r.stderr, (r.returncode, r.stderr[-300:]))
    r = stopped(td, signal.SIGINT, "again", "-c", "echo SHOWN")
    check("a second Ctrl-C while a stopped run says so: still that the script was stopped in the VM", r.returncode == 130
          and "is stopped too" in r.stderr and "Traceback" not in r.stderr, (r.returncode, r.stderr[-300:]))
    r = stopped(td, signal.SIGINT, "reading", "--json", "-")
    check("stopped while it reads the script: 130, and it wasn't run", r.returncode == 130 and "Traceback" not in r.stderr
          and "wasn't run" in js(r).get("message", ""), (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    r = stopped(td, signal.SIGINT, "reading", "-", "--", "--json")
    u = sh(td, "--file", os.path.join(td, "no-such-script"), "--", "--json")
    check("...and a --json that is the script's own argument asks for nothing: it's said in words, as is a script that isn't there",
          r.returncode == 130 and u.returncode == 2 and r.stdout == u.stdout == "" and "wasn't run" in r.stderr
          and "can't read" in u.stderr, (r.returncode, r.stdout, r.stderr[-300:], u.returncode, u.stdout, u.stderr[:300]))
    got = {}
    for name, sig in SIGNALS[:2]:           # the script's output fills the pipe, and what it wrote to stderr has no room left
        p = subprocess.Popen(cmd(td, ["-c", "head -c 65536 /dev/zero | tr '\\0' x; head -c 4000 /dev/zero | tr '\\0' y >&2"]),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env_for(td),
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        select.select([p.stdout], [], [], 60)
        time.sleep(1)
        p.send_signal(sig)
        got[name] = ended(p, 20)
        p.stdout.close()
    check("stopped while it prints into a pipe nobody reads: it ends, and waits for no reader", set(got.values()) == {130}, got)


NO_ROOM = r'''
import sys
sys.path.insert(0, sys.argv[1])
import vm_shell, wholeline
real, full = wholeline.append, []
def append(fd, data):               # the disk has no room for the run's record of this type, nor for any after it
    if full or f'"type":"{sys.argv[2]}"'.encode() in data:
        full.append(1)
        raise OSError(28, "No space left on device")
    real(fd, data)
wholeline.append = append
sys.exit(vm_shell.main(sys.argv[3:]))
'''


def full_disk_checks(td):
    """A disk with no room for the log of a run: what the command says, whether the script ran, and what the log is."""
    logs, key = os.path.join(td, "full-actions"), os.path.join(td, "keys", "action-log")

    def run(kind, **env):
        ran, had = os.path.join(td, f"ran-without-{kind}"), actionlog.files(logs)
        r = subprocess.run([sys.executable, "-c", NO_ROOM, os.path.join(LAB, "lib"), kind,
                            *cmd(td, ["--json", "-c", f"touch {ran}; echo out"])[2:]], capture_output=True, text=True,
                           timeout=60, env=env_for(td, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=logs, **env))
        path = [x for x in actionlog.files(logs) if x not in had][0]
        d, v = js(r), actionlog.verify_file(path, logs, key + ".pub") if kind != "start" else {"ok": True, "final": False}
        return (r.returncode, d.get("status"), d.get("kind"), d.get("stdout"), os.path.exists(ran), v["ok"], v["final"]), (
            d.get("message") or "") + r.stderr[-300:]
    got = {k: run(k) for k in ("start", "call", "checkpoint")}
    check("no room for the log's start, for the run's call or for its signature: refused (125), saying so, and nothing runs",
          all(x[:2] == (125, "refused") and not x[4] and "not running unlogged" in said for x, said in got.values()), got)
    check("...and the log that's left reads as one that was cut short, not as changed", all(
        x[5:] == (True, False) for x, _ in got.values()), got)
    got = {k: run(k) for k in ("result", "end")}
    check("no room for the run's result or for the log's end: exit 255 and says the run is unlogged; the output is still "
          "shown", all(x == (255, "error", "log", "out\n", True, True, False) and "unlogged" in said for x, said in got.values()), got)
    got = run("refused", MCOMP_VM_SHELL="off")
    check("a refusal with no room for its record is still the refusal", got[0][:2] == (125, "refused") and "VM_SHELL=off" in got[1]
          and not got[0][4], got)


def signer_checks(td):
    """A signer that never answers counts as a failed signature, within a bound."""
    import shutil as _sh
    fakebin = os.path.join(td, "fakebin")
    os.makedirs(fakebin)
    keygen = os.path.join(fakebin, "ssh-keygen")
    open(keygen, "w").write(FAKE_KEYGEN.replace("REAL", _sh.which("ssh-keygen")).replace("SLEEPTAG", T))
    os.chmod(keygen, 0o755)
    path = fakebin + ":" + os.environ["PATH"]
    marker = os.path.join(td, "ran-hung-signer")
    count = os.path.join(td, "sign-count")
    logs = os.path.join(td, "hung-actions")
    t = time.monotonic()
    r = sh(td, "-c", f"touch {marker}", PATH=path, FAKE_SIGN_COUNT=count, FAKE_SIGN_OK="0", MCOMP_SIGN_TIMEOUT_S="1",
           MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=logs, MCOMP_ACTION_LOG_KEY=os.path.join(td, "keys3", "k"))
    el = time.monotonic() - t
    check("a signer that hangs at the start: refused (125) within the bound, nothing runs, the signer killed",
          r.returncode == 125 and not os.path.exists(marker) and el < 8 and not pgrep(f"sleep 61.3{T}"),
          (r.returncode, el, r.stderr[-200:]))
    os.remove(count)
    open(os.path.join(td, "reply.bin"), "wb").write(reply(out=b"ran\n"))
    t = time.monotonic()
    r = sh(td, "--json", "-c", "true", fake="reply", FAKE_REPLY=os.path.join(td, "reply.bin"), PATH=path,
           FAKE_SIGN_COUNT=count, FAKE_SIGN_OK="1", MCOMP_SIGN_TIMEOUT_S="1", MCOMP_ACTION_LOG="on",
           MCOMP_ACTION_LOG_DIR=logs, MCOMP_ACTION_LOG_KEY=os.path.join(td, "keys3", "k"))
    el = time.monotonic() - t
    check("a signer that hangs at the end: exit 255 (unlogged) within the bound, the signer killed",
          r.returncode == 255 and js(r).get("kind") == "log" and el < 8 and not pgrep(f"sleep 61.3{T}"), (r.returncode, el))

    old_path, old_timeout = os.environ["PATH"], actionlog.SIGN_TIMEOUT_S
    os.environ.update(PATH=path, FAKE_SIGN_COUNT=count, FAKE_SIGN_OK="0")
    os.remove(count)
    actionlog.SIGN_TIMEOUT_S = 1
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, {"on": True, "keep_text": False, "dir": os.path.join(td, "sticky"),
                                                      "key": os.path.join(td, "keys4", "k")})
        log.call(1, "vm_shell", {})
        t = time.monotonic()
        first = log.sign_now()
        el = time.monotonic() - t
        os.environ["FAKE_SIGN_OK"] = "100"   # the signer works again
        log.call(2, "vm_shell", {})
        second = log.sign_now()
        log.close()
        kinds = [x["type"] for x in records(log.path)]
        check("ActionLog: a hung signer fails within SIGN_TIMEOUT_S and the failure is sticky",
              first is False and second is False and el < 3 and "sign_failed" in kinds and log.sign_error, (first, second, el, kinds))
    finally:
        os.environ["PATH"] = old_path
        for k in ("FAKE_SIGN_COUNT", "FAKE_SIGN_OK"):
            os.environ.pop(k, None)
        actionlog.SIGN_TIMEOUT_S = old_timeout


def refresh_checks(td):
    """The claim refresh during a run can't stall the deadline."""
    os.environ["MCOMP_RUN_DIR"] = os.path.join(td, "run3")
    import importlib
    importlib.reload(owners)
    real_ps = owners.ps_table
    try:
        def no_ps(*_a, **_k):
            raise AssertionError("ps called")
        owners.ps_table = no_ps
        who = owners.claim_for_shell("vm_shell", (424242, None))
        rec = json.load(open(os.path.join(td, "run3", "owners", "424242.json")))
        check("a refresh reuses the holder found at the start: no process table", who == (424242, None)
              and rec.get("last_tool") == "vm_shell")
    except AssertionError as e:
        check("a refresh reuses the holder found at the start: no process table", False, e)
    finally:
        owners.ps_table = real_ps
        os.environ.pop("MCOMP_RUN_DIR", None)
        importlib.reload(owners)
    ticks, waits = [], []       # refreshes; the waits for output that began after one

    class Clock:
        """The time as vm_shell sees it: a refresh can take 100 s without anyone waiting for it."""
        late = 0

        def monotonic(self):
            return time.monotonic() + self.late

        def __getattr__(self, name):
            return getattr(time, name)

    class Selector(selectors.DefaultSelector):
        def select(self, timeout=None):
            if ticks:
                waits.append(timeout)
            return super().select(timeout)

    clock, old, real = Clock(), vm_shell.CLAIM_EVERY_S, selectors.DefaultSelector

    def slow_refresh():
        ticks.append(1)
        clock.late += 100
    vm_shell.CLAIM_EVERY_S, vm_shell.time, selectors.DefaultSelector = 0.2, clock, Selector
    try:
        _, _, problem = vm_shell.run_remote([sys.executable, os.path.join(td, "fake_vm.py"), "deaf"], b"x" * 10,
                                            clock.monotonic() + 60, {"stdout": 1000, "stderr": 1000}, slow_refresh)
        check("the deadline is checked again right after a slow refresh, before any more waiting",
              problem == "timeout" and ticks == [1] and not waits, (problem, ticks, waits))
    finally:
        vm_shell.CLAIM_EVERY_S, vm_shell.time, selectors.DefaultSelector = old, time, real


def relay_owner_checks(td):
    """With ACTION_LOG=on a bridge's connection runs through mcp_relay.py; it's the
    bridge's own, not a second controller. A relay under anything else still counts."""
    tree = os.path.join(td, "tree")
    os.makedirs(os.path.join(tree, "k"))
    spawner = "import subprocess, sys\nsubprocess.Popen(sys.argv[1:]).wait()\n"
    for name in ("mcp_lazy.py", "mcp_relay.py", "mcp_client.py"):
        open(os.path.join(tree, name), "w").write(spawner)
    ssh = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ProxyCommand=sleep 40",
           "-o", f"IdentityFile={tree}/k/mcp", "-p", str(RELAY_PORT), "cua@127.0.0.1", "true"]
    py = sys.executable
    bridge = subprocess.Popen([py, os.path.join(tree, "mcp_lazy.py"), py, os.path.join(tree, "mcp_relay.py"), *ssh],
                              start_new_session=True, stdin=subprocess.DEVNULL)
    client = subprocess.Popen([py, os.path.join(tree, "mcp_client.py"), py, os.path.join(tree, "mcp_relay.py"), *ssh],
                              start_new_session=True, stdin=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        r = subprocess.run([py, "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); import owners; "
                                      "print(json.dumps(owners.direct_connections(owners.ps_table())))",
                            os.path.join(LAB, "lib")], capture_output=True, text=True,
                           env=dict(os.environ, MCOMP_SSH_PORT=str(RELAY_PORT)))
        found = json.loads(r.stdout or "[]")
        chains = [set(d.get("chain") or []) for d in found]
        check("who: a bridge's connection through the action-log relay isn't another controller; a relay under a "
              "client is", len(found) == 1 and client.pid in chains[0] and bridge.pid not in chains[0],
              (len(found), r.stderr[-200:]))
    finally:
        for proc in (bridge, client):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()


def main():
    td = tempfile.mkdtemp(prefix="mcomp-sh-")
    os.environ["MCOMP_EVENTS_DIR"] = os.path.join(td, "events")    # (the logs written here: never the account's event sinks)
    try:
        unit_checks()
        run_checks(td)
        hostile_checks(td)
        confine_run_checks(td)     # (the fake VM hostile_checks writes)
        owner_checks(td)
        log_checks(td)
        lifecycle_checks(td)
        signal_checks(td)
        handler_checks(td)
        full_disk_checks(td)
        signer_checks(td)
        refresh_checks(td)
        relay_owner_checks(td)
    finally:
        for d, _, _ in os.walk(td):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
