"""The VM's half of `metacomputer sh` (lib/vm_shell.py is the Mac's half).

Runs INSIDE the virtual computer as the desktop user. The Mac sends it over
the ops SSH connection's stdin, so nothing is quoted on either side:

  1. its length and this file (read by the one-line bootstrap in vm_shell.py);
  2. one JSON line (at most MAX_HEADER bytes, checked before it's parsed): cwd,
     timeout, max_output, desktop, args, script_bytes, and optionally env (up to
     16 more variables for the script, names from an allowlist: MCOMP_CLAUDE_*,
     CLAUDE_*, ANTHROPIC_*; how `metacomputer claude` hands over a token without
     putting it in the script, its arguments or a command line), and for a confined
     --read-only run confine: true and confine_bytes;
  3. for a confined run, the guest's confinement program (confine_bytes bytes: its manifest's
     parts.read_only_confine, sent with every run, so a computer built before it gets it too);
  4. the script itself (script_bytes bytes).

The Mac then keeps stdin open until the answer arrives. The script runs with
bash, from a fixed path in a private folder, in its own process group. Its
stdout and stderr are pipes read here as they arrive: each stream is hashed
whole while only its first and last max_output/2 bytes are kept, so nothing
of it is written to disk and memory stays bounded. When the script ends this
prints one JSON line: how it ended, its exit code and duration, and for each
stream its size, SHA-256 and the kept bytes (base64).

- Timeout: the script's process group gets SIGTERM, then SIGKILL 3 s later if
  any of it is left, while its output is still read. The answer waits until the
  whole group is gone, not just bash. A confined run's confinement program, which
  leads the run's session and ends its processes itself, gets them by its pid,
  SIGKILL after CONFINED_KILL_AFTER (longer than its own end).
- Stdin closes early (the Mac's command was interrupted or lost the
  connection): the same, reported as "cancelled", and this exits only after it.
- After the script's own process ends, its output is read for DRAIN_S more.
  A program it left running that still holds the output (started with `&`
  and not redirected) is then handed to a `cat >/dev/null`, so its later
  output is discarded instead of hitting a closed pipe; "held_open" says so.
- Programs started with `setsid -f` have their own session and keep running.
- desktop: load the XFCE session's environment (DISPLAY, XAUTHORITY, the
  session bus, XDG variables) and its accessibility settings, so programs the
  script starts open on the desktop and Cua Driver can read them.
- confine: the script runs only through the confinement program, never by itself:
  `python3 -I PROGRAM --status-fd N -- bash ...`, from the same private folder. It
  writes its lines on that descriptor (a pipe read here once it has ended): "ok ABI
  NETWORK" right before the script starts, confined, or "fail STEP DETAIL" when it
  couldn't confine it (nothing ran); then, once it has ended the run's processes,
  "end clean", "end kept" (its scratch folder not all removed in time), or "end
  left N" / "end unknown" when it couldn't. The answer then carries "confined"
  ({landlock, network, end: clean, kept, left or unknown (no end line)}), or is
  the error confine_failed with that step; a run that ended with
  neither ok nor fail is confine_failed too (step no_report).

The Mac treats everything this prints as untrusted (vm_shell.py validates
it). Python 3 standard library only.
"""
import base64
import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ACCESS_ENV = "/etc/X11/Xsession.d/90metacomputer-env"
MACOS_SESSION_READY = "/opt/metacomputer/bin/session-ready"     # a macOS guest's (guests/macos/)
DESKTOP_KEYS = ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY")
CHUNK = 1 << 16
KILL_AFTER = 3.0   # SIGTERM grace for the script's process group
CONFINED_KILL_AFTER = 22.0  # ...for a confined run's: longer than its confinement program's whole end (its END_S,
                            # then REMOVE_S, plus its start), and inside the Mac's 30 s wait past the timeout
KILL_WAIT = 2.0    # after SIGKILL, how long to wait for the group to be gone
DRAIN_S = 0.5      # output still read after the script's own process ends
MAX_HEADER = 1 << 20   # the request header's line, read with this cap before it's parsed
MAX_CONFINE = 1 << 20  # the confinement program's bytes
CONFINE_NAME = "confine.py"     # its fixed name in the run's private folder, beside "script"
STATUS_MAX = 4096      # what's read of its status lines
CONFINE_STEP = re.compile(r"[a-z][a-z_]{0,31}")
CONFINE_NETWORK = ("web", "none")
CONFINE_END = ("clean", "left", "kept", "unknown")
# Header "env": the only names a script may be given that way. An allowlist, so nothing that changes how a program
# runs (PATH, BASH_ENV, LD_*, PYTHON*, ...) can arrive through it. vm_shell.py checks the same before sending.
ENV_NAME = re.compile(r"(?:MCOMP_CLAUDE|CLAUDE|ANTHROPIC)_[A-Z0-9_]{1,56}")
ENV_MAX, ENV_VALUE_MAX = 16, 65536


def env_ok(extra):
    return (isinstance(extra, dict) and len(extra) <= ENV_MAX
            and all(isinstance(k, str) and ENV_NAME.fullmatch(k) and isinstance(v, str) and len(v) <= ENV_VALUE_MAX
                    and "\0" not in v for k, v in extra.items()))


def build_env(desktop):
    """The script's environment and whether the desktop session's was loaded."""
    env = dict(os.environ)
    run = env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    local_bin = os.path.join(env.get("HOME", ""), ".local", "bin")
    if os.path.isdir(local_bin) and local_bin not in env.get("PATH", "").split(":"):
        env["PATH"] = local_bin + ":" + env.get("PATH", "/usr/bin:/bin")
    for k in DESKTOP_KEYS:
        env.pop(k, None)
    if not desktop:
        return env, False
    if sys.platform == "darwin" and os.path.exists(MACOS_SESSION_READY):
        # A macOS guest (its session check is there): apps open in the desktop user's session through LaunchServices
        # (`open`), with no display variables; the session is up when this account is the one at the VM's screen.
        try:
            return env, os.stat("/dev/console").st_uid == os.getuid()
        except OSError:
            return env, False
    try:
        with open(os.path.join(run, "metacomputer", "session.env")) as f:
            lines = f.read(65536).splitlines()
    except OSError:
        return env, False
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip("'\"")
    if os.path.exists(ACCESS_ENV):
        try:
            r = subprocess.run(["bash", "--noprofile", "--norc", "-c", '. "$1" >/dev/null 2>&1; env -0', "_", ACCESS_ENV],
                               env=env, capture_output=True, timeout=10)
            if r.returncode == 0:
                env = dict(kv.split("=", 1) for kv in r.stdout.decode(errors="surrogateescape").split("\0") if "=" in kv)
        except (OSError, subprocess.SubprocessError):
            pass
    for k in ("_", "SHLVL", "PWD", "OLDPWD"):
        env.pop(k, None)
    return env, "DISPLAY" in env


class Capture:
    """One output stream: hashed whole, its first cap/2 and last cap/2 bytes kept."""

    def __init__(self, cap):
        self.cap, self.keep_tail = cap, cap - cap // 2
        self.h, self.total, self.head, self.tail = hashlib.sha256(), 0, bytearray(), bytearray()

    def add(self, b):
        self.h.update(b)
        self.total += len(b)
        if len(self.head) < self.cap:
            need = self.cap - len(self.head)
            self.head += b[:need]
            b = b[need:]
        if b:
            self.tail += b
            if len(self.tail) > self.keep_tail:
                del self.tail[:len(self.tail) - self.keep_tail]

    def summary(self):
        if self.total <= self.cap:
            return {"bytes": self.total, "sha256": self.h.hexdigest(), "truncated": False,
                    "head": base64.b64encode(bytes(self.head)).decode()}
        end = (self.head + self.tail)[-self.keep_tail:]   # head + tail is a contiguous suffix of the stream
        return {"bytes": self.total, "sha256": self.h.hexdigest(), "truncated": True,
                "head": base64.b64encode(bytes(self.head[:self.cap // 2])).decode(),
                "tail": base64.b64encode(bytes(end)).decode()}


def group_alive(pgid, proc):
    proc.poll()   # reap the script's own process: a zombie still counts as a member of its group
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def signal_pid(pid, sig):
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def sweep(base):
    """Remove this user's run folders over a day old (left by a runner that was killed)."""
    try:
        names = os.listdir(base)
    except OSError:
        return
    for n in names:
        p = os.path.join(base, n)
        try:
            st = os.lstat(p)
            if n.startswith("mcsh.") and st.st_uid == os.getuid() and time.time() - st.st_mtime > 86400:
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass


def confine_status(data):
    """The confinement program's status lines: (ok, fail, end). ok: {"landlock": ABI, "network": "web"|"none"} from
    "ok ABI NETWORK"; fail: (step, detail) from "fail STEP DETAIL"; end: "clean" from "end clean", "kept" from "end
    kept", "left" from "end left N", else "unknown" (no end line: its end didn't finish, or "end unknown"). Anything
    else is no line at all."""
    ok = fail = end = None
    for line in data.decode("ascii", "replace").split("\n")[:8]:
        words = line.split(" ", 2)
        if words[0] == "fail" and len(words) >= 2 and CONFINE_STEP.fullmatch(words[1]) and fail is None:
            fail = (words[1], words[2][:300] if len(words) > 2 else "")
        elif (words[0] == "ok" and len(words) == 3 and words[1].isdigit() and len(words[1]) <= 3
              and 1 <= int(words[1]) and words[2] in CONFINE_NETWORK and ok is None):
            ok = {"landlock": int(words[1]), "network": words[2]}
        elif words[0] == "end" and end is None:
            end = ("clean" if words[1:] == ["clean"] else "kept" if words[1:] == ["kept"]
                   else "left" if len(words) == 3 and words[1] == "left"
                   and words[2].isdigit() and len(words[2]) <= 7 and int(words[2]) > 0 else "unknown")
    return ok, fail, end or "unknown"


def read_status(fd):
    """Whatever is waiting on the status pipe (its writers are gone or never wrote), bounded."""
    out = b""
    try:
        os.set_blocking(fd, False)
        while len(out) < STATUS_MAX:
            chunk = os.read(fd, STATUS_MAX - len(out))
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    return out


def emit(obj):
    try:
        sys.stdout.write(json.dumps({"metacomputer_sh": 1, **obj}) + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, OSError):
        pass


def collect(proc, timeout, cap, cancel, kill_after=KILL_AFTER, by_pid=False):
    """The script's whole lifecycle, in one loop that never blocks on its output:
    - stdout and stderr are read as they come, into bounded captures;
    - the deadline and cancel (set when the Mac's side is gone) are checked whether
      or not the script still has its output open;
    - to stop the script, its process group gets SIGTERM, then SIGKILL once
      kill_after (KILL_AFTER, a confined run's CONFINED_KILL_AFTER) has passed,
      and its output is still read meanwhile, so a TERM
      handler that prints a lot isn't blocked; by_pid (a confined run): the
      confinement program alone, by its pid (it leads the run's session, and
      ends the run's processes itself);
    - it returns once the script's own process has ended and its output is read
      (or DRAIN_S has passed), and, when it was being stopped, once its whole group
      (by_pid: the program) is gone (or KILL_WAIT after SIGKILL): its own process
      ending isn't enough.
    Returns (captures, "timeout" | "cancelled" | None, held_open)."""
    caps = {"stdout": Capture(cap), "stderr": Capture(cap)}
    sel = selectors.DefaultSelector()
    for name, f in (("stdout", proc.stdout), ("stderr", proc.stderr)):
        os.set_blocking(f.fileno(), False)
        sel.register(f.fileno(), selectors.EVENT_READ, name)
    deadline = time.monotonic() + timeout
    exited_at = term_at = kill_at = why = None
    send = signal_pid if by_pid else signal_group
    try:
        while True:
            now = time.monotonic()
            if exited_at is None and proc.poll() is not None:
                exited_at = now
            if why is None and exited_at is None and (cancel.is_set() or now >= deadline):
                why = "cancelled" if cancel.is_set() else "timeout"
                send(proc.pid, signal.SIGTERM)
                term_at = now
            group_gone = term_at is not None and (proc.poll() is not None if by_pid
                                                  else not group_alive(proc.pid, proc))
            if exited_at is None and proc.returncode is not None:
                exited_at = now
            if term_at is not None and kill_at is None and not group_gone and now >= term_at + kill_after:
                send(proc.pid, signal.SIGKILL)
                kill_at = now
            killed_long_ago = kill_at is not None and now >= kill_at + KILL_WAIT
            if exited_at is not None:
                drained = not sel.get_map() or now >= exited_at + DRAIN_S
                if drained and (term_at is None or group_gone or killed_long_ago):
                    break
            elif killed_long_ago:
                break   # its own process outlived SIGKILL (stuck in the kernel): stop waiting
            step = 0.05 if term_at is not None else 0.2
            if exited_at is None and term_at is None:
                step = max(0.0, min(step, deadline - now))
            if sel.get_map():
                for key, _ in sel.select(step):
                    try:
                        data = os.read(key.fd, CHUNK)
                    except BlockingIOError:
                        continue
                    if data:
                        caps[key.data].add(data)
                    else:
                        sel.unregister(key.fd)
            else:
                time.sleep(step)
        held = [key.fd for key in sel.get_map().values()]
    finally:
        sel.close()
    for fd in held:   # still held by a program the script left running: discard its later output
        try:
            os.set_blocking(fd, True)
            subprocess.Popen(["cat"], stdin=fd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        except OSError:
            pass
    for f in (proc.stdout, proc.stderr):
        try:
            f.close()
        except OSError:
            pass
    return caps, why, bool(held)


def main():
    inp = sys.stdin.buffer
    try:
        line = inp.readline(MAX_HEADER + 1)          # bounded before anything parses it
        if len(line) > MAX_HEADER or not line.endswith(b"\n"):
            raise ValueError(f"the request header is over {MAX_HEADER} bytes or unfinished")
        hdr = json.loads(line)
        if not isinstance(hdr, dict):
            raise ValueError("the request header isn't an object")
        confine = hdr.get("confine", False)
        if type(confine) is not bool:
            raise ValueError("confine isn't true or false")
        helper = b""
        if confine:
            m = hdr.get("confine_bytes")
            if type(m) is not int or not 0 < m <= MAX_CONFINE:
                raise ValueError(f"confine_bytes isn't a size up to {MAX_CONFINE}")
            helper = inp.read(m)
            if len(helper) != m:
                raise ValueError(f"expected {m} bytes of the confinement program, got {len(helper)}")
        n = int(hdr["script_bytes"])
        script = inp.read(n)
        if len(script) != n:
            raise ValueError(f"expected {n} bytes of script, got {len(script)}")
        cap = int(hdr["max_output"])
        timeout = float(hdr["timeout"])
        extra = hdr.get("env") or {}
        if not env_ok(extra):
            raise ValueError("env: at most 16 MCOMP_CLAUDE_*, CLAUDE_* or ANTHROPIC_* names, text values without NUL")
    except (ValueError, KeyError, TypeError) as e:
        emit({"status": "error", "code": "bad_request", "message": str(e)[:300]})
        return 2
    cwd = hdr.get("cwd") or os.path.expanduser("~")
    if not os.path.isdir(cwd):
        emit({"status": "error", "code": "no_such_folder", "message": cwd[:300]})
        return 2
    env, desktop = build_env(bool(hdr.get("desktop", True)))
    env.update(extra)
    base = tempfile.gettempdir()
    sweep(base)
    d = tempfile.mkdtemp(prefix="mcsh.", dir=base)
    try:
        path = os.path.join(d, "script")   # fixed: nothing else lives in this folder (but the confinement program)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(script)
        argv = ["bash", "--noprofile", "--norc", path, *[str(a) for a in hdr.get("args") or []]]
        status_r = status_w = None
        if confine:
            prog = os.path.join(d, CONFINE_NAME)
            fd = os.open(prog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(helper)
            status_r, status_w = os.pipe()
            argv = [sys.executable or "python3", "-I", prog, "--status-fd", str(status_w), "--", *argv]
        t0 = time.monotonic()
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True,
                                    pass_fds=(status_w,) if confine else ())
        finally:
            if status_w is not None:
                os.close(status_w)
        cancel, done = threading.Event(), threading.Event()

        def watch():   # stdin closes before the answer only if the Mac's side is gone
            # The raw fd, not sys.stdin.buffer: a thread blocked in the buffered reader
            # holds its lock, and interpreter shutdown waits a second for it. The Mac
            # sends nothing after the script, so the buffer holds nothing more.
            try:
                while os.read(0, 4096):
                    pass
            except OSError:
                pass
            if not done.is_set():
                cancel.set()   # collect() stops the script and waits until its group is gone

        threading.Thread(target=watch, daemon=True).start()
        caps, why, held = collect(proc, timeout, cap, cancel, CONFINED_KILL_AFTER if confine else KILL_AFTER,
                                  by_pid=confine)
        done.set()
        rc = proc.poll()
        status = why or "exited"
        code = None if rc is None else 128 - rc if rc < 0 else rc
        extra = {}
        if confine:
            ok, failed, end = confine_status(read_status(status_r))
            os.close(status_r)
            if failed or (ok is None and status == "exited"):
                step, detail = failed or ("no_report", f"it ended (exit code {code}) without saying it had confined it")
                emit({"status": "error", "code": "confine_failed", "step": step, "message": detail})
                return 2
            extra = {"confined": ok and {**ok, "end": end}}
        emit({"status": status, "exit_code": code if status == "exited" else None,
              "duration_s": round(time.monotonic() - t0, 3), "desktop": desktop, "held_open": held,
              "stdout": caps["stdout"].summary(), "stderr": caps["stderr"].summary(), **extra})
        return 0
    except Exception as e:  # report it rather than leave the Mac without an answer
        emit({"status": "error", "code": "internal", "message": f"{type(e).__name__}: {e}"[:300]})
        return 2
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    if sys.argv[1:]:             # it takes no arguments (its request comes on stdin): -h says so; anything else is refused
        print("usage: vm_shell_guest.py < REQUEST   (no arguments; lib/vm_shell.py sends the request)",
              file=sys.stdout if sys.argv[1:] in (["-h"], ["--help"]) else sys.stderr)
        sys.exit(0 if sys.argv[1:] in (["-h"], ["--help"]) else 2)
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: vm_shell_guest.py: taken " + json.dumps({"flags": [], "values": [], "words": 0, "max_words": 0}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    rc = main()
    try:
        sys.stdout.flush()
    except OSError:
        pass
    os._exit(rc)   # don't wait for the stdin watcher
