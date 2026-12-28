#!/usr/bin/env python3
"""Python SDK for the virtual computer: Cua Driver's tools through the metacomputer
hub, with every guard the hub applies (one controller at a time, the Chrome guard,
bounded mode, the coordinate guard, the action log, events). Stdlib only.

    import sys; sys.path.insert(0, "/path/to/metacomputer/lib")
    from mcomp_sdk import Hub

    with Hub() as h:                                  # this checkout's config/local.env
        win = h.call("list_windows", {"app": "mousepad"}).structured["windows"][0]
        st = h.call("get_window_state", {"pid": win["pid"], "window_id": win["window_id"]})
        print(st.text)

    with Hub("/path/to/test-vm.env", session="report-1") as h:   # another VM; a named driver session
        ...

`Hub(cfg=None, session=None, timeout=120)`: cfg is a settings file (as
MCOMP_CONFIG); session names a driver session that outlives this connection
(element tokens, recordings, a Chrome from browser_prepare), letters, digits,
'.', '_' or '-'. Without one, calls run in the hub's default driver session, which
also lasts while the hub runs. `h.call(tool, args)` returns a ToolResult (.text,
.structured, .images, .is_error, .raw); `h.request(method, params)` sends any MCP
request; `h.tools()` lists the tools; `h.status()` is the hub's own report.

With MCP_HUB=off the same guards run inside this process instead, on a connection
of its own that ends with close().

`h.claim(what)` checks for other controllers and claims the computer before a
script starts acting (an acting call does the same on its own); it returns
{"claimed": bool, "others": [...]}.

CLI (what `metacomputer call` runs, and the status probe):
  mcomp_sdk.py call [--session NAME] [--timeout S] [--json | --raw] TOOL ['JSON' | -]
  mcomp_sdk.py probe | tools | describe TOOL
On a terminal, the result's text has control characters escaped (termsafe.py);
--raw prints it exactly, --json prints the whole result as JSON. `-` reads the
arguments from stdin (for text with quotes: a quoted heredoc passes it exactly);
more than one argument after TOOL is refused (a JSON argument the shell split).
"""
import itertools
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time

LIB = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LIB)
import mcp_hub  # noqa: E402
import termsafe  # noqa: E402
import wirelimits  # noqa: E402
from mcp_client import ToolResult  # noqa: E402

LAB = os.path.dirname(LIB)
CLI = os.path.join(LAB, "bin", "metacomputer")
HubError = mcp_hub.HubError
RESTART_WAIT_S = 30.0       # a client whose hub is going (it restarts for that client's settings, or ends) waits for the
RESTART_ASK_S = 1.0         # next one up to this long, in all, and asks again this often meanwhile (after_restart)
HELLO_TRIES = 3             # a hub that has closed this many of a client's connections unanswered isn't going: it says so
NOT_RESTARTED = "the metacomputer hub didn't restart for this client's settings in time. Try again in a moment"
CUT_OFF = "the metacomputer hub closed the connection without an answer. Try again in a moment"


def resolve_env(cfg=None):
    """The resolved settings for a VM (what bin/metacomputer exports), from its config file."""
    if cfg is None and os.environ.get("MCOMP_RUN_DIR") and "MCOMP_ACTION_LOG" in os.environ:
        return dict(os.environ)                  # already resolved by bin/metacomputer
    env = dict(os.environ)
    if cfg:
        env["MCOMP_CONFIG"] = os.path.abspath(os.path.expanduser(cfg))
    try:
        r = subprocess.run([CLI, "hub", "env", "--json"], env=env, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HubError(f"could not read the virtual computer's settings ({e})")
    if r.returncode != 0:
        raise HubError(f"could not read the virtual computer's settings: {(r.stderr or r.stdout).strip()[-300:]}")
    env.update(json.loads(r.stdout))
    return env


class Connection:
    """One client connection after its hello: to the hub's socket, or (MCP_HUB=off) to a core in this process.
    on_message(msg) gets everything the hub sends; on_close() runs once when it closes."""

    def __init__(self, sock, core=None, on_message=None, on_close=None):
        self.sock, self.core = sock, core
        self.on_message, self.on_close = on_message, on_close
        self.alive = True
        self.wlock = threading.Lock()
        self.info = {}
        self._f = sock.makefile("rb")

    def send(self, msg):
        data = json.dumps(msg, separators=(",", ":")).encode() + b"\n"
        try:
            with self.wlock:
                self.sock.sendall(data)
            return True
        except OSError:
            return False

    def read_one(self, timeout=None):
        self.sock.settimeout(timeout)
        try:
            line = self._f.readline(mcp_hub.MAX_UPSTREAM_MSG + 1)
        finally:
            self.sock.settimeout(None)
        if len(line) > mcp_hub.MAX_UPSTREAM_MSG and not line.endswith(b"\n"):
            raise ValueError("a message over the limit")
        return wirelimits.loads(line) if line else None

    def start(self):
        threading.Thread(target=self._reader, daemon=True, name="mcomp-sdk-reader").start()

    def _reader(self):
        try:
            while True:
                line = self._f.readline(mcp_hub.MAX_UPSTREAM_MSG + 1)
                if not line:
                    break
                if len(line) > mcp_hub.MAX_UPSTREAM_MSG and not line.endswith(b"\n"):
                    break                        # a frame over the limit: drop the connection, never parse pieces
                try:
                    msg = wirelimits.loads(line)
                except ValueError:
                    continue
                if isinstance(msg, dict) and self.on_message:
                    try:
                        self.on_message(msg)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:                                 # whatever ended the reading, the waiting calls hear of it
            self.alive = False
            if self.on_close:
                try:
                    self.on_close()
                except Exception:
                    pass

    def close(self, keep_for_handoff=False):
        """With MCP_HUB=off this ends the core's own driver connection too. keep_for_handoff (the agents' bridge, mcp_lazy):
        while the user has the computer (a handoff), wait until it has ended first, at most its longest time limit:
        ending the connection could close the browser they're working in."""
        self.alive = False
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        if self.core is not None:
            # The core lets go of this client (its claim, its event) and ends its own connection under the dispatch
            # lock once no handoff is open (Hub._end_local_when_free, started by its detach whichever way it goes).
            done = self.core.local_done
            if keep_for_handoff:
                end = time.monotonic() + mcp_hub.owners.HANDOFF_MAX_S + 120
                settled = time.monotonic() + 5
                while not done.wait(0.5):
                    now = time.monotonic()
                    if now >= end:
                        break                    # past the longest handoff: it ends regardless (below)
                    # The core's own teardown hasn't run yet (a late detach, or between its tries): make it here, the
                    # same way, deciding and ending under the dispatch lock, so a handoff open by then stops it.
                    if now >= settled and self.core.end_local_now():
                        break
            else:
                done.wait(2)
            self.core.shutdown()             # already ended (it's idempotent), or past the bound, or a one-shot client


def after_restart(env, pid, end, timeout):
    """A socket to this VM's hub, for a client whose hub, pid, is going: to the next hub once that one has let go of its
    lock (never before: a hub started beside it couldn't have the lock), or to the same one after RESTART_ASK_S, to be
    asked again, since something may have come to use it, and then it stays as it is. None when it's still there at end."""
    look = time.monotonic() + RESTART_ASK_S
    while pid and mcp_hub.hub_pid(env) == pid:
        now = time.monotonic()
        if now >= end:
            return None
        if now >= look:
            try:
                return mcp_hub.connect_or_start(env, start=False)
            except HubError:                     # (it doesn't listen any more: it's going)
                look = now + RESTART_ASK_S
        time.sleep(0.05)
    return mcp_hub.connect_or_start(env, timeout=timeout)


def open_connection(env=None, kind="sdk", session=None, tools_hash=None, timeout=20.0, spawn=None):
    """Connect to this VM's hub (starting it if needed), or with MCP_HUB=off to a core of our own, and say
    hello. A hub with other settings that nothing uses restarts for this client, and one that closes the connection
    before it has answered is going too: the next one is waited for, up to RESTART_WAIT_S (after_restart). A refusal is
    an answer: raised at once. Returns a Connection (not yet reading: call start() after setting on_message)."""
    env = dict(os.environ if env is None else env)
    hello = {"jsonrpc": "2.0", "id": "mcomp-hello", "method": "metacomputer/hello",
             "params": {"protocol": mcp_hub.PROTOCOL, "kind": kind, "session": session, "cwd": os.getcwd(),
                        "settings": mcp_hub.settings_of(env), "tools_hash": tools_hash, "pid": os.getpid(),
                        "lessons": mcp_hub.lessons_of(env), "host": mcp_hub.host_of(env)}}
    restart, cut, why = None, 0, None            # (the hub that's going, until when the next is waited for); unanswered
    while True:
        core, wait = None, timeout
        if mcp_hub.mode(env) == "off":
            core = mcp_hub.Hub(env=env, inject_sessions=False, local=True, spawn=spawn)
            a, b = socket.socketpair()
            core.attach(a, os.getpid())
            sock = b
        elif restart is None:
            sock = mcp_hub.connect_or_start(env, timeout=timeout)
        else:
            sock = after_restart(env, *restart, timeout)
            if sock is None:
                raise HubError(why)
            wait = max(0.5, restart[1] - time.monotonic())
        conn = Connection(sock, core)
        reply, why = None, CUT_OFF
        if conn.send(hello):
            try:
                reply = conn.read_one(wait)
            except ConnectionError:
                pass                             # (its end, seen as an error)
            except (OSError, ValueError) as e:
                why = f"no answer from the metacomputer hub ({e})"
        if reply and "result" in reply:
            conn.info = reply["result"]
            return conn
        conn.close()
        err = (reply or {}).get("error") or {}
        if (err.get("data") or {}).get("code") == "hub_restarting":
            why = NOT_RESTARTED                  # (what's true if it never does)
        elif reply is None and why is CUT_OFF and core is None:
            cut += 1                             # (it closes its connections as it goes)
        else:
            raise HubError(why if reply is None else err.get("message") or "the metacomputer hub refused the connection")
        now = time.monotonic()
        restart = mcp_hub.hub_pid(env), restart[1] if restart else now + RESTART_WAIT_S
        if cut >= HELLO_TRIES or now >= restart[1]:
            raise HubError(why)


class Hub:
    """A connection to the virtual computer through the metacomputer hub. See the module's docstring."""

    def __init__(self, cfg=None, session=None, timeout=120, kind="sdk", env=None, log=None):
        if session is not None and not mcp_hub.SESSION_RE.match(str(session)):
            raise ValueError("session names: 1-64 letters, digits, '.', '_' or '-'")
        self.cfg, self.session, self.timeout, self.kind, self._env = cfg, session, timeout, kind, env
        self.log = log                           # callable(dict) for each call (ToolResult.log_entry), optional
        self.calls = 0
        self.conn = None
        self.ids = itertools.count(1)
        self.waiting = {}
        self.lock = threading.Lock()

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *a):
        self.close()

    def connect(self):
        env = self._env if self._env is not None else resolve_env(self.cfg)
        self.conn = open_connection(env, kind=self.kind, session=self.session)
        self.conn.on_message = self._on_message
        self.conn.on_close = self._on_close
        self.conn.start()
        return self

    @property
    def info(self):
        return self.conn.info if self.conn else {}

    def _on_message(self, msg):
        if "method" in msg:
            return                               # notifications (tools/list_changed, progress)
        with self.lock:
            slot = self.waiting.pop(json.dumps(msg.get("id")), None)
        if slot:
            slot.put(msg)

    def _on_close(self):
        with self.lock:
            slots, self.waiting = list(self.waiting.values()), {}
        for s in slots:
            s.put(None)

    def request(self, method, params=None, timeout=None):
        if self.conn is None or not self.conn.alive:
            raise HubError("not connected to the metacomputer hub")
        rid = f"sdk-{next(self.ids)}"
        slot = queue.Queue(1)
        with self.lock:
            self.waiting[json.dumps(rid)] = slot
        if not self.conn.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}):
            with self.lock:
                self.waiting.pop(json.dumps(rid), None)
            raise HubError("the metacomputer hub closed the connection")
        try:
            msg = slot.get(timeout=timeout or self.timeout)
        except queue.Empty:
            with self.lock:
                self.waiting.pop(json.dumps(rid), None)
            self.conn.send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                            "params": {"requestId": rid, "reason": "timeout"}})
            raise HubError(f"no answer to {method} within {timeout or self.timeout} s")
        if msg is None:
            raise HubError(f"the metacomputer hub closed the connection during {method}")
        if "error" in msg:
            raise HubError(f"{method}: {(msg['error'] or {}).get('message', msg['error'])}")
        return msg.get("result")

    def call(self, tool, args=None, timeout=None):
        t0 = time.time()
        err = None
        self.calls += 1
        try:
            res = self.request("tools/call", {"name": tool, "arguments": args or {}}, timeout)
        except HubError as e:
            err = str(e)
            res = {"isError": True, "content": [{"type": "text", "text": err}]}
        r = ToolResult(tool, args or {}, res if isinstance(res, dict) else {}, time.time() - t0)
        if self.log:
            self.log(r.log_entry(err))
        return r

    def tools(self):
        return (self.request("tools/list") or {}).get("tools") or []

    def status(self):
        return self.request("metacomputer/status")

    def claim(self, what=None):
        """Check for other controllers and claim the computer now (one step under the owners lock, as an acting
        call does). {"claimed": True} or {"claimed": False, "others": [descriptions]}."""
        return self.request("metacomputer/claim", {"tool": what or self.kind}) or {}

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None


# --- `metacomputer call` ------------------------------------------------------------------
USAGE = "usage: metacomputer call [--session NAME] [--timeout S] [--json | --raw] TOOL ['JSON' | -]"
# Text with an apostrophe inside a single-quoted shell argument loses it before this program runs: the shell takes
# each ' as a quote. With `-` the arguments come on stdin, where a quoted heredoc (<<'JSON') passes them exactly.
QUOTING_HINT = ("Pass the arguments on stdin instead: metacomputer call TOOL - <<'JSON' ... JSON (a quoted heredoc "
                "keeps every ' and \" exactly; inside '...' the shell takes each ' as a quote and drops it)")
STDIN_MAX = mcp_hub.MAX_CLIENT_MSG             # what the hub takes in one message


def is_tty(f=None):
    try:
        return (f or sys.stdout).isatty()
    except (AttributeError, ValueError):
        return False


def for_tty(text, f=None):
    """The VM's text for a terminal: escaped there (termsafe.escape_for_terminal), exact in a pipe."""
    return termsafe.escape_for_terminal(text) if is_tty(f) else text


def say_err(text):
    """Diagnostics can carry the VM's words: always escaped."""
    sys.stderr.write(f"metacomputer call: {termsafe.escape_for_terminal(str(text))}\n")


# Its command lines, declared once (lib/strictargs.py expect(); tests/test_help.py makes its misuse and valid rows from
# them): `call`'s, and the whole program's modes.
CALL_FORMS = ["[--session NAME] [--timeout SECONDS] [--json] [--raw] TOOL [JSON]"]
CLI_FORMS = ["call " + f for f in CALL_FORMS] + ["probe", "tools", "describe TOOL"]


def _after_tool(argv):
    """The words after TOOL in `call`'s command line (its options come before it), or None when it has none."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--session", "--timeout"):
            i += 2
        elif a.startswith("-") and a != "-":
            i += 1                               # another option (or a misuse of one): expect() says what's wrong
        else:
            return argv[i + 1:]
    return None


def call_main(argv, of=None):
    """`metacomputer call`; OF: the forms it's one of (CLI_FORMS, mcp_client.py's), whose first CALL_FORMS are its."""
    # Its command line (lib/strictargs.py): anything it wouldn't use is refused before the hub is reached, a request
    # for usage given as --session's value too (`call --session --help TOOL` once ran TOOL in a session named --help).
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import strictargs
    # Options come before TOOL, and one JSON argument after it: a word after the tool's name that looks like an
    # option (`call TOOL '{}' --session other`) is refused rather than taken as one, and more than one word after it
    # is a JSON argument the shell split (a ' inside '...' ends the quote). Nothing is sent either way.
    after = _after_tool(argv)
    if after:
        late = [w for w in after if w.startswith("-") and w != "-" and w not in strictargs.HELP]
        if late:
            say_err(f"options go before the tool's name ('{late[0][:40]}' came after it); nothing was sent. {USAGE}")
            return 2
        words = [w for w in after if w not in strictargs.HELP]
        if len(words) > 1:
            say_err(f"one JSON argument, please (got {len(words)} words after the tool's name: the shell split it). "
                    + QUOTING_HINT + f"; nothing was sent. {USAGE}")
            return 2
    p = strictargs.expect(argv, CALL_FORMS, prog="metacomputer call", usage=USAGE, defer=True)
    session, rest = p.opts.get("--session"), p.words
    as_json, raw = bool(p.opts.get("--json")), bool(p.opts.get("--raw"))
    if as_json and raw:
        print("metacomputer call: --json or --raw, not both\n" + USAGE, file=sys.stderr)
        return 2
    try:
        timeout = float(p.opts.get("--timeout", 120.0))
    except ValueError:
        print(USAGE, file=sys.stderr)
        return 2
    if session is not None and not mcp_hub.SESSION_RE.match(session):
        print(USAGE + "\n(session names: 1-64 letters, digits, '.', '_' or '-', starting with a letter, digit or '_')",
              file=sys.stderr)
        return 2
    tool = rest[0]
    raw_args = rest[1] if len(rest) > 1 else "{}"
    if raw_args == "-":
        data = sys.stdin.buffer.read(STDIN_MAX + 1)
        if len(data) > STDIN_MAX:
            say_err(f"the arguments on stdin are over {STDIN_MAX >> 20} MB (what the hub takes in one message)")
            return 2
        try:
            raw_args = data.decode("utf-8")
        except UnicodeDecodeError:
            say_err("the arguments on stdin aren't UTF-8")
            return 2
    try:
        args = json.loads(raw_args)
    except ValueError as e:
        say_err(f"the arguments aren't JSON ({e}). " + QUOTING_HINT)
        return 2
    if not isinstance(args, dict):
        say_err("the arguments must be a JSON object")
        return 2
    # (MCOMP_PARSE_ONLY: taken, with its own checks; nothing done. Which form, of the forms it was given as.)
    strictargs.parsed("metacomputer call", dict(p.info, form=(of or CALL_FORMS).index(
        next(f for f in (of or CALL_FORMS) if f.endswith(CALL_FORMS[p.form]))), forms=len(of or CALL_FORMS)))
    try:
        env = resolve_env()
        if session and mcp_hub.mode(env) == "off":
            say_err("note: MCP_HUB=off, so each call has its own connection and --session carries nothing over")
        with Hub(session=session, timeout=timeout, kind="call", env=env) as h:
            r = h.call(tool, args, timeout=timeout)
    except HubError as e:
        say_err(e)
        return 1
    if as_json:
        # The result exactly as it came (images included); \\u escapes only on a terminal.
        print(json.dumps(r.raw, indent=1, ensure_ascii=is_tty()))
        return 1 if r.is_error else 0
    # The VM's words reach a terminal escaped (no cursor moves, screen rewrites, OSC 52 clipboard writes or
    # bidi tricks); a pipe, or --raw, gets them exactly. The JSON below escapes everything outside ASCII.
    print(r.text if raw else for_tty(r.text))
    if r.structured:
        print(json.dumps(r.structured, indent=2)[:6000])
    shots = os.path.join(LAB, "screenshots")
    os.makedirs(shots, exist_ok=True)
    for p in r.save_images(os.path.join(shots, f"adhoc-{re.sub(r'[^A-Za-z0-9_.-]', '', tool)[:40]}-{int(time.time())}")):
        print("image:", p)
    return 1 if r.is_error else 0


def probe_main():
    """`metacomputer status` / `start`: does the driver answer? Through the hub (a status client: it changes
    nothing and doesn't keep the hub running), one JSON line."""
    t0 = time.time()
    try:
        with Hub(kind="status", timeout=60, env=resolve_env()) as h:
            r = h.call("get_screen_size", {})            # a read the driver itself has to answer
            if r.is_error:
                raise HubError(r.text[:300])
            init = h.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "mcomp-probe", "version": "1"}}) or {}
            n = len(h.tools())
        server = init.get("serverInfo") or {}
        print(json.dumps({"ok": True, "server": f"{server.get('name', '')} {server.get('version', '')}".strip(),
                          "protocol": init.get("protocolVersion"), "tools": n, "ms": int((time.time() - t0) * 1000)}))
        return 0
    except (HubError, OSError, ValueError) as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1


def tools_main(argv):
    """The driver's tools (names and first lines), or one tool's schema: `mcp_client.py --tools | --describe`."""
    try:
        with Hub(kind="status", timeout=60, env=resolve_env()) as h:
            tools = h.tools()
    except HubError as e:
        say_err(e)
        return 1
    if argv[:1] == ["describe"]:
        hit = [t for t in tools if t.get("name") == (argv[1] if len(argv) > 1 else None)]
        for t in hit:
            print(json.dumps(t, indent=2))
        return 0 if hit else 1
    for t in tools:
        line = f"{str(t.get('name')):28s} {((t.get('description') or '').splitlines() or [''])[0][:110]}"
        print(for_tty(line))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import strictargs           # every mode's command line, before the hub is reached (`probe --help` was a probe)
    if sys.argv[1:2] == ["call"]:
        sys.exit(call_main(sys.argv[2:], of=CLI_FORMS))     # (its own forms, CALL_FORMS: CLI_FORMS' call)
    strictargs.expect(sys.argv[1:], CLI_FORMS, prog="mcomp_sdk.py", usage=__doc__)
    if sys.argv[1] == "probe":
        sys.exit(probe_main())
    sys.exit(tools_main(sys.argv[1:]))
