#!/usr/bin/env python3
"""On-demand MCP bridge to the virtual computer (`metacomputer mcp-lazy`).

Claude Code registers this for every project (user scope). It starts instantly
whether or not the VM is running, so the `metacomputer` tools exist in every
session without a restart:

- initialize and tools/list (and the resources/prompts lists) are answered from
  a cached copy of Cua Driver's own handshake for the pinned driver version
  (config/driver-mcp-cache.json, refreshed in .run/ on every live connection),
  with an identity note in front of the driver's instructions;
- the first call that needs the driver connects to this VM's hub (lib/mcp_hub.py,
  started if it isn't running) and from then on messages pass through it. The
  hub holds the one connection to the VM and applies every guard: one controller
  at a time, the Chrome guard, bounded mode, the coordinate guard, the action
  log and the event stream;
- while the VM is off, a call returns a clear "start it, then retry" error;
- a dropped connection (the VM or the hub stopped) is reopened on the next call.

Three tools of its own, answered here, never by the driver: `list_computers` (the user's computers, as `metacomputer
list --json` has them, and which one this session's tools act on), `select_computer` (this session's tools act on
another computer from then on, through that computer's own hub: one hub per computer) and `start_computer` (that
computer started only when nobody can be using it: stopped, as its `status --json` says, with no other session's claim
and no handoff, as lib/owners.py check says; then metacomputer's own `start` runs as a command, its gates too, tracked,
so it counts as an unanswered call for select_computer and never outlives the bridge). MCOMP_HOST=no-shell (an app whose agent
has no shell on the Mac) changes only the words: what needs a command asks the user to run it in Terminal
(mcp_hub.words_for), and since such apps may drop the server's instructions, the first tool result of the connection,
the first after select_computer moved it to another computer and the first after a quiet gap (RULES_QUIET_S) carry
their core as a hub note (mcp_hub.rules_note; Front.add_rules), which the bridge's own tools' descriptions point to. The computer they act on, from
the start and after a selection, is recorded for the agent session above (lib/sessionvm.py), so the session's commands
that name no computer stay on it (bin/metacomputer's session guard).

With MCP_HUB=off the same guards run in this process instead, on a connection of
its own (the hub's core, lib/mcp_hub.py, with this session as its only client).

  mcp_lazy.py                      run as the stdio MCP server
  mcp_lazy.py --refresh-cache [--seed]   connect once and save the handshake
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hub_notes  # noqa: E402
import mcp_hub  # noqa: E402
import mcomp_sdk  # noqa: E402
import owners  # noqa: E402
import sessionvm  # noqa: E402
import wirelimits  # noqa: E402

LAB = mcp_hub.LAB
CLI = mcp_hub.CLI
IDENTITY, OFF_MSG, DROPPED_MSG = mcp_hub.IDENTITY, mcp_hub.OFF_MSG, mcp_hub.DROPPED_MSG
NO_HUB = ("The metacomputer bridge couldn't reach this VM's hub ({}). Check `" + CLI + " status` and `" + CLI
          + " hub status`, then call again. (This is the virtual computer, "
          + mcp_hub._guest_manifests.vm_words(mcp_hub._GUEST) + ", not the user's Mac.)")
NO_HUB_NO_SHELL = ("The metacomputer bridge couldn't reach this VM's hub ({}). Ask the user to run `" + CLI + " status` "
                   "and `" + CLI + " hub status` in Terminal on the Mac, then call again. (This is the virtual computer, "
                   + mcp_hub._guest_manifests.vm_words(mcp_hub._GUEST) + ", not the user's Mac.)")
WATCH_PARENT_S = 5
SHUTDOWN_POLL_S = 0.2               # how often the main loop looks whether the shutdown was asked for
ENDING = "The metacomputer MCP server is ending; nothing was done. (A new session starts it again.)"
CLI_TIMEOUT_S = 60
START_TIMEOUT_S = 900               # start_computer: a computer elsewhere can take minutes to come up
START_SHUTDOWN_S = 20               # ...at the shutdown, a start still running gets this long, then it's ended
START_KILL_S = 5                    # ...after SIGTERM, this long before SIGKILL
# The rules note again after a quiet connection (no-shell only; Front.expect_result): an app can keep one server
# connection for all its chats, started before any of them (an app kept one bridge from the morning for a chat in the
# evening), and nothing in MCP says a new chat began. A chat's own calls come within minutes of
# each other, so a connection with no call asked or answered for this long is taken as one where a new chat may be
# starting: its next tool result carries the rules again. Repeating them costs a chat that pauses about 1,500
# characters; missing them costs a new chat the rules. It's the longer of what the monotonic clock and the wall clock
# say (Front.since): on macOS the monotonic clock stops while the Mac sleeps, so a chat started after a night's sleep
# would otherwise look like the same minute, and the wall clock can be set back.
RULES_QUIET_S = 600
# A call left unanswered counts as use for at most this long after it was asked: the longest a call runs here
# (start_computer's own limit; the hub ends a driver call past its activity window, 10 minutes by default). So an
# answer the VM withholds, or one that never comes, can't keep the rules from coming back for the rest of the
# connection; a call the agent cancels (notifications/cancelled) stops counting at once.
RULES_UNANSWERED_S = START_TIMEOUT_S
# What picks a computer, in the environment: never carried from one computer to another (select_computer).
CHOICE_KEYS = ("MCOMP_VM", "MCOMP_CONFIG", "MCOMP_NO_DEFAULT_VM")
COMPUTER_TOOLS = [
    {"name": "list_computers",
     "description": ("metacomputer: the user's computers (the virtual computers this Mac's metacomputer has): each one's "
                     "name, the operating system it runs (os, os_label and os_version), where it is, its "
                     "state, which is the default computer and each OS's default, and which one this session's "
                     "metacomputer tools act on. Changes nothing; works while they're off."),
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
     "annotations": {"title": "List computers", "readOnlyHint": True, "openWorldHint": False}},
    {"name": "select_computer",
     "description": ("metacomputer: make the computer `name` (from list_computers) the one this session's metacomputer "
                     "tools act on, until the session ends or another select_computer. Starts, stops and changes "
                     "nothing: a computer that's off says so on the next call. Shell commands for it then name it "
                     "(`metacomputer --vm NAME ...`) unless it's the default computer; the result says which."),
     "inputSchema": {"type": "object", "properties": {"name": {
         "type": "string", "description": "The computer's name, as list_computers shows it",
         "pattern": "^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$"}}, "required": ["name"], "additionalProperties": False},
     "annotations": {"title": "Select computer", "readOnlyHint": False, "destructiveHint": False,
                     "idempotentHint": True, "openWorldHint": False}},
    {"name": "start_computer",
     "description": ("metacomputer: start the computer this session's metacomputer tools act on (list_computers says "
                     "which), with metacomputer's own `start` (about 12 s on this Mac), only when it's stopped and no "
                     "other session or handoff has it: a computer that's running is left as it is, and one in use or "
                     "whose state can't be told is refused, saying why. Says how it ended."),
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
     "annotations": {"title": "Start computer", "readOnlyHint": False, "destructiveHint": False,
                     "idempotentHint": True, "openWorldHint": False}},
]
COMPUTER_TOOL_NAMES = {t["name"] for t in COMPUTER_TOOLS}


def same_computer(a, b):
    """Whether two computers (sessionvm.computer_of) are one: the same VM name, SSH port and folder."""
    return all(a.get(k) == b.get(k) for k in ("vm", "ssh_port", "run_dir"))


def with_computer_tools(tools, host="shell"):
    """The driver's tools and the bridge's own three (a driver tool of the same name is left out). For a no-shell host,
    each of the bridge's own says where metacomputer's rules arrive (mcp_hub.RULES_POINTER, after its description):
    only the words; a shell host's are as they are."""
    own = json.loads(json.dumps(COMPUTER_TOOLS))
    if host == "no-shell":
        for t in own:
            t["description"] += " " + mcp_hub.RULES_POINTER
    return [t for t in tools or [] if t.get("name") not in COMPUTER_TOOL_NAMES] + own


class Front:
    def __init__(self, env=None, out=None, clock=None, wall=None):
        self.env = dict(os.environ if env is None else env)
        self.out = out or sys.stdout
        self.out_lock = threading.Lock()
        self.conn_lock = threading.Lock()
        self.conn = None
        self.outstanding = set()       # ids of requests passed to the hub, still unanswered
        self.olock = threading.Lock()
        self.cache = mcp_hub.load_cache(mcp_hub.paths(self.env)["cache"]) or {}
        self.served = None             # names-hash of the tools this session was given from the cache
        self.pid = os.getpid()
        self.stopping = False
        self.start_env = dict(self.env)    # the computer this bridge started on (select_computer can come back to it)
        self.selected = False          # True once select_computer chose the computer
        self.agent = self.agent_name = None   # the agent session above this bridge (register)
        self.list_ids = set()          # tools/list requests passed to the hub: its answer gets COMPUTER_TOOLS
        self.retiring = []             # threads ending the connections of computers before a select_computer
        self.starts = {}               # start_computer calls under way: their `start` command, once it runs
        # Letting go of a connection (select_computer's switch, a refusal's close) and the shutdown don't overlap: the
        # shutdown, which only the main loop makes (finish), waits until the connection being let go of is one it
        # waits for, and none starts after it. Signal handlers only set stop_requested.
        self.switch_cv = threading.Condition()
        self.switching = False
        self.stop_requested = False
        # Hubs from an earlier metacomputer (no conn_claims) found serving a computer: (vm, ssh port, run folder) ->
        # (hub pid, its start time). Switching away from that computer is refused while that same hub runs.
        self.legacy_hubs = {}
        self.host = mcp_hub.host_of(self.env)     # this session's host (only the words differ: mcp_hub.words_for)
        # The rules note (no-shell only; add_rules): the tools/call requests asked and not answered yet (their ids, and
        # when each was asked), and whether the next tool result carries the rules of the computer the tools act on.
        # Under rules_lock, which is taken alone or inside out_lock, never around another lock.
        self.rules_lock = threading.Lock()
        self.calls = {}
        self.rules_due = True
        self.rules = self.rules_text()
        self.clock = clock or time.monotonic     # (the tests' own clocks: no sleeps)
        self.wall = wall or time.time
        self.last_call = None          # when a tools/call was last asked or answered (expect_result, add_rules): stamp()

    # --- output ------------------------------------------------------------------------
    def send(self, msg):
        """One message to the agent. The result that gets the rules note (add_rules) is given it and written in one
        step under out_lock, so no other result goes out before it."""
        with self.out_lock:
            if self.add_rules(msg):
                self.write(json.dumps(msg, separators=(",", ":")) + "\n")
                return
        data = json.dumps(msg, separators=(",", ":")) + "\n"
        with self.out_lock:
            self.write(data)

    def write(self, data):
        """(under out_lock)"""
        try:
            self.out.write(data)
            self.out.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    # --- the rules note: for a no-shell client, whose app may not pass the server's instructions on ------------------
    def rules_text(self):
        """The rules note for the computer this session's tools act on: its name, its guest (its settings' MCOMP_GUEST,
        which select_computer's `hub env --json` brings) and how the user's commands name it. Never fails: what can't be
        told is left out of the words."""
        try:
            comp = self.computer()
            try:
                guest = mcp_hub._guests.of_env(self.env)
            except ValueError:
                guest = None
            return mcp_hub.rules_note(comp["vm"] if comp else None, guest, sessionvm.naming(comp) if comp else CLI,
                                      mcp_hub.replay_mode(self.env))
        except Exception:
            return mcp_hub.rules_note(replay=mcp_hub.replay_mode(self.env))

    def expect_result(self, mid):
        """A tools/call request of a no-shell client: its answer may be the result that carries the rules note. After
        a quiet connection (no call asked or answered for RULES_QUIET_S, and none unanswered, where a call unanswered
        for longer than RULES_UNANSWERED_S no longer counts) the rules fall due again, so a chat that starts later on
        the same connection gets them with its first result: measured from this bridge's own record of the calls,
        never from what a result says."""
        with self.rules_lock:
            now = self.stamp()
            self.calls = {k: t for k, t in self.calls.items() if self.since(t, now) <= RULES_UNANSWERED_S}
            if not self.calls and self.last_call is not None and self.since(self.last_call, now) > RULES_QUIET_S:
                self.rules_due = True
            self.last_call = now
            self.calls[json.dumps(mid)] = now

    def stamp(self):
        """Now, on both clocks: (monotonic, wall)."""
        return (self.clock(), self.wall())

    @staticmethod
    def since(then, now):
        """How long before NOW (a stamp) THEN was: the longer of what the two clocks say (the monotonic one stops while
        the Mac sleeps; the wall clock can be set back)."""
        return max(now[0] - then[0], now[1] - then[1])

    def forget_call(self, rid):
        """notifications/cancelled from a no-shell client: the call it names no longer counts as unanswered (an answer
        that still comes is passed on as it is). The cancel counts as use."""
        with self.rules_lock:
            if self.calls.pop(json.dumps(rid), None) is not None:
                self.last_call = self.stamp()

    def rules_fall_due(self):
        """select_computer moved this session's tools to another computer: its rules go with the next tool result."""
        text = self.rules_text()
        with self.rules_lock:
            self.rules, self.rules_due = text, True

    def add_rules(self, msg):
        """The rules note (mcp_hub.rules_note) in the first tool result of a no-shell client's connection, in its
        first after select_computer moved it to another computer, and in its first after a quiet gap (RULES_QUIET_S:
        expect_result), as a hub note: first in the text, and under
        metacomputer_note in the structured part when there is one (lib/hub_notes.py add). What's decided is this
        bridge's own record, the tools/call requests it was asked (expect_result, no-shell only) and rules_due, never
        what an answer says, so text from the VM can neither stand in for the note nor hold it back; and the hub has
        already reserved its names in every answer from the VM (its metacomputer_* keys moved, openings marked), so
        nothing else can be under that key. A JSON-RPC error has no result to carry it: the next result does. Under
        out_lock; True when it was added to msg."""
        if "method" in msg or not self.calls:
            return False
        key = json.dumps(msg.get("id"))
        with self.rules_lock:
            if self.calls.pop(key, None) is None:
                return False
            self.last_call = self.stamp()        # answered: the connection was in use until now
            res = msg.get("result")
            if not self.rules_due or not isinstance(res, dict):
                return False
            self.rules_due = False
            text = self.rules
        hub_notes.add(res, text, front=True)
        return True

    def reply(self, msg, result):
        self.send({"jsonrpc": "2.0", "id": msg["id"], "result": result})

    def tool_error(self, msg, text):
        self.reply(msg, {"content": [{"type": "text", "text": text}], "isError": True})

    # --- the hub -------------------------------------------------------------------------
    def connected(self):
        c = self.conn
        return c is not None and c.alive

    def connect(self):
        """None when connected to the hub (or this process's own core), else a message for the caller. Once the server
        is ending, nothing new is opened: shutdown closes what's there, and takes it under this same lock."""
        with self.conn_lock:
            if self.stopping:
                return ENDING
            if self.connected():
                return None
            try:
                conn = mcomp_sdk.open_connection(self.env, kind="claude-code", tools_hash=self.served)
            except (mcp_hub.HubError, OSError) as e:
                return (NO_HUB_NO_SHELL if self.host == "no-shell" else NO_HUB).format(e)
            conn.on_message = self.from_hub
            conn.on_close = lambda c=conn: self.hub_closed(c)
            self.conn = conn
            conn.start()
            return None

    def from_hub(self, msg):
        """A message from the hub, to the agent. An answer's call counts as outstanding until the answer is written: so
        select_computer, which refuses while calls are outstanding, can't switch computers (and make the next result
        carry the other computer's rules, add_rules) between the two. This runs on the connection's reader thread, as
        hub_closed does, so hub_closed never fails a call whose answer this wrote."""
        rid = None
        if "method" not in msg:
            rid = json.dumps(msg.get("id"))
            with self.olock:
                listing = rid in self.list_ids
                self.list_ids.discard(rid)
            if listing and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
                msg = {**msg, "result": {**msg["result"], "tools": with_computer_tools(msg["result"]["tools"], self.host)}}
        try:
            self.send(msg)
        finally:
            if rid is not None:
                with self.olock:
                    self.outstanding.discard(rid)

    def hub_closed(self, conn):
        if getattr(conn, "retired", False):
            return                       # the computer before a select_computer: nothing of this session's waits on it
        if self.conn is conn:
            self.conn = None
        if self.stopping:
            return
        with self.olock:
            ids, self.outstanding = list(self.outstanding), set()
        for key in ids:
            self.send({"jsonrpc": "2.0", "id": json.loads(key), "error": {
                "code": -32603, "message": mcp_hub.words_for(self.host, DROPPED_MSG)}})

    def forward(self, msg):
        if msg.get("id") is not None:
            with self.olock:
                self.outstanding.add(json.dumps(msg["id"]))
        c = self.conn
        if c is None or not c.send(msg):
            if msg.get("id") is not None:
                with self.olock:
                    self.outstanding.discard(json.dumps(msg["id"]))
                dropped = mcp_hub.words_for(self.host, DROPPED_MSG)
                if msg.get("method") == "tools/call":
                    self.tool_error(msg, dropped)
                else:
                    self.send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": dropped}})

    # --- messages from the agent --------------------------------------------------------
    def handle(self, msg):
        method, mid = msg.get("method"), msg.get("id")
        if method is None:                       # an answer to a server request: the hub never sends those
            return
        if method == "tools/call" and mid is not None and self.host == "no-shell":
            self.expect_result(mid)              # (the rules note: add_rules)
        elif method == "notifications/cancelled" and self.host == "no-shell":
            p = msg.get("params")
            self.forget_call(p.get("requestId") if isinstance(p, dict) else None)
        if method == "initialize":
            want = (msg.get("params") or {}).get("protocolVersion")
            if not self.cache.get("initialize") and self.connect() is None:
                self.forward(msg)
                return
            self.reply(msg, mcp_hub.initialize_result(self.cache, want, host=self.host,
                                                      replay=mcp_hub.replay_mode(self.env)))
        elif method == "notifications/initialized":
            pass
        elif method == "ping":
            self.reply(msg, {})
        elif method == "tools/list" and not self.connected():
            tools = (self.cache.get("tools") or {}).get("tools") or []
            self.served = mcp_hub.tool_names_hash(tools)       # the driver's tools: what the hub compares
            self.reply(msg, {"tools": with_computer_tools(tools, self.host)})
        elif method == "tools/list" and mid is not None:
            with self.olock:
                self.list_ids.add(json.dumps(mid))
            self.forward(msg)
        elif method == "tools/call" and mid is not None and (msg.get("params") or {}).get("name") in COMPUTER_TOOL_NAMES:
            p = msg.get("params") or {}
            args = p.get("arguments") if isinstance(p.get("arguments"), dict) else {}
            if p["name"] == "list_computers":
                self.list_computers(msg)
            elif p["name"] == "start_computer":
                self.start_computer(msg)
            else:
                self.select_computer(msg, args)
        elif method in ("resources/list", "resources/templates/list", "prompts/list") and not self.connected():
            key = method.split("/")[0]
            cached = self.cache.get(key) if method != "resources/templates/list" else None
            empty = {"resources": []} if method == "resources/list" else (
                {"resourceTemplates": []} if method == "resources/templates/list" else {"prompts": []})
            self.reply(msg, cached or empty)
        elif method == "logging/setLevel":
            self.reply(msg, {})
        elif mid is None:                        # notifications (cancelled, ...)
            if self.connected():
                self.forward(msg)
        else:                                    # tools/call and anything else: through the hub
            err = self.connect()
            if err:
                if method == "tools/call":
                    self.tool_error(msg, err)
                else:
                    self.send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": err}})
                return
            self.forward(msg)

    # --- which computer: list_computers, select_computer ------------------------------------------------------
    def computer(self):
        return sessionvm.computer_of(self.env)

    def register(self):
        """The agent session above this bridge, and a record that this session's tools act on
        this bridge's computer (lib/sessionvm.py). Nothing without an agent session above it. Never fails."""
        try:
            table = owners.ps_table()
            self.agent = owners.claude_of(self.pid, table)
            self.agent_name = owners.agent_of(self.agent, table) if self.agent else None
        except Exception:
            self.agent = None
        self.note_computer()

    def note_computer(self):
        if self.agent:
            sessionvm.note_bridge(self.agent, self.pid, self.computer(), self.selected, self.agent_name)

    def base_env(self):
        """The environment this bridge was started with, without any computer's settings or choice: the variables
        bin/metacomputer added (it names the ones that were there, MCOMP_BRIDGE_KEYS) and CHOICE_KEYS left out."""
        names = self.start_env.get("MCOMP_BRIDGE_KEYS")
        keep = set(names.split()) if isinstance(names, str) else None
        env = {k: v for k, v in self.start_env.items() if not k.startswith("MCOMP_") or keep is None or k in keep}
        for k in CHOICE_KEYS:
            env.pop(k, None)
        return env

    def run_cli(self, args, env, timeout=CLI_TIMEOUT_S):
        """A metacomputer command of this checkout's, its output read; (exit status, stdout, stderr)."""
        try:
            r = subprocess.run([mcp_hub.MCOMP_CLI, *args], env=env, capture_output=True, text=True,
                               timeout=timeout, stdin=subprocess.DEVNULL, cwd=LAB)
            return r.returncode, r.stdout, r.stderr
        except (OSError, subprocess.SubprocessError) as e:
            return 1, "", str(e)

    @staticmethod
    def said(text, n=600):
        """A command's message, for a result: plain characters, the last n of them."""
        return mcp_hub.clean(" ".join((text or "").split()), 100000)[-n:]

    def reply_tool(self, msg, text, structured):
        """A result with its words in both parts: an agent may show the model only the structured one."""
        self.reply(msg, {"content": [{"type": "text", "text": text}], "structuredContent": structured})

    def list_computers(self, msg):
        rc, out, err = self.run_cli(["list", "--json"], self.base_env())
        try:
            data = json.loads(out) if out.strip() else None
        except ValueError:
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("vms"), list):
            self.tool_error(msg, f"`{CLI} list` didn't answer (exit {rc}): {self.said(err) or 'no output'}")
            return
        cur = self.computer() or {}
        rows = []
        for v in data["vms"]:
            if not isinstance(v, dict) or not isinstance(v.get("name"), str):
                continue
            row = {"name": v["name"], "place": v.get("place"), "where": v.get("where"), "state": v.get("state"),
                   "os": v.get("os"), "os_label": v.get("os_label"), "os_version": v.get("os_version"),
                   "arch": v.get("arch"), "default": bool(v.get("default")), "os_default": bool(v.get("os_default")),
                   "this_session": v["name"] == cur.get("vm") and str(v.get("ssh_port") or "") == cur.get("ssh_port"),
                   "settings": v.get("settings")}
            if v.get("error"):
                row["error"] = self.said(v["error"], 300)
            rows.append(row)
        if cur and not any(r["this_session"] for r in rows):
            rows.append({"name": cur["vm"], "place": "local", "where": "this Mac", "state": "unknown",
                         "os": None, "os_label": None, "os_version": None, "arch": None, "default": False,
                         "os_default": False, "this_session": True, "settings": cur["config"] or None})
        problems = [self.said(p, 300) for p in data.get("problems") or [] if isinstance(p, str)]
        ods = data.get("os_defaults") if isinstance(data.get("os_defaults"), dict) else {}
        result = {"computers": rows, "default": data.get("default"),
                  "os_defaults": {k: v for k, v in ods.items() if isinstance(k, str) and (v is None or isinstance(v, str))},
                  "this_session": cur.get("vm"), "selected": self.selected, "problems": problems}
        lines = [f"metacomputer: {len(rows)} computer(s); this session's tools act on {cur.get('vm') or '?'}"
                 + (" (selected)." if self.selected else ".")]
        for r in rows:
            system = f"{r['os_label']} {r['os_version']}" if r.get("os_label") and r.get("os_version") else None
            tags = [t for t, on in (("the default", r["default"]),
                                    (f"the {r.get('os_label')} default", r["os_default"] and r.get("os_label")),
                                    ("this session's", r["this_session"])) if on]
            lines.append(f"- {r['name']}: " + (f"{system}, " if system else "") + f"{r.get('where') or '?'}, "
                         f"{r.get('state') or '?'}"
                         + (f"; {', '.join(tags)}" if tags else "") + (f"; settings refused: {r['error']}" if r.get("error") else ""))
        lines += [f"! {p}" for p in problems]
        if self.host == "no-shell":
            lines.append(f"select_computer switches this session's tools; start_computer starts the one they act on. In "
                         f"Terminal, the user names a computer that isn't the default: {CLI} --vm NAME ...")
        else:
            lines.append(f"select_computer switches this session's tools. In the shell, name a computer that isn't the "
                         f"default: {CLI} --vm NAME ...")
        result["message"] = lines[0] + " " + lines[-1]
        self.reply_tool(msg, "\n".join(lines), result)

    def select_computer(self, msg, args):
        name = args.get("name")
        if not isinstance(name, str) or not sessionvm.NAME_RE.fullmatch(name):
            self.tool_error(msg, "select_computer needs a computer's name (letters, digits, '.', '-' and '_'), as "
                                 "list_computers shows it.")
            return
        cur = self.computer() or {}
        with self.olock:
            busy = len(self.outstanding) + len(self.starts)       # a start_computer under way counts too
        if busy and name != cur.get("vm"):
            self.tool_error(msg, f"{busy} call(s) on {cur.get('vm')} haven't answered yet; select another computer once "
                                 "they have. Nothing was changed.")
            return
        start = sessionvm.computer_of(self.start_env) or {}
        if name == cur.get("vm"):
            env = self.env
        elif name == start.get("vm"):
            env = dict(self.start_env)
        else:
            rc, out, err = self.run_cli(["--vm", name, "hub", "env", "--json"], self.base_env())
            try:
                found = json.loads(out) if rc == 0 else None
            except ValueError:
                found = None
            if not isinstance(found, dict) or found.get("MCOMP_VM_NAME") != name \
                    or not all(isinstance(k, str) and isinstance(v, str) for k, v in found.items()):
                self.tool_error(msg, f"{name} can't be selected: {self.said(err) or 'its settings did not load'} "
                                     f"(list_computers shows the computers). This session's tools still act on "
                                     f"{cur.get('vm')}.")
                return
            env = self.base_env()
            env.update(found)
            if mcp_hub.mode(env) == "off":
                # The in-process core keeps its claims where this process's owners module looks (the computer it
                # started on), so another computer needs its own hub.
                self.tool_error(msg, f"{name} has MCP_HUB=off, so this session can't reach it from here: its tools "
                                     f"need that computer's own hub. Start a new session on it instead. This session's "
                                     f"tools still act on {cur.get('vm')}.")
                return
        if env is not self.env:
            if not self.begin_switch():
                self.tool_error(msg, "The metacomputer MCP server is ending; nothing was switched.")
                return
            try:
                refused = self.older_hub_refusal(cur)
                if refused is None:
                    self.switch_to(env)
            finally:
                self.end_switch()
            if refused is not None:
                self.tool_error(msg, refused)
                return
            self.rules_fall_due()                # another computer: its rules go with this answer (add_rules)
        self.selected = True
        self.note_computer()
        new = self.computer() or {"vm": name}
        # The command to use for it: bare only when a command that names no computer reaches this same one (its name,
        # SSH port and folder), else one that names it as its settings do (--vm, or its own MCOMP_CONFIG file).
        bare = self.bare_computer()
        is_default = bool(bare) and same_computer(bare, new)
        prefix = CLI if is_default else (sessionvm.naming(new) if new.get("lab") else f"{CLI} --vm {name}")
        default = bare.get("vm") if bare else None
        result = {"computer": name, "previous": cur.get("vm"), "default": default, "is_default": is_default,
                  "where": "this Mac", "place": "local", "cli": prefix, "settings": new.get("config") or None}
        if self.host == "no-shell":
            how = ("It's the default computer, so the user's commands in Terminal reach it as they are: " if is_default
                   else "The user names it in every command for it in Terminal: ")
        else:
            how = ("It's the default computer, so shell commands reach it as they are: " if is_default else
                   "Name it in every shell command for it: ")
        text = (f"metacomputer: this session's tools now act on {name} (this Mac)"
                + (f", not {cur.get('vm')}" if cur.get("vm") and cur.get("vm") != name else "") + ". "
                + how + f"`{prefix} COMMAND`. Nothing was started or stopped; if it's off, a call says so.")
        result["message"] = text
        self.reply_tool(msg, text, result)

    def computer_state(self, cur, naming, env):
        """(state, why): this session's computer's state as `metacomputer status --json` gives it ("running",
        "stopped", or what else it says), asked of that computer only, or (None, why it can't be told)."""
        rc, out, err = self.run_cli([*naming, "status", "--json"], env)
        try:
            data = json.loads(out) if out.strip() else None
        except ValueError:
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("vm"), str):
            return None, f"`{CLI} status` didn't say (exit {rc}): {self.said(err) or 'no output'}"
        return data["vm"], None

    def who_has(self, cur):
        """(exit, words) of lib/owners.py check for this session's computer, from this session (its own claims don't
        count): 0 nobody else has it, 3 another session is using it, 4 the user has it (a handoff)."""
        env = dict(self.env, MCOMP_RUN_DIR=cur["run_dir"])
        try:
            r = subprocess.run([sys.executable, "-B", os.path.join(LAB, "lib", "owners.py"), "check"], env=env,
                               capture_output=True, text=True, timeout=CLI_TIMEOUT_S, stdin=subprocess.DEVNULL, cwd=LAB)
            return r.returncode, self.said((r.stderr or "") + " " + (r.stdout or ""))
        except (OSError, subprocess.SubprocessError) as e:
            return 1, str(e)

    def start_computer(self, msg):
        """Start this session's computer only when nobody can be using it: it's stopped (`status --json`), no other
        session has it and no handoff is open (lib/owners.py check, as the commands that stop a computer check). Then
        metacomputer's own `start` runs as a command, so its handoff gate and session guard apply too. A computer
        that's running is left as it is (said); anything that can't be told refuses. On a thread of its own, its
        `start` tracked (self.starts): it counts as an unanswered call for select_computer, and the shutdown ends it
        (end_starts)."""
        cur = self.computer()
        if not cur:
            self.tool_error(msg, "This session's computer can't be told (list_computers shows them); nothing was started.")
            return
        if cur.get("kind") == "config":            # named as sessionvm.naming names it: its settings file
            naming, env = [], dict(self.base_env(), MCOMP_CONFIG=cur["config"])
        else:                                      # by its name (the main VM too, with or without config/local.env)
            naming, env = ["--vm", cur["vm"]], self.base_env()
        argv = [*naming, "start"]
        name = cur["vm"]
        token = object()
        with self.olock:
            if self.stopping:
                self.tool_error(msg, ENDING)
                return
            self.starts[token] = None

        def answer(text, result, error):
            result["message"] = text
            if error:
                self.reply(msg, {"content": [{"type": "text", "text": text}], "isError": True,
                                 "structuredContent": result})
            else:
                self.reply_tool(msg, text, result)

        def run():
            try:
                state, why = self.computer_state(cur, naming, env)
                base = {"computer": name, "started": False, "state": state}
                if state == "running":
                    return answer(f"metacomputer: {name} is already running; nothing was started or changed. Call "
                                  "its tools.", base, False)
                if state != "stopped":
                    return answer(f"metacomputer: start_computer starts {name} only when it's stopped, and "
                                  f"{'it is ' + repr(state) if state else 'that can' + chr(39) + 't be told: ' + why}; "
                                  f"nothing was started. Ask the user to run `{CLI} --vm {name} start` in Terminal on "
                                  "the Mac if it should start.", base, True)
                rc, said = self.who_has(cur)
                if rc != 0:
                    whose = ("the user has the computer (a handoff): wait until they're done" if rc == 4 else
                             "another session is using it" if rc == 3 else f"who has it can't be told (exit {rc})")
                    return answer(f"metacomputer: {name} wasn't started: {whose}. {said}".strip(),
                                  dict(base, exit=rc, said=said), True)
                with self.olock:
                    if self.stopping:
                        return answer(ENDING, base, True)
                    try:
                        p = subprocess.Popen([mcp_hub.MCOMP_CLI, *argv], env=env, stdin=subprocess.DEVNULL,
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=LAB,
                                             start_new_session=True)
                    except OSError as e:
                        return answer(f"metacomputer: `{CLI} start` couldn't be run: {e}", base, True)
                    self.starts[token] = p
                try:
                    out, err = p.communicate(timeout=START_TIMEOUT_S)
                    rc = p.returncode
                except subprocess.TimeoutExpired:
                    self.end_process(p)
                    out, err, rc = "", f"no answer in {START_TIMEOUT_S} s; it was stopped", "timeout"
                said = self.said((err or "") + " " + (out or ""))
                result = dict(base, started=rc == 0, exit=rc, said=said)
                if rc == 0:
                    return answer(f"metacomputer: {name} is running (`metacomputer start` exit 0). Call its tools "
                                  f"again; element tokens from before it was off are stale. It said: {said or 'nothing'}",
                                  result, False)
                return answer(f"metacomputer: `metacomputer start` didn't start {name} (exit {rc}"
                              + ("; the user has the computer: wait until they're done" if rc == 4 else "")
                              + "). It said: " + (said or "nothing"), result, True)
            finally:
                with self.olock:
                    self.starts.pop(token, None)
        threading.Thread(target=run, daemon=True, name="mcp-lazy-start").start()

    @staticmethod
    def end_process(p, grace=None):
        """A start's command and what it runs (its own process group): SIGTERM, then SIGKILL after grace seconds
        (START_KILL_S)."""
        grace = START_KILL_S if grace is None else grace
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, grace)):
            try:
                os.killpg(p.pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                return
            try:
                p.wait(wait)
                return
            except subprocess.TimeoutExpired:
                continue

    def end_starts(self, wait=None):
        """At the shutdown: a start still running gets WAIT seconds (START_SHUTDOWN_S) to finish, then it's ended
        (end_process). Never more than WAIT plus twice START_KILL_S."""
        wait = START_SHUTDOWN_S if wait is None else wait
        with self.olock:
            procs = [p for p in self.starts.values() if p is not None]
        end = time.monotonic() + wait
        for p in procs:
            try:
                p.wait(max(0.0, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                self.end_process(p)

    def retire(self, old):
        """Let go of the computer before a select_computer: its hub lets go of this session (its claim, its driver
        session) when the connection closes; with MCP_HUB=off the core ends its own connection once no handoff is
        open (bounded). In a thread of its own, which shutdown waits for. Called only by switch_to, between
        begin_switch and end_switch, so a shutdown never starts while one is being started or listed."""
        old.retired = True
        t = threading.Thread(target=old.close, kwargs={"keep_for_handoff": True}, daemon=True, name="mcp-lazy-retire")
        t.start()
        self.retiring.append(t)

    def switch_to(self, env):
        """This session's tools act on the computer env names from now on; the connection to the one before is let go
        of (retire) first."""
        with self.conn_lock:
            old, self.conn = self.conn, None
            self.env = env
            with self.olock:
                self.list_ids.clear()
        if old is not None:
            self.retire(old)
        self.cache = mcp_hub.load_cache(mcp_hub.paths(env)["cache"]) or self.cache

    def begin_switch(self):
        """Before anything that lets go of a connection (a switch, a refusal's close). False when the server is
        ending: nothing is let go of then (the shutdown closes it, and waits for it)."""
        with self.switch_cv:
            if self.stopping:
                return False
            self.switching = True
            return True

    def end_switch(self):
        with self.switch_cv:
            self.switching = False
            self.switch_cv.notify_all()

    def on_signal(self, *_):
        """SIGTERM, SIGHUP: only ask for the shutdown (a flag). It runs on the main thread's own loop (serve), never in
        the handler, which may have interrupted anything, a thread's start included."""
        self.stop_requested = True

    def finish(self):
        """The shutdown the main loop makes once it's asked for: after a switch or a refusal that's letting go of a
        connection is done (so that connection is one it waits for), and with no new one starting."""
        with self.switch_cv:
            self.stopping = True
            while self.switching:
                self.switch_cv.wait()
        self.shutdown()

    def older_hub_refusal(self, cur):
        """Why switching away from cur is refused when its hub is from an earlier metacomputer (its hello doesn't say
        conn_claims), else None. That hub drops a claim by process when a connection goes, so a disconnect it handles
        late could take a later connection's claim. So nothing changes: this session's connection to it stays as it is
        (the hub sees no disconnect), and the hub is remembered (pid and start time), so every switch away from cur is
        refused until that process is gone. Between begin_switch and end_switch."""
        conn = self.conn
        info = getattr(conn, "info", None) if conn is not None else None
        k = (cur.get("vm"), cur.get("ssh_port"), cur.get("run_dir"))
        if isinstance(info, dict) and "conn_claims" not in (info.get("features") or []):
            pid = info.get("hub_pid")
            self.legacy_hubs[k] = (pid, sessionvm.proc_start(pid) if isinstance(pid, int) else None)
        elif self.legacy_hub(cur) is None:
            return None
        pid = self.legacy_hubs[k][0]
        return (f"{cur.get('vm')}'s hub (pid {pid}) is from an earlier metacomputer, which can't tell this session's "
                "connections apart, so switching away and back could drop this session's claim on it. Nothing was "
                "switched or changed (this session's tools still act on it), and switching away from it stays refused "
                "while that hub runs. To switch, that hub has to be replaced: ask the user to stop it when nothing else "
                f"needs it (`{sessionvm.naming(cur) if cur.get('lab') else CLI} hub stop`, which disconnects this "
                "session too; its next call starts a current hub), then select again.")

    def legacy_hub(self, comp):
        """The hub from an earlier metacomputer (no conn_claims) this session found serving comp, while that same
        process (pid and start time) still runs, else None."""
        k = (comp.get("vm"), comp.get("ssh_port"), comp.get("run_dir"))
        found = self.legacy_hubs.get(k)
        if found:
            pid, start = found
            # Its start time, or when that couldn't be read, whether this computer's hub record still names it.
            if (sessionvm.proc_start(pid) == start) if start else mcp_hub.hub_pid(self.env) == pid:
                return pid
        self.legacy_hubs.pop(k, None)
        return None

    def bare_computer(self):
        """The computer a command that names none acts on from this checkout (`metacomputer hub env --json` with no
        computer chosen), or None when that can't be told (the command refuses, say)."""
        rc, out, _ = self.run_cli(["hub", "env", "--json"], self.base_env())
        try:
            found = json.loads(out) if rc == 0 else None
        except ValueError:
            return None
        return sessionvm.computer_of(found) if isinstance(found, dict) else None

    def shutdown(self, *_):
        """End the bridge: no connection opens after this (connect looks at stopping under conn_lock, where the current
        one is taken), the current one is closed, then the ones a select_computer let go of are waited for."""
        self.stopping = True
        sessionvm.drop_bridge(self.agent, self.pid)
        with self.conn_lock:
            c, self.conn = self.conn, None
        if c is not None:
            # The hub drops this session's claim and ends its driver session; with MCP_HUB=off, while the user has the
            # computer (a handoff), this bridge's own connection ends only once it has ended (bounded).
            c.close(keep_for_handoff=True)
        for t in list(self.retiring):
            t.join()                     # the computers before a select_computer, the same way (each bounded)
        self.end_starts()                # a start_computer's command never outlives the bridge
        os._exit(0)

    def watch_parent(self):
        """The agent went away without closing our stdin: don't linger (and keep the computer claimed)."""
        while True:
            time.sleep(WATCH_PARENT_S)
            if os.getppid() == 1:
                self.stop_requested = True
                return

    def read_stdin(self, stdin):
        """The agent's messages, handled on this thread of their own; the end of input asks for the shutdown. Once the
        server is ending, a request gets an error and nothing else is done for it."""
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = wirelimits.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if self.stopping:
                if msg.get("id") is not None and msg.get("method") == "tools/call":
                    self.tool_error(msg, ENDING)
                elif msg.get("id") is not None and msg.get("method"):
                    self.send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": ENDING}})
                continue
            try:
                self.handle(msg)
            except Exception as e:  # never let one message kill the bridge
                if msg.get("id") is not None and msg.get("method"):
                    self.send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}})
        self.stop_requested = True

    def serve(self, stdin=None):
        """Messages are handled on a thread of their own (read_stdin); the main thread only waits for the shutdown to be
        asked for (a signal, the end of input, the agent gone) and makes it (finish), outside any signal handler."""
        signal.signal(signal.SIGTERM, self.on_signal)
        signal.signal(signal.SIGHUP, self.on_signal)
        self.register()
        threading.Thread(target=self.watch_parent, daemon=True, name="mcp-lazy-parent").start()
        threading.Thread(target=self.read_stdin, args=(stdin or sys.stdin,), daemon=True, name="mcp-lazy-stdin").start()
        while not self.stop_requested:
            time.sleep(SHUTDOWN_POLL_S)
        self.finish()

if __name__ == "__main__":
    import strictargs           # its command line, by metacomputer's rules, before anything is started
    strictargs.expect(sys.argv[1:], ["", "--refresh-cache [--seed]"], prog="mcp_lazy.py", usage=__doc__)
    if "--refresh-cache" in sys.argv:
        sys.exit(mcp_hub.main(["mcp_hub.py", "refresh-cache"] + (["--seed"] if "--seed" in sys.argv else [])))
    if os.environ.get("MCOMP_HUB_PID"):
        # The hub's own driver connection must never come back here (a loop through the hub).
        print("metacomputer: mcp-lazy can't run inside the hub's own connection", file=sys.stderr)
        sys.exit(1)
    Front().serve()
