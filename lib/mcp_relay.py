#!/usr/bin/env python3
"""stdio relay that records a driver connection in the signed action log.

`metacomputer mcp` runs this instead of plain ssh when ACTION_LOG=on:

  mcp_relay.py ssh -T ...ssh arguments...

Messages pass through unchanged, in order. tools/call requests and their
responses are recorded (actionlog.py). A response counts only for a request that
went out and has none yet: another (made up before its request was sent, or a
second one) is dropped, so a call's result in the log is the one its client got.
So is a message from the VM under one of the names below: they are the relay's
and the hub's.
A client's message that the log can't record (over wirelimits' limits, not one
JSON object, a tools/call with no id) isn't passed on.
Notes from the hub (lib/mcp_hub.py) are recorded and never passed on to the driver:
- `notifications/metacomputer/client` names the client (a Claude Code session,
  `metacomputer call`, a script) of the tools/call that follows it, since one hub
  connection carries every client's calls;
- `notifications/metacomputer/refused` is a call the hub refused;
- `notifications/metacomputer/withheld` is a call whose answer the hub withheld because the driver connection it went
  out on was replaced (its id, tool and why; never any of the answer).
- `notifications/metacomputer/record` is a record of the hub's own (the replay guard's `uncertain_outcome` and
  `replay_refused`), kept with its known fields only (actionlog.hub_record): no text.

It is the last hop on the Mac, and signing a record can take a while, so it looks for a handoff once more right
before it forwards each acting call (under the dispatch lock, owners.acting(), held across the write): while the
user has the computer (`metacomputer handoff`) it answers the call with the hub's refusal itself. For the owner's
sitting (owners.open_sitting) it looks before it forwards any request, and again once a call is recorded.

It closes its log only when its client closes the connection first. Any other end (a signal, the VM's side closing) is
at once, wherever its other thread is, and the log's follower (actionlog.py follow) finishes the log then. With no
follower (it couldn't be started, or was killed), it closes the log when the VM's side closes too; a signal leaves it open.
"""
import json
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import actionlog  # noqa: E402
import mcp_hub  # noqa: E402  (READ_ONLY, the handoff refusal)
import owners  # noqa: E402
import wirelimits  # noqa: E402

REFUSED = "notifications/metacomputer/refused"
WITHHELD_NOTE = "notifications/metacomputer/withheld"   # an answer the hub withheld: its driver connection was replaced
CLOSING = "notifications/metacomputer/closing"     # to the client: why the relay is closing the connection
MAX_MSG = 64 << 20          # one message either way (the VM is untrusted: a line must end within this)
CLIENT = "notifications/metacomputer/client"
RECORD = "notifications/metacomputer/record"       # from the hub: a record of its own (actionlog.hub_record), no text
OURS = "notifications/metacomputer/"
TOO_COMPLEX = "the VM's answer was over the hub's value or depth limit; the hub answered the call with an error"
MALFORMED = ("the VM's answer was malformed (not one result or one error, as an object, or its structured part isn't one); "
             "the hub answered the call with an error")
UNASKED = "the VM answered a request that wasn't waiting for an answer (not sent yet, or answered before): not passed on"
POSED = "the VM sent a message in metacomputer's own name (notifications/metacomputer/...): not passed on"
UNREAD = (f"the action log can't record this message (over {wirelimits.MAX_JSON_NODES:,} values, nested more than "
          f"{wirelimits.MAX_JSON_DEPTH} levels deep, not one JSON object, or a call with no id), so it wasn't sent to the VM")
# The ids the hub gives its requests (mcp_hub.HUB_ID_RE): an answer too complex to parse is recorded for the request
# its top-level "id" names (wirelimits.top_level_id), the one the hub answers; nested ids never count.
HUB_ID_RE = re.compile(r"c\d{1,9}\.\d{1,12}|mcomp-hub-\d{1,12}")
# A message to the VM must be taken within this long (the hub's own WRITE_TIMEOUT_S); one that isn't ends the
# connection: a VM that stops reading can't hold the relay, nor the dispatch lock an acting call is sent under.
WRITE_TIMEOUT_S = float(os.environ.get("MCOMP_RELAY_WRITE_TIMEOUT_S") or 30)
STALLED = ("The virtual computer didn't take this call within {} s, so the action-log relay closed its connection "
           "(the call wasn't sent whole). Check `metacomputer status`; after a reconnect, element tokens from earlier "
           "reads are stale.")


def session_info():
    pid = os.getpid()
    table = owners.ps_table()
    agent = owners.claude_of(pid, table)
    parent = owners.full_command(os.getppid())
    via = ("hub" if "mcp_hub" in parent else "claude-code" if "mcp_lazy" in parent
           else "call" if "mcp_client" in parent or "mcomp_sdk" in parent
           else "web" if "browser_tools" in parent else "tests" if "run_tests" in parent or "test_" in parent
           else "direct")
    return {"bridge_pid": pid, "claude_pid": agent, "claude_start": owners._session_start(agent) if agent else None,
            "cwd": os.getcwd(), "via": via,
            "vm": os.environ.get("MCOMP_VM_NAME", ""), "driver_mode": os.environ.get("MCOMP_DRIVER_MODE", "standard"),
            "driver_profile": os.environ.get("MCOMP_DRIVER_PROFILE", ""), "ssh_auth": os.environ.get("MCOMP_SSH_AUTH", "key")}


def main(cmd):
    log = actionlog.ActionLog(session_info(), followed=True)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    up = proc.stdin.fileno()
    os.set_blocking(up, False)          # writes go through to_vm(), with a deadline

    def to_vm(data, answers=False):
        """data to the VM within WRITE_TIMEOUT_S: True, or False when it isn't taken (the connection is then ended).
        answers: the caller answers the call and ends the connection itself, so the reader seeing the VM go doesn't
        end this process first (client_done, set before the VM is stopped)."""
        view, end = memoryview(data), time.monotonic() + WRITE_TIMEOUT_S
        while view:
            left = end - time.monotonic()
            if left <= 0:
                break
            try:
                if not select.select([], [up], [], left)[1]:
                    continue
                view = view[os.write(up, view):]
            except BlockingIOError:
                continue
            except (OSError, ValueError):
                break
        if not view:
            return True
        if answers:
            client_done.set()
        try:
            proc.kill()                 # a partial message can't be taken back: this connection is over
        except OSError:
            pass
        return False
    pending = {}            # json(id) -> what went out and has no answer yet: (its tool,) for a call, () for any other
    clients = {}            # json(id) -> the hub's note on whose call it is
    plock = threading.Lock()
    out = sys.stdout.buffer
    olock = threading.Lock()            # the relay's own answers and the VM's go out on the same stream

    def to_client(data):
        with olock:
            out.write(data)
            out.flush()

    def going(mid, what=()):
        """The request with this id goes out now: an answer to it counts from here on."""
        with plock:
            pending[json.dumps(mid)] = what

    def answered(mid):
        """What an answer with this id is to (going), once; None when nothing waits for it."""
        with plock:
            return pending.pop(json.dumps(mid), None)

    def refuse(mid, text, structured=None):
        """The answer to a call that goes nowhere: its words, and the structured part a handoff's has, as the hub's own
        refusals do (an agent can be shown that part alone, so no other refusal has it)."""
        to_client((json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}], "isError": True,
            **({"structuredContent": structured} if structured else {})}}) + "\n").encode())

    def unread(line):
        """A client's message that the log can't record: it goes nowhere. The log says so, and whose it was, and its
        client gets an error when a request's id can be told (wirelimits.top_level_id)."""
        mid = wirelimits.top_level_id(line)
        whose = clients.pop(json.dumps(mid), None)
        log.event("protocol_error", reason=UNREAD, **({"client": whose} if whose else {}))
        if mid is not None:
            to_client((json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": UNREAD}})
                       + "\n").encode())

    def on_signal(signum, _frame):
        # (this runs in the middle of anything the main thread does: it takes no lock and writes nothing)
        try:
            proc.terminate()
        except OSError:
            pass
        os._exit(128 + signum)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    client_done = threading.Event()

    def downstream():           # VM -> client
        why, unasked, posed = None, False, False
        try:
            while True:
                try:
                    line = proc.stdout.readline(MAX_MSG + 1)
                except (OSError, ValueError):
                    break
                if not line:
                    break
                if len(line) > MAX_MSG and not line.endswith(b"\n"):
                    why = "oversize"     # a line from the VM that doesn't end within the limit: drop the connection
                    log.event("protocol_error", reason=f"the VM sent a message over {MAX_MSG >> 20} MB; connection closed")
                    break
                own = False
                try:
                    msg = wirelimits.loads(line)
                except wirelimits.LimitError:
                    # Too complex: the hub answers the call its top-level id names with an error, and the log says so.
                    key = wirelimits.top_level_id(line)
                    own = isinstance(key, str) and HUB_ID_RE.fullmatch(key) is not None
                    msg = {"id": key, "error": {"message": TOO_COMPLEX}} if own else None
                except ValueError:
                    msg = None                       # not JSON: passed on unlogged (the hub skips it)
                if isinstance(msg, dict) and str(msg.get("method")).startswith(OURS):
                    if not posed:                    # (said once for a connection)
                        posed = True
                        log.event("protocol_error", reason=POSED)
                    continue                         # what the client reads under these names is this relay's own
                if isinstance(msg, dict) and msg.get("method") is None and "id" in msg:
                    mid, call = msg["id"], answered(msg["id"])
                    if call:
                        if not mcp_hub.hubguards.answer_ok(msg):    # (the hub passes none of it on)
                            msg, own = {"error": {"message": MALFORMED}}, True
                        log.result(mid, call[0], msg, own=own)
                    elif call is None and mid is not None:          # (null: an error that names no request)
                        if not unasked:              # (said once for a connection)
                            unasked = True
                            log.event("protocol_error", reason=UNASKED)
                        continue
                try:
                    to_client(line)
                except (BrokenPipeError, OSError, ValueError):
                    break
        except Exception as e:   # whatever stops this thread, the connection ends below
            why = why or "error"
            try:
                log.event("protocol_error", reason=f"the relay stopped reading the VM: {type(e).__name__}")
            except Exception:
                pass
        finally:
            closing(why)

    def closing(why):
        if client_done.is_set():
            return               # the client closed first: main() closes the log
        # The driver's side ended (or misbehaved): nothing more can happen on this connection. Say why and exit, so the
        # client sees the end now rather than at its next write. The main thread may be in the middle of a record, which
        # can take a while: the follower finishes the log, and only without one does this thread.
        try:
            proc.kill()
        except OSError:
            pass
        try:
            if why:
                to_client((json.dumps({"jsonrpc": "2.0", "method": CLOSING,
                                       "params": {"reason": why, "limit_mb": MAX_MSG >> 20}}) + "\n").encode())
        except (BrokenPipeError, OSError, ValueError):
            pass
        try:
            if not log.has_follower():
                log.close()
        finally:
            os._exit(0 if not why else 1)

    t = threading.Thread(target=downstream, daemon=True)
    t.start()
    inp = sys.stdin.buffer
    while True:                     # client -> VM
        line = inp.readline(MAX_MSG + 1)
        if not line:
            break
        if len(line) > MAX_MSG and not line.endswith(b"\n"):
            log.event("protocol_error", reason=f"the client sent a message over {MAX_MSG >> 20} MB; connection closed")
            break
        try:
            msg = wirelimits.loads(line)
        except ValueError:
            msg = None
        if isinstance(msg, dict):
            method = msg.get("method")
            if method == REFUSED:
                p = msg.get("params") or {}
                log.refused(str(p.get("tool", "")), p.get("args") or {}, str(p.get("reason", "")),
                            client=p.get("client") if isinstance(p.get("client"), dict) else None)
                continue
            if method == WITHHELD_NOTE:
                p = msg.get("params") or {}
                if isinstance(p.get("id"), (str, int)) and not isinstance(p.get("id"), bool):
                    log.event("withheld", id=p["id"], tool=str(p.get("tool", ""))[:100],
                              reason=str(p.get("reason", ""))[:300])
                continue
            if method == RECORD:
                rec = actionlog.hub_record(msg.get("params"))
                if rec is not None:
                    log.event(rec[0], **rec[1])
                continue
            if method == CLIENT:
                p = msg.get("params") or {}
                if "id" in p and isinstance(p.get("client"), dict) and len(clients) < 10000:
                    clients[json.dumps(p["id"])] = p["client"]
                continue
            if isinstance(method, str) and method.startswith(OURS):
                continue            # anything else of ours never reaches the driver
            if method == "tools/call" and "id" in msg:
                p = msg.get("params") or {}
                name = p.get("name", "")
                client = clients.pop(json.dumps(msg["id"]), None)
                acting = not isinstance(name, str) or name not in mcp_hub.READ_ONLY
                held = mcp_hub.held_by_owner()      # the owner's sitting: no call, reads included
                h = None if held else owners.open_handoff() if acting else None
                if held or h:               # the user has the computer: not recorded as a call, nothing sent
                    text = held or owners.handoff_refusal(h)
                    log.refused(str(name), p.get("arguments") or {}, text, client=client)
                    refuse(msg["id"], text, mcp_hub.HANDOFF_REFUSED if h else None)
                    continue
                log.call(msg["id"], name, p.get("arguments") or {}, client=client)
                if acting:
                    # Signing the record can take a while: look again right before it goes, holding the dispatch
                    # lock across the write, so a handoff that opened meanwhile, or a sitting that began, stops it here.
                    sent = structured = None
                    try:
                        with owners.acting():
                            held = mcp_hub.held_by_owner()
                            if not held:
                                going(msg["id"], (name,))
                                sent = to_vm(line, answers=True)   # bounded: the lock goes within WRITE_TIMEOUT_S
                        if sent:
                            continue
                        text = held or STALLED.format(int(WRITE_TIMEOUT_S))
                    except owners.HandoffOpen as e:
                        text, structured = owners.handoff_refusal(e.rec), mcp_hub.HANDOFF_REFUSED
                    except (OSError, TimeoutError):
                        text = ("The action-log relay couldn't check whether the user has the computer (a handoff "
                                "being opened?), so it didn't pass the call on. Check `metacomputer handoff status`.")
                    if sent is None or answered(msg["id"]):    # (else the VM answered the part it got: its result)
                        log.result(msg["id"], name, {"error": {"message": text}})
                        refuse(msg["id"], text, structured)
                    if sent is False:       # the VM stopped taking messages: end the connection
                        break
                    continue
                held = mcp_hub.held_by_owner()
                if held:
                    log.result(msg["id"], name, {"error": {"message": held}})
                    refuse(msg["id"], held)
                    continue
                going(msg["id"], (name,))
            elif method == "tools/call":
                unread(line)
                continue
            elif method is not None and "id" in msg:
                held = mcp_hub.held_by_owner()      # (nor any other request)
                if held:
                    to_client((json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": held}})
                               + "\n").encode())
                    continue
                going(msg["id"])
        else:
            unread(line)
            continue
        if not to_vm(line):
            break
    client_done.set()
    try:
        proc.stdin.close()          # nothing was ever buffered in it: every write went through to_vm()
    except (OSError, ValueError):
        pass
    rc = proc.wait()
    t.join(timeout=5)
    log.close()
    return rc


if __name__ == "__main__":
    if sys.argv[1:2] in (["-h"], ["--help"]):
        print(__doc__)          # usage only: no log key is made, nothing is started
        sys.exit(0)
    # PROGRAM [ARGS...]: the rest is that program's command, whole; the program is a path or a name, never an option or
    # anything shaped like a request for usage.
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: mcp_relay.py: taken " + json.dumps({"flags": [], "values": [], "words": 1, "max_words": None, "passthrough": True}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    sys.exit(main(sys.argv[1:]))
