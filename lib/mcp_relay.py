#!/usr/bin/env python3
"""stdio relay that records a driver connection in the signed action log.

`metacomputer mcp` runs this instead of plain ssh when ACTION_LOG=on:

  mcp_relay.py ssh -T ...ssh arguments...

Messages pass through unchanged, in order. tools/call requests and their
responses are recorded (actionlog.py). Notes from the hub (lib/mcp_hub.py) are
recorded and never passed on to the driver:
- `notifications/metacomputer/client` names the client (a Claude Code session,
  `metacomputer call`, a script) of the tools/call that follows it, since one hub
  connection carries every client's calls;
- `notifications/metacomputer/refused` is a call the hub refused;
- `notifications/metacomputer/withheld` is a call whose answer the hub withheld because the driver connection it went
  out on was replaced (its id, tool and why; never any of the answer).

It is the last hop on the Mac, and signing a record can take a while, so it looks for a handoff once more right
before it forwards each acting call (under the dispatch lock, owners.acting(), held across the write): while the
user has the computer (`metacomputer handoff`) it answers the call with the hub's refusal itself.
"""
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import actionlog  # noqa: E402
import budgets  # noqa: E402  (every wait in ending a connection, in one place)
import mcp_hub  # noqa: E402  (READ_ONLY, the handoff refusal)
import owners  # noqa: E402
import wirelimits  # noqa: E402
try:
    import events  # noqa: E402  (the optional event stream, docs/events.md)
except Exception:  # never let it stop the relay
    events = None

REFUSED = "notifications/metacomputer/refused"
WITHHELD_NOTE = "notifications/metacomputer/withheld"   # an answer the hub withheld: its driver connection was replaced
CLOSING = "notifications/metacomputer/closing"     # to the client: why the relay is closing the connection
MAX_MSG = 64 << 20          # one message either way (the VM is untrusted: a line must end within this)
CLIENT = "notifications/metacomputer/client"
OURS = "notifications/metacomputer/"
DROPPED = "the connection to the VM closed before this call finished"
TOO_COMPLEX = "the VM's answer was over the hub's value or depth limit; the hub answered the call with an error"
# The ids the hub gives its requests (mcp_hub.HUB_ID_RE): an answer too complex to parse is recorded for the request
# its top-level "id" names (wirelimits.top_level_id), the one the hub answers; nested ids never count.
HUB_ID_RE = re.compile(r"c\d{1,9}\.\d{1,12}|mcomp-hub-\d{1,12}")
# A message to the VM must be taken within this long (the hub's own WRITE_TIMEOUT_S); one that isn't ends the
# connection: a VM that stops reading can't hold the relay, nor the dispatch lock an acting call is sent under.
WRITE_TIMEOUT_S = float(os.environ.get("MCOMP_RELAY_WRITE_TIMEOUT_S") or budgets.WRITE_TIMEOUT_S)
STALLED = ("The virtual computer didn't take this call within {} s, so the action-log relay closed its connection "
           "(the call wasn't sent whole). Check `metacomputer status`; after a reconnect, element tokens from earlier "
           "reads are stale.")
# A call recorded but not passed on because the relay was told to stop (TERM or HUP) first, or because the VM's side
# had gone: once a stop is noted nothing more goes to the VM, and a message cut short is never completed (its driver
# is ended as the relay finishes).
NOT_SENT = "the action-log relay was told to stop before it passed this call on to the VM: it wasn't sent"
NOT_SENT_GONE = "the connection to the VM closed before the action-log relay passed this call on: it wasn't sent"


class Stopped(Exception):
    """to_vm(): the relay was told to stop before the message had all gone."""


class LineReader:
    """Lines from a file descriptor (the client's side), at most limit bytes each (a longer one is returned cut, as
    readline(limit) does), b"" at its end; None once wake_fd is readable (the relay's signal handler wrote to it), so
    a TERM or HUP while the relay waits for its client is seen by the main loop itself."""

    def __init__(self, fd, wake_fd, limit):
        self.fd, self.wake_fd, self.limit = fd, wake_fd, limit
        self.buf, self.scanned, self.eof = bytearray(), 0, False

    def _take(self, n):
        line = bytes(self.buf[:n])
        del self.buf[:n]
        self.scanned = 0
        return line

    def readline(self):
        while True:
            i = self.buf.find(b"\n", self.scanned, self.limit)
            if i >= 0:
                return self._take(i + 1)
            self.scanned = min(len(self.buf), self.limit)
            if len(self.buf) >= self.limit:
                return self._take(self.limit)
            if self.eof:
                return self._take(len(self.buf))
            try:
                ready = select.select([self.fd, self.wake_fd], [], [])[0]
            except InterruptedError:
                continue
            if self.wake_fd in ready:
                return None
            try:
                chunk = os.read(self.fd, 1 << 16)
            except InterruptedError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                self.eof = True
            else:
                self.buf += chunk


def session_info():
    pid = os.getpid()
    table = owners.ps_table()
    parent = owners.full_command(os.getppid())
    via = ("hub" if "mcp_hub" in parent else "claude-code" if "mcp_lazy" in parent
           else "call" if "mcp_client" in parent or "mcomp_sdk" in parent
           else "web" if "browser_tools" in parent else "tests" if "run_tests" in parent or "test_" in parent
           else "direct")
    return {"bridge_pid": pid, "claude_pid": owners.claude_of(pid, table), "cwd": os.getcwd(), "via": via,
            "vm": os.environ.get("MCOMP_VM_NAME", ""), "driver_mode": os.environ.get("MCOMP_DRIVER_MODE", "standard"),
            "driver_profile": os.environ.get("MCOMP_DRIVER_PROFILE", ""), "ssh_auth": os.environ.get("MCOMP_SSH_AUTH", "key")}


def actions_listener():
    """With a sink subscribed to the opt-in `actions` family: one event per record written (tool, hashes; never
    arguments or typed text), sent on a background thread so the relay never waits."""
    if events is None:
        return None
    try:
        if not events.wants(events.load_config(), "actions"):
            return None
    except Exception:
        return None
    cwd = os.getcwd()

    def listener(rec, path):
        e = events.action_record_event(rec, path)
        events.emit_async(e["family"], e["type"], e["message"], e["severity"], None, e["data"], project=cwd,
                          origin="bridge", exempt=True)      # every tool call: the family limit doesn't apply
    return listener


def main(cmd):
    log = actionlog.ActionLog(session_info(), listener=actions_listener())
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    up = proc.stdin.fileno()
    os.set_blocking(up, False)          # writes go through to_vm(), with a deadline
    # How the relay stops: every way in goes through end() (a TERM or HUP, the end of the client's input, the VM's side
    # ending, a write to the VM that failed), and the main thread alone then ends the connection and finishes
    # (finish(), once), after any step under way. lib/budgets.py STOP_PATH names every wait on the way and what bounds
    # it. Two wake pipes: `wake` for anything that ends the connection (the client's input and the writes to the VM
    # watch it), `halt` for a signal alone (the writes to the client watch it: they go on while the VM's side ends).
    stop = {"signal": None, "vm": False, "why": "", "up_open": True, "finished": False}
    client_done = threading.Event()     # the client's side ended (its input, or a client that's gone)
    wake_r, wake_w = os.pipe()
    halt_r, halt_w = os.pipe()
    for fd in (wake_w, halt_w):
        os.set_blocking(fd, False)
    dead_r, dead_w = os.pipe()
    os.close(dead_r)                    # (a pipe no one reads: a write to it fails at once, EPIPE)

    def ending():
        """A stop: nothing more goes to the VM (a TERM or HUP, or the VM's side gone)."""
        return stop["signal"] is not None or stop["vm"]

    def wake(*fds):
        for fd in fds:
            try:
                os.write(fd, b"x")
            except OSError:
                pass

    def end(route, detail=""):
        """Every way into teardown: "signal" (the handler; detail: the signal), "client" (the end of its input, or a
        client that's gone), "vm" (the VM's side ended: from its reader, with the reason when it misbehaved, oversize
        or error; or a write to it that failed). The log is told first (from here on, only the last signature), then
        what ended is recorded and the main thread woken. Only the reader gives a reason, so it stands whatever came
        first. The signal's route takes no lock: the handler runs it in the main thread, between two of that thread's
        steps (which may hold the log's lock while it signs)."""
        log.finishing = True
        if route == "signal":
            stop["signal"] = detail
            if stop["up_open"]:     # (cleared before `up` closes, so the number is still ours): nothing more reaches
                try:                # the VM, whatever the main thread is in the middle of
                    os.dup2(dead_w, up, inheritable=False)
                except OSError:
                    pass
            wake(halt_w)
        elif route == "client":
            client_done.set()
        else:
            if detail:
                stop["why"] = detail
            stop["vm"] = True
        wake(wake_w)

    def to_vm(data):
        """data to the VM within WRITE_TIMEOUT_S: True, or False when it isn't taken (the connection is then ended).
        Stopped once the connection is ending (a TERM or HUP, or the VM's side gone): nothing more goes to the VM.
        Nothing is written once a stop has been noted: each write starts only after a check of the wake pipe and the
        flags, and one that starts after the handler ran goes to the dead pipe it put in `up`'s place and fails. A
        write that fails is the VM's side gone. A message cut short is never completed."""
        view, deadline = memoryview(data), time.monotonic() + WRITE_TIMEOUT_S
        while view:
            if ending():
                raise Stopped()
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                r, w, _x = select.select([wake_r], [up], [], left)
                if r or ending():
                    raise Stopped()     # (the wake pipe: a stop, or the VM's side gone)
                if not w:
                    continue
                view = view[os.write(up, view):]
            except BlockingIOError:
                continue
            except (OSError, ValueError):
                end("vm")               # (its input closed: the VM's side has gone, as its reader will find)
                raise Stopped()
        if not view:
            return True
        end("vm")
        try:
            proc.kill()                 # a partial message can't be taken back: this connection is over
        except OSError:
            pass
        return False
    pending = {}            # json(id) -> tool
    clients = {}            # json(id) -> the hub's note on whose call it is
    plock = threading.Lock()
    out_fd = sys.stdout.fileno()
    try:                                # a pipe or socket (the hub's): written with a deadline
        mode = os.fstat(out_fd).st_mode
        out_pipe = stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)
    except OSError:
        out_pipe = False
    if out_pipe:
        os.set_blocking(out_fd, False)
    olock = threading.Lock()            # the relay's own answers and the VM's go out on the same stream

    def to_client(data):
        """data to the client whole, from either thread: True once written. False when the client is gone, doesn't
        take it within WRITE_TIMEOUT_S, or the relay is told to stop meanwhile (the halt pipe): neither thread waits on
        the client past a stop. (A terminal or a file, when run by hand, gets plain writes.)"""
        deadline = time.monotonic() + WRITE_TIMEOUT_S
        while not olock.acquire(timeout=0.05):
            if stop["signal"] is not None or time.monotonic() >= deadline:
                return False
        try:
            view = memoryview(data)
            while view:
                if stop["signal"] is not None:
                    return False
                if out_pipe:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return False
                    r, w, _x = select.select([halt_r], [out_fd], [], left)
                    if r or stop["signal"] is not None:
                        return False
                    if not w:
                        continue
                try:
                    view = view[os.write(out_fd, view):]
                except BlockingIOError:
                    continue
                except (OSError, ValueError):
                    return False
            return True
        finally:
            olock.release()

    def refuse(mid, text):
        return to_client((json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}], "isError": True,
            "structuredContent": mcp_hub.HANDOFF_REFUSED}}) + "\n").encode())

    def finish():
        """Once, from the main thread: the calls still pending recorded as dropped, the log signed and closed, the
        events flushed within their budget."""
        if stop["finished"]:
            return
        stop["finished"] = True
        with plock:
            for key, tool in list(pending.items()):
                log.result(json.loads(key), tool, {"error": {"message": DROPPED}}, own=True)
            pending.clear()
        log.close()
        if events is not None:
            events.flush_async(budgets.EVENTS_FLUSH_S, limit=budgets.EVENTS_FLUSH_S)

    def not_sent(mid, tool):
        """A call recorded but not passed on: the connection was ending first (a stop, or the VM's side gone). Its
        result says so (the relay's own words). The client isn't answered: nothing here may wait once the relay is
        stopping (the hub fails the calls a connection that ended still had)."""
        with plock:
            pending.pop(json.dumps(mid), None)
        log.result(mid, tool, {"error": {"message": NOT_SENT if stop["signal"] is not None else NOT_SENT_GONE}},
                   own=True)

    def on_signal(signum, _frame):
        end("signal", signum)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    def downstream():           # VM -> client
        why = None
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
                try:
                    msg = wirelimits.loads(line)     # not JSON or nested too deeply: passed on unlogged (the hub skips it)
                except wirelimits.LimitError:
                    msg = None                       # too complex: the hub answers the call its top-level id names
                    key = wirelimits.top_level_id(line)              # with an error, and the log says so
                    if isinstance(key, str) and HUB_ID_RE.fullmatch(key):
                        with plock:
                            tool = pending.pop(json.dumps(key), None)
                        if tool:
                            log.result(key, tool, {"error": {"message": TOO_COMPLEX}}, own=True)
                except ValueError:
                    msg = None
                if isinstance(msg, dict) and msg.get("method") is None and "id" in msg:
                    key = json.dumps(msg["id"])
                    with plock:
                        tool = pending.pop(key, None)
                    if tool:
                        log.result(msg["id"], tool, msg)
                if not to_client(line):
                    break
        except Exception as e:   # whatever stops this thread, the connection ends below and the log is signed
            why = why or "error"
            try:
                log.event("protocol_error", reason=f"the relay stopped reading the VM: {type(e).__name__}")
            except Exception:
                pass
        finally:
            vm_ended(why)

    def vm_ended(why):
        """The VM's side ended (or misbehaved: why): its reason recorded first, then its driver ended. The main thread
        ends the connection, tells the client why and finishes."""
        end("vm", why or "")
        try:
            proc.kill()
        except OSError:
            pass

    t = threading.Thread(target=downstream, daemon=True)
    t.start()
    inp = LineReader(sys.stdin.buffer.fileno(), wake_r, MAX_MSG + 1)
    while True:                     # client -> VM
        called = None               # (a tools/call recorded: its id and tool)
        if ending():
            break
        line = inp.readline()
        if line is None:            # (woken: a TERM or HUP, or the VM's side ended)
            break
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
                try:                        # the owner's sitting: no call, reads included (owners.open_sitting)
                    st = owners.open_sitting()
                except Exception:           # noqa: BLE001  (a check that can't be made lets none through)
                    st = {"pid": None, "what": "", "unreadable": True}
                h = None if st else owners.open_handoff() if acting else None
                if ending():                # (ending meanwhile: the look can run ps; nothing recorded, nothing sent)
                    break
                if st or h:                 # the user has the computer: not recorded as a call, nothing sent
                    text = owners.sitting_refusal(st) if st else owners.handoff_refusal(h)
                    log.refused(str(name), p.get("arguments") or {}, text, client=client)
                    if not refuse(msg["id"], text):
                        break
                    continue
                with plock:
                    pending[json.dumps(msg["id"])] = name
                log.call(msg["id"], name, p.get("arguments") or {}, client=client)
                called = (msg["id"], name)
                if ending():                # ending meanwhile (recording it may sign): it isn't sent
                    not_sent(*called)
                    break
                if acting:
                    # Signing the record can take a while: look again right before it goes, holding the dispatch
                    # lock across the write, so a handoff that opened meanwhile stops it here.
                    sent = None
                    try:
                        with owners.acting():
                            sent = to_vm(line)   # bounded: the lock goes within WRITE_TIMEOUT_S
                        if sent:
                            continue
                        text = STALLED.format(int(WRITE_TIMEOUT_S))
                    except Stopped:             # ending first: not sent (nothing more goes to the VM)
                        not_sent(*called)
                        break
                    except owners.HandoffOpen as e:
                        text = owners.handoff_refusal(e.rec)
                    except (OSError, TimeoutError):
                        text = ("The action-log relay couldn't check whether the user has the computer (a handoff "
                                "being opened?), so it didn't pass the call on. Check `metacomputer handoff status`.")
                    with plock:
                        pending.pop(json.dumps(msg["id"]), None)
                    log.result(msg["id"], name, {"error": {"message": text}})
                    if sent is False:       # the VM stopped taking messages: fail the call, end the connection
                        to_client((json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "content": [{"type": "text", "text": text}], "isError": True}}) + "\n").encode())
                        break
                    if not refuse(msg["id"], text):
                        break
                    continue
        try:
            if not to_vm(line):
                break
        except Stopped:
            if called is not None:      # (a read-only call recorded but not sent)
                not_sent(*called)
            break
    if not ending():
        end("client")               # (its input ended, or it's gone: no other way out of the loop leaves none noted)
    stop["up_open"] = False         # (before `up` closes: the handler leaves its number alone from here on)
    try:
        proc.stdin.close()          # nothing was ever buffered in it: every write went through to_vm()
    except (OSError, ValueError):
        pass
    # The VM's end. A TERM or HUP, before or meanwhile, or the VM's side gone, ends its driver: terminate, kill after
    # RELAY_DRIVER_TERM_S, and after RELAY_DRIVER_KILL_S more the relay finishes without it (the hub's SIGKILL to the
    # group ends it). Every step is in lib/budgets.py, which keeps the whole within the hub's TRANSPORT_GRACE_S, so it
    # signs its end first. At the end of its input alone, the driver ends by itself (the hub's RELAY_FINISH_S).
    ending_at = killed = rc = None
    while True:
        now = time.monotonic()
        if ending() and ending_at is None:
            ending_at = now
            try:
                proc.terminate()
            except OSError:
                pass
        elif ending_at is not None and killed is None and now - ending_at > budgets.RELAY_DRIVER_TERM_S:
            killed = now
            try:
                proc.kill()
            except OSError:
                pass
        elif killed is not None and now - killed > budgets.RELAY_DRIVER_KILL_S:
            break
        try:
            rc = proc.wait(timeout=budgets.RELAY_POLL_S)
            break
        except subprocess.TimeoutExpired:
            continue
    t.join(timeout=budgets.RELAY_JOIN_S)
    if stop["why"] and stop["signal"] is None:      # the VM misbehaved: the client is told why (the hub's answers)
        to_client((json.dumps({"jsonrpc": "2.0", "method": CLOSING,
                               "params": {"reason": stop["why"], "limit_mb": MAX_MSG >> 20}}) + "\n").encode())
    finish()
    if stop["signal"] is not None:
        return 128 + stop["signal"]
    if stop["why"]:                 # the VM misbehaved
        return 1
    if stop["vm"] and not client_done.is_set():     # the VM's side ended first
        return 0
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
