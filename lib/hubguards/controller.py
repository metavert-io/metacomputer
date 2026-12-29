"""Who has the computer: one controller at a time, the user's handoff and the owner's sitting (SECURITY.md "The hub
and its guards", "Handing the computer to you"; lib/owners.py keeps the records).

- The owner's sitting (a guest's approval step at its owner's terminal): no call of an agent's reaches the computer,
  reads included, until it ends, nor does any other request of a client's, and none claims it (lib/mcp_hub.py handle);
  a record that can't be read, or a check that fails, lets none through. A call is looked at first of all, and again
  right before it's sent.
- One controller: an acting call checks for other controllers and claims the computer as one step under the owners
  lock (check_and_claim), and again right before it's sent, under the dispatch lock (the SEND point), since the guards
  between can wait; a status connection only reads. A claim that can't be written refuses the call.
- The user's handoff: while one is open every acting call is refused (HANDOFF_REFUSED), from every client, the session
  that asked included; the dispatch lock that opening a handoff takes is held across the send (lib/mcp_hub.py
  dispatch), and the hub holds its driver connection for the user (held_for_handoff).
The lease a client's running calls keep after it disconnects, and the hub's teardown that waits for a handoff, stay
with the connection they belong to in lib/mcp_hub.py."""
import json
import os
import time

import owners
from hubguards import CLI, DONE, Refusal
from hubguards.bounded import BOUNDED_END

DIRECT_TTL_S = 3.0                  # direct SSH connections (owners.py) are looked up at most this often
# Tools that only observe; allowed even while another session controls the computer.
READ_ONLY = {
    "list_apps", "list_windows", "get_window_state", "get_desktop_state", "get_accessibility_tree",
    "get_screen_size", "get_cursor_position", "get_recording_state", "get_session", "list_sessions",
    "health_report", "check_permissions", "get_config", "get_agent_cursor_state", "get_guide",
    "verify_state", "zoom", "parse_visual_regions", "get_browser_state",
}
# While the user has the computer (metacomputer handoff, lib/handoff.py): what an acting call gets.
HANDOFF_REFUSED = {"code": "user_has_computer", "effect": "refused",
                   "hint": "wait for the handoff to end (metacomputer handoff wait); read-only tools work"}


class Controller:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: owner_lock, _direct, handoff_seen."""

    def direct_cached(self):
        t, val = self._direct
        if val is None or time.time() - t > DIRECT_TTL_S:
            val = owners.direct_connections(owners.ps_table())
            self._direct = (time.time(), val)
        return val
    def busy_others(self, client):
        others = owners.others(client.peer_pid, mine=client.mine, my_claude=client.claude,
                               direct=self.direct_cached(), table={}, sid=client.sid)
        mine = set(client.mine) | {client.peer_pid}
        # A lease is the hub holding the computer for calls a client left running: not another controller to
        # that same client process (a script that reconnects), nor (through owners) to its Claude Code session.
        busy = [o for o in others if o["active"] and not (o["kind"] == "session" and o.get("bridge_pid") == client.holder)
                and not (o.get("claim") == "lease" and o.get("client_pid") in mine)]
        # Ownership follows the actions themselves too: an acting call another controller still has running in the
        # driver counts even when its claim file is gone (its Claude Code session or shell exited meanwhile).
        for pend in list(self.pending.values()):
            c = pend.get("client")
            if (not pend.get("acting") or c is None or c is client or pend.get("lease") is not None
                    or c.holder == client.holder or c.peer_pid in mine or client.peer_pid in c.mine
                    or (client.claude and c.claude == client.claude)):
                continue
            busy.append({"kind": "session", "claim": "pending", "active": True, "bridge_pid": c.holder,
                         "claude_pid": c.claude, "agent": c.agent, "cwd": c.cwd, "last_tool": pend.get("tool"),
                         "idle_s": int(time.time() - pend.get("t0", time.time()))})
        # A lease whose claim couldn't be written isn't in any file, and the client's own claim may be gone with its
        # process: the hub's own record of it counts. (A written lease is its file, which `release` may drop.)
        with self.lease_lock:
            unwritten = [l for l in self.leases.values() if not l["written"] and l["keys"]]
        # An earlier write still on file stands in for it only when that file itself counts here (active, and for
        # the same client): a stale one, left by refreshes that failed, doesn't.
        on_file = {o.get("client_pid") for o in busy if o.get("claim") == "lease" and o.get("bridge_pid") == self.pid}
        for l in unwritten:
            if l["client_pid"] in mine or (client.claude and l["claude"] == client.claude) or l["client_pid"] in on_file:
                continue
            busy.append({"kind": "session", "claim": "lease", "active": True, "bridge_pid": self.pid,
                         "client_pid": l["client_pid"], "claude_pid": l["claude"], "agent": l.get("agent"), "cwd": l["cwd"],
                         "last_tool": l["tool"], "idle_s": int(time.monotonic() - l["t0"])})
        return busy
    def refuse_unless_owner(self, client, msg, name, busy):
        """What check_and_claim said, as the caller's answer: True (and the call refused) unless this client holds the
        computer: the claim couldn't be written, the user has it (a handoff), or another controller is using it."""
        if busy is None:
            self.refuse(client, msg, "The metacomputer bridge couldn't record that this session is using the "
                                     "virtual computer, so it didn't pass the call on. Check "
                                     f"`{CLI} who`, then call again.")
            return True
        handoff = next((o for o in busy or () if o["kind"] == "handoff"), None)
        if handoff:
            # The user has the computer (metacomputer handoff): every client waits, this session included.
            self.handoff_seen = time.time()
            self.refuse(client, msg, owners.handoff_refusal(handoff), HANDOFF_REFUSED)
            return True
        if busy:
            lines = "\n".join("  - " + owners.describe(o) for o in busy)
            self.event(client, "needs_you", "in_use",
                       f"{client.agent or 'A client'} in {owners.short(client.cwd)} wants the virtual computer, but another "
                       f"controller is using it: {owners.describe(busy[0])}",
                       action="Let the other session finish, or run `metacomputer release` if it's done; "
                              "then tell your agent to carry on",
                       data={"tool": name, "others": [{"kind": o.get("kind"), "project": o.get("cwd"),
                                                        "idle_s": o.get("idle_s"), "last_tool": o.get("last_tool")}
                                                       for o in busy[:5]]},
                       debounce=f"bridge{client.peer_pid}")
            self.refuse(client, msg, (
                "The virtual computer is in use by another controller:\n" + lines +
                "\nOnly one session should control it at a time. Ask the user before taking over; if they "
                f"agree, run `{CLI} release` and call again. Read-only tools still work. Don't reach it "
                f"another way (`{CLI} call`, a script or the shell): every way in has the same rule."))
            return True
        return False
    def check_and_claim(self, client, tool):
        """[] after claiming the computer for this client; the other controllers when it's in use; None when the
        claim couldn't be written. The check and the claim are one step under the owners lock."""
        with self.owner_lock:
            try:
                with owners.lock():
                    busy = self.busy_others(client)
                    if busy:
                        return busy
                    self.claim(client, tool)
                    return []
            except (OSError, TimeoutError) as e:
                self.note(f"claim failed: {type(e).__name__}")
                return None
    @staticmethod
    def claim_on_file(client):
        """The claim on file in this client's name, or None: there's none, or it can't be read as one."""
        try:
            with open(owners.claim_path(client.holder)) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            return None
        return rec if isinstance(rec, dict) else None
    def renew_claim(self, client, tool):
        """A read by the client that has the computer keeps its claim fresh: only the claim that's still on file and
        still this connection's, looked at and written as one step under the owners lock. One that's gone (`metacomputer
        release`), that a later connection wrote, or that went idle while another controller took over isn't this
        client's any more, and only its next acting call can claim again (check_and_claim). A read never waits for the
        locks, nor fails for its claim: when it can't be renewed now, the next read tries."""
        if not self.owner_lock.acquire(blocking=False):
            return
        try:
            with owners.lock(timeout=0):
                rec = self.claim_on_file(client) or {}
                last = rec.get("last_call")
                fresh = isinstance(last, (int, float)) and time.time() - last < owners.ACTIVE_S
                if rec.get("conn") != self.conn_id(client) or (not fresh and self.busy_others(client)):
                    client.has_claim = False
                    return
                self.claim(client, tool)
        except TimeoutError:                # another step holds the lock
            pass
        except Exception as e:      # noqa: BLE001  (what can't be looked at or written isn't renewed)
            self.note(f"claim not renewed: {type(e).__name__}", kind="claim renewal failed")
        finally:
            self.owner_lock.release()
    def claim(self, client, tool):
        rec = self.claim_on_file(client)
        existed, started = rec is not None, (rec or {}).get("started", client.connected_at)
        if client.kind == "call" and not client.claude:
            # Outside an agent session, a call's claim is held like `metacomputer sh`'s: in the name of the shell
            # that ran it, kept for the activity window after the last call even when that shell is gone,
            # and the same controller for later calls from the same terminal session (owners.claims()).
            owners.write_claim(client.holder, None, client.cwd or os.getcwd(), tool, started, kind="shell",
                               sid=client.sid, extra={"conn": self.conn_id(client)})
        else:
            owners.write_claim(client.holder, client.claude, client.cwd or os.getcwd(), tool, started,
                               extra={"conn": self.conn_id(client), "claude_start": client.claude_start,
                                      **({"agent": client.agent} if client.agent else {})})
        client.has_claim = True
        if not existed:
            self.event(client, "lifecycle", "controller_connected",
                       f"A {client.agent or 'agent'} session in {owners.short(client.cwd)} is controlling the virtual computer"
                       if client.kind == "claude-code" else
                       f"`metacomputer {client.kind}` in {owners.short(client.cwd)} is controlling the virtual computer",
                       data={"tool": tool, "bridge_pid": client.holder, "claude_pid": client.claude,
                             "agent": client.agent, "via": client.kind})
    def held_for_handoff(self):
        """True while the driver connection should stay for the user: a handoff is open (ending the connection could
        close the browser they're working in), or cleanup waits for one to end. Bounded by the handoff's own limit."""
        with self.deferred_lock:
            if self.deferred:
                return True
        try:
            return owners.open_handoff() is not None
        except Exception:
            return False
    def capture_owner_problem(self, client):
        """Why this client can't capture, or change a shield, now (its bounded session ended, the owner's sitting, the
        user has the computer, another controller uses it, the claim can't be written), or None once it holds the
        computer: a capture is the controller's, like an acting call, and so is a shield's end."""
        if client.expired:
            return BOUNDED_END
        held = held_by_owner()
        if held:
            return held
        busy = self.check_and_claim(client, "secrets capture")
        if busy is None:
            return f"couldn't record that this session is using the computer; check `{CLI} who`, then try again"
        handoff = next((o for o in busy if o["kind"] == "handoff"), None)
        if handoff:
            self.handoff_seen = time.time()
            return owners.handoff_refusal(handoff)
        if busy:
            return ("the virtual computer is in use by another controller (" + owners.describe(busy[0]) + "). Only one "
                    "session controls it at a time; ask the user before taking over")
        return None


def held_by_owner():
    """The owner's sitting (owners.open_sitting: a guest's approval step at its owner's terminal), as the words of a
    refusal, or None: until it ends nothing of an agent's reaches the computer, reads included. A check that can't be
    made counts as one."""
    try:
        sitting = owners.open_sitting()
    except Exception:       # noqa: BLE001
        sitting = {"pid": None, "what": "", "unreadable": True}
    return owners.sitting_refusal(sitting) if sitting else None


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def sitting(hub, call):
    """CALL, SEND and SEND_READ, first: the owner's sitting refuses every call, reads included (a check that fails refuses
    too)."""
    held = held_by_owner()
    return Refusal("metacomputer hub: " + held + ". Nothing was sent.", log=False) if held else None


def status_reads(hub, call):
    """CALL: a status connection's acting call is refused (it only reads)."""
    if call.acting and call.client.kind == "status":   # a status connection (the probe) only reads: it never claims
        return Refusal("a status connection to the metacomputer hub can only read", log=False)
    return None


def one_controller(hub, call):
    """CALL: an acting call checks and claims the computer (else refused); a read by the client that has it keeps its
    claim fresh."""
    client, msg, name = call.client, call.msg, call.name
    if call.acting:
        if hub.refuse_unless_owner(client, msg, name, hub.check_and_claim(client, name)):
            return DONE
    elif client.has_claim:
        hub.renew_claim(client, name)
    return None


def one_controller_again(hub, call):
    """SEND: the same check again, under the dispatch lock, right before the send."""
    client, msg, name = call.client, call.msg, call.name
    # Ownership again, in the same critical section as what follows (a renewal, the send): the guards above can
    # wait, and meanwhile the user can release this session and another one take the computer.
    if hub.refuse_unless_owner(client, msg, name, hub.check_and_claim(client, name)):
        return DONE
    return None
