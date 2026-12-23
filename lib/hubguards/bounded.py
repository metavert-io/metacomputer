"""The bounded driver (DRIVER_MODE=bounded; SECURITY.md "Bounded driver"; lib/driver_profiles.py writes its
manifest): an app launched by name goes by the absolute path the manifest allows (its note first among the call's), the
driver's refusals "outside the capability manifest" tell the user once they repeat, and when the driver says the bounded
session has ended, every client attached to it must reconnect (a call from one of them gets BOUNDED_END). The driver
decides what's inside the manifest; the hub never widens it."""
import json
import re
import threading
import time

import driver_profiles
import hub_notes
from hubguards import Refusal
from hubguards.targets import steps_of

BOUNDED_END_RE = re.compile(r"capability manifest (?:expired|idle)|idle lease", re.I)
BOUNDED_REFUSED_RE = re.compile(r"outside the capability manifest", re.I)
BOUNDED_FINISH_S = 15.0     # an ended session's connection: this long to finish and sign by itself (signing: at most 10 s)
REPEAT_S = 300              # a bounded-mode refusal that repeats within 5 min tells the user (once per 5 min)
REFUSAL_KINDS = (("app", ("app", "launch", "executable", "bundle")), ("path", ("path", "folder", "file", "director")),
                 ("site", ("origin", "url", "site", "domain")), ("tool", ("tool",)))
BOUNDED_END = (
    "metacomputer bridge: Cua Driver's bounded session has ended (DRIVER_MODE=bounded; DRIVER_EXPIRES / "
    "DRIVER_IDLE in the virtual computer's config). Tell the user; they can start a new one by reconnecting the "
    "metacomputer MCP server (/mcp).")


class Bounded:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: bounded_mode, refusals."""

    def bounded_refused(self, client, tool, res):
        """Cua Driver refused a call in bounded mode. Once the same tool is refused again within 5 minutes, the
        user may need to allow it. The driver's text comes from inside the VM, so none of it goes into the
        event: the message names only the tool, and data says only which kind of limit it hit. One event per
        tool per 5 minutes."""
        tool = re.sub(r"[^A-Za-z0-9_.-]", "", str(tool))[:40] or "a tool"
        texts = [c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict) and c.get("type") == "text"]
        reason = " ".join(t for t in texts if isinstance(t, str)).lower()
        kind = next((k for k, words in REFUSAL_KINDS if any(w in reason for w in words)), "other")
        now = time.time()
        hist = [t for t in self.refusals.get(tool, []) if now - t < REPEAT_S] + [now]
        self.refusals[tool] = hist
        if len(hist) >= 2:
            self.event(client, "needs_you", "refused",
                       f"Cua Driver's bounded mode keeps refusing {tool} (outside the capability manifest)",
                       action="Allow it (another DRIVER_PROFILE, or your own DRIVER_MANIFEST), or tell your agent another "
                              "way to do the task",
                       data={"tool": tool, "limit": kind, "count": len(hist)},
                       debounce=f"bridge{self.pid}:{tool}")
    def bounded_ended(self):
        """The driver's bounded session is over. Everyone attached now needs to reconnect (the user's step);
        a client that connects later starts a new driver connection, as each connection used to. This one's input
        closes, and it gets BOUNDED_FINISH_S to end by itself with no signal (the action log's relay signs its log);
        only what's still running then is ended, so a driver that ignores its closed input can't go on speaking.
        Called from a RESULT step on that connection's reader: nothing here waits."""
        for c in self.active_clients():
            c.expired = True
        proc = self.up
        if proc is not None:
            self.up, self.ready = None, False    # not connected from now on: the next client's call reconnects
            self.note("the bounded session ended; its connection closes")
            try:
                proc.stdin.close()               # its reader still passes on what the driver already sent
            except OSError:
                pass
            threading.Thread(target=self._end_bounded, args=(proc,), daemon=True, name="hub-bounded-end").start()

    def _end_bounded(self, proc):
        end = time.monotonic() + BOUNDED_FINISH_S
        while not getattr(proc, "mcomp_ended", False) and time.monotonic() < end:
            time.sleep(0.1)                          # (its reader ends it once its output closes: _upstream_closed)
        self._end_transport(proc, True)              # (does nothing when that's done)


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def ended(hub, call):
    """CALL: a client whose bounded session ended gets BOUNDED_END."""
    if call.client.expired:
        return Refusal(BOUNDED_END, log=False)
    return None


def launch(hub, call):
    """ACTING, first: bounded mode launches an app by its path; its note is the call's first."""
    launch_note = None
    if hub.bounded_mode:
        name, args = call.name, call.args
        if name == "launch_app":
            launch_note = driver_profiles.rewrite_launch(args)
        elif name == "run_steps":
            notes = [driver_profiles.rewrite_launch(a) for t, a in steps_of(args) if t == "launch_app"]
            launch_note = "; ".join(n for n in notes if n) or None
    if launch_note:
        call.note("metacomputer bridge: " + launch_note)
    return None


def result(hub, r):
    """RESULT, right after the bot check's look: the driver's bounded-mode refusals (an event once they repeat) and the
    session's end."""
    res = r.res
    blob = json.dumps(res.get("content") or [])[:4000]
    if res.get("isError") and BOUNDED_END_RE.search(blob):
        hub_notes.add(res, BOUNDED_END, front=False)
        hub.bounded_ended()
    elif res.get("isError") and hub.bounded_mode and BOUNDED_REFUSED_RE.search(blob):
        hub.bounded_refused(r.client, r.tool or "a tool", res)
    return None
