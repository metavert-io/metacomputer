"""The driver's own input devices (SECURITY.md "The hub and its guards", "Handing the computer to you").

Foreground-only input: on a computer without the driver's background input (no /dev/uinput; its provider's manifest
says so: MCOMP_BACKGROUND_INPUT=off), keys, typing and pixel clicks are sent in the foreground.

A reset (opening a handoff, view --open, `metacomputer input-reset`, the Chrome guard's) removes the driver's
"CUA v1.…" pairs, under the dispatch lock held exclusively and recorded before it starts (owners.mark_input_reset).
Cua Driver 0.53.0 keeps each session's pair id in its process, and the next pointer action of a session whose pair
is gone ends the driver (Xlib's XI_BadDevice on XIWarpPointer), with the call left waiting. A new driver process
makes a new pair, so before a call that may go through the driver's own devices is sent, under the dispatch lock
and the hub's send gate, in the same critical section as the send (Hub.before_send): when a reset was recorded after
this connection began using its devices (stale_after_reset), the hub reconnects first (renew_after_reset), only
once nothing is running in the driver and nothing would end with it (a driver recording, a browser browser_prepare
started); otherwise the call is refused. A call whose element tokens were checked against another driver runtime is
refused (read again), never sent. Nothing else tears the connection down for a reset: there's no request for it."""
import time

import owners
from hubguards import Refusal
from hubguards.runtime_ids import TOKEN_STALE, TOKEN_STALE_SC
from hubguards.targets import INPUT_TOOLS, KEY_TOOLS, steps_of

DEVICE_TOOLS = INPUT_TOOLS | {"set_value", "run_steps", "run_script"}
ALWAYS_DEVICES = {"run_script", "mouse_button_down", "mouse_drag", "mouse_button_up", "parallel_mouse_drag"}
RENEW_WAIT_S = 5.0          # calls still running on the old connection get this long to end; then nothing is torn down
RESET_RECORDING = (
    "Refused by the metacomputer bridge: the virtual computer's input devices were reset (a handoff or `metacomputer "
    "input-reset`) while the driver holds something that ends when it restarts (a driver recording, or the browser "
    "browser_prepare started). It has to restart before its next background pointer or keyboard input. Send this with "
    "delivery_mode \"foreground\" (it goes through the desktop's own pointer and keyboard), or stop_recording first "
    "when it's a recording.")
RESET_BUSY = (
    "Refused by the metacomputer bridge: the virtual computer's input devices were reset (a handoff or `metacomputer "
    "input-reset`), so the driver has to restart before its next background pointer or keyboard input, but a call is "
    "still running in it, and restarting would cut that call off. Nothing was sent. Send this again once that call has "
    "ended, or with delivery_mode \"foreground\".")


def _foreground(v):
    """A delivery_mode the driver takes as foreground (its own normalisation: case and spaces don't matter)."""
    return isinstance(v, str) and v.strip().lower() == "foreground"


FOREGROUND_ONLY_NOTE = ("metacomputer bridge: sent in the foreground (this computer has no background input: no "
                        "/dev/uinput, as on Fly Sprites; keys and typing always go in the foreground there, clicks on an "
                        "element still go through accessibility)")


def foreground_only(name, args):
    """On a computer without the driver's background input (Fly Sprites): input that would need its virtual devices is
    sent in the foreground, whatever its mode says (each run_steps step by its effective mode): keys and typing always
    (an element_token names their target, but a key chord or typed text is still keyboard input; found by review), and
    pointer input not aimed at an element. A pointer action on an element (a click by element_token) keeps its route,
    accessibility, which works there. Changes args in place; returns the note for the result, or None when nothing
    changed."""
    def needs(t, a, mode):
        if t not in INPUT_TOOLS or not isinstance(a, dict) or _foreground(a.get("delivery_mode", mode)):
            return False
        return t in KEY_TOOLS or not a.get("element_token")
    changed = False
    if name in INPUT_TOOLS:
        if needs(name, args, None):
            args["delivery_mode"] = "foreground"
            changed = True
    elif name == "run_steps":
        top = args.get("delivery_mode")
        for t, a in steps_of(args):
            if needs(t, a, top):
                a["delivery_mode"] = "foreground"
                changed = True
    return FOREGROUND_ONLY_NOTE if changed else None


def may_use_devices(name, args):
    """Whether a call may go through the driver's own virtual pointer or keyboard: any input that isn't all in the
    foreground, each run_steps step by its effective mode (its own, else the batch's), read as the driver reads it
    (set_value has a foreground mode too; run_script and the raw mouse tools always may)."""
    if name not in DEVICE_TOOLS:
        return False
    if name in ALWAYS_DEVICES:
        return True
    if name != "run_steps":
        return not _foreground(args.get("delivery_mode"))
    top = _foreground(args.get("delivery_mode"))
    for t, a in steps_of(args):
        if t in ALWAYS_DEVICES:
            return True
        if t in DEVICE_TOOLS:
            m = a.get("delivery_mode") if isinstance(a, dict) else None
            if (m is None and not top) or (m is not None and not _foreground(m)):
                return True
    return False


class Devices:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: foreground_only, input_used and
    reset_seen (this connection began using the devices then; a new runtime starts over)."""

    def stale_after_reset(self):
        """True when a reset was recorded (owners.input_reset_at) after this connection began to use the driver's own
        devices: its next pointer action through them would end the driver. Read under the dispatch lock (resets hold
        it exclusively while they run and record)."""
        return self.up is not None and self.input_used and owners.input_reset_at() > self.reset_seen
    def before_send(self, name, args, gen0, uses_ids=False):
        """Right before an acting call is sent, under the dispatch lock and the send gate (the same critical section as
        the send): what an input reset means for it. None to send it; else (text, structured) to refuse it. A call that
        may use the driver's own devices after a reset gets a fresh driver first (renew_after_reset), or is refused
        when that can't be done safely; and a call whose element tokens were checked against another runtime (a
        reconnect since its guards ran) is refused."""
        if may_use_devices(name, args):
            if self.stale_after_reset():
                refusal = self.renew_after_reset()
                if refusal:
                    return refusal
            if not self.input_used:
                self.input_used, self.reset_seen = True, owners.input_reset_at()
        if self.up_gen != gen0 and uses_ids:
            return TOKEN_STALE, TOKEN_STALE_SC
        return None
    def renew_after_reset(self):
        """A fresh driver connection after an input reset. Called by before_send (an acting call that passed the one-
        controller and handoff checks, under the dispatch lock and the send gate, so nothing is sent meanwhile). It
        never cuts off a call: everything sent on this connection gets RENEW_WAIT_S to end, else nothing is torn down;
        then, with every completion's bookkeeping published (settle_lock), nothing that would end with the runtime
        may be there (a driver recording, a browser browser_prepare launched). None when the new connection is up;
        else (text, structured) for the call."""
        proc, gen = self.up, self.up_gen
        end = time.monotonic() + RENEW_WAIT_S
        while any(p.get("gen") == gen for p in list(self.pending.values())):
            if time.monotonic() >= end:
                return RESET_BUSY, {"code": "input_reset_busy", "effect": "refused",
                                    "hint": "send it again once the running call has ended, or in the foreground"}
            time.sleep(0.05)
        with self.settle_lock:
            if any(p.get("gen") == gen for p in list(self.pending.values())):
                return RESET_BUSY, {"code": "input_reset_busy", "effect": "refused",
                                    "hint": "send it again once the running call has ended, or in the foreground"}
            if self.recordings or self.driver_browsers:
                return RESET_RECORDING, {"code": "input_reset_recording", "effect": "refused",
                                         "hint": "delivery_mode foreground, or stop_recording"}
        # The same computer and windows on the new connection: the runtime's reset keeps the bot check's marks and the
        # person's clearances (lib/mcp_hub.py _reset_runtime; their widget rows come from the next whole read).
        self.renewing = True
        try:
            with self.connect_lock:
                if self.up is proc and proc is not None:
                    self.up, self.ready = None, False
                    self._kill_leader(proc)          # its reader ends the rest of it (_upstream_closed)
            self.note("the driver's virtual input devices were removed after this connection used them; reconnecting "
                      "so its next pointer or keyboard input makes new ones")
            err = self.connect()
        finally:
            self.renewing = False
        return (err, None) if err else None


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def foreground(hub, call):
    """ACTING: on a computer without background input, the call's input goes in the foreground."""
    if hub.foreground_only:
        call.note(foreground_only(call.name, call.args))
    return None


def renew(hub, call):
    """SEND: an input reset since the devices were used: a fresh driver first, or the call is refused."""
    refusal = hub.before_send(call.name, call.args, call.gen0, call.uses_ids)
    if refusal:
        return Refusal(*refusal)
    return None
