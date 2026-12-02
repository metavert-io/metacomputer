"""Card masking (SECURITY.md "Paying for things"; lib/cardmask.py masks).

Every message from the driver has its card details masked first, before anything else sees it: the hub's own reads,
the guards, traces, notes, events and every client (the MESSAGE point's first step). A message the check can't finish
isn't passed on: an answer becomes an error saying so, a notification is dropped. The masks are the open purchases'
shapes on this VM, read fresh for every message and, once read, kept for the hub's life (StickyHints); the vault sends a
card's first part only once the hub has said it holds that purchase's masks (_ack_purchases_run). The hub's own text
that carries the VM's words (the relay's closing reason) is masked the same way."""
import os
import pwd

import cardmask
import hub_notes
from hubguards import DONE

CARD_NOTE = ("metacomputer hid card details in this result: the agent doesn't read a card's number, nor (while a purchase "
             "is open) its expiry, code, postal code or name, even once the vault has typed them into a page "
             "(SECURITY.md, \"Paying for things\")")
CARD_CHECK_FAILED = ("metacomputer couldn't check this answer for card numbers, so it isn't passed on. Call the tool again; "
                     "if it keeps failing, the hub log says why (metacomputer hub status)")


class Cards:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: sticky_hints, ack_lock (set once the
    hub's Server holds its lock), the acknowledging thread (started with the hub, stopped by _ack_stop)."""

    def card_hints(self, fresh_out=None):
        """The masks for this hub's VM: the open purchases' shapes (the vault's purchases-active.json), read now, and
        every purchase this hub has read before, for the rest of its life (cardmask.StickyHints: an expired window or a
        clock that jumps never removes them). A purchase on another VM sharing the vault doesn't change this one's
        results. `fresh_out`: a list given what was read now (the ack worker acknowledges only those)."""
        vd = (self.env.get("MCOMP_VAULT_DIR") or self.env.get("MCOMP_VM_VAULT_DIR")
              or os.path.join(pwd.getpwuid(os.getuid()).pw_dir, "Library", "Application Support", "metacomputer"))
        fresh = cardmask.active_purchases(vd, self.env.get("VM_NAME") or self.env.get("MCOMP_VM_NAME") or None)
        held, kept = self.sticky_hints.update_kept(fresh)
        if fresh_out is not None:
            fresh_out.extend(kept)                   # only what it holds now: the ack names nothing else
        return held
    def _ack_purchases_run(self):
        """Says, for this hub's VM, which open purchases it has seen: the vault doesn't send a card's first part until the
        hub has (so its masks are on before anything of the card can come back). Read fresh every 50 ms; written when the
        set changes, with this process's start time and the lock it holds (ack_lock, set once Server.run holds
        RUN_DIR/hub/hub.pid): a core without the hub's lock (MCP_HUB=off) says nothing. Until the vault folder exists
        (a vault set up after the hub started) it looks again every half second."""
        ps = cardmask.process_start(os.getpid())
        start = ps[0] if ps else None
        last = None
        while not self._ack_stop.is_set():
            vd = (self.env.get("MCOMP_VAULT_DIR") or self.env.get("MCOMP_VM_VAULT_DIR")
                  or os.path.join(pwd.getpwuid(os.getuid()).pw_dir, "Library", "Application Support", "metacomputer"))
            vm = self.env.get("VM_NAME") or self.env.get("MCOMP_VM_NAME")
            if not vm or not self.ack_lock or not os.path.isdir(vd):
                last = None
                self._ack_stop.wait(0.5)
                continue
            try:
                fresh = []
                self.card_hints(fresh)               # loaded (and kept) before it's acknowledged
                last = cardmask.ack_purchases(vd, vm, last, lock=self.ack_lock, start=start, hints=fresh)
            except Exception:
                last = None
            self._ack_stop.wait(0.05)


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def mask(hub, m):
    """MESSAGE, first: card details masked in every message (a message the check can't finish isn't passed on)."""
    msg = m.msg
    # Card details first, before anything else sees the message: the hub's own reads, guards, traces, notes, events
    # and every client. A message the check can't finish isn't passed on (an answer becomes an error saying so).
    try:
        card_n = cardmask.mask_message(msg, hub.card_hints())
        m.card_n = card_n
    except Exception as e:                      # never pass a message on as checked when the check failed
        hub.note(f"card-number check failed: {type(e).__name__}", kind="card numbers")
        if m.method is not None or m.mid is None:
            return DONE               # a notification that can't be checked: dropped
        m.msg = {"jsonrpc": "2.0", "id": m.mid, "error": {"code": -32000, "message": CARD_CHECK_FAILED}}
        m.card_n = 0
    if m.card_n:
        hub.note(f"hid {m.card_n} card detail(s) in a message from the driver", kind="card numbers")
    return None


def note(hub, a):
    """ANSWER: the card masks' note, in front."""
    if a.m.card_n and isinstance(a.msg.get("result"), dict):
        hub_notes.add(a.msg["result"], CARD_NOTE, front=True)
    return None


def mask_text(hub, t):
    """TEXT, first: the hub's own text with the VM's words in it, card details masked."""
    t.text = cardmask.mask_text(t.text, hub.card_hints())
    return None
