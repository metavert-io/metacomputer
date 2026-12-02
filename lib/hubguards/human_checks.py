"""Human checks on screen (BOT_CHECK; SECURITY.md "Human checks on screen"; lib/botcheck.py recognises them).

A window read that shows a CAPTCHA or a bot check gets the hub's note telling the agent to hand it to the user, and an
event (needs_you.captcha); with BOT_CHECK=on the window is marked, and acting calls that could reach it (by window,
element token, pid, or an app or title that could resolve to it, each run_steps step by the step model) are refused
until a whole read of it no longer shows the check, or any read does after a handoff opened. BOT_CHECK=note notes
only; off does neither."""
import time

import botcheck
import hub_notes
from hubguards import Refusal, fails_closed, name_of
from hubguards.targets import INPUT_TOOLS, TOKEN_RE, names_target, window_keys

BOT_MARK_MAX_S = 1800              # a human check's mark lasts at most this long (BOT_CHECK)
BOT_CHECK_HINT = "metacomputer handoff --why captcha; when it returns, read the window again"


class HumanChecks:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: bot_mode, bot_marks (cleared for a new
    driver runtime), bot_events."""

    def mark_bot_check(self, r):
        """A window read (r, the RESULT point's context) that shows a human check (a CAPTCHA, a site's "verify you are
        human" page): a note telling the agent to hand it to the user, needs_you.captcha (once per window per 10 min),
        and with BOT_CHECK=on the window is marked, so acting calls aimed at it are refused (bot_target). A whole read
        of it without the check (no query, no since) lifts the mark, as does any read without it after a handoff opened.
        The decision is taken on what look saw (r.bot_scan: the read as the VM sent it, before any RESULT step reshaped
        it); a read the check couldn't look at, or one look didn't get to, lifts nothing and says so; when this raises,
        mark's failure step does the same, unless the decision was made (r.decided) before it raised."""
        pend, res, args, sc = r.pend, r.res, r.args, r.sc
        wid = window_of(sc, args)
        if wid is None:
            return
        kind, checked = r.bot_scan if r.bot_scan is not None else (None, False)
        now = time.time()
        if not checked and not kind:
            held = self.bot_marks.get(wid)
            hub_notes.add(res, botcheck.unchecked_note(wid, held[0] if held else None,
                                                       self.host_of(pend.get("client"))), front=True)
            r.decided.add(name_of(mark))
            self.note(f"bot check: a read of window {wid} couldn't be checked" + ("; its mark stays" if held else ""),
                      kind="bot check failed")
        elif kind:
            pid = args.get("pid") if isinstance(args.get("pid"), int) else self.window_pid.get(wid)
            if self.bot_mode == "on":
                self._remember(self.bot_marks, wid, (kind, pid, now), 64)
            hub_notes.add(res, botcheck.note(kind, wid, self.bot_mode == "on", self.host_of(pend.get("client"))),
                          front=True)
            r.decided.add(name_of(mark))
            self.note(f"human check in window {wid}: {kind}", kind="bot check")
            if now - self.bot_events.get(wid, 0.0) > 600:
                self._remember(self.bot_events, wid, now, 64)
                message, data = botcheck.event_of(kind)
                self.event(pend.get("client"), "needs_you", "captcha", message, "warn",
                           action="Open the live view (metacomputer view --open), complete the check, then tell "
                                  "your agent (or run `metacomputer handoff done` if it handed you the computer)",
                           data=data, debounce=f"botcheck{wid}")
        elif wid in self.bot_marks:
            whole = (args.get("query") in (None, "") and args.get("since") in (None, "")
                     and args.get("include_accessibility_tree", True) is not False and not res.get("isError"))
            if whole or (self.handoff_seen > self.bot_marks[wid][2] and not res.get("isError")):
                self.bot_marks.pop(wid, None)
                r.decided.add(name_of(mark))
                self.note(f"human check gone from window {wid}", kind="bot check")
    def bot_target(self, name, args):
        """(window id, kind) of a marked window (mark_bot_check) an acting call could reach, else None: a window_id, an
        element token's window, a pid with a marked window, or an app or title that could resolve to one (every match,
        off-screen ones too). run_steps: every step's windows (step_windows) and the batch's own."""
        if name not in INPUT_TOOLS and name not in ("set_value", "run_steps"):
            return None
        now = time.time()
        for w in [w for w, m in self.bot_marks.items() if now - m[2] > BOT_MARK_MAX_S]:
            self.bot_marks.pop(w, None)               # 30 minutes on, it's no longer the check that was seen
        live = self.named_windows()
        if live is not None and self.named_complete():
            ids = {w["window_id"] for w in live}
            for w in [w for w in self.bot_marks if w not in ids]:
                self.bot_marks.pop(w, None)           # the window has gone (closed, or a new runtime)
        if not self.bot_marks:
            return None
        specs = []
        if name == "run_steps":
            for _i, _t, _a, wins in self.step_windows(args):
                specs += wins
            if names_target(args):
                specs.append(window_keys(args))
        else:
            specs.append(window_keys(args))
        for spec in specs:
            if not isinstance(spec, dict):
                continue
            wid = spec.get("window_id")
            if not (isinstance(wid, int) and not isinstance(wid, bool)):
                tok = spec.get("element_token")
                m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
                snap = self.snapshots.get(m.group(1)) if m else None
                wid = snap[1] if snap and isinstance(snap[1], int) else None
            if wid is not None:
                if wid in self.bot_marks:
                    return wid, self.bot_marks[wid][0]
                continue
            pid = spec.get("pid")
            if isinstance(pid, int) and not isinstance(pid, bool):
                for w, (kind, mpid, _t) in self.bot_marks.items():
                    if mpid == pid:
                        return w, kind
            if any(isinstance(spec.get(k), str) and spec.get(k).strip() for k in ("app", "window")):
                for w in self.resolve_named(spec, every=True) or []:
                    if w["window_id"] in self.bot_marks:
                        return w["window_id"], self.bot_marks[w["window_id"]][0]
        return None


def window_of(sc, args):
    """The window a read is of: its structured part's window_id, else the call's; None when neither is one. A boolean
    is an int to Python, never a window id: one in the structured part doesn't hide the call's."""
    for wid in (sc.get("window_id"), args.get("window_id")):
        if isinstance(wid, int) and not isinstance(wid, bool):
            return wid
    return None


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def gate(hub, call):
    """ACTING: an acting call that could reach a window marked for a human check is refused."""
    name, args = call.name, call.args
    hit = hub.bot_target(name, args) if hub.bot_mode == "on" and hub.bot_marks else None
    if hit:
        return Refusal(botcheck.refusal(hit[1], hit[0], hub.host_of(call.client)),
                       {"code": "bot_check", "effect": "refused", "window_id": hit[0], "kind": hit[1],
                        "hint": BOT_CHECK_HINT})
    return None


def mark_failed(hub, r):
    """mark's failure step (run_each): the read says it wasn't checked, and a mark the window has stays."""
    wid = window_of(r.sc, r.args)
    held = hub.bot_marks.get(wid) if wid is not None else None
    hub_notes.add(r.res, botcheck.unchecked_note(wid, held[0] if held else None, hub.host_of(r.client)), front=True)


def look(hub, r):
    """RESULT, first: the bot check looks at a window read as the VM sent it (masked at MESSAGE), before any step
    reshapes it: the hidden-text marks and the hub's notes put a list where the VM's content wasn't one, which would
    look like a read the check could read. mark decides on what this saw (r.bot_scan: botcheck.scan's (kind,
    checked)); when this doesn't run or fails, mark counts the read as unchecked."""
    if hub.bot_mode != "off" and r.tool == "get_window_state" and not r.orphan:
        r.bot_scan = botcheck.scan(r.res)
    return None


@fails_closed(mark_failed)
def mark(hub, r):
    """RESULT: a window read that shows a human check: the note, the event, the mark (or the mark lifted), as look saw
    the read."""
    if hub.bot_mode != "off" and r.tool == "get_window_state" and not r.orphan:
        hub.mark_bot_check(r)
    return None
