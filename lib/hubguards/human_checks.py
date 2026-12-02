"""Human checks on screen (BOT_CHECK; SECURITY.md "Human checks on screen"; lib/botcheck.py recognises them).

A window read that shows a CAPTCHA or a bot check gets the hub's note telling the agent to hand it to the user, and an
event (needs_you.captcha); with BOT_CHECK=on the window is marked, and acting calls that could reach it (by window,
element token, pid, or an app or title that could resolve to it, each run_steps step by the step model) are refused
until a whole read of it no longer shows the check, or any read does after a handoff opened. BOT_CHECK=note notes
only; off does neither."""
import time

import botcheck
import hub_notes
from hubguards import Refusal
from hubguards.targets import INPUT_TOOLS, TOKEN_RE, names_target, window_keys

BOT_MARK_MAX_S = 1800              # a human check's mark lasts at most this long (BOT_CHECK)
BOT_CHECK_HINT = "metacomputer handoff --why captcha; when it returns, read the window again"


class HumanChecks:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: bot_mode, bot_marks (cleared for a new
    driver runtime), bot_events."""

    def mark_bot_check(self, pend, res, args, sc):
        """A window read that shows a human check (a CAPTCHA, Cloudflare's interstitial): a note telling Claude to hand
        it to the user, needs_you.captcha (once per window per 10 min), and with BOT_CHECK=on the window is marked, so
        acting calls aimed at it are refused (bot_target). A whole read of it without the check (no query, no since)
        lifts the mark, as does any read without it after a handoff opened. Never raises."""
        try:
            wid = sc.get("window_id") if isinstance(sc.get("window_id"), int) else args.get("window_id")
            if not isinstance(wid, int) or isinstance(wid, bool):
                return
            kind = botcheck.detect(res)
            now = time.time()
            if kind:
                pid = args.get("pid") if isinstance(args.get("pid"), int) else self.window_pid.get(wid)
                if self.bot_mode == "on":
                    self._remember(self.bot_marks, wid, (kind, pid, now), 64)
                hub_notes.add(res, botcheck.note(kind, wid, self.bot_mode == "on", self.host_of(pend.get("client"))),
                              front=True)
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
                    self.note(f"human check gone from window {wid}", kind="bot check")
        except Exception as e:                           # never let the check break a read
            self.note(f"bot check skipped: {type(e).__name__}", kind="bot check failed")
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


def mark(hub, r):
    """RESULT: a window read that shows a human check: the note, the event, the mark (or the mark lifted)."""
    if hub.bot_mode != "off" and r.tool == "get_window_state" and not r.orphan:
        hub.mark_bot_check(r.pend, r.res, r.args, r.sc)
    return None
