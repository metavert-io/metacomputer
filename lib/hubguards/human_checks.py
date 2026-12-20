"""Human checks on screen (BOT_CHECK; SECURITY.md "Human checks on screen"; lib/botcheck.py recognises them).

A window read that shows a CAPTCHA or a bot check gets the hub's note telling the agent to hand it to the user, and an
event (needs_you.captcha); with BOT_CHECK=on the window is marked, and acting calls that could reach it (by window,
element token, pid, or an app or title that could resolve to it, each run_steps step by the step model) are refused
until a whole read of it no longer shows the check, or any read does after a handoff opened. When the person ends a
`handoff --why captcha` with Hand back or `handoff done` (owners.handed_back: the handoff record, which only their own
routes end as done), each window marked then is cleared by them instead (bot_handed_back): a read that still shows the
same check (its kind, the window's title and site, the check's wording) gets a note rather than a mark, and only what
could reach the check's widget stays refused (cleared_why: its rows by element token, pixel input aimed there, and
what the hub can't place). BOT_CHECK=note notes only; off does neither."""
import re
import time

import botcheck
import hub_notes
import owners
from hubguards import Refusal, fails_closed, name_of
from hubguards.targets import INPUT_TOOLS, KEY_TOOLS, TOKEN_RE, names_target, window_keys

BOT_MARK_MAX_S = 1800              # a human check's mark lasts at most this long (BOT_CHECK); so does a hand-back's clearance
BOT_CHECK_HINT = "metacomputer handoff --why captcha; when it returns, read the window again"
MAX_ROW_READS = 64                 # reads whose widget rows are kept (bot_rows), oldest out first
MAX_SEEN = 64                      # windows whose last check is kept (bot_seen), and windows cleared (bot_cleared)
# A window cleared by the person's hand-back: what its refusals' structured hint says, by why (cleared_why).
CLEARED_HINTS = {
    "widget": "don't click, tick or type into the check; the person ticks it again, and submits, when the site needs it",
    "pixels": "act through element tokens from a whole read of the window (no query, no since); scrolling works",
    "unclear": "read the window whole (no query, no since) and act through an element token from that read",
}
FREE_TOOLS = ("scroll", "move_cursor")       # never refused on a cleared window: they don't click, tick or type
POINTER_TOOLS = ("drag", "mouse_button_down", "mouse_drag", "mouse_button_up", "parallel_mouse_drag")
CLICK_TOOLS = ("click", "double_click", "right_click")
POINT_KEYS = ("x", "y", "from_x", "from_y", "to_x", "to_y")
# What names an element other than by element token (the driver's selectors, an index, a page's ref): the hub can't
# tell whether it's the widget.
ELEMENT_KEYS = ("element_index", "role", "name", "label", "nth", "selector", "element", "ref")
SNAPSHOT_RE = re.compile(r"s[0-9a-f]{8}")


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


class HumanChecks:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: bot_mode, bot_marks, bot_events,
    bot_seen (the check each window's last read showed), bot_cleared (windows whose check the person handled),
    bot_rows (snapshot id -> the window and its check's widget rows in that read) and bot_handback (the last handoff
    whose hand-back was applied); bot_marks, bot_seen, bot_cleared and bot_rows are cleared for a new driver runtime."""

    def mark_bot_check(self, r):
        """A window read (r, the RESULT point's context) that shows a human check (a CAPTCHA, a site's "verify you are
        human" page): a note telling the agent to hand it to the user, needs_you.captcha (once per window per 10 min),
        and with BOT_CHECK=on the window is marked, so acting calls aimed at it are refused (bot_target). A whole read
        of it without the check (no query, no since) lifts the mark, as does any read without it after a handoff opened.
        A window the person cleared (bot_handed_back) that shows the same check again gets cleared_note instead of a
        mark; any change (the kind, the title, the site, a text the marks match that wasn't there) ends that and marks
        it again, and a whole read without the check ends it.
        The decision is taken on what look saw (r.bot_scan: the read as the VM sent it, before any RESULT step reshaped
        it); a read the check couldn't look at, or one look didn't get to, lifts nothing and says so; when this raises,
        mark's failure step does the same, unless the decision was made (r.decided) before it raised."""
        pend, res, args, sc = r.pend, r.res, r.args, r.sc
        wid = window_of(sc, args)
        if wid is None:
            return
        kind, checked, matches = r.bot_scan if r.bot_scan is not None else (None, False, None)
        now = time.time()
        self.bot_handed_back(now)
        clear = self.bot_cleared.get(wid)
        if clear is not None and not self.clearance_holds(wid, clear, now):
            self.bot_cleared.pop(wid, None)
            clear = None
        if not checked and not kind:
            held = self.bot_marks.get(wid)
            hub_notes.add(res, botcheck.unchecked_note(wid, held[0] if held else None,
                                                       self.host_of(pend.get("client"))), front=True)
            r.decided.add(name_of(mark))
            self.note(f"bot check: a read of window {wid} couldn't be checked" + ("; its mark stays" if held else ""),
                      kind="bot check")
        elif kind:
            title, site = botcheck.title_of(res), self.page_site(wid)
            if clear is not None:
                if (kind == clear["kind"] and title == clear["title"] and site == clear["site"] and checked
                        and matches is not None and set(matches) <= clear["matches"]):
                    self.keep_rows(sc, args, res, wid, r.bot_rows)
                    hub_notes.add(res, botcheck.cleared_note(kind, wid, clear["at"], self.host_of(pend.get("client"))),
                                  front=True)
                    r.decided.add(name_of(mark))
                    self.note(f"human check in window {wid}: {kind}, handled by the person", kind="bot check")
                    return
                self.bot_cleared.pop(wid, None)
                self.note(f"bot check: window {wid} changed since the person handled its check", kind="bot check")
            pid = args.get("pid") if isinstance(args.get("pid"), int) else self.window_pid.get(wid)
            if self.bot_mode == "on":
                self._remember(self.bot_marks, wid, (kind, pid, now), 64)
                self._remember(self.bot_seen, wid, {
                    "kind": kind, "title": title, "site": site,
                    "matches": frozenset(matches) if checked and matches is not None else None}, MAX_SEEN)
                self.keep_rows(sc, args, res, wid, r.bot_rows)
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
        elif clear is not None and whole_read(args, res):
            self.bot_cleared.pop(wid, None)
            r.decided.add(name_of(mark))
            self.note(f"human check gone from window {wid}", kind="bot check")

    def keep_rows(self, sc, args, res, wid, rows):
        """Which rows of this read are the check's widget (look's r.bot_rows), by its snapshot id, for the element
        tokens it handed out. Kept only for a whole read whose tree showed the widget's rows: a token from any other
        read (a query, a diff, a tree that couldn't be read row by row, a check shown only by the title or a page's own
        wording) can't be told apart from the widget (cleared_why)."""
        sid = sc.get("snapshot_id")
        if rows and isinstance(sid, str) and SNAPSHOT_RE.fullmatch(sid) and whole_read(args, res):
            self._remember(self.bot_rows, sid, (wid, rows), MAX_ROW_READS)

    def page_site(self, wid):
        """The site the window's page is on, from its browser's own address bar (the capture state, kept at MESSAGE
        from reads and page tools), or None when the hub has none."""
        try:
            return self.capture.site_for(wid)
        except Exception:
            return None

    def clearance_holds(self, wid, c, now):
        """Whether a window's clearance (bot_cleared) still stands: BOT_CHECK as it was, BOT_MARK_MAX_S since the
        hand-back, and the page on the site it was on."""
        return (c["mode"] == self.bot_mode and 0 <= now - c["at"] <= BOT_MARK_MAX_S
                and self.page_site(wid) == c["site"])

    def bot_handed_back(self, now=None):
        """The person ended a `handoff --why captcha` with Hand back or `handoff done` (owners.handed_back: the record
        only their routes end as done; never the agent's words, a call's arguments or a page's text): each window marked
        at that moment, whose last read showed the check in full (bot_seen), is cleared by them (bot_cleared), with the
        check's kind, the window's title and site, and what the marks matched. Once per handoff (bot_handback)."""
        if self.bot_mode != "on" or not self.bot_marks:
            return
        try:
            rec = owners.handoff_record()
        except Exception:
            return
        now = time.time() if now is None else now
        if not owners.handed_back(rec, why="captcha", now=now) or rec["id"] == self.bot_handback:
            return
        self.bot_handback = rec["id"]
        at = rec["ended"]
        for wid, (kind, pid, t) in list(self.bot_marks.items()):
            seen = self.bot_seen.get(wid)
            if (t > at or at - t > BOT_MARK_MAX_S or now - at > BOT_MARK_MAX_S or not seen or seen["kind"] != kind
                    or seen["matches"] is None):
                continue
            self.bot_marks.pop(wid, None)
            self._remember(self.bot_cleared, wid, {"kind": kind, "pid": pid, "at": at, "title": seen["title"],
                                                   "site": seen["site"], "matches": seen["matches"],
                                                   "mode": self.bot_mode}, MAX_SEEN)
            self.note(f"bot check: the person handled the check in window {wid} (they handed the computer back)",
                      kind="bot check")

    def bot_target(self, name, args):
        """(window id, kind) of a marked window (mark_bot_check) an acting call could reach, else None: a window_id, an
        element token's window, a pid with a marked window, or an app or title that could resolve to one (every match,
        off-screen ones too). run_steps: every step's windows (step_windows) and the batch's own."""
        if name not in INPUT_TOOLS and name not in ("set_value", "run_steps"):
            return None
        now = time.time()
        self.bot_handed_back(now)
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

    def bot_cleared_target(self, name, args):
        """(window id, kind, why, when the person handled it) when an acting call could reach the widget of a check the
        person handled (bot_cleared), else None. Each part of the call (each run_steps step, by step_windows) is placed
        by bot_target's rules (cleared_reach), and what it does there decides (cleared_why); pixel input aimed at the
        desktop could land anywhere, so it counts for every cleared window. A clearance that no longer holds
        (clearance_holds), or whose window has gone, ends here."""
        if name not in INPUT_TOOLS and name not in ("set_value", "run_steps"):
            return None
        now = time.time()
        for w in [w for w, c in self.bot_cleared.items() if not self.clearance_holds(w, c, now)]:
            self.bot_cleared.pop(w, None)
        live = self.named_windows()
        if live is not None and self.named_complete():
            ids = {w["window_id"] for w in live}
            for w in [w for w in self.bot_cleared if w not in ids]:
                self.bot_cleared.pop(w, None)         # the window has gone (closed, or a new runtime)
        if not self.bot_cleared:
            return None
        if name == "run_steps":
            items = [(t, a, wins, args) for _i, t, a, wins in self.step_windows(args)]
        else:
            items = [(name, args, [window_keys(args)], None)]
        for tool, a, specs, batch in items:
            if desktop_pixels(tool, a, batch):
                w, c = next(iter(self.bot_cleared.items()))
                return w, c["kind"], "pixels", c["at"]
            for spec in specs:
                for w in self.cleared_reach(spec):
                    why = self.cleared_why(w, tool, a)
                    if why:
                        c = self.bot_cleared[w]
                        return w, c["kind"], why, c["at"]
        return None

    def cleared_reach(self, spec):
        """The cleared windows a target spec could reach, by bot_target's rules: its window_id, its element token's
        window, else the windows of its pid and those an app or title could resolve to. A token whose read the hub
        doesn't know, or a name it can't resolve against a whole window list, could be any of them."""
        if not isinstance(spec, dict):
            return []
        wid = spec.get("window_id")
        if not _int(wid):
            wid = None
            tok = spec.get("element_token")
            if tok not in (None, ""):
                m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
                snap = self.snapshots.get(m.group(1)) if m else None
                if snap is None:
                    return list(self.bot_cleared)
                wid = snap[1] if _int(snap[1]) else None
        if wid is not None:
            return [wid] if wid in self.bot_cleared else []
        out = []
        pid = spec.get("pid")
        if _int(pid):
            out += [w for w, c in self.bot_cleared.items() if c["pid"] == pid]
        if any(isinstance(spec.get(k), str) and spec.get(k).strip() for k in ("app", "window")):
            found = self.resolve_named(spec, every=True)
            if found is None or not self.named_complete():
                return list(self.bot_cleared)
            out += [w["window_id"] for w in found if w["window_id"] in self.bot_cleared]
        return list(dict.fromkeys(out))

    def cleared_why(self, wid, tool, a):
        """Why a call (or step) of tool with args a, reaching window wid whose check the person handled, is refused, or
        None: "widget" for an element token on one of the widget's rows (the matched row, the rows inside it and those
        it sits in up to its frame or document, as the read that handed the token out showed them: bot_rows); "pixels"
        for pixel input (the hub can't tell where the widget is) and a click with neither a point nor an element (it
        lands wherever the pointer is); "unclear" for an element named any other way (a role, name, index or page ref),
        a token from a read the hub didn't see whole showing the check, or set_value with no element. Scrolling and
        pointer moves (FREE_TOOLS) stay allowed, and so do keys sent to the focused element: those aren't policed
        (SECURITY.md "Human checks on screen")."""
        if tool in FREE_TOOLS or not isinstance(a, dict):
            return None
        if tool in POINTER_TOOLS or any(a.get(k) is not None for k in POINT_KEYS):
            return "pixels"
        t = a.get("target") if isinstance(a.get("target"), dict) else None
        named = (any(a.get(k) not in (None, "") for k in ELEMENT_KEYS)
                 or (t is not None and t.get("kind") not in ("window", "desktop")))
        tok = a.get("element_token")
        if tok not in (None, ""):
            m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
            seen = self.bot_rows.get(m.group(1)) if m else None
            if seen is None or seen[0] != wid:
                return "unclear"
            if int(tok.rsplit(":", 1)[1]) in seen[1]:
                return "widget"
            return "unclear" if named else None
        if named:
            return "unclear"
        if tool in KEY_TOOLS:
            return None
        if tool in CLICK_TOOLS:
            return "pixels"
        if tool == "set_value":
            return "unclear"
        return None


def window_of(sc, args):
    """The window a read is of: its structured part's window_id, else the call's; None when neither is one. A boolean
    is an int to Python, never a window id: one in the structured part doesn't hide the call's."""
    for wid in (sc.get("window_id"), args.get("window_id")):
        if isinstance(wid, int) and not isinstance(wid, bool):
            return wid
    return None


def whole_read(args, res):
    """A read of the whole window: no query, no since, its tree asked for, and not an error."""
    return (args.get("query") in (None, "") and args.get("since") in (None, "")
            and args.get("include_accessibility_tree", True) is not False and not res.get("isError"))


def desktop_pixels(tool, a, batch=None):
    """Pixel input aimed at the desktop (scope or coordinate frame "desktop", or a desktop target), in this call or
    its batch: it lands on whatever window is there."""
    if tool in FREE_TOOLS or not isinstance(a, dict):
        return False
    t = a.get("target") if isinstance(a.get("target"), dict) else None
    scope = a.get("scope") or (batch or {}).get("scope")
    desktop = (scope == "desktop" or a.get("coordinate_frame") == "desktop"
               or (t is not None and t.get("kind") == "desktop"))
    return desktop and (tool in POINTER_TOOLS or any(a.get(k) is not None for k in POINT_KEYS))


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def gate(hub, call):
    """ACTING: an acting call that could reach a window marked for a human check is refused, and so is one that could
    reach the widget of a check the person handled (bot_cleared_target)."""
    name, args = call.name, call.args
    hit = hub.bot_target(name, args) if hub.bot_mode == "on" and hub.bot_marks else None
    if hit:
        return Refusal(botcheck.refusal(hit[1], hit[0], hub.host_of(call.client)),
                       {"code": "bot_check", "effect": "refused", "window_id": hit[0], "kind": hit[1],
                        "hint": BOT_CHECK_HINT})
    near = hub.bot_cleared_target(name, args) if hub.bot_mode == "on" and hub.bot_cleared else None
    if near:
        wid, kind, why, at = near
        return Refusal(botcheck.cleared_refusal(kind, wid, at, why, hub.host_of(call.client)),
                       {"code": "bot_check", "effect": "refused", "window_id": wid, "kind": kind, "reason": why,
                        "handled_at": int(at), "hint": CLEARED_HINTS.get(why, CLEARED_HINTS["unclear"])})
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
    checked, matches); r.bot_rows: the check's widget rows in a whole tree, botcheck.widget_rows); when this doesn't
    run or fails, mark counts the read as unchecked."""
    if hub.bot_mode != "off" and r.tool == "get_window_state" and not r.orphan:
        r.bot_scan = botcheck.scan(r.res)
        sc, args = r.sc, r.args
        if (isinstance(sc.get("tree_markdown"), str) and sc.get("tree_diff") is None
                and args.get("query") in (None, "") and args.get("since") in (None, "")):
            r.bot_rows = botcheck.widget_rows(sc["tree_markdown"])
    return None


@fails_closed(mark_failed)
def mark(hub, r):
    """RESULT: a window read that shows a human check: the note, the event, the mark (or the mark lifted), as look saw
    the read."""
    if hub.bot_mode != "off" and r.tool == "get_window_state" and not r.orphan:
        hub.mark_bot_check(r)
    return None
