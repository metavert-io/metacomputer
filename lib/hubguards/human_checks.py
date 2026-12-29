"""Human checks on screen (BOT_CHECK; SECURITY.md "Human checks on screen"; lib/botcheck.py recognises them).

A window read (get_window_state's, what a run_steps batch observed, a window's state that a run_script returned:
window_reads) that shows a CAPTCHA or a bot check gets the hub's note telling the agent to hand it to the user, and an
event (needs_you.captcha); with BOT_CHECK=on the window is marked, and acting calls that could reach it (by window,
element token (the token's own read's window too), pid, an app or title that could resolve to it, each run_steps step by
the step model, each drag of parallel_mouse_drag, a page tool's target by the window it was bound to) are refused, as
are a script, a replay and a page tool the hub can't place while any window is marked, until a whole read of it no longer
shows the check, or any get_window_state does after a handoff opened. When the person ends a `handoff --why captcha` with
Hand back or `handoff done` (owners.handed_back: the handoff record, which only their own routes end as done), each
window marked then, whose check the hub saw in a whole read, is cleared by them instead (bot_handed_back): a read that
still shows the same check (its kind, the window's title and site, the check's wording) gets a note rather than a mark,
and only what could reach the check's widget stays refused (cleared_why: its rows by element token, pixel input aimed
there, page input there, a script, and what the hub can't place). BOT_CHECK=note notes only; off does neither."""
import collections
import itertools
import re
import time

import botcheck
import hub_notes
import owners
import secretmask
from hubguards import Refusal, fails_closed, name_of, unmarked
from hubguards.controller import READ_ONLY
from hubguards.targets import INPUT_TOOLS, KEY_TOOLS, TOKEN_RE, names_target, window_keys

BOT_MARK_MAX_S = 1800              # a human check's mark lasts at most this long (BOT_CHECK); so does a hand-back's clearance
BOT_CHECK_HINT = "metacomputer handoff --why captcha; when it returns, read the window again"
MAX_ROW_READS = 64                 # reads whose widget rows are kept (bot_rows), oldest out first
MAX_SEEN = 64                      # windows whose last check is kept (bot_seen), and windows cleared (bot_cleared)
MAX_MARKS = 64                     # windows marked (bot_marks), oldest out first (drop_mark)
MAX_SCRIPT_READS = 8               # windows' states in what a script returned that are looked at (window_reads)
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
DIGITS_RE = re.compile(r"\d+")
# The browser's page tools that act on a page, aimed by target_id (the window get_browser_state bound it to: the hub's
# page_window). PAGE_INPUT reaches the page's elements; the hub can't tell which of a page's refs is a check's widget.
PAGE_INPUT = ("browser_click", "browser_type", "browser_pointer", "browser_select", "browser_set_input_files",
              "browser_download")
PAGE_TOOLS = PAGE_INPUT + ("browser_navigate", "browser_dialog")
# The acting calls the bot check doesn't look at: they press, type and pick nothing in a window. They show or move one (the
# person who does the check needs to see it), end a program or open one, move the agent's pointer, or read a page and
# attach the page tools. Every other tool that isn't a read is looked at, one the hub doesn't know included.
NOT_LOOKED_AT = ("bring_to_front", "set_window_frame", "kill_app", "launch_app", "move_cursor", "page", "browser_prepare")
SCRIPT_TOOLS = ("run_script", "replay_trajectory")     # they make calls of their own, which the hub can't place
# Input that lands wherever the focus, the pointer or the held button is when it names no window (placed).
UNAIMED_INPUT = (INPUT_TOOLS | {"set_value"}) - set(FREE_TOOLS)
# A part of a call the hub can't place (a page tool's unknown target, a drag's window, input that names none).
UNPLACED = {"unplaced": True}
# A read of a window in a call's answer (window_reads): the window (None: it can't tell) and its pid, the read as
# get_window_state answers one, whether it's of the whole window, and whether it lifts a mark after a handoff when it
# isn't; then what look saw in it: botcheck.scan's answer (None: not looked at) and the check's widget rows; the pid the
# call named for it, for a read that doesn't say; and whether nothing of the window was left out of it (full_read).
WindowRead = collections.namedtuple("WindowRead", "wid pid res whole lifts scan rows named full",
                                    defaults=(None, None, None, False))


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def title_words(title):
    """A window's title as moved_on compares it: without the browser's name, a count or a marker (unmarked), its digits and
    its case. "" when that leaves nothing, or there was no title: it's in every other one."""
    return " ".join(DIGITS_RE.sub(" ", unmarked(botcheck.ENDING_RX.sub("", title or ""))).casefold().split())


class HumanChecks:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: bot_mode, bot_marks, bot_events,
    bot_seen (the check each window's last whole read showed), bot_cleared (windows whose check the person handled),
    bot_rows (snapshot id -> the window and its check's widget rows in that read), bot_missed (windows a hand-back
    couldn't clear: no whole read showed their check) and bot_handback (the last handoff whose hand-back was applied).
    bot_marks, bot_seen, bot_cleared and bot_missed are cleared for a new driver runtime, but not for the hub's own
    reconnect after an input reset (the same windows); bot_rows always."""

    def mark_bot_check(self, r, read):
        """A window read (one of window_reads) in an answer (r, the RESULT point's context) that shows a human check (a
        CAPTCHA, a site's "verify you are human" page): a note telling the agent to hand it to the user,
        needs_you.captcha (once per window per 10 min), and with BOT_CHECK=on the window is marked, so acting calls
        aimed at it are refused (bot_target). A whole read of it without the check (no query, no since) lifts the mark
        when nothing was left out of it (full_read) or the window has gone on to another page (moved_on), as does any
        get_window_state read without it after a handoff opened; a whole one that was cut short says so (cut_note).
        Only a whole read records the check it shows (bot_seen: what a hand-back clears); a narrow one never replaces
        it. A window the person cleared (bot_handed_back) that shows the same check again gets cleared_note instead of
        a mark; any change (the kind, the title, the site, a text the marks match that wasn't there) ends that and
        marks it again, and a whole read without the check ends it.
        The decision is taken on what look saw (read.scan: the read as the VM sent it, before any RESULT step reshaped
        it); a read the check couldn't look at, or one look didn't get to, lifts nothing and says so; when this raises,
        mark does the same, unless the decision was made (r.decided) before it raised."""
        pend, res, wid = r.pend, r.res, read.wid
        if wid is None:
            return
        kind, checked, matches = read.scan if read.scan is not None else (None, False, None)
        with self.bot_lock:                     # the bot check's state (lib/mcp_hub.py): this read's decision, one step
            now = time.time()
            self.bot_handed_back(now)
            self.expire_marks(now)                    # a mark past its 30 minutes ends before this read is looked at
            clear = self.bot_cleared.get(wid)
            if clear is not None and not self.clearance_holds(wid, clear, now):
                self.drop_clearance(wid)
                clear = None
            whole = read.whole and not r.withheld     # (what the client doesn't get lifts nothing)
            gone = whole and (read.full or self.moved_on(read, clear))     # (without a check: it's no longer there)
            if not checked and not kind:
                held = self.bot_marks.get(wid)
                hub_notes.add(res, botcheck.unchecked_note(wid, held[0] if held else None,
                                                           self.host_of(pend.get("client"))), front=True)
                r.decided.add(name_of(mark))
                self.note(f"bot check: a read of window {wid} couldn't be checked"
                          + ("; its mark stays" if held else ""), kind="bot check failed")
            elif kind:
                title, site = botcheck.title_of(read.res), self.page_site(wid)
                if clear is not None:
                    if (kind == clear["kind"] and title == clear["title"] and site == clear["site"] and checked
                            and matches is not None and set(matches) <= clear["matches"]):
                        self.keep_rows(read)
                        hub_notes.add(res, botcheck.cleared_note(kind, wid, clear["at"],
                                                                 self.host_of(pend.get("client"))), front=True)
                        r.decided.add(name_of(mark))
                        self.note(f"human check in window {wid}: {kind}, handled by the person",
                                  kind="bot check cleared")
                        return
                    self.drop_clearance(wid)
                    self.note(f"bot check: window {wid} changed since the person handled its check", kind="bot check")
                # (None when none of them says: the window list does then, for a call that names a process: bot_snapshot)
                pid = next((p for p in (read.pid, self.window_pid.get(wid), read.named) if _int(p)), None)
                on = self.bot_mode == "on"
                missed, unseen = None, False
                if on:
                    while wid not in self.bot_marks and len(self.bot_marks) >= MAX_MARKS:
                        self.drop_mark(next(iter(self.bot_marks)))
                    self._remember(self.bot_marks, wid, (kind, pid, now), MAX_MARKS)
                    self.bot_life.pop(wid, None)  # its life starts now (a hand-back's restart is earlier)
                    if whole:            # only a whole read says what the check is; a narrow one never replaces it
                        self._remember(self.bot_seen, wid, {
                            "kind": kind, "title": title, "site": site,
                            "matches": frozenset(matches) if checked and matches is not None else None}, MAX_SEEN)
                    self.keep_rows(read)
                    seen = self.bot_seen.get(wid)
                    unseen = seen is None or seen["matches"] is None or seen["kind"] != kind
                    # A hand-back that couldn't clear it (bot_missed) is settled only once a whole read has shown the
                    # check in full; until then each note says so, and to read the window whole first.
                    missed = self.bot_missed.get(wid) if unseen else self.bot_missed.pop(wid, None)
                hub_notes.add(res, botcheck.note(kind, wid, on, self.host_of(pend.get("client")), unseen=unseen,
                                                 missed_at=missed), front=True)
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
                if gone or (self.handoff_seen > self.bot_marks[wid][2] and read.lifts and not r.withheld):
                    self.drop_mark(wid)
                    r.decided.add(name_of(mark))
                    self.note(f"human check gone from window {wid}", kind="bot check")
                elif whole:
                    hub_notes.add(res, botcheck.cut_note(wid, self.bot_marks[wid][0]), front=True)
                    r.decided.add(name_of(mark))
                    self.note(f"bot check: a read of window {wid} wasn't all of it: its mark stays", kind="bot check")
            elif clear is not None and gone:
                self.drop_clearance(wid)
                r.decided.add(name_of(mark))
                self.note(f"human check gone from window {wid}", kind="bot check")
            elif gone and checked:
                self.drop_mark(wid)                   # a whole read without a check: what an earlier one showed is gone

    def moved_on(self, read, clear):
        """Whether the window shows another page than the one with its check: its title is another than at the last whole
        read that showed the check (bot_seen), or at the hand-back (clear). A read cut short can say that much. Titles of
        which one holds the other (title_words: "Error: Sign up", "Step 2 of 3"), or has no words, can be the same page's."""
        was = title_words((clear or self.bot_seen.get(read.wid) or {}).get("title"))
        now = title_words(botcheck.title_of(read.res))
        return was not in now and now not in was

    def drop_mark(self, wid):
        """A window's mark ends (lifted, 30 minutes on, its window gone): what the check showed (bot_seen), a hand-back
        it missed (bot_missed) and its life's restart (bot_life) go with it. Every path that drops a mark goes through
        here."""
        with self.bot_lock:
            self.bot_marks.pop(wid, None)
            self.bot_seen.pop(wid, None)
            self.bot_missed.pop(wid, None)
            self.bot_life.pop(wid, None)

    def expire_marks(self, now):
        """Marks past their life end (mark_ended: BOT_MARK_MAX_S, measured at an open captcha handoff's opening while
        it's open), through drop_mark (with what their check showed and a hand-back they missed), so a read or a call
        after them starts afresh. Run after bot_handed_back, which measures a mark's age at the handoff's opening and
        restarts a mark it couldn't clear at the hand-back."""
        with self.bot_lock:
            old = [w for w in list(self.bot_marks) if now - self.mark_start(w) > BOT_MARK_MAX_S]
            if not old:
                return
            opened = open_captcha(now)
            for w in old:
                if w in self.bot_marks and mark_ended(self.mark_start(w), now, opened):
                    self.drop_mark(w)

    def mark_start(self, wid):
        """When a mark's life started: its own time (the read that marked it last), or the hand-back that kept it
        (bot_life), whichever is later. The lift after a handoff reads the mark's own time, never this."""
        m = self.bot_marks.get(wid)
        t = m[2] if m else 0.0
        return max(t, self.bot_life.get(wid, t))

    def drop_clearance(self, wid):
        """A window's clearance ends (a change, the check gone, BOT_CHECK, 30 minutes, its window gone): with what its
        check showed and any hand-back missed there."""
        with self.bot_lock:
            self.bot_cleared.pop(wid, None)
            self.bot_seen.pop(wid, None)
            self.bot_missed.pop(wid, None)

    def keep_rows(self, read):
        """Which rows of this read are the check's widget and which it can't place (look's read.rows:
        botcheck.widget_rows), by its snapshot id, for the element tokens it handed out. Kept only for a whole read
        whose tree showed the widget's rows: a token from any other read (a query, a diff, a tree that couldn't be read,
        a check shown only by the title or a page's own wording) can't be told apart from the widget (cleared_why)."""
        wid, rows, sid = read.wid, read.rows, structured(read.res).get("snapshot_id")
        if rows is not None and rows.widget and isinstance(sid, str) and SNAPSHOT_RE.fullmatch(sid) and read.whole:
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
        at that moment, its life started at most BOT_MARK_MAX_S before the handoff opened (mark_start: a mark an earlier
        hand-back kept counts from that one), is cleared by them (bot_cleared) when a
        whole read showed its check (bot_seen), with the check's kind, the window's title and site, and what the marks
        matched; one with no whole read of its check stays marked (bot_missed: its next mark's note says why), its 30
        minutes restarted at the hand-back (bot_life; its own time, which the lift after a handoff reads, stays), so
        expire_marks doesn't end it at once. Once per handoff (bot_handback). Under bot_lock."""
        with self.bot_lock:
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
            # A handoff happened since every mark older than its opening: a read without the check lifts those
            # (mark_bot_check), whether or not a call met the handoff while it was open. A mark made after it opened
            # has a later time and isn't.
            self.handoff_seen = max(self.handoff_seen, rec["opened"])
            for wid, (kind, pid, t) in list(self.bot_marks.items()):
                start = self.mark_start(wid)          # a hand-back that kept it restarted its life there
                if t > at or rec["opened"] - start > BOT_MARK_MAX_S or now - at > BOT_MARK_MAX_S:
                    continue
                seen = self.bot_seen.get(wid)
                if not seen or seen["kind"] != kind or seen["matches"] is None:
                    self._remember(self.bot_missed, wid, at, MAX_SEEN)
                    self.bot_life[wid] = max(start, at)   # it stays marked: its 30 minutes from the hand-back
                    self.note(f"bot check: the person handed the computer back, but no whole read showed the check in "
                              f"window {wid}: it stays marked", kind="bot check")
                    continue
                self.drop_mark(wid)                   # what it showed is the clearance's now: a new mark needs its own
                while len(self.bot_cleared) >= MAX_SEEN and wid not in self.bot_cleared:
                    self.drop_clearance(next(iter(self.bot_cleared)))
                self._remember(self.bot_cleared, wid, {"kind": kind, "pid": pid, "at": at, "title": seen["title"],
                                                       "site": seen["site"], "matches": seen["matches"],
                                                       "mode": self.bot_mode, "since": now}, MAX_SEEN)
                self.note(f"bot check: the person handled the check in window {wid} (they handed the computer back)",
                          kind="bot check")

    def call_specs(self, name, args):
        """The target specs of every part of an acting call, by bot_target's rules: run_steps' steps (step_windows) and
        the batch's own, each drag of parallel_mouse_drag, a page tool's window (page_window), else the call's own.
        UNPLACED for a part the hub can't place (a page tool's target it didn't see bound, a drag with no window, input
        that names none: placed). None for letting go of a held button (lets_go), nor for a batch that does only that."""
        if name == "run_steps":
            parts = self.call_parts(name, args)
            idle = parts and all(lets_go(t, a) for t, a, _w, _b in parts)
            return [w for _t, _a, wins, _b in parts for w in wins] + (
                [window_keys(args)] if names_target(args) and not idle else [])
        if name == "parallel_mouse_drag":
            return drag_specs(args) + ([window_keys(args)] if names_target(args) else [])
        if name in PAGE_TOOLS:
            w = self.page_window(args)
            return [{"window_id": w} if _int(w) else UNPLACED]
        return placed(name, args, [window_keys(args)])

    def call_parts(self, name, args):
        """[(tool, args, specs, batch)]: each part of an acting call that acts (each run_steps step, by step_windows,
        with its batch's args), with the specs it could reach (call_specs)."""
        if name == "run_steps":
            return [(t, a, placed(t, a, wins), args) for _i, t, a, wins in self.step_windows(args)]
        return [(name, args, self.call_specs(name, args), None)]

    def token_unplaced(self, spec):
        """Whether a spec's element token is one the hub can't place: not a token, or its read unknown (out of the
        hub's memory) or of no window. It could be any window's."""
        tok = spec.get("element_token")
        if tok in (None, ""):
            return False
        m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
        snap = self.snapshots.get(m.group(1)) if m else None
        return snap is None or not _int(snap[1])

    def bot_snapshot(self, name):
        """What an acting call's bot check is decided on, as one snapshot taken under bot_lock: (marks, cleared, rows)
        (copies of bot_marks, bot_cleared and bot_rows), or None when there's nothing to decide on. Under the lock
        first: a hand-back applied, marks past their life ended, clearances that no longer hold ended. Then the window
        list is asked for without the lock (named_record: one record, its list, completeness and time read from it
        alone): a request to the driver, whose answer comes on the reader that marks reads under it. Under the lock
        again, a window the list doesn't show is gone, but only for a mark or clearance that was there before the
        request, is unchanged since and was recorded before the list was asked for (the record's asked_at); anything
        newer stays. The snapshot is taken in that same hold, so a window moving from cleared to marked meanwhile is in
        one of the two (bot_target, bot_cleared_target decide on it alone). In it, a window whose process no read said
        has the one the list shows; None stays when the list doesn't say either, and counts as any. None too for a call
        the bot check doesn't look at: a read, or one of NOT_LOOKED_AT."""
        if name in READ_ONLY or name in NOT_LOOKED_AT:
            return None
        now = time.time()
        with self.bot_lock:
            self.bot_handed_back(now)
            self.expire_marks(now)                    # 30 minutes on, it's no longer the check that was seen
            for w, c in list(self.bot_cleared.items()):
                if not self.clearance_holds(w, c, now):
                    self.drop_clearance(w)
            if not self.bot_marks and not self.bot_cleared:
                return None
            before = (dict(self.bot_marks), dict(self.bot_cleared))
        rec = self.named_record()                     # one record: the list, whether it's whole, when it was asked for
        listed = rec.asked_at if rec.windows is not None and rec.complete else None
        with self.bot_lock:
            if listed is not None:
                ids = {w["window_id"] for w in rec.windows}
                for w, m in before[0].items():
                    if w not in ids and self.bot_marks.get(w) == m and m[2] < listed:
                        self.drop_mark(w)                     # the window has gone (closed, or a new runtime)
                for w, c in before[1].items():
                    if w not in ids and self.bot_cleared.get(w) is c and c.get("since", now) < listed:
                        self.drop_clearance(w)                # the window has gone (closed, or a new runtime)
            if not self.bot_marks and not self.bot_cleared:
                return None
            of = {w["window_id"]: w["pid"] for w in rec.windows or () if _int(w.get("pid"))}
            return (collections.OrderedDict((w, m if _int(m[1]) else (m[0], of.get(w), m[2]))
                                            for w, m in self.bot_marks.items()),
                    collections.OrderedDict((w, c if _int(c["pid"]) else dict(c, pid=of.get(w)))
                                            for w, c in self.bot_cleared.items()),
                    dict(self.bot_rows))

    def bot_target(self, name, args, marks):
        """(window id, kind) of a marked window (marks: bot_marks as bot_snapshot took it) an acting call could reach,
        else None: a window_id, an element token's window (whatever window_id says), a pid with a marked window (any pid,
        when nothing says whose window it is), or an app or title that could resolve to one (every match, off-screen ones
        too); a part it can't place (call_specs, input that names no window among them; an element token whose read it
        can't place; a name it can't resolve against a whole window list), pixel input aimed at the desktop
        (desktop_pixels) and a script or a replay (SCRIPT_TOOLS) reach every marked window."""
        if not marks:
            return None
        first = next(iter(marks.items()))
        if name in SCRIPT_TOOLS:
            return first[0], first[1][0]              # a script can reach any window: the hub can't place its calls
        if any(desktop_pixels(t, a, batch) for t, a, _s, batch in self.call_parts(name, args)):
            return first[0], first[1][0]              # pixel input on the desktop lands on whatever window is there
        for spec in self.call_specs(name, args):
            if not isinstance(spec, dict):
                continue
            if spec is UNPLACED or self.token_unplaced(spec):
                return first[0], first[1][0]
            wins = self.spec_windows(spec)
            if wins:
                for w in wins:
                    if w in marks:
                        return w, marks[w][0]
                continue
            pid = spec.get("pid")
            if _int(pid):
                for w, (kind, mpid, _t) in marks.items():
                    if mpid is None or mpid == pid:
                        return w, kind
            if any(isinstance(spec.get(k), str) and spec.get(k).strip() for k in ("app", "window")):
                rec = self.named_record()
                found = self.resolve_named(spec, every=True, rec=rec)
                if found is None or not rec.complete:
                    return first[0], first[1][0]      # the list can't say which window that is: it could be a marked one
                for w in found:
                    if w["window_id"] in marks:
                        return w["window_id"], marks[w["window_id"]][0]
        return None

    def spec_windows(self, spec):
        """The windows a spec names: its window_id, and its element token's own read's window (both count: the driver
        acts on the token's element whatever window_id says)."""
        out = []
        if _int(spec.get("window_id")):
            out.append(spec["window_id"])
        tok = spec.get("element_token")
        m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
        snap = self.snapshots.get(m.group(1)) if m else None
        if snap and _int(snap[1]):
            out.append(snap[1])
        return list(dict.fromkeys(out))

    def bot_cleared_target(self, name, args, cleared, rows):
        """(window id, kind, why, when the person handled it) when an acting call could reach the widget of a check the
        person handled (cleared, rows: bot_cleared and bot_rows as bot_snapshot took them), else None. Each part of the
        call (each run_steps step, by step_windows) is placed by bot_target's rules (cleared_reach), and what it does
        there decides (cleared_why); pixel input aimed at the desktop could land anywhere, so it counts for every
        cleared window, and so do a script and a replay (SCRIPT_TOOLS)."""
        if not cleared:
            return None
        w, c = next(iter(cleared.items()))
        if name in SCRIPT_TOOLS:
            return w, c["kind"], "unclear", c["at"]   # its calls can't be placed or told apart from the widget
        for tool, a, specs, batch in self.call_parts(name, args):
            if desktop_pixels(tool, a, batch):
                return w, c["kind"], "pixels", c["at"]
            for spec in specs:
                for cw in self.cleared_reach(spec, cleared):
                    why = self.cleared_why(cw, tool, a, rows)
                    if why:
                        cc = cleared[cw]
                        return cw, cc["kind"], why, cc["at"]
        return None

    def cleared_reach(self, spec, cleared):
        """The cleared windows (cleared: bot_cleared as this call is decided on) a target spec could reach, by
        bot_target's rules: its window_id and its element token's window (spec_windows), else the windows of its pid and
        those an app or title could resolve to. A token whose read the hub can't place (token_unplaced), a name it can't
        resolve against a whole window list, or a part it can't place (UNPLACED) could be any of them."""
        if not isinstance(spec, dict):
            return []
        if spec is UNPLACED or self.token_unplaced(spec):
            return list(cleared)
        wins = self.spec_windows(spec)
        if wins:
            return [w for w in wins if w in cleared]
        out = []
        pid = spec.get("pid")
        if _int(pid):
            out += [w for w, c in cleared.items() if c["pid"] is None or c["pid"] == pid]
        if any(isinstance(spec.get(k), str) and spec.get(k).strip() for k in ("app", "window")):
            rec = self.named_record()
            found = self.resolve_named(spec, every=True, rec=rec)
            if found is None or not rec.complete:
                return list(cleared)
            out += [w["window_id"] for w in found if w["window_id"] in cleared]
        return list(dict.fromkeys(out))

    def cleared_why(self, wid, tool, a, rows):
        """Why a call (or step) of tool with args a, reaching window wid whose check the person handled, is refused, or
        None: "widget" for an element token on one of the widget's rows (as the whole read that handed the token out
        showed them: bot_rows, botcheck.widget_rows); "pixels" for pixel input (the hub can't tell where the widget is)
        and a click with neither a point nor an element (it lands wherever the pointer is); "unclear" for an element
        named any other way (a role, name, index or page ref: a page tool's input there), a token from a read the hub
        didn't see whole showing the check or a row that read couldn't place, set_value with no element, or a tool the
        hub doesn't know. Scrolling and pointer moves (FREE_TOOLS, a page's scroll), keys sent to the focused element, a
        menu (it isn't in the page), and navigating or answering a page's dialog stay allowed: those aren't policed
        (SECURITY.md "Human checks on screen"). rows: bot_rows as this call is decided on (bot_cleared_target's
        snapshot)."""
        if tool in FREE_TOOLS or not isinstance(a, dict):
            return None
        if tool in PAGE_TOOLS:
            if tool not in PAGE_INPUT or (tool == "browser_pointer" and a.get("action") == "scroll"):
                return None
            if any(a.get(k) is not None for k in POINT_KEYS):
                return "pixels"
            if tool == "browser_type" and all(a.get(k) in (None, "") for k in ("ref", "destination_ref")):
                return None                           # keys to the focused element
            return "unclear"
        if tool in POINTER_TOOLS or any(a.get(k) is not None for k in POINT_KEYS):
            return "pixels"
        t = a.get("target") if isinstance(a.get("target"), dict) else None
        named = (any(a.get(k) not in (None, "") for k in ELEMENT_KEYS)
                 or (t is not None and t.get("kind") not in ("window", "desktop")))
        tok = a.get("element_token")
        if tok not in (None, ""):
            m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
            seen = rows.get(m.group(1)) if m else None
            if seen is None or seen[0] != wid:
                return "unclear"
            why = botcheck.row_verdict(seen[1], int(tok.rsplit(":", 1)[1]))
            if why:
                return why
            return "unclear" if named else None
        if named:
            return "unclear"
        if tool in KEY_TOOLS:
            return None
        if tool in CLICK_TOOLS:
            return "pixels"
        return None if tool == "invoke_menu" else "unclear"


def window_of(sc, args):
    """The window a read is of: its structured part's window_id, else the call's; None when neither is one. A boolean
    is an int to Python, never a window id: one in the structured part doesn't hide the call's."""
    for wid in (sc.get("window_id"), args.get("window_id")):
        if isinstance(wid, int) and not isinstance(wid, bool):
            return wid
    return None


def whole_read(args, res):
    """A read of the whole window: no query, no since, its tree asked for, not an error, and not an element list alone
    (the tree also has the rows that can't be acted on)."""
    sc = structured(res)
    return (args.get("query") in (None, "") and args.get("since") in (None, "")
            and args.get("include_accessibility_tree", True) is not False and not res.get("isError")
            and (sc.get("elements") is None or sc.get("tree_markdown") is not None))


def full_read(args, res):
    """Whether a read shows all of its window: no query, diff or cap, nothing left out by the driver's own count
    (secretmask.read_problem), and the tree there."""
    return isinstance(structured(res).get("tree_markdown"), str) and secretmask.read_problem(args, res) is None


def structured(res):
    """A read's structured part, or nothing when it isn't an object."""
    sc = res.get("structuredContent")
    return sc if isinstance(sc, dict) else {}


def window_reads(r):
    """The reads of a window in an answer (r: hubguards.Result), as the VM sent them: a get_window_state's own; what a
    run_steps batch observed, which the driver reads after a step that failed too; and each window's state a run_script
    returned (what it returned, or what's right inside that), at most MAX_SCRIPT_READS and one more. A batch observes
    what changed, in at most 250 rows, unless told otherwise: it's a read of the whole window only when nothing was left
    out (full_read). What a script asked the driver for isn't known: never."""
    args, res = r.args, r.res
    if r.tool == "get_window_state":
        return [WindowRead(window_of(r.sc, args), args.get("pid"), res, whole_read(args, res), not res.get("isError"),
                           full=full_read(args, res))]
    if r.tool == "run_script":
        value = r.sc.get("value")
        inside = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
        states = (st for st in itertools.chain((value,), inside) if isinstance(st, dict) and _int(st.get("window_id"))
                  and (st.get("tree_markdown") is not None or st.get("tree_diff") is not None
                       or isinstance(st.get("elements"), list)))
        return [WindowRead(st["window_id"], st.get("pid"), {"structuredContent": st}, False, False)
                for st in itertools.islice(states, MAX_SCRIPT_READS + 1)]
    seen = r.sc.get("observation") if r.tool == "run_steps" else None
    if seen is None or (isinstance(seen, dict) and seen.get("ok") is False):
        return []                                 # (nothing was read)
    state, content = (seen.get("state") if isinstance(seen, dict) else seen), res.get("content")
    # The answer's first text is the batch's own (what each step did, by the elements' names); the read's follow it.
    read = {"content": content[1:] if isinstance(content, list) else content, "structuredContent": state}
    asked = args.get("observe") if isinstance(args.get("observe"), dict) else {}
    st = structured(read)
    whole = full_read(asked, read)
    wid = window_of(st, {**args, **asked})
    # Whose window it is, when the read doesn't say: the process observe names, or the batch's own when it's the batch's
    # window (a step, or observe, can have gone on to another program's). Else nobody said (bot_snapshot asks the list).
    says = asked if "pid" in asked else args if wid == window_of({}, args) else {}
    return [WindowRead(wid, st.get("pid"), read, whole, False, named=says.get("pid"), full=whole)]


def drag_specs(args):
    """parallel_mouse_drag's drags, each as a target spec by its window_id (UNPLACED for one without a window id)."""
    drags = args.get("drags") if isinstance(args, dict) else None
    out = []
    for d in drags if isinstance(drags, list) else []:
        out.append({"window_id": d["window_id"]} if isinstance(d, dict) and _int(d.get("window_id")) else UNPLACED)
    return out or [UNPLACED]


def places(spec):
    """Whether a target spec names something the hub can place: a window, an element token, a process, a program or a
    title."""
    return (_int(spec.get("window_id")) or _int(spec.get("pid")) or spec.get("element_token") not in (None, "")
            or any(isinstance(spec.get(k), str) and spec[k].strip() for k in ("app", "window")))


def lets_go(tool, a):
    """Whether a call or step (its tool and args) lets go of a held mouse button where the button is: with no point it
    moves and presses nothing. A button that was down when the check came up mustn't stay down while the person does it."""
    t = a.get("target") if isinstance(a, dict) else None
    return tool == "mouse_button_up" and isinstance(a, dict) and not any(
        isinstance(d, dict) and d.get(k) is not None for d in (a, t) for k in POINT_KEYS)


def placed(tool, a, specs):
    """The target specs of a call or step (its tool and args), or UNPLACED for input that names no window: keys on the
    desktop, a held button moved or let go at a point, a step with no window. It lands wherever the focus or the pointer
    is. A desktop target counts as that whatever window stands beside it. Letting go of a button (lets_go) has none."""
    if lets_go(tool, a):
        return []
    t = a.get("target") if isinstance(a, dict) else None
    if tool in UNAIMED_INPUT and (isinstance(t, dict) and t.get("kind") == "desktop" or not any(map(places, specs))):
        return [UNPLACED]
    return specs


def unaimed(hub, name, args):
    """Whether part of a call is input that isn't aimed at one window: on the desktop, or naming none."""
    return any(desktop_pixels(t, a, batch) or t in UNAIMED_INPUT and UNPLACED in specs
               for t, a, specs, batch in hub.call_parts(name, args))


HOLD_ALL = float("-inf")           # open_captcha when the handoff record can't be asked: no mark ends (fails closed)


def open_captcha(now):
    """The opening time of the captcha handoff open now, which a mark's age is measured at while it's open; None when
    there's none; HOLD_ALL (every mark held: it fails closed) for a handoff record that can't be read, which reads as
    open until its deadline, and when the record can't be asked. A handoff that ended (done, cancelled, timed out)
    holds nothing."""
    try:
        rec = owners.open_handoff(now)
    except Exception:
        return HOLD_ALL
    if rec and rec.get("unreadable"):
        return HOLD_ALL                           # its opening isn't known (that time is the file's): hold every mark
    if rec and rec.get("why") == "captcha":
        opened = rec.get("opened")
        return opened if isinstance(opened, (int, float)) and not isinstance(opened, bool) else HOLD_ALL
    return None


def mark_ended(t, now, opened):
    """Whether a mark made (or restarted) at t has ended by now: BOT_MARK_MAX_S on, unless a captcha handoff that opened
    within BOT_MARK_MAX_S of it is still open (opened: open_captcha's answer), as bot_handed_back measures it."""
    if now - t <= BOT_MARK_MAX_S:
        return False
    return opened is None or opened - t > BOT_MARK_MAX_S


def desktop_pixels(tool, a, batch=None):
    """Pixel input aimed at the desktop (scope or coordinate frame "desktop", or a desktop target), in this call or
    its batch, a click with no point there included: it lands on whatever window is there."""
    if tool in FREE_TOOLS or lets_go(tool, a) or not isinstance(a, dict):
        return False
    t = a.get("target") if isinstance(a.get("target"), dict) else None
    scope = a.get("scope") or (batch or {}).get("scope")
    desktop = (scope == "desktop" or a.get("coordinate_frame") == "desktop"
               or (t is not None and t.get("kind") == "desktop"))
    return desktop and (tool in POINTER_TOOLS or tool in CLICK_TOOLS or any(a.get(k) is not None for k in POINT_KEYS))


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def gate(hub, call):
    """ACTING: an acting call that could reach a window marked for a human check is refused, and so is one that could
    reach the widget of a check the person handled (bot_cleared_target); both decided on one snapshot (bot_snapshot).
    The few that press nothing in a window aren't looked at (NOT_LOOKED_AT)."""
    name, args = call.name, call.args
    snap = hub.bot_snapshot(name) if hub.bot_mode == "on" else None
    if snap is None:
        return None
    marks, cleared, rows = snap                  # one snapshot: a window is marked or cleared in it, never neither
    hit = hub.bot_target(name, args, marks) if marks else None
    if hit:
        return Refusal(botcheck.refusal(hit[1], hit[0], hub.host_of(call.client), unaimed=unaimed(hub, name, args)),
                       {"code": "bot_check", "effect": "refused", "window_id": hit[0], "kind": hit[1],
                        "hint": BOT_CHECK_HINT})
    near = hub.bot_cleared_target(name, args, cleared, rows) if cleared else None
    if near:
        wid, kind, why, at = near
        return Refusal(botcheck.cleared_refusal(kind, wid, at, why, hub.host_of(call.client)),
                       {"code": "bot_check", "effect": "refused", "window_id": wid, "kind": kind, "reason": why,
                        "handled_at": int(at), "hint": CLEARED_HINTS.get(why, CLEARED_HINTS["unclear"])})
    return None


def say_unchecked(hub, r, wid):
    """The answer says that its read of window wid wasn't checked; a mark the window has stays."""
    held = hub.bot_marks.get(wid) if wid is not None else None
    now = time.time()
    start = max(held[2], hub.bot_life.get(wid, held[2])) if held else 0.0
    if held and now - start > BOT_MARK_MAX_S and mark_ended(start, now, open_captcha(now)):
        held = None                               # past its life: the next read or call ends it (expire_marks)
    hub_notes.add(r.res, botcheck.unchecked_note(wid, held[0] if held else None, hub.host_of(r.client)), front=True)


def mark_failed(hub, r):
    """mark's failure step (run_each): the answer says it wasn't checked, for the window it's of when it's of one."""
    say_unchecked(hub, r, r.bot_reads[0].wid if r.bot_reads and len(r.bot_reads) == 1 else window_of(r.sc, r.args))


def look(hub, r):
    """RESULT, first: the bot check looks at each window read in the answer (window_reads) as the VM sent it (masked at
    MESSAGE), before any step reshapes it: the hidden-text marks and the hub's notes put a list where the VM's content
    wasn't one, which would look like a read the check could read. mark decides on what this saw (r.bot_reads: each with
    its scan, botcheck.scan's (kind, checked, matches), and its rows, the check's widget rows in a whole tree,
    botcheck.widget_rows); when this doesn't run or fails, mark counts the reads as unchecked."""
    if hub.bot_mode != "off" and not r.orphan:
        reads = window_reads(r)
        for i, read in enumerate(reads[:MAX_SCRIPT_READS]):    # (one past that stays unlooked at, and says so)
            sc = structured(read.res)
            tree = sc.get("tree_markdown") if read.whole and sc.get("tree_diff") is None else None
            reads[i] = read._replace(scan=botcheck.scan(read.res, bare=r.tool == "run_script"),
                                     rows=botcheck.widget_rows(tree) if isinstance(tree, str) else None)
        r.bot_reads = reads
    return None


@fails_closed(mark_failed)
def mark(hub, r):
    """RESULT: a window read that shows a human check: the note, the event, the mark (or the mark lifted), as look saw
    the read. Each read in the answer on its own: when it fails on one, the answer says that one wasn't checked, unless
    it was decided (r.decided) by then, and the reads after it are still looked at. When saying so fails, this step has
    failed (run_each)."""
    if hub.bot_mode != "off" and not r.orphan:
        for read in window_reads(r) if r.bot_reads is None else r.bot_reads:
            r.decided.discard(name_of(mark))
            try:
                hub.mark_bot_check(r, read)
            except Exception as e:                # (logged as run_each does: the exception's type, never its text)
                decided = name_of(mark) in r.decided
                hub.note(f"{name_of(mark)} failed ({type(e).__name__})" + (" after its check was made" if decided else "")
                         + "; the reads after it are still looked at", kind="result step failed")
                if not decided:
                    say_unchecked(hub, r, read.wid)
    return None
