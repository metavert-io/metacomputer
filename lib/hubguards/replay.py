"""Uncertain outcomes are reconciled, never replayed (REPLAY_GUARD; SECURITY.md "Uncertain outcomes").

An acting call can end without anyone knowing whether it took effect: the driver says it couldn't confirm it (its
structured effect, the fixed words of a run_steps step's message where there's none, or a batch step that failed once
its input could have gone out: its action or expect phase), the call ended in an error
after it may have reached the driver (the driver's own, or a check of the hub's that rewrote its answer), its answer
never arrived (the driver connection dropped, the answer was too complex for the hub or was withheld), its client gave
up on it (cancelled, or went away), or the hub stopped with it in flight. A call still running past the hub's deadline
counts as uncertain while it runs, and its answer then decides. Sending the same input again "to make sure" can do it
twice: a second paste, a second order, Return on the next screen. So after an uncertain outcome on a window, the same
acting call there (a call, or a run_steps step, with the same tool and arguments) is refused until a read of that
window, which is how the agent finds out whether the first one acted. The uncertain result itself says so in a hub
note. REPLAY_GUARD=note: the notes, and a note on the call sent again instead of a refusal; off: neither.

"The same call" is a keyed hash: an HMAC with a key this process draws at random, over the tool and its arguments in
canonical form, without the window they're aimed at (that's where the mark is), session labels or delivery options.
No argument is kept in clear, and the hashes mean nothing to another process. Covered: typing, clicks (by element
token, role and name, or pixels), keys other than navigation, invoke_menu, set_value, and the page tools' click and
type. Navigation keys (arrows, Tab, Page Up/Down, Home, End, alone or with Shift or Ctrl) and scroll are exempt: their
repeats are deliberate (a list stepped through), and a doubled one moves a position or the focus, nothing more.

A mark is kept per place (replay_units): each window it could be on, a browser tab bound to none of them, a process
with no window named, or a place the hub can't name (ANY), each ended by its own read. What counts as a read
(READ_TOOLS): get_window_state, verify_state, get_browser_state (the tabs it names or reports too), zoom and
get_desktop_state (every place), each answered without an error to a client still waiting for it, from when it was
sent; inside a batch, its observe, a zoom written after its last action (the one read step the driver runs: it skips
a read between actions, batch_steps.reads_run), and a check (expect, wait_for) after the step on its window.
get_accessibility_tree (a list of processes and windows), list_windows and
parse_visual_regions (it parses an earlier capture) show no window's current contents, so they don't count.

For the hub's own restart, each covered call leaves a small marker in the hub's state folder (RUN_DIR/hub/inflight/:
when it was sent and which windows and processes it could reach, nothing of its arguments) while it's in flight; a hub
that starts and finds one younger than REPLAY_MARK_MAX_S marks those places for any covered call, from every client,
until a read. A marker it can't read or make sense of marks every place (fails closed)."""
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import threading
import time

import hub_notes
import pacing
from hubguards import Refusal, fails_closed, name_of
from hubguards.targets import TOKEN_RE, _num, window_keys

REPLAY_CODE = "uncertain_outcome_replay"
REPLAY_HINT = "read the window and check whether the earlier call took effect; if it did, don't send it again"
REPLAY_MARK_MAX_S = 1800           # an uncertain outcome's mark, a running call's, a restart marker: at most this long
REPLAY_DEADLINE_S = 120.0          # a covered call still running this long after it was sent counts as uncertain
REPLAY_RECORD_RETRY_S = 5.0        # records waiting for the driver connection: tried again this often
MAX_REPLAY_MARKS = 256             # marks kept (oldest out first)
MAX_REPLAY_READS = 1024            # windows, pids and tabs whose last read is remembered
MAX_REPLAY_TABS = 256              # a browser target id -> the window get_browser_state bound it to
MAX_REPLAY_RECORDS = 64            # action-log records waiting for the driver connection
MARKER_RE = re.compile(r"[0-9a-f]{16}\.json")
MARKER_TMP_RE = re.compile(r"\.tmp-[0-9a-f]{16}")   # a marker being written (renamed into place once it's whole)
MARKER_VERSION = 2
MARKER_MAX_BYTES = 4096
MARKER_MAX_PLACES = 64
MARKER_MAX_PIDS = 8
# The tools whose repeat can double an effect (the measurement behind this: the PR's notes; SECURITY.md).
COVERED = {"type_text", "click", "double_click", "right_click", "press_key", "hotkey", "invoke_menu", "set_value",
           "browser_click", "browser_type"}
KEY_TOOLS = {"press_key", "hotkey"}
UNCERTAIN_EFFECTS = {"unverifiable", "suspected_noop", "partial"}
# The driver's own words for an outcome it couldn't confirm (Cua Driver 0.53.0), read only where its answer has no
# structured effect (a run_steps step's message, a failed batch's lines), and only in its fixed forms: "...); not
# verified — confirm with a screenshot", "dispatched, not verified —", "so no pointer was moved. Not verified —..."
# (cut short too), "the scroll position is not verified, so confirm", "— the write may not have committed.", and its
# effect names. Quoted parts (element names, the VM's words) are taken out first, line by line (strip_line).
UNCERTAIN_WORDS = re.compile(
    r"(?i)(?:\);|\bdispatched,|\bwas moved\.|\bposition is)\s+not verified(?=\s*(?:—|–|-{1,2}|\.{3}|…)|,\s*so confirm\b)"
    r"|— the write may not have committed\."
    r"|\bunverifiable\b|\bdid not settle\b|\bsuspected_noop\b")
# The driver puts a name inside "..." as it is, without escaping it: a quote pairs only within its line, and a
# backslash is no escape. A line left with a quote it can't pair (a name holding one: 15" Laptop) can't be read.
QUOTED = re.compile(r'"[^"\n]*"|“[^”\n]*”')
# Where a batch's read begins, on a line of the driver's own after its step lines, in one of its forms (Cua Driver
# 0.53.0): "observation: ..." (the batch's observe) or "recovery read: window N ..." (the read after a failed step).
# What follows is the VM's text: never a step line, and its quotes are its own (they needn't pair); the driver's
# words still count there (unsure_line). Only a batch's text has one.
READ_HEAD = re.compile(r"observation: (?:get_window_state (?:ok|ERROR)\b|full read \(|changed since s\w+: \d+ added|"
                       r"no change since s\w+ \(below\))|recovery read: window \d+ ")
# A failed batch's answer (no structured steps): its first line, then one line per step that ran, "N. tool ok:
# message", and the failing one "N. tool ERROR (phase): reason", the phase where it failed: wait_for and find before
# anything was sent, action while it was being sent, expect after it was. A batch the driver refused as a whole:
# nothing ran.
FAILED_BATCH_HEAD = re.compile(r"run_steps: step (\d{1,3}) of (\d{1,3}) failed; (\d{1,3}) step\(s\) ran before it, "
                               r"(\d{1,3}) not run")
REJECTED_HEAD = re.compile(r"run_steps rejected before running anything")
FAILED_BATCH_LINE = re.compile(r"(\d{1,3})\. ([a-z_]{1,40}) (ok:|ERROR\b)(.*)")
FAILED_PHASE = re.compile(r" \((wait_for|find|action|expect)\):")
NOTHING_SENT = ("wait_for", "find")             # the phases that fail before the step's input goes out
# What doesn't make two calls different: where they're aimed (the mark's place), the session label, how the input
# is delivered, and a step's own checks.
IGNORED = {"session", "delivery_mode", "foreground_fallback", "delay_ms", "timeout_ms", "pid", "window_id", "app",
           "window", "target", "scope", "target_id", "input_route", "tool", "args", "expect", "wait_for", "observe"}
NAV_KEYS = {"up", "down", "left", "right", "tab", "iso_left_tab", "page_up", "page_down", "home", "end", "kp_up",
            "kp_down", "kp_left", "kp_right", "kp_page_up", "kp_page_down", "kp_prior", "kp_next", "kp_home",
            "kp_end", "arrowup", "arrowdown", "arrowleft", "arrowright"}
NAV_MODIFIERS = {"shift", "ctrl"}
MODIFIERS = {"shift", "ctrl", "alt", "super", "hyper", "mod1", "mod4", "fn"}
KEY_ALIASES = {"enter": "return", "kp_enter": "return", "esc": "escape", "control": "ctrl", "ctrl_l": "ctrl",
               "ctrl_r": "ctrl", "control_l": "ctrl", "control_r": "ctrl", "shift_l": "shift", "shift_r": "shift",
               "alt_l": "alt", "alt_r": "alt", "option": "alt", "opt": "alt", "cmd": "super", "command": "super",
               "win": "super", "meta": "super", "super_l": "super", "super_r": "super", "meta_l": "super",
               "meta_r": "super", "pageup": "page_up", "prior": "page_up", "pagedown": "page_down", "next": "page_down",
               "pgup": "page_up", "pgdn": "page_down", "del": "delete", "bksp": "backspace", "back_space": "backspace"}
ANY = ("any",)                     # a place the hub can't name (the desktop, a window named by app or title, none)
# The reads that end a mark (the module's docstring says what counts, and why the other read-only tools don't).
READ_TOOLS = {"get_window_state", "verify_state", "get_browser_state", "zoom", "get_desktop_state"}
STEP_READS = READ_TOOLS | {"screenshot"}   # a read written as a batch step (batch_steps.read_step's), when it runs
MISSING = {"ok": False, "unsure": True, "win": None}   # a step the driver's answer doesn't account for: can't tell


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _time(v):
    return _num(v) and math.isfinite(v)


def key_name(k):
    k = str(k).strip().lower()
    return KEY_ALIASES.get(k, k)


def keys_of(a):
    """(modifiers, keys) a press_key or hotkey sends, by the names above ("ctrl+s", ["ctrl", "s"] and modifiers alike)."""
    names = []
    for v in (a.get("modifiers"), a.get("keys"), a.get("key")):
        if isinstance(v, str):
            v = re.split(r"[+\s]+", v)
        if isinstance(v, list):
            names += [key_name(x) for x in v if str(x).strip()]
    return sorted({k for k in names if k in MODIFIERS}), [k for k in names if k not in MODIFIERS]


def exempt(tool, a):
    """A navigation key: its repeats are deliberate, and doubled it moves a position or the focus."""
    if tool not in KEY_TOOLS:
        return False
    mods, keys = keys_of(a)
    return bool(keys) and all(k in NAV_KEYS for k in keys) and set(mods) <= NAV_MODIFIERS


def covered(tool, a):
    return tool in COVERED and isinstance(a, dict) and not exempt(tool, a)


def _canon(v, depth=0):
    if depth > 8:
        return "…"
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, list):
        return [_canon(x, depth + 1) for x in v[:256]]
    if isinstance(v, dict):
        return {str(k): _canon(x, depth + 1) for k, x in v.items()}
    return type(v).__name__


def act_form(tool, a):
    """The canonical form of an act, what its hash is over: the tool (press_key and hotkey alike) and its arguments
    without IGNORED; a key's names as keys_of reads them."""
    body = {k: v for k, v in a.items() if k not in IGNORED}
    family = tool
    if tool in KEY_TOOLS:
        family = "key"
        for k in ("key", "keys", "modifiers"):
            body.pop(k, None)
        body["mods"], body["keys"] = keys_of(a)
    return json.dumps([family, _canon(body)], sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def overlaps(a, b):
    """Could two sets of places be the same window? By windows when both name one, else by browser tab, else by pid;
    a place the hub can't name (ANY), or no common way to compare, counts as the same."""
    if ANY in a or ANY in b:
        return True
    for kind in ("w", "tab", "pid"):
        x, y = {p for p in a if p[0] == kind}, {p for p in b if p[0] == kind}
        if x and y:
            return bool(x & y)
    return True


def strip_line(line):
    """(one line of the driver's text with its quoted parts (element names, a field's words: the VM's) taken out,
    whether every quote in it paired)."""
    s, n = QUOTED.subn('""', line)
    return s, s.count('"') == 2 * n and "“" not in s and "”" not in s


def read_head(line):
    """Is this line, of a batch's text, where its read begins (READ_HEAD, at the start of the line, quotes paired)?"""
    return READ_HEAD.match(line) is not None and strip_line(line)[1]


def unsure_line(line, read=False):
    """Does one line leave an outcome uncertain? A line of the driver's own: its words outside quoted names, or a quote
    it can't pair (its words can't be told from a name's). A line of a batch's read (read: the VM's text, or the rest of
    a step's name that holds a line in READ_HEAD's form): its quotes needn't pair, and its words count outside quoted
    names when every quote pairs, anywhere when one doesn't."""
    s, clean = strip_line(line)
    if read:
        return UNCERTAIN_WORDS.search(s if clean else line) is not None
    return not clean or UNCERTAIN_WORDS.search(s) is not None


def uncertain_words(text, batch=False):
    """Does the driver's text leave an outcome uncertain (unsure_line), read line by line? batch: a batch's text with
    no step lines, whose read begins at its first line, after the first, in READ_HEAD's form; a step's message or a
    call's own answer has no read."""
    if not isinstance(text, str):
        return False
    read = False
    for i, line in enumerate(text.split("\n")):
        read = read or (batch and i > 0 and read_head(line))
        if unsure_line(line, read):
            return True
    return False


def step_lines(text, final):
    """A batch's step lines ("N. tool ok: message", "N. tool ERROR (phase): reason") by step index: {index: [[tool,
    "ok:" or "ERROR", the rest of its line, sure]]}, each line read on its own (strip_line); {} when it has none; None
    when it isn't one whole sequence (unclear: every covered step uncertain). final: the index of the step whose line
    comes last (the failing step, or the batch's last). Clear only when (a) its step lines are numbered from 1 up, each
    once and in order (no step 0, none repeated or skipped), (b) the last of them is final + 1's (so none goes past
    it), (c) the read begins only after that line (or after the first line, with no step lines), and (d) no
    step-shaped line comes after the read begins. A step's
    name can hold anything, a line break and lines shaped like the driver's included, so the text is taken only when
    its whole shape is the driver's. The lines after a step line, up to the next one, are that step's too: it isn't
    sure when one of them leaves the outcome uncertain (unsure_line). The read begins at the first line, after the
    first, in READ_HEAD's form; its words count for the step before it."""
    out, last, read = {}, None, False
    for i, line in enumerate(text.split("\n")):
        s, clean = strip_line(line)
        x = FAILED_BATCH_LINE.fullmatch(s if clean else line)
        if read and x:
            return None                                                   # (d) a step-shaped line in the read
        if not read and i > 0 and read_head(line):
            if last is not None and last != final:
                return None                                               # (c) the read before the last step's line
            read = True
        if read:
            if last is not None and unsure_line(line, read=True):
                out[last][-1][3] = False
            continue
        if x:
            k = int(x.group(1)) - 1
            if k != (0 if last is None else last + 1):
                return None                                               # (a) a step line out of turn
            last = k
            out[k] = [[x.group(2), x.group(3), x.group(4), True]]
        elif last is None:
            continue
        if unsure_line(line):
            out[last][-1][3] = False
    if not read and last is not None and last != final:
        return None                                                       # (b) the last step's line missing
    return out


def _where(places):
    ws = sorted(p[1] for p in places if p[0] == "w")
    if len(ws) == 1:
        return f"window {ws[0]}"
    if ws:
        return "windows " + ", ".join(str(w) for w in ws[:4])
    if any(p[0] == "tab" for p in places):
        return "that browser tab"
    return "the window"


def _what(items):
    """'this call', or 'step 2 (hotkey)', 'steps 2 (hotkey) and 4 (click)' for a batch's steps."""
    steps = [(i, t) for i, t in items if i is not None]
    if not steps:
        return "this call"
    parts = [f"{i + 1} ({t})" for i, t in steps[:4]] + ([f"{len(steps) - 4} more"] if len(steps) > 4 else [])
    return ("step " if len(parts) == 1 else "steps ") + (parts[0] if len(parts) == 1 else
                                                         ", ".join(parts[:-1]) + " and " + parts[-1])


UNCHECKED = "the hub couldn't check this call's outcome, so it counts as uncertain: "


def uncertain_note(items, places, mode, unchecked=False):
    """The hub's note on a result whose outcome is uncertain (unchecked: settle failed, settle_failed's words)."""
    where = _where(places)
    tail = (f" Until a read of {where}, the hub refuses the same call there." if mode == "on" else
            " (REPLAY_GUARD=note: the hub notes the same call sent there again before a read.)")
    return ("metacomputer hub: uncertain outcome: " + (UNCHECKED if unchecked else "") + f"{_what(items)} may or may "
            f"not have taken effect. Read {where} and check whether it did; if it did, don't send it again." + tail)


def replay_refusal(index, tool, places, whole, sess, marked=frozenset(), nxt=None):
    """(text, structured) for a refused replay: places, the refused call's; marked, the place of the mark it hit (whole:
    a restart's marker); nxt, the read that ends it, when the hub can name one (Replay.replay_next_call)."""
    where = _where(marked if any(p[0] in ("w", "tab") for p in marked) else places)
    in_step = f"step {index + 1}, {tool}" if index is not None else tool
    if whole:
        what = ("a call" if ANY in marked or not any(p[0] == "w" for p in marked) else
                f"a call aimed at {_where(marked)}")
        why = f"{what} was still running when the hub stopped, so whether it took effect isn't known"
        how = (f"Read {where} and check what the earlier call did before you act there; if it already did what you "
               "meant to do, don't send it again.")
    else:
        why = f"the same call on {where} had an uncertain outcome (it may or may not have taken effect)"
        how = f"Read {where} and check whether the earlier call took effect; if it did, don't send it again."
    text = (f"Refused by the metacomputer hub (uncertain outcome, {in_step}): {why}, and there's been no read of it "
            f"since. Nothing was sent. {how}")
    sc = {"code": REPLAY_CODE, "effect": "refused", "hint": REPLAY_HINT}
    ws = sorted(p[1] for p in marked if p[0] == "w") or sorted(p[1] for p in places if p[0] == "w")
    if ws:
        sc["window_id"] = ws[0]
    if index is not None:
        sc["failed_step"] = index
    if nxt is not None:
        nxt = {"tool": nxt["tool"], "arguments": dict(nxt["arguments"])}
        if sess:
            nxt["arguments"]["session"] = sess
        sc["next_call"] = nxt
    return text, sc


def replay_note(index, tool, places):
    in_step = f"step {index + 1} ({tool})" if index is not None else f"this call ({tool})"
    where = _where(places)
    return (f"metacomputer hub: uncertain outcome: {in_step} repeats a call on {where} whose outcome was uncertain, "
            "with no read of it since (REPLAY_GUARD=note: sent anyway). Read it and check whether the earlier call "
            "took effect before you send it again.")


def text_blocks(res):
    """The driver's text blocks in a result, the hub's own notes left out."""
    content = res.get("content") if isinstance(res.get("content"), list) else []
    return [c["text"] for c in content if isinstance(c, dict) and isinstance(c.get("text"), str)
            and not c["text"].startswith("metacomputer hub:")]


def text_of(res):
    """The driver's text in a result: its text blocks, the hub's own notes left out."""
    return "\n".join(text_blocks(res))


class Replay:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there (Hub.__init__): replay_mode, replay_key
    (this process's own), replay_marks ((hash, place) -> when), replay_whole (place -> when: a restart's markers),
    replay_reads (place -> when its last read was sent), replay_read_all, replay_read_any, replay_tabs (browser target
    id -> its window), replay_keep (the hub is stopping: markers stay), the records waiting to go, and replay_lock. The
    marks are the hub's, for every client, and outlive a driver runtime (an uncertain outcome isn't undone by a
    reconnect); each place goes when read past, and every mark after REPLAY_MARK_MAX_S."""

    # --- what an act is and where ------------------------------------------------------------------------------------
    def replay_digest(self, tool, a):
        return hmac.new(self.replay_key, act_form(tool, a).encode(), hashlib.sha256).hexdigest()[:32]

    def replay_places(self, spec):
        """The places a call or step spec could reach: ("w", window id), ("pid", pid), ("tab", browser target id), or
        ANY when it names none of those (the desktop, or a window named by app or title)."""
        out = set()
        if not isinstance(spec, dict):
            return frozenset([ANY])
        s = window_keys(spec)
        t = s.get("target") if isinstance(s.get("target"), dict) else None
        if s.get("scope") == "desktop" or (t is not None and t.get("kind") == "desktop"):
            out.add(ANY)

        def window(w):
            out.add(("w", w))
            p = self.window_pid.get(w)
            if _int(p):
                out.add(("pid", p))
        if _int(s.get("window_id")):
            window(s["window_id"])
        if _int(s.get("pid")):
            out.add(("pid", s["pid"]))
        tok = s.get("element_token")
        m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
        snap = self.snapshots.get(m.group(1)) if m else None
        if snap:
            if _int(snap[1]):
                window(snap[1])
            if _int(snap[0]):
                out.add(("pid", snap[0]))
        tid = s.get("target_id")
        if isinstance(tid, str) and tid:
            out.add(("tab", tid[:128]))
            bound = self.replay_tabs.get(tid[:128])
            if bound:
                window(bound[0])
                if _int(bound[1]):
                    out.add(("pid", bound[1]))
        if not out:
            out.add(ANY)
        return frozenset(out)

    def replay_units(self, places):
        """A mark's places as the units a read ends one at a time: each window, with its pid and the browser tabs bound
        to it (with the act's other pids and tabs when it names only that window); each tab bound to none of them; with
        no window, each tab, else each pid; and ANY on its own (any read ends it)."""
        ws = sorted(p for p in places if p[0] == "w")
        tabs = {p for p in places if p[0] == "tab"}
        pids = {p for p in places if p[0] == "pid"}
        units, placed = [], set()
        for w in ws:
            u = {w}
            if len(ws) == 1:
                u |= pids | tabs
                placed |= tabs
            else:
                p = self.window_pid.get(w[1])
                if _int(p) and ("pid", p) in pids:
                    u.add(("pid", p))
                for t in tabs:
                    bound = self.replay_tabs.get(t[1])
                    if bound and bound[0] == w[1]:
                        u.add(t)
                        placed.add(t)
            units.append(frozenset(u))
        for t in sorted(tabs - placed):
            units.append(frozenset({t} | (pids if not ws else set())))
        if not ws and not tabs:
            units += [frozenset({p}) for p in sorted(pids)]
        if ANY in places or not units:
            units.append(frozenset([ANY]))
        return units

    def replay_acts(self, name, args):
        """[(step index or None, tool, hash, places)] for a call's covered acts: the call itself, or each covered step of
        a run_steps batch in every window it could run in (step_windows)."""
        if not isinstance(args, dict):
            return []
        if name != "run_steps":
            return [(None, name, self.replay_digest(name, args), self.replay_places(args))] if covered(name, args) else []
        out = []
        for i, tool, a, wins in self.step_windows(args):
            if not covered(tool, a):
                continue
            places = set()
            for w in wins:
                places |= self.replay_places(dict(w, **{k: a[k] for k in ("target_id",) if k in a}))
            if not wins:
                places |= self.replay_places(a)
            out.append((i, tool, self.replay_digest(tool, a), frozenset(places)))
        return out

    def replay_one_window(self, specs):
        """The one window a check or read written in a batch looked at (its candidate specs, step_walk's), else None
        (none, several, or one it can't name)."""
        ws = set()
        for spec in specs or ():
            places = self.replay_places(spec)
            if ANY in places:
                return None
            ws |= {p[1] for p in places if p[0] == "w"}
        return next(iter(ws)) if len(ws) == 1 else None

    # --- marks and reads ---------------------------------------------------------------------------------------------
    def replay_seen(self, unit, t):
        """Has a read since t covered this unit (replay_units)? read_all: get_desktop_state; a place the hub can't name:
        any read; a window: a read of it or of a tab bound to it; a tab: a read of it; a pid alone: a read in it."""
        if self.replay_read_all >= t:
            return True
        if ANY in unit:
            return self.replay_read_any >= t
        pool = [p for p in unit if p[0] in ("w", "tab")] or [p for p in unit if p[0] == "pid"]
        return any(self.replay_reads.get(p, -1.0) >= t for p in pool)

    def replay_mark(self, acts, t):
        with self.replay_lock:
            for _i, _tool, digest, places in acts:
                for unit in self.replay_units(places):
                    key = (digest, unit)
                    self.replay_marks[key] = max(t, self.replay_marks.get(key, t))
                    self.replay_marks.move_to_end(key)
                    while len(self.replay_marks) > MAX_REPLAY_MARKS:
                        self.replay_marks.popitem(last=False)

    def replay_read(self, places, t, whole=False):
        """A read sent at t (its answer came back, not an error, to a client waiting for it) of these places; whole:
        get_desktop_state."""
        with self.replay_lock:
            self.replay_read_any = max(self.replay_read_any, t)
            if whole:
                self.replay_read_all = max(self.replay_read_all, t)
            for p in places:
                if p == ANY:
                    continue
                self.replay_reads[p] = max(t, self.replay_reads.get(p, t))
                self.replay_reads.move_to_end(p)
                while len(self.replay_reads) > MAX_REPLAY_READS:
                    self.replay_reads.popitem(last=False)

    def replay_prune(self):
        now = time.time()
        with self.replay_lock:
            for table in (self.replay_marks, self.replay_whole):
                for k, t in list(table.items()):
                    unit = k[1] if table is self.replay_marks else k
                    if now - t > REPLAY_MARK_MAX_S or self.replay_seen(unit, t):
                        table.pop(k, None)

    def replay_running(self):
        """[(hash, places)] of the calls the hub counts as uncertain while they still run (cancelled, their client gone,
        past the deadline): no read ends those, since a read can't show what hasn't happened yet. One whose client gave
        up on it counts for at most REPLAY_MARK_MAX_S from when it was sent; after that it's an ordinary mark from then,
        which a read ends. One past the deadline whose client still waits counts until its answer, which then decides
        (no mark of the hub's own is left for the driver's word to undo)."""
        now, out = time.time(), []
        for pend in list(self.pending.values()):
            if not (pend.get("replay_unsure") or pend.get("replay_late")) or pend.get("replay_capped"):
                continue
            t0 = pend.get("t0")
            if pend.get("replay_unsure") and (not _time(t0) or now - t0 > REPLAY_MARK_MAX_S):
                pend["replay_capped"] = True
                self.replay_mark(pend.get("replay") or [], t0 + REPLAY_MARK_MAX_S if _time(t0) else now)
                continue
            out += [(a[2], a[3]) for a in pend.get("replay") or ()]
        return out

    def replay_hit(self, acts):
        """(act, the mark's place, whole) for the first act that repeats one whose outcome was uncertain, with no read
        of that place since (or that a restart's marker covers: whole), else None. A call the hub counts as uncertain
        while it still runs counts whatever was read meanwhile (replay_running)."""
        running = self.replay_running()
        self.replay_prune()
        with self.replay_lock:
            marks, whole = list(self.replay_marks.items()), list(self.replay_whole.items())
        for act in acts:
            _i, _tool, digest, places = act
            for d, mplaces in [k for k, _t in marks] + running:
                if d == digest and overlaps(mplaces, places):
                    return act, mplaces, False
            for wplaces, _t in whole:
                if overlaps(wplaces, places):
                    return act, wplaces, True
        return None

    def replay_next_call(self, marked):
        """The read that ends a mark on this place, when the hub can name one: the window's get_window_state, a browser
        tab's get_browser_state of the window it's bound to, or get_desktop_state for a place it can't name."""
        ws = sorted(p[1] for p in marked if p[0] == "w")
        pids = sorted(p[1] for p in marked if p[0] == "pid")
        if len(ws) == 1:
            pid = pids[0] if len(pids) == 1 else self.window_pid.get(ws[0])
            if _int(pid):
                return {"tool": "get_window_state", "arguments": {"pid": pid, "window_id": ws[0]}}
            return None
        tabs = sorted(p[1] for p in marked if p[0] == "tab")
        if len(tabs) == 1:
            bound = self.replay_tabs.get(tabs[0])
            if bound and _int(bound[0]) and _int(bound[1]):
                return {"tool": "get_browser_state", "arguments": {"pid": bound[1], "window_id": bound[0]}}
            return None
        if ANY in marked or not marked:
            return {"tool": "get_desktop_state", "arguments": {}}
        return None

    def replay_uncertain(self, pend, source, t=None, running=False):
        """A call's outcome is uncertain for a reason of the hub's (source): every covered act it holds is marked. running:
        the call is still in the driver (cancelled, its client gone), so its answer, when it comes, marks them again from
        then (a read before it ends shows nothing yet)."""
        acts = pend.get("replay") if self.replay_mode != "off" else None
        if not acts:
            return
        if running:
            pend["replay_unsure"] = True
        self.replay_mark(acts, time.time() if t is None else t)
        if pend.get("replay_said") != source:
            pend["replay_said"] = source
            self.replay_say(pend.get("tool"), acts, source)

    def replay_overdue(self):
        """The hub's deadline: a covered call still running REPLAY_DEADLINE_S after it was sent counts as uncertain while
        it runs (replay_running); its answer, when it comes, decides (the driver's word, as for any call)."""
        now = time.time()
        for _key, pend in list(self.pending.items()):
            t0 = pend.get("t0")
            if pend.get("replay") and not pend.get("replay_late") and _time(t0) and now - t0 > REPLAY_DEADLINE_S:
                pend["replay_late"] = True
                if pend.get("replay_said") is None:
                    pend["replay_said"] = "deadline"
                    self.replay_say(pend.get("tool"), pend["replay"], "deadline")

    def replay_say(self, tool, acts, source):
        """hub.log's line and the action log's record (no text) of an uncertain outcome. tool None: a restart's marker."""
        places = frozenset().union(*[a[3] for a in acts]) if acts else frozenset()
        ws = sorted(p[1] for p in places if p[0] == "w")
        idx = sorted(i for i, *_ in acts if i is not None)
        self.note(f"uncertain outcome ({source}): " + (str(tool)[:40] if tool else "a call in flight when the hub stopped")
                  + (f" steps {idx[:16]}" if idx else "") + (f" on window {ws[0]}" if ws else ""),
                  kind="uncertain outcome")
        self.replay_record("uncertain_outcome", tool=tool, window_id=ws[0] if ws else None, steps=idx[:16],
                           source=source)

    # --- the action log ----------------------------------------------------------------------------------------------
    def replay_record(self, kind, **fields):
        """A record of the hub's own for the action log (lib/actionlog.py hub_record keeps only its known fields), sent
        through the driver connection's relay when the log is on; it waits (at most MAX_REPLAY_RECORDS) while there's
        no connection, until one is ready (replay_connected) or the next try. Sent from a thread of its own: never from
        the reader's."""
        if not self.action_log:
            return
        rec = {"kind": kind}
        rec.update({k: v for k, v in fields.items() if v not in (None, [])})
        self.replay_queue.append(rec)
        with self.replay_lock:
            if self.replay_sender is None:
                self.replay_sender = threading.Thread(target=self._replay_send_run, daemon=True,
                                                      name="hub-replay-records")
                self.replay_sender.start()
        self.replay_wake.set()

    def replay_connected(self):
        """A driver connection is ready (connect): records waiting for one go now."""
        if self.replay_queue:
            self.replay_wake.set()

    def _replay_send_run(self):
        while True:
            self.replay_wake.wait(REPLAY_RECORD_RETRY_S if self.replay_queue else None)
            self.replay_wake.clear()
            if not self.replay_queue or not self.connected():
                continue
            recs = []
            while self.replay_queue:
                recs.append(self.replay_queue.popleft())
            msgs = [{"jsonrpc": "2.0", "method": "notifications/metacomputer/record", "params": r} for r in recs]
            if not self.send_up(*msgs):
                for r in reversed(recs):            # tried again (the oldest dropped first when the queue is full)
                    if len(self.replay_queue) < MAX_REPLAY_RECORDS:
                        self.replay_queue.appendleft(r)
                self.note(f"{len(msgs)} uncertain-outcome record(s) not sent yet: the driver connection didn't take "
                          "them", kind="replay records waiting")

    # --- the restart markers -----------------------------------------------------------------------------------------
    def replay_marker_dir(self):
        return os.path.join(self.paths["dir"], "inflight")

    def replay_marker_units(self, acts):
        """What a marker keeps of a call's places: each window with its pids, each pid alone; a browser tab (its id isn't
        kept) or a place the hub can't name as "any"."""
        units = set()
        for a in acts:
            units |= set(self.replay_units(a[3]))
        out = []
        for u in sorted(units, key=repr):
            w = [p[1] for p in u if p[0] == "w"]
            pids = sorted(p[1] for p in u if p[0] == "pid")[:MARKER_MAX_PIDS]
            rec = ({"any": True} if ANY in u or not (w or pids) else {"w": w[0], "pid": pids} if w else {"pid": pids})
            if rec not in out:
                out.append(rec)
        if len(out) > MARKER_MAX_PLACES:
            out = out[:MARKER_MAX_PLACES - 1] + [{"any": True}]
        return out

    def replay_write_marker(self, acts):
        """A covered call about to be sent: its marker (when, and the places it could reach: nothing of its arguments),
        removed when it ends (replay_finished). Written whole under a temporary name, then renamed into place, so a crash
        leaves no partial marker. Returns its path."""
        rec = {"v": MARKER_VERSION, "t": time.time(), "u": self.replay_marker_units(acts)}
        d = self.replay_marker_dir()
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError("the hub's marker folder isn't a folder of this user's")
        if st.st_mode & 0o077:
            os.chmod(d, 0o700)
        name = secrets.token_hex(8)
        tmp, path = os.path.join(d, ".tmp-" + name), os.path.join(d, name + ".json")
        data = json.dumps(rec, separators=(",", ":")).encode()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return path

    def replay_finished(self, pend):
        """A call ended (answered, failed, or its connection closed): its marker goes, unless the hub is stopping (then
        the next hub finds it)."""
        path = pend.pop("replay_marker", None)
        if path and not (self.replay_keep or (self.server is not None and self.server.stopping)):
            try:
                os.unlink(path)
            except OSError:
                pass

    def replay_start(self):
        """The hub's start (Server.run, once it holds its lock): replay_load_markers. When they can't be read, every
        place counts as uncertain until any read (fails closed)."""
        try:
            return self.replay_load_markers()
        except Exception as e:
            self.note(f"the restart markers couldn't be read ({type(e).__name__}): every window counts as uncertain "
                      "until a read", kind="replay markers")
            if self.replay_mode != "off":
                with self.replay_lock:
                    self.replay_whole[frozenset([ANY])] = time.time()
            return None

    def replay_load_markers(self):
        """The markers a hub before this one left (calls in flight when it stopped) mark their places for every covered
        call until a read; one older than REPLAY_MARK_MAX_S is ignored. A marker that can't be opened or read, is too
        large, or doesn't parse as one marks every place from now (fails closed). A temporary one (a write cut short)
        was never sent. All of them go (lib/safedelete.py remove_records: this folder's own markers only), with
        REPLAY_GUARD=off too."""
        import safedelete
        d = self.replay_marker_dir()
        try:
            names = os.listdir(d)
        except FileNotFoundError:
            return 0                                      # none left: the last hub stopped with nothing in flight
        markers = [n for n in names if MARKER_RE.fullmatch(n)]
        temps = [n for n in names if MARKER_TMP_RE.fullmatch(n)]
        now, n = time.time(), 0
        for name in markers:
            try:
                fd = os.open(os.path.join(d, name), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    raw = os.read(fd, MARKER_MAX_BYTES + 1)
                finally:
                    os.close(fd)
                if len(raw) > MARKER_MAX_BYTES:
                    raise ValueError("too large")
                t, units = marker_units(json.loads(raw))
            except (OSError, ValueError, TypeError):
                t, units = None, [frozenset([ANY])]
                self.note("a restart marker couldn't be read: every window counts as uncertain until a read",
                          kind="replay markers")
            if self.replay_mode == "off":
                continue
            if t is None or t > now:
                t = now
            elif now - t > REPLAY_MARK_MAX_S:
                continue
            with self.replay_lock:
                for u in units:
                    self.replay_whole[u] = max(t, self.replay_whole.get(u, t))
                    self.replay_whole.move_to_end(u)
                    while len(self.replay_whole) > MAX_REPLAY_MARKS:
                        self.replay_whole.popitem(last=False)
            n += 1
            self.replay_say(None, [(None, "", "", frozenset().union(*units))], "restart")
        for found, pattern in ((markers, MARKER_RE), (temps, MARKER_TMP_RE)):
            try:
                safedelete.remove_records(d, found, pattern)
            except Exception as e:
                self.note(f"the restart markers couldn't be removed ({type(e).__name__})", kind="replay markers")
        return n

    # --- a call's answer ---------------------------------------------------------------------------------------------
    def replay_settle(self, r):
        """RESULT: a read marks its places read (answered without an error, to a client still waiting for it: not
        cancelled, not gone); a batch's observe and its own reads likewise; an acting call's uncertain acts are marked
        (the driver's effect, or a step's words where there's none; a step a check of the batch held after it on its
        window, or the batch's observe of it, settles it), and the answer says so."""
        tool, res, sc, args, pend = r.tool, r.res, r.sc, r.args, r.pend
        now = time.time()
        t0 = pend.get("t0") if _time(pend.get("t0")) else now
        gone = r.orphan or bool(pend.get("cancelled"))   # nobody saw this answer: what it shows isn't a read
        if tool in READ_TOOLS:
            if not gone and not res.get("isError"):
                self.replay_read_answer(tool, args, sc, t0)
            return
        report = self.replay_report(res, sc, args) if tool == "run_steps" else None
        observed = None
        if tool == "run_steps" and not gone:
            observed = self.replay_batch_reads(report, args, sc, t0)
        acts = pend.get("replay")
        if not acts:
            return
        if pend.get("replay_unsure"):
            # Counted as uncertain while it ran (cancelled, its client gone): all of it again, from its end (a read
            # before that showed nothing yet).
            uncertain = list(acts)
        elif tool == "run_steps":
            uncertain = self.replay_batch_uncertain(report, acts, args, pend.get("step_origin"), observed)
        else:
            eff = sc.get("effect")
            unsure = eff in UNCERTAIN_EFFECTS if isinstance(eff, str) else uncertain_words(text_of(res))
            uncertain = list(acts) if unsure else []
        if not uncertain:
            return
        self.replay_mark(uncertain, now)
        if pend.get("replay_said") is None:
            self.replay_say(tool, uncertain, "driver")
        if not r.orphan:
            places = frozenset().union(*[a[3] for a in uncertain])
            hub_notes.add(res, uncertain_note([(a[0], a[1]) for a in uncertain], places, self.replay_mode), front=True)
            r.decided.add(name_of(settle))

    def replay_read_answer(self, tool, args, sc, t0):
        """A read's answer: the places it read, from when it was sent. get_browser_state's: every browser tab it names
        or reports (its target, and those one level down in its answer), and the target it bound to its window."""
        tabs = set()
        for v in (args.get("target_id"), sc.get("target_id")):
            if isinstance(v, str) and v:
                tabs.add(v[:128])
        if tool == "get_browser_state":
            for v in list(sc.values())[:64]:
                for d in (v[:64] if isinstance(v, list) else [v] if isinstance(v, dict) else []):
                    if isinstance(d, dict) and isinstance(d.get("target_id"), str) and d["target_id"]:
                        tabs.add(d["target_id"][:128])
            if _int(args.get("window_id")) and isinstance(sc.get("target_id"), str) and sc["target_id"]:
                with self.replay_lock:
                    self.replay_tabs[sc["target_id"][:128]] = (args["window_id"],
                                                               args.get("pid") if _int(args.get("pid")) else None)
                    self.replay_tabs.move_to_end(sc["target_id"][:128])
                    while len(self.replay_tabs) > MAX_REPLAY_TABS:
                        self.replay_tabs.popitem(last=False)
        places = set(self.replay_places(args)) - {ANY}
        places |= {("tab", t) for t in tabs}
        for k in ("window_id", "pid"):
            if _int(sc.get(k)):
                places.add(("w" if k == "window_id" else "pid", sc[k]))
        self.replay_read(places, t0, whole=tool == "get_desktop_state")

    def replay_report(self, res, sc, args):
        """The driver's word on each step it was sent (pacing's steps, as numbered for the driver): {"whole": None,
        "nothing" (it refused the batch before running anything) or "unclear" (its answer can't be matched to the
        steps), "steps": {index: {"ok", "unsure", "win"}}}. Fails toward uncertain: a step its answer doesn't account
        for, accounts for twice, or names with another tool is unsure, and not ok; so is one it reports as not ok
        without saying where it failed (a structured step), a failing step whose phase is action or expect (or isn't
        given), and a step whose line can't be read (a quote that doesn't pair); a text whose step lines and read aren't
        one whole sequence (step_lines) is unclear. A batch that ran without an error and has no structured steps
        ("run_steps: N/N steps ok"): each step by its line where the text has them, else the text's words for all of
        them."""
        steps = args.get("steps") if isinstance(args.get("steps"), list) else []
        n = len(steps)
        tools = [pacing.step_parts(st)[0] if isinstance(st, dict) else None for st in steps]
        out = {}
        rs = sc.get("steps")
        if isinstance(rs, list):
            groups = {}
            for s in rs[:1024]:
                if not isinstance(s, dict) or not _int(s.get("index")) or not 0 <= s["index"] < n:
                    return {"whole": "unclear", "steps": {}}
                groups.setdefault(s["index"], []).append(s)
            for k in range(n):
                g = groups.get(k, [])
                if len(g) != 1:
                    out[k] = dict(MISSING)
                    continue
                s = g[0]
                eff = s.get("effect")
                unsure = eff in UNCERTAIN_EFFECTS if isinstance(eff, str) else uncertain_words(s.get("message"))
                same = tools[k] is None or not isinstance(s.get("tool"), str) or s["tool"] == tools[k]
                win = (s.get("target") or {}).get("window") if isinstance(s.get("target"), dict) else None
                done = s.get("ok") is True
                out[k] = {"ok": done and same, "unsure": unsure or not same or not done,
                          "win": win if isinstance(win, dict) else None}
            return {"whole": None, "steps": out}
        text = text_of(res)

        def unsure_of(g):
            return not all(x[3] for x in g)
        if not res.get("isError"):
            lines = step_lines(text, n - 1)
            if lines is None:
                return {"whole": "unclear", "steps": {}}
            if not lines:                             # the driver says every step ran: its words decide for all
                unsure = uncertain_words(text, batch=True)
                return {"whole": None, "steps": {j: {"ok": True, "unsure": unsure, "win": None} for j in range(n)}}
            for j in range(n):                        # one line each, "N. tool ok: ...", with that step's tool
                g = lines.get(j, [])
                one = len(g) == 1 and g[0][1] == "ok:" and (tools[j] is None or g[0][0] == tools[j])
                out[j] = {"ok": one, "unsure": not one or unsure_of(g), "win": None}
            return {"whole": None, "steps": out}
        blocks = text_blocks(res)
        head = blocks[0].lstrip() if blocks else ""
        if REJECTED_HEAD.match(head):
            return {"whole": "nothing", "steps": {}}
        m = FAILED_BATCH_HEAD.match(head)
        if not m:
            return {"whole": "unclear", "steps": {}}
        k, total, ran, not_run = (int(x) for x in m.groups())
        if not (1 <= k <= total and ran == k - 1 and total == k + not_run and total == n):
            return {"whole": "unclear", "steps": {}}
        lines = step_lines(text, k - 1)
        if not lines:                                 # not one whole sequence, or no failing step's line
            return {"whole": "unclear", "steps": {}}
        for j in range(n):
            g = lines.get(j, [])
            want = "ok:" if j < k - 1 else "ERROR" if j == k - 1 else None
            if want is None:                          # not run: a line for it can't be told apart from one that ran
                out[j] = {"ok": False, "unsure": bool(g), "win": None}
                continue
            one = len(g) == 1 and g[0][1] == want and (tools[j] is None or g[0][0] == tools[j])
            if want == "ERROR":                       # where it failed: before its input went out, or not
                ph = FAILED_PHASE.match(g[0][2]) if one else None
                one = one and ph is not None and ph.group(1) in NOTHING_SENT
            out[j] = {"ok": one and want == "ok:", "unsure": not one or unsure_of(g), "win": None}
        return {"whole": None, "steps": out}

    def replay_batch_reads(self, report, args, sc, t0):
        """A batch's own reads, as reads from when it was sent: its observe of a window (unless the observe failed), and
        each read written as a step that the driver runs as one (step_walk's "read": a zoom after the last action) and
        that ran, of the one window it looked at. Returns the window the observe read, or None."""
        observed = None
        obs = sc.get("observation") if isinstance(sc.get("observation"), dict) else None
        st = obs.get("state") if obs is not None and isinstance(obs.get("state"), dict) else None
        if st is not None and obs.get("ok") is not False and _int(st.get("window_id")):
            observed = st["window_id"]
            self.replay_read({("w", observed)} | ({("pid", st["pid"])} if _int(st.get("pid")) else set()), t0)
        steps = (report or {}).get("steps") or {}
        for kind, j, tool, _a, wins in self.step_walk(args):
            if kind != "read" or tool not in STEP_READS or not (steps.get(j) or {}).get("ok"):
                continue
            w = self.replay_one_window(wins)
            if w is not None:
                pid = self.window_pid.get(w)
                self.replay_read({("w", w)} | ({("pid", pid)} if _int(pid) else set()), t0)
        return observed

    def replay_batch_uncertain(self, report, acts, args, origin, observed):
        """The acts of a batch the driver's answer says it couldn't confirm (replay_report), each by every step it went
        out as (origin: human pacing's, for each step sent the caller's step it came from; a step split into runs is
        uncertain when any run is, or when some ran and some didn't). A check the batch held after a step on the step's
        own window (an expect, a wait_for or a read written as a step after it), or its observe of that window, settles
        it."""
        if report["whole"] == "nothing":
            return []
        if report["whole"] == "unclear":
            return list(acts)
        steps = args.get("steps") if isinstance(args.get("steps"), list) else []
        n = len(steps)
        tools = [pacing.step_parts(st)[0] if isinstance(st, dict) else None for st in steps]
        if origin is None:
            origin = list(range(n))
        elif not (isinstance(origin, list) and len(origin) == n and all(_int(o) for o in origin)):
            return list(acts)                         # can't tell which steps each act went out as
        got = report["steps"]
        checks = [(kind, j, t, a, wins) for kind, j, t, a, wins in self.step_walk(args)
                  if kind in ("wait_for", "expect") or (kind == "read" and t in STEP_READS)]
        out = []
        for act in acts:
            i, tool, digest, places = act
            parts = [k for k in range(n) if origin[k] == i and tools[k] == tool]
            if not parts:
                out.append(act)
                continue
            infos = [got.get(k) or MISSING for k in parts]
            done = [x["ok"] for x in infos]
            if not (any(x["unsure"] for x in infos) or (any(done) and not all(done))):
                continue
            wins = [x["win"] for x in infos]
            if all(w is not None and _int(w.get("window_id")) for w in wins) and len({w["window_id"] for w in wins}) == 1:
                w = wins[0]                           # the window the driver says the step ran in
                places = frozenset({("w", w["window_id"])} | ({("pid", w["pid"])} if _int(w.get("pid")) else set()))
            if self.replay_checked(places, max(parts), checks, got, observed):
                continue
            out.append((i, tool, digest, places))
        return out

    def replay_checked(self, places, last, checks, got, observed):
        """Did the batch read the one window this step ran on after it (last: its last step as sent)? Its observe of
        that window; an expect at or after the step, or a wait_for or a read step that runs (step_walk's) after it,
        that passed and looked at exactly that window (step_walk's candidates: the window it names, else the step's;
        for an expect that names none, the window the driver says its step ran in)."""
        ws = {p[1] for p in places if p[0] == "w"}
        if len(ws) != 1 or ANY in places:
            return False
        w = next(iter(ws))
        if observed == w:
            return True
        for kind, j, tool, c, wins in checks:
            info = got.get(j)
            if not info or not info["ok"] or (j < last if kind == "expect" else j <= last):
                continue
            named = any(isinstance(c, dict) and c.get(k) not in (None, "") for k in ("pid", "window_id", "app", "window"))
            if kind == "expect" and not named and info["win"] is not None and _int(info["win"].get("window_id")):
                if info["win"]["window_id"] == w:
                    return True
                continue
            if self.replay_one_window(wins) == w:
                return True
        return False


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def gate(hub, call):
    """ACTING: an acting call that repeats one whose outcome was uncertain, on the same window with no read of it since,
    is refused (REPLAY_GUARD=on) or noted (note). Its covered acts are kept on the call, for its own outcome."""
    if hub.replay_mode == "off":
        return None
    hub.replay_overdue()
    acts = hub.replay_acts(call.name, call.args)
    call.replay = acts or None
    if not acts:
        return None
    hit = hub.replay_hit(acts)
    if hit is None:
        return None
    (index, tool, _d, places), marked, whole = hit
    ws = sorted(p[1] for p in marked if p[0] == "w") or sorted(p[1] for p in places if p[0] == "w")
    hub.replay_record("replay_refused", tool=tool, window_id=ws[0] if ws else None, step=index,
                      mode=hub.replay_mode, source="restart" if whole else "repeat")
    hub.note(f"replay of an uncertain outcome ({'refused' if hub.replay_mode == 'on' else 'noted'}): {tool}"
             + (f" step {index}" if index is not None else "") + (f" on window {ws[0]}" if ws else ""),
             kind="uncertain outcome replay")
    if hub.replay_mode == "note":
        call.note(replay_note(index, tool, places))
        return None
    text, sc = replay_refusal(index, tool, places, whole, call.sess, marked, hub.replay_next_call(marked))
    return Refusal(text, sc)


MARKER_FAILED = ("Refused by the metacomputer hub: it couldn't write this call's in-flight marker in its own state "
                 "folder, so if the hub stopped while the call ran, the next one wouldn't know to check its window "
                 "(REPLAY_GUARD). Nothing was sent. Check that the hub's state folder (RUN_DIR/hub) can be written, "
                 "then call again.")


def inflight(hub, call):
    """SEND, last: a covered call leaves its marker for a hub that starts while it's in flight (not in a client's own
    core, MCP_HUB=off: there's no hub to start). A marker that can't be written: refused (on), or noted (note)."""
    if call.replay and hub.replay_mode != "off" and not hub.local:
        try:
            call.replay_marker = hub.replay_write_marker(call.replay)
        except OSError as e:
            hub.note(f"in-flight marker not written ({type(e).__name__})", kind="replay markers")
            if hub.replay_mode == "on":
                return Refusal(MARKER_FAILED)
            call.note("metacomputer hub: this call's in-flight marker couldn't be written (REPLAY_GUARD=note: sent "
                      "anyway), so a hub restart while it runs wouldn't be noticed.")
    return None


def settle_failed(hub, r):
    """settle's failure step (run_each): an acting call's covered acts count as uncertain, and the answer says the hub
    couldn't check its outcome."""
    acts = r.pend.get("replay") if hub.replay_mode != "off" else None
    if not acts:
        return
    hub.replay_mark(acts, time.time())
    if not r.orphan:
        places = frozenset().union(*[a[3] for a in acts])
        hub_notes.add(r.res, uncertain_note([(a[0], a[1]) for a in acts], places, hub.replay_mode, unchecked=True),
                      front=True)


@fails_closed(settle_failed)
def settle(hub, r):
    """RESULT: reads mark their windows read; an acting call's uncertain outcome is marked, and its answer says so."""
    if hub.replay_mode != "off":
        hub.replay_settle(r)
    return None


def marker_units(rec):
    """(when, [units]) from a marker's record (replay_marker_units' form, MARKER_VERSION); ValueError when it isn't
    one."""
    if not isinstance(rec, dict) or rec.get("v") != MARKER_VERSION:
        raise ValueError("not a marker")
    t, us = rec.get("t"), rec.get("u")
    if not _time(t) or not isinstance(us, list) or not us or len(us) > MARKER_MAX_PLACES:
        raise ValueError("not a marker")
    out = []
    for u in us:
        if not isinstance(u, dict):
            raise ValueError("not a marker")
        if u.get("any") is True:
            out.append(frozenset([ANY]))
            continue
        pids = u.get("pid", [])
        if not isinstance(pids, list) or len(pids) > MARKER_MAX_PIDS or not all(_int(p) for p in pids):
            raise ValueError("not a marker")
        if "w" in u:
            if not _int(u["w"]):
                raise ValueError("not a marker")
            out.append(frozenset({("w", u["w"])} | {("pid", p) for p in pids}))
        elif pids:
            out += [frozenset({("pid", p)}) for p in pids]
        else:
            raise ValueError("not a marker")
    return t, out
