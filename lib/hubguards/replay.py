"""Uncertain outcomes are reconciled, never replayed (REPLAY_GUARD; SECURITY.md "Uncertain outcomes").

An acting call can end without anyone knowing whether it took effect: the driver says it couldn't confirm it (its
structured effect, or the message of a run_steps step where there's none), its answer never arrived (the driver
connection dropped, the answer was too complex for the hub or was withheld), its client gave up on it (cancelled, or
went away) or it ran past the hub's deadline, or the hub stopped with it in flight. Sending the same input again "to
make sure" can do it twice: a second paste, a second order, Return on the next screen. So after an uncertain outcome
on a window, the same acting call there (a call, or a run_steps step, with the same tool and arguments) is refused
until a read of that window, which is how the agent finds out whether the first one acted. The uncertain result itself
says so in a hub note. REPLAY_GUARD=note: the notes, and a note on the call sent again instead of a refusal; off:
neither.

"The same call" is a keyed hash: an HMAC with a key this process draws at random, over the tool and its arguments in
canonical form, without the window they're aimed at (that's where the mark is), session labels or delivery options.
No argument is kept in clear, and the hashes mean nothing to another process. Covered: typing, clicks (by element
token, role and name, or pixels), keys other than navigation, invoke_menu, set_value, and the page tools' click and
type. Navigation keys (arrows, Tab, Page Up/Down, Home, End, alone or with Shift or Ctrl) and scroll are exempt: their
repeats are deliberate (a list stepped through), and a doubled one moves a position or the focus, nothing more.

For the hub's own restart, each covered call leaves a small marker in the hub's state folder (RUN_DIR/hub/inflight/:
when it was sent and which windows it could reach, nothing of its arguments) while it's in flight; a hub that starts
and finds one younger than REPLAY_MARK_MAX_S marks those windows for any covered call, from every client, until a read."""
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time

import hub_notes
from hubguards import Refusal, fails_closed, name_of
from hubguards.targets import TOKEN_RE, _num, window_keys

REPLAY_CODE = "uncertain_outcome_replay"
REPLAY_HINT = "read the window and check whether the earlier call took effect; if it did, don't send it again"
REPLAY_MARK_MAX_S = 1800           # an uncertain outcome's mark, and a restart marker, last at most this long
REPLAY_DEADLINE_S = 120.0          # a covered call still running this long after it was sent has an uncertain outcome
MAX_REPLAY_MARKS = 256             # marks kept (oldest out first)
MAX_REPLAY_READS = 1024            # windows, pids and tabs whose last read is remembered
MAX_REPLAY_TABS = 256              # a browser target id -> the window get_browser_state bound it to
MAX_REPLAY_RECORDS = 64            # action-log records waiting for the driver connection
MARKER_RE = re.compile(r"[0-9a-f]{16}\.json")
MARKER_MAX_BYTES = 4096
MARKER_MAX_PLACES = 64
# The tools whose repeat can double an effect (the measurement behind this: the PR's notes; SECURITY.md).
COVERED = {"type_text", "click", "double_click", "right_click", "press_key", "hotkey", "invoke_menu", "set_value",
           "browser_click", "browser_type"}
KEY_TOOLS = {"press_key", "hotkey"}
UNCERTAIN_EFFECTS = {"unverifiable", "suspected_noop", "partial"}
# The driver's words for an outcome it couldn't confirm, read only where its answer has no structured effect: a
# run_steps step's message (its steps carry none), or the lines of a batch that failed ("N. tool ok: message").
UNCERTAIN_WORDS = re.compile(r"(?i)\bunverifiable\b|\bnot verified\b|\bdid not settle\b|\bsuspected_noop\b|"
                             r"\bmay not have committed\b")
# A failed batch's lines, one per step that ran: "N. tool ok: message", and the failing one "N. tool ERROR ...".
FAILED_BATCH_LINE = re.compile(r"(?m)^(\d{1,3})\. ([a-z_]{1,40}) (ok:|ERROR\b:?) ?(.*)$")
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
READ_TOOLS = {"get_window_state", "verify_state", "get_browser_state", "zoom", "get_desktop_state"}


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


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


def replay_refusal(index, tool, places, whole, sess, marked=frozenset()):
    """(text, structured) for a refused replay: places, the refused call's; marked, the mark's (whole: a restart's)."""
    where = _where(places)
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
    ws = sorted(p[1] for p in places if p[0] == "w")
    pids = sorted(p[1] for p in places if p[0] == "pid")
    if ws:
        sc["window_id"] = ws[0]
    if index is not None:
        sc["failed_step"] = index
    nxt = None
    if len(ws) == 1 and len(pids) == 1:
        nxt = {"tool": "get_window_state", "arguments": {"pid": pids[0], "window_id": ws[0]}}
    elif ANY in places or not places:
        nxt = {"tool": "get_desktop_state", "arguments": {}}
    if nxt is not None:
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


def text_of(res):
    """The driver's text in a result: its text blocks, the hub's own notes left out."""
    out = []
    content = res.get("content") if isinstance(res.get("content"), list) else []
    for c in content:
        if isinstance(c, dict) and isinstance(c.get("text"), str) and not c["text"].startswith("metacomputer hub:"):
            out.append(c["text"])
    return "\n".join(out)


def step_checks(args):
    """{step index: (has expect, has wait_for)} for a batch's steps."""
    out = {}
    steps = args.get("steps") if isinstance(args.get("steps"), list) else []
    for i, st in enumerate(steps):
        if isinstance(st, dict):
            out[i] = (st.get("expect") not in (None, [], {}), st.get("wait_for") not in (None, {}))
    return out


class Replay:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there (Hub.__init__): replay_mode, replay_key
    (this process's own), replay_marks ((hash, places) -> when), replay_whole (places -> when: a restart's markers),
    replay_reads (place -> when its last read was sent), replay_read_all, replay_read_any, replay_tabs (browser target
    id -> its window), replay_keep (the hub is stopping: markers stay), the records waiting to go, and replay_lock. The
    marks are the hub's, for every client, and outlive a driver runtime (an uncertain outcome isn't undone by a
    reconnect); they go when read past, or after REPLAY_MARK_MAX_S."""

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

    # --- marks and reads ---------------------------------------------------------------------------------------------
    def replay_seen(self, places, t):
        """Has a read since t covered these places? (read_all: get_desktop_state; a place the hub can't name: any read;
        else a read of one of its windows, or with none, of its tab or pid.)"""
        if self.replay_read_all >= t:
            return True
        if ANY in places:
            return self.replay_read_any >= t
        ws = [p for p in places if p[0] == "w"]
        pool = ws or [p for p in places if p[0] in ("tab", "pid")]
        return any(self.replay_reads.get(p, -1.0) >= t for p in pool)

    def replay_mark(self, acts, t):
        with self.replay_lock:
            for _i, _tool, digest, places in acts:
                self.replay_marks[(digest, places)] = max(t, self.replay_marks.get((digest, places), t))
                self.replay_marks.move_to_end((digest, places))
                while len(self.replay_marks) > MAX_REPLAY_MARKS:
                    self.replay_marks.popitem(last=False)

    def replay_read(self, places, t, whole=False):
        """A read sent at t (its answer came back, not an error) of these places; whole: get_desktop_state."""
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
                    places = k[1] if table is self.replay_marks else k
                    if now - t > REPLAY_MARK_MAX_S or self.replay_seen(places, t):
                        table.pop(k, None)

    def replay_hit(self, acts):
        """(act, the mark's places, whole) for the first act that repeats one whose outcome was uncertain, with no read
        of its window since (or that a restart's marker covers: whole), else None. A call the hub counted as uncertain
        while it still runs (cancelled, its client gone, past the deadline) counts whatever was read meanwhile: a read
        can't show what it hasn't done yet."""
        self.replay_prune()
        with self.replay_lock:
            marks, whole = list(self.replay_marks.items()), list(self.replay_whole.items())
        running = [(a[2], a[3]) for pend in list(self.pending.values()) if pend.get("replay_unsure")
                   for a in pend.get("replay") or ()]
        for act in acts:
            _i, _tool, digest, places = act
            for d, mplaces in [k for k, _t in marks] + running:
                if d == digest and overlaps(mplaces, places):
                    return act, mplaces, False
            for wplaces, _t in whole:
                if overlaps(wplaces, places):
                    return act, wplaces, True
        return None

    def replay_uncertain(self, pend, source, t=None, running=False):
        """A call's outcome is uncertain for a reason of the hub's (source): every covered act it holds is marked. running:
        the call is still in the driver (cancelled, its client gone, past the deadline), so its answer, when it comes,
        marks them again from then (a read before it ends shows nothing yet)."""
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
        """The hub's deadline: a covered call still running REPLAY_DEADLINE_S after it was sent has an uncertain outcome
        (from the moment the deadline passed)."""
        now = time.time()
        for _key, pend in list(self.pending.items()):
            t0 = pend.get("t0")
            if pend.get("replay") and not pend.get("replay_late") and _num(t0) and now - t0 > REPLAY_DEADLINE_S:
                pend["replay_late"] = True
                self.replay_uncertain(pend, "deadline", t=t0 + REPLAY_DEADLINE_S, running=True)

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
        no connection. Sent from a thread of its own: never from the reader's."""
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

    def _replay_send_run(self):
        while True:
            self.replay_wake.wait()
            self.replay_wake.clear()
            if not self.connected():
                continue
            msgs = []
            while self.replay_queue:
                msgs.append({"jsonrpc": "2.0", "method": "notifications/metacomputer/record",
                             "params": self.replay_queue.popleft()})
            if msgs and not self.send_up(*msgs):
                self.note(f"{len(msgs)} uncertain-outcome record(s) couldn't reach the action log",
                          kind="replay records lost")

    # --- the restart markers -----------------------------------------------------------------------------------------
    def replay_marker_dir(self):
        return os.path.join(self.paths["dir"], "inflight")

    def replay_write_marker(self, acts):
        """A covered call about to be sent: its marker (when, and the windows and pids it could reach: nothing of its
        arguments), removed when it ends (replay_finished). Returns its path."""
        places = frozenset().union(*[a[3] for a in acts])
        ws = sorted(p[1] for p in places if p[0] == "w")[:MARKER_MAX_PLACES]
        pids = sorted(p[1] for p in places if p[0] == "pid")[:MARKER_MAX_PLACES]
        rec = {"v": 1, "t": time.time(), "w": ws, "pid": pids, "any": ANY in places or not (ws or pids)}
        d = self.replay_marker_dir()
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError("the hub's marker folder isn't a folder of this user's")
        if st.st_mode & 0o077:
            os.chmod(d, 0o700)
        path = os.path.join(d, secrets.token_hex(8) + ".json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, json.dumps(rec, separators=(",", ":")).encode())
        finally:
            os.close(fd)
        return path

    def replay_finished(self, pend):
        """A call ended (answered, failed, or its connection closed): its marker goes, unless the hub is stopping (then
        the next hub finds it)."""
        path = pend.pop("replay_marker", None)
        if path and not self.replay_keep:
            try:
                os.unlink(path)
            except OSError:
                pass

    def replay_start(self):
        """The hub's start (Server.run, once it holds its lock): replay_load_markers. When they can't be read, every
        window counts as uncertain until any read (fails closed)."""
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
        """The markers a hub before this one left (calls in flight when it stopped) mark their windows for every covered
        call until a read; one older than REPLAY_MARK_MAX_S is ignored. All of them go (lib/safedelete.py
        remove_records: this folder's own markers only), with REPLAY_GUARD=off too."""
        import safedelete
        d = self.replay_marker_dir()
        try:
            names = [n for n in os.listdir(d) if MARKER_RE.fullmatch(n)]
        except FileNotFoundError:
            return 0                                      # none left: the last hub stopped with nothing in flight
        now, n = time.time(), 0
        for name in names:
            try:
                fd = os.open(os.path.join(d, name), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    raw = os.read(fd, MARKER_MAX_BYTES + 1)
                finally:
                    os.close(fd)
                rec = json.loads(raw) if len(raw) <= MARKER_MAX_BYTES else None
            except (OSError, ValueError):
                continue
            t = rec.get("t") if isinstance(rec, dict) else None
            if self.replay_mode == "off" or not (_num(t) and 0 <= now - t <= REPLAY_MARK_MAX_S):
                continue
            places = {("w", w) for w in (rec.get("w") or [])[:MARKER_MAX_PLACES] if _int(w)}
            places |= {("pid", p) for p in (rec.get("pid") or [])[:MARKER_MAX_PLACES] if _int(p)}
            if rec.get("any") is not False or not places:
                places.add(ANY)
            places = frozenset(places)
            with self.replay_lock:
                self.replay_whole[places] = min(t, self.replay_whole.get(places, t))
                while len(self.replay_whole) > MAX_REPLAY_MARKS:
                    self.replay_whole.popitem(last=False)
            n += 1
            self.replay_say(None, [(None, "", "", places)], "restart")
        try:
            safedelete.remove_records(d, names, MARKER_RE)
        except Exception as e:
            self.note(f"the restart markers couldn't be removed ({type(e).__name__})", kind="replay markers")
        return n

    # --- a call's answer ---------------------------------------------------------------------------------------------
    def replay_settle(self, r):
        """RESULT: a read marks its window read (when it isn't an error and its client is there to see it); an acting
        call's uncertain acts are marked (the driver's effect, or a step's words where there's none; a step a check of
        the batch held after it, or the batch's observe of its window, settles it), and the answer says so."""
        tool, res, sc, args, pend = r.tool, r.res, r.sc, r.args, r.pend
        now = time.time()
        if tool in READ_TOOLS:
            if r.orphan or res.get("isError"):
                return
            if tool == "get_browser_state" and _int(args.get("window_id")) and isinstance(sc.get("target_id"), str):
                with self.replay_lock:
                    self.replay_tabs[sc["target_id"][:128]] = (args["window_id"],
                                                               args.get("pid") if _int(args.get("pid")) else None)
                    while len(self.replay_tabs) > MAX_REPLAY_TABS:
                        self.replay_tabs.popitem(last=False)
            places = set(self.replay_places(args)) - {ANY}
            for k in ("window_id", "pid"):
                if _int(sc.get(k)):
                    places.add(("w" if k == "window_id" else "pid", sc[k]))
            t0 = pend.get("t0") if _num(pend.get("t0")) else now
            self.replay_read(places, t0, whole=tool == "get_desktop_state")
            return
        acts = pend.get("replay")
        if not acts:
            return
        # A call the hub already counted as uncertain while it ran (cancelled, its client gone, past the deadline): all of
        # it again, from its end (a read before that showed nothing yet); else what the driver's answer says.
        uncertain = list(acts) if pend.get("replay_unsure") else self._replay_uncertain_acts(tool, res, sc, args, acts)
        if uncertain:
            self.replay_mark(uncertain, now)
        obs = sc.get("observation") if tool == "run_steps" and isinstance(sc.get("observation"), dict) else None
        st = obs.get("state") if obs is not None and isinstance(obs.get("state"), dict) else None
        if st is not None and _int(st.get("window_id")) and not r.orphan:
            seen = {("w", st["window_id"])} | ({("pid", st["pid"])} if _int(st.get("pid")) else set())
            self.replay_read(seen, now)               # the batch's own observe: a read of that window, after its steps
        if not uncertain:
            return
        left = [a for a in uncertain if not self.replay_seen(a[3], now)]
        if pend.get("replay_said") is None and left:
            self.replay_say(tool, left, "driver")
        if left and not r.orphan:
            places = frozenset().union(*[a[3] for a in left])
            hub_notes.add(res, uncertain_note([(a[0], a[1]) for a in left], places, self.replay_mode), front=True)
            r.decided.add(name_of(settle))

    def _replay_uncertain_acts(self, tool, res, sc, args, acts):
        """The acts the driver's answer says it couldn't confirm: a call's structured effect (its words only when it has
        none); a batch's steps by their own effect where they carry one, else their message, and a failed batch's lines.
        A step that a later check of the batch (an expect, or a wait_for after it) held settles it."""
        if tool != "run_steps":
            eff = sc.get("effect")
            if isinstance(eff, str):
                return acts if eff in UNCERTAIN_EFFECTS else []
            return acts if UNCERTAIN_WORDS.search(text_of(res)) else []
        by_index, ran_ok = {}, set()
        steps = sc.get("steps")
        if isinstance(steps, list):
            for s in steps:
                if not isinstance(s, dict) or not _int(s.get("index")):
                    continue
                i = s["index"]
                if s.get("ok") is True:
                    ran_ok.add(i)
                eff = s.get("effect")
                if isinstance(eff, str):
                    unsure = eff in UNCERTAIN_EFFECTS
                else:
                    unsure = isinstance(s.get("message"), str) and bool(UNCERTAIN_WORDS.search(s["message"]))
                win = ((s.get("target") or {}).get("window") if isinstance(s.get("target"), dict) else None)
                by_index[i] = (unsure, win if isinstance(win, dict) else None)
        else:
            for m in FAILED_BATCH_LINE.finditer(text_of(res)):
                i = int(m.group(1)) - 1
                if m.group(3) == "ok:":
                    ran_ok.add(i)
                by_index[i] = (bool(UNCERTAIN_WORDS.search(m.group(4))), None)
        checks = step_checks(args)
        out = []
        for act in acts:
            i = act[0]
            unsure, win = by_index.get(i, (False, None))
            if not unsure:
                continue
            if any((j == i and ex) or (j > i and (ex or wf)) for j, (ex, wf) in checks.items() if j in ran_ok):
                continue                                  # a check the batch held after it: the driver read the window
            places = act[3]
            if win is not None and _int(win.get("window_id")):
                places = frozenset({("w", win["window_id"])} | ({("pid", win["pid"])} if _int(win.get("pid")) else set()))
            out.append((i, act[1], act[2], places))
        return out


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
    ws = sorted(p[1] for p in places if p[0] == "w")
    hub.replay_record("replay_refused", tool=tool, window_id=ws[0] if ws else None, step=index,
                      mode=hub.replay_mode, source="restart" if whole else "repeat")
    hub.note(f"replay of an uncertain outcome ({'refused' if hub.replay_mode == 'on' else 'noted'}): {tool}"
             + (f" step {index}" if index is not None else "") + (f" on window {ws[0]}" if ws else ""),
             kind="uncertain outcome replay")
    if hub.replay_mode == "note":
        call.note(replay_note(index, tool, places))
        return None
    text, sc = replay_refusal(index, tool, places, whole, call.sess, marked)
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
