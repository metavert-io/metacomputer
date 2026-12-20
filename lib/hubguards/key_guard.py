"""The key guard (KEY_GUARD; SECURITY.md "The hub and its guards", "Keys and typing").

Keys and typing that name no point and no element (type_text, press_key and hotkey without x,y, an element token or a
role, name or label, as calls or run_steps steps) go wherever the keyboard focus is when they arrive. The agent sent
them from what its last read of the window showed, and the window may have changed since: closed or hidden, its page
or document changed (its title), a window of the same app (a dialog) come up in front of it. So the hub records the
window's state from its own window list (list_windows) at each read of it this session makes (get_window_state,
verify_state, a run_steps observation; for get_desktop_state, which window was on top), and compares it with the
live list before passing on focus-based keys aimed at it:
  (a) the window is gone, or minimized or off screen when it wasn't;
  (b) its title changed, unless only a document's modified marker changed (unmarked), or every acting call since
      the read was this session's own keys or typing in that window (its own Return, a save);
  (c) a window of the same app is now in front of it that wasn't;
  (d) for desktop keys (no window), the top window isn't the one the session's last get_desktop_state showed.
KEY_GUARD=on refuses the call (window_changed_since_read), note sends it with a note on the answer, off asks the
driver for nothing more. Keys with x,y are the coordinate guard's (they click that point first); typing aimed at an
element goes there. Which field has the focus inside a window isn't in the driver's reads, so it isn't checked.
In a batch only the key steps before the first step that can open or close a window or change a title (a button's
click, Return, a window key: may_change) are checked, against the windows as they are before the batch runs: the hub
can't look between steps."""
import collections
import threading

from hubguards import Refusal, clean
from hubguards.coordinate import (CTRL_NAMES, LAYOUT_WAIT_S, MAX_LAYOUT_WINDOWS_TOTAL, _find, _name, _visible,
                                  compact_windows, geometry_step, key_names, pixel_target)
from hubguards.targets import KEY_TOOLS, window_keys

KEY_CODE = "window_changed_since_read"
KEY_HINT = "read the window again"
MAX_KEY_RECORDS = 512               # windows (and desktops) whose last read the key guard keeps, per driver runtime
MAX_KEY_ACTS = 256                  # acting calls remembered for the own-keys exception (rule b)
MAX_KEY_PENDING = 256               # reads in flight whose window list the key guard asked for itself
ELEMENT_KEYS = ("element_token", "element_index", "role", "name", "label")   # a key step aimed at an element
# Keys that can open or close a window or change a title in a batch (may_change), besides the coordinate guard's
# (geometry_step: Escape, function keys, window-manager keys, Ctrl+N/W/Q/O/S/P): Return presses a default button or
# submits a page, Space a focused button, the menu key opens a menu; with Ctrl, a tab's keys switch the page (and the
# title) and R reloads it; with Alt, Left and Right go back and forward.
CHANGING_KEYS = {"return", "enter", "kp_enter", "space", "menu", "apps"}
CTRL_PAGE_KEYS = {"t", "tab", "r", "pageup", "pagedown", "page_up", "page_down", "prior", "next"}
ALT_NAMES = {"alt", "alt_l", "alt_r", "option"}
BATCH_TOOLS = {"click", "double_click", "right_click", "set_value", "type_text", "press_key", "hotkey", "scroll",
               "drag", "move_cursor"}   # what a batch step can be (batch_steps.BATCHABLE_TOOLS); anything else counts
BUTTON_ROLES = {"button", "push button", "toggle button", "menu item", "check menu item", "radio menu item", "link"}


def focus_key(tool, a):
    """For a key tool's args: "focus" (keys that go to the window's focus), "desktop" (to the focused app, no window),
    or None (x,y: the coordinate guard's; an element: its own target; anything else)."""
    if tool not in KEY_TOOLS or not isinstance(a, dict):
        return None
    if pixel_target(tool, a) is not None or a.get("x") is not None:
        return None                              # it clicks a point first: the coordinate guard checks it
    if any(a.get(k) not in (None, "") for k in ELEMENT_KEYS):
        return None
    t = a.get("target") if isinstance(a.get("target"), dict) else None
    if a.get("scope") == "desktop" or (t is not None and t.get("kind") == "desktop"):
        return "desktop"
    return "focus"


def call_window(args):
    """The window a call names, as a step_windows spec (pid, window_id, app, window, element_token; a nested window
    target folded in: window_keys)."""
    v = window_keys(args)
    return {k: v[k] for k in ("pid", "window_id", "app", "window", "element_token") if v.get(k) not in (None, "")}


def all_keys(a):
    """The keys a press_key or hotkey sends, its modifiers included, lowercased."""
    mods = a.get("modifiers") if isinstance(a.get("modifiers"), list) else []
    return key_names(a) + [str(m).strip().lower() for m in mods if str(m).strip()]


def may_change(tool, a, dwid=None, batch=None):
    """Can this run_steps step open or close a window or change a window's title (a few words), or None? Key steps
    after one aren't checked: what such a step does (a dialog its button closes, a page its Return loads) would make a
    check at dispatch refuse keys the batch meant for after it. Counted: Return (a typed newline too), Space and the
    menu key; a click on a button, a menu item or a link named by role; Ctrl+T, Ctrl+Tab, Ctrl+PageUp or PageDown,
    Ctrl+R, Alt+Left or Right (another page); and what the coordinate guard counts (geometry_step: a double click, a
    drag, a click with a window-manager key held, a press on the desktop, a dialog's or the window's own button,
    Escape, function keys, window-manager keys, Ctrl+N/W/Q/O/S/P). Not counted, as for the coordinate guard, because
    ordinary batches click a field and type: a plain click (by element token, at x,y, or on a field by role and name),
    typing, Tab, arrows, Backspace, Ctrl+A/C/V/X/Z, Ctrl+L, scroll, set_value; a plain click can still press a button
    the hub can't name (SECURITY.md says what's left)."""
    if not isinstance(a, dict):
        return None
    if tool not in BATCH_TOOLS:
        return f"a {clean(tool, 30)} step can open a window or change a title"
    keys = all_keys(a) if tool in ("press_key", "hotkey") else []
    why = geometry_step(tool, dict(a, keys=keys, key=None) if keys else a, dwid, batch)
    if why:
        return why
    if tool in ("click", "double_click") and str(a.get("role") or "").strip().lower() in BUTTON_ROLES:
        return f"a click on a {clean(a.get('role'), 20)} can open a window or change a title"
    if tool == "type_text":
        text = a.get("text")
        return "a typed newline is Return" if isinstance(text, str) and ("\n" in text or "\r" in text) else None
    if keys:
        combo = "+".join(keys)[:40]
        if any(k in CHANGING_KEYS for k in keys):
            return f"{combo} can press a button or submit a page"
        if any(k in CTRL_NAMES for k in keys) and any(k in CTRL_PAGE_KEYS for k in keys):
            return f"{combo} can switch or reload the page"
        if any(k in ALT_NAMES for k in keys) and any(k in ("left", "right") for k in keys):
            return f"{combo} can go back or forward a page"
    return None


def _above(w, target):
    """Is w in front of target in their list's stacking order? Unknown stacking counts as in front."""
    zw, zt = w.get("z_index"), target.get("z_index")
    return zw is None or zt is None or zw > zt


def app_front(windows, wid):
    """The ids of the visible windows of window wid's app (its pid) in front of it, or None when the list doesn't
    show wid or its pid."""
    w = _find(windows, wid)
    if w is None or w.get("pid") is None:
        return None
    return {x["window_id"] for x in windows if x.get("pid") == w["pid"] and x["window_id"] != wid and _visible(x)
            and _above(x, w)}


def top_window(windows):
    """The id of the frontmost visible window in a list, or None."""
    vis = [w for w in windows if _visible(w)]
    if not vis:
        return None
    return max(vis, key=lambda w: w["z_index"] if w.get("z_index") is not None else float("-inf"))["window_id"]


def window_change(rec_ws, live, wid, own_keys):
    """What changed for focus-based keys aimed at window wid since its read (rules a to c), or None. own_keys: every
    acting call since the read was this session's keys or typing in wid (the exception to rule b)."""
    w0, w1 = _find(rec_ws, wid), _find(live, wid)
    if w0 is None:
        return None                              # the read's list didn't show it (a popup menu): nothing to compare
    if w1 is None:
        return {"change": "gone", "detail": "it's no longer open"}
    if not _visible(w1) and _visible(w0):
        how = "minimized" if w1.get("minimized") else "off screen"
        return {"change": how.replace(" ", "_"), "detail": f"it's {how} now"}
    t0, t1 = w0.get("title") or (None, None), w1.get("title") or (None, None)
    if t0[0] != t1[0] and t0[1] != t1[1] and not own_keys:
        return {"change": "title", "detail": "its title changed"}
    f0, f1 = app_front(rec_ws, wid), app_front(live, wid)
    if f0 is not None and f1 is not None and f1 - f0:
        new = sorted(f1 - f0)
        return {"change": "window_in_front", "now_in_front": new,
                "detail": "; ".join(f"{_name([live], x)} of the same app is now in front of it" for x in new[:2])}
    return None


def key_refusal(change, wid, step, tool, args, sess):
    """(text, structured) for focus-based keys refused because their window changed since the session's read."""
    in_step = f" (step {step + 1}, {tool})" if step is not None else ""
    if wid is not None:
        what = f"window {wid} changed since your last read of it: {change['detail']}"
        nxt = {"tool": "get_window_state", "arguments": {"window_id": wid, "include_screenshot": False}}
        pid = args.get("pid") if isinstance(args.get("pid"), int) and not isinstance(args.get("pid"), bool) else None
        if pid is not None:
            nxt["arguments"]["pid"] = pid
        how = "Read the window again (get_window_state) and send the keys after that"
    else:
        what = f"the desktop changed since your last get_desktop_state: {change['detail']}"
        nxt = {"tool": "get_desktop_state", "arguments": {}}
        how = "Read the desktop again (get_desktop_state) and send the keys after that"
    if sess:
        nxt["arguments"]["session"] = sess
    text = (f"Refused by the metacomputer bridge (key guard){in_step}: {what}. Keys and typing with no element or "
            f"point go wherever the focus is now, which may not be where you read it, so nothing was sent. {how}, or "
            "aim them at the field by element token or role and name.")
    sc = {"code": KEY_CODE, "effect": "refused", "hint": KEY_HINT,
          "change": dict({k: v for k, v in change.items() if k != "detail"}, window_id=wid), "next_call": nxt}
    if step is not None:
        sc["failed_step"] = step
    return text, sc


def key_note(change, wid, step, tool):
    """The note on an answer (KEY_GUARD=note): the keys went, and their window had changed since the read."""
    in_step = f" (step {step + 1}, {tool})" if step is not None else ""
    what = (f"window {wid} changed since your last read of it ({change['detail']})" if wid is not None else
            f"the desktop changed since your last get_desktop_state ({change['detail']})")
    return (f"metacomputer bridge (key guard){in_step}: {what}; the keys were sent anyway (KEY_GUARD=note) and went "
            "wherever the focus was: read the window again to see where they landed")


class KeyGuard:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: key_mode, key_records and key_pending
    (cleared for a new driver runtime), key_acts, key_n, key_lock."""

    def key_targets(self, name, args):
        """[(step, tool, window_id or None for the desktop)] for the focus-based keys of a call (each run_steps step by
        the step model, step_windows: only those before the first step that can open a window or change a title);
        windows the hub can't put an id to (a pid alone, an unclear step) aren't checked."""
        out = []
        if name in KEY_TOOLS:
            form = focus_key(name, args)
            if form == "desktop":
                out.append((None, name, None))
            elif form == "focus":
                spec = call_window(args)
                if not spec:
                    out.append((None, name, None))   # no window at all: the focused app's
                else:
                    out += [(None, name, wid) for wid in (self.window_ids([spec]) or [])]
        elif name == "run_steps":
            dwid = args.get("window_id")
            for i, t, a, wins in self.step_windows(args):
                form = focus_key(t, a)
                if form == "desktop" or (form == "focus" and not wins):
                    out.append((i, t, None))
                elif form == "focus":
                    out += [(i, t, wid) for wid in (self.window_ids(wins) or [])]
                if may_change(t, a, dwid, args):
                    break                        # later key steps meet windows the batch may have changed
        seen, uniq = set(), []
        for i, t, wid in out:
            if wid not in seen:
                seen.add(wid)
                uniq.append((i, t, wid))
        return uniq
    def keys_window(self, name, args):
        """The one window a call sends only keys or typing to (no x,y: those click), else None: what the own-keys
        exception to rule (b) asks of every acting call since a read."""
        if name in KEY_TOOLS:
            steps = [(None, name, args, [call_window(args)])]
        elif name == "run_steps":
            steps = self.step_windows(args)
        else:
            return None
        found = None
        for _i, t, a, wins in steps:
            if t not in KEY_TOOLS or not isinstance(a, dict) or a.get("x") is not None:
                return None
            ids = self.window_ids(wins) if wins else None
            if not ids or len(ids) != 1 or (found is not None and ids[0] != found):
                return None
            found = ids[0]
        return found
    def own_keys_since(self, kn, sess, wid):
        """Was every acting call the hub passed since count kn this session's keys or typing in window wid (and at least
        one)? False when the remembered calls don't reach back that far."""
        with self.key_lock:
            if kn is None or self.key_n <= kn:
                return False
            since = [e for e in self.key_acts if e[0] > kn]
            if len(since) != self.key_n - kn:
                return False
            return all(s == sess and w == wid for _n, s, w in since)
    def key_check(self, sess, targets, since=0.0):
        """[(step, tool, window_id, change)] for each target whose window changed since the session's read of it (or
        the desktop since its get_desktop_state), against a live list read after `since` (the call's arrival: the
        coordinate guard's for the same call, else a fresh one). A target with no read this session, a read whose list
        didn't come, or a list the hub can't read whole passes unchecked (logged in hub.log)."""
        live, found = None, []
        for i, t, wid in targets:
            rec = self.key_records.get((sess, "desktop") if wid is None else (sess, "w", wid))
            if rec is None:
                continue                         # no read of it this session: nothing the keys were aimed from
            lst = rec.get("list")
            if wid is not None and (lst is None or not lst["ready"].wait(LAYOUT_WAIT_S) or lst.get("windows") is None):
                self.note(f"key guard: no window list for the read of window {wid}; passing {t} on unchecked",
                          kind="key guard")
                continue
            if live is None:
                live = self.live_windows(since)
                if live is None:
                    self.note("key guard: list_windows failed; passing the call on unchecked", kind="key guard")
                    return found
                if not getattr(live, "complete", True):
                    self.note("key guard: more windows than a list keeps; passing the call on unchecked",
                              kind="key guard")
                    return found
            if wid is None:
                top1 = top_window(live)
                if top1 != rec["top"]:
                    found.append((i, t, None, {"change": "top_window", "was": rec["top"], "now": top1,
                                               "detail": f"the top window was {rec['top_name']} and is now "
                                                         f"{_name([live], top1)}"}))
                continue
            if not getattr(lst["windows"], "complete", True):
                self.note(f"key guard: the read of {wid} had more windows than a list keeps; passing {t} on unchecked",
                          kind="key guard")
                continue
            change = window_change(lst["windows"], live, wid, self.own_keys_since(rec.get("kn"), sess, wid))
            if change:
                found.append((i, t, wid, change))
        return found
    def key_record(self, sess, wid, lst, kn):
        """The session's read of a window: the window list asked for with it (a layout record: ready, windows) and the
        key guard's count of acting calls when it was taken."""
        self._remember(self.key_records, (sess, "w", wid), {"list": lst, "kn": kn}, MAX_KEY_RECORDS)
        self._trim_key_records()
    def _trim_key_records(self):
        """At most MAX_LAYOUT_WINDOWS_TOTAL windows in the lists the records hold (a list two records share counts
        once): the oldest records go first."""
        while True:
            lists = {id(r["list"]): r["list"] for r in list(self.key_records.values()) if r.get("list") is not None}
            total = sum(len(x.get("windows") or []) for x in lists.values())
            if total <= MAX_LAYOUT_WINDOWS_TOTAL or not self.key_records:
                return
            try:
                self.key_records.popitem(last=False)
            except KeyError:
                return


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def check(hub, call):
    """ACTING, after the coordinate guard: focus-based keys aimed at a window that changed since the session's read of
    it are refused (KEY_GUARD=on) or sent with a note (note)."""
    if hub.key_mode == "off":
        return None
    targets = hub.key_targets(call.name, call.args)
    if not targets:
        return None
    found = hub.key_check(call.sess, targets, call.t0)
    if not found:
        return None
    i, t, wid, change = found[0]
    hub.note(f"key guard: {'the desktop' if wid is None else f'window {wid}'}: {change['change']}"
             f"{'' if hub.key_mode == 'on' else ' (noted, sent)'}", kind="key guard")
    if hub.key_mode == "on":
        text, sc = key_refusal(change, wid, i, t, call.args, call.sess)
        return Refusal(text, sc)
    for i, t, wid, change in found[:3]:
        call.note(key_note(change, wid, i, t))
    return None


def acted(hub, call):
    """ACTING, before the coordinate guard's count: an acting call passed every guard; its number, its session and the
    one window it only sends keys to (if so) are kept for the own-keys exception to rule (b)."""
    if hub.key_mode == "off":
        return None
    keys_to = hub.keys_window(call.name, call.args)
    with hub.key_lock:
        hub.key_n += 1
        call.key_n = hub.key_n
        hub.key_acts.append((hub.key_n, call.sess, keys_to))
    return None


def ask_record(hub, call):
    """EVERY, after the coordinate guard's: a read of a window (get_window_state but a display-only picture,
    verify_state) asks for the window list right before it goes, the one the coordinate guard asks for a screenshot
    when there is one (the same layout record); with it, the key guard's count of acting calls then."""
    if hub.key_mode == "off" or call.name not in ("get_window_state", "verify_state") \
            or call.args.get("display_only"):
        return None
    prev = call.pre

    def pre(key):
        if prev is not None:                     # the coordinate guard's capture_layout: its record, at RESULT r.rec
            prev(key)
            rec = hub.layout_pending.get(key)
        else:                                    # the key guard's own (kept apart: no layout for pixels)
            rec = {"ready": threading.Event(), "windows": None}
            hub._remember(hub.key_pending, key, rec, MAX_KEY_PENDING)
            hub.capture_after(rec)
        if rec is not None:
            with hub.key_lock:
                rec["kn"] = hub.key_n
    call.pre = pre
    return None


def keep_record(hub, r):
    """RESULT, after the coordinate guard's: the session's read of a window kept with its window list; a run_steps
    observation's list asked for now (or the coordinate guard's, for a screenshot); get_desktop_state's top window."""
    if hub.key_mode == "off":
        return None
    tool, sc, sess, res = r.tool, r.sc, r.sess, r.res
    if tool in ("get_window_state", "verify_state"):
        lst = r.rec if r.rec is not None else hub.key_pending.pop(r.msg.get("id"), None)
        wid = sc.get("window_id") if tool == "get_window_state" else r.args.get("window_id")
        if lst is None or (tool == "get_window_state" and res.get("isError")):
            return None
        if isinstance(wid, int) and not isinstance(wid, bool):
            hub.key_record(sess, wid, lst, lst.get("kn"))
    elif tool == "run_steps":
        obs = sc.get("observation") if isinstance(sc.get("observation"), dict) else {}
        state = obs.get("state") if isinstance(obs.get("state"), dict) else {}
        wid = state.get("window_id")
        if isinstance(wid, int) and not isinstance(wid, bool):
            lst = r.layout
            if lst is None:
                lst = {"ready": threading.Event(), "windows": None}
                hub.capture_after(lst)
            hub.key_record(sess, wid, lst, r.pend.get("key_n"))
    elif tool == "get_desktop_state" and not res.get("isError") and isinstance(sc.get("windows"), list):
        ws = compact_windows(sc["windows"])
        if ws is not None and ws.complete:
            top = top_window(ws)
            hub._remember(hub.key_records, (sess, "desktop"), {"top": top, "top_name": _name([ws], top), "list": None},
                          MAX_KEY_RECORDS)
    return None


def new_state():
    """The key guard's state on a new hub (Hub.__init__): its records, its reads in flight, the acting calls it
    counted, the lock on its count."""
    return (collections.OrderedDict(), collections.OrderedDict(), collections.deque(maxlen=MAX_KEY_ACTS),
            threading.Lock())
