"""The key guard (KEY_GUARD; SECURITY.md "The hub and its guards", "Keys and typing").

Keys and typing that name no point and no element (type_text, press_key and hotkey without x,y, an element token or a
role, name or label, as calls or run_steps steps) go wherever the keyboard focus is when they arrive. The agent sent
them from what its last read of the window showed, and the window may have changed since: closed or hidden, its page
or document changed (its title), a window of the same app (a dialog) come up in front of it. So the hub records the
window's state from its own window list (list_windows) at each read of it this session makes (get_window_state, a
verify_state's answer, a run_steps observation; for get_desktop_state, the windows and which one was on top), and
compares it with the live list before passing on focus-based keys aimed at it:
  (a) the window is gone, or minimized or off screen when it wasn't;
  (b) its title changed, unless only a document's modified marker or a leading count changed (unmarked), or every
      acting call sent since the read was this session's own keys or typing in that window and one of them could
      change a title (may_change: its own Return, a save);
  (c) a window of the same app is now in front of it that wasn't;
  (d) for desktop keys (no pid and no window named), the top window isn't the one the session's last
      get_desktop_state showed (or, after the session's own press on the desktop with no window named, launch or
      window switch, the list asked right after it); with no stacking order known, rule (d) isn't checked.
KEY_GUARD=on refuses the call (window_changed_since_read; too_many_windows when a list was cut at its cap), note
sends it with a note on the answer, off asks the driver for nothing more. Keys with x,y are the coordinate guard's
(they click that point first); typing aimed at an element goes there. Which field has the focus inside a window isn't
in the driver's reads, so it isn't checked. In a batch only the key steps before the first step that can open or close
a window or change a title (a button's click, Return, a window key: may_change) are checked, against the windows as
they are before the batch runs: the hub can't look between steps."""
import collections
import threading

from hubguards import Refusal, clean
from hubguards.coordinate import (CTRL_NAMES, DRAG_TOOLS, LAYOUT_WAIT_S, MAX_LAYOUT_WINDOWS, MAX_LAYOUT_WINDOWS_TOTAL,
                                  PRESS_TOOLS, _find, _name, _visible, compact_windows, geometry_step, held_keys,
                                  key_names, pixel_target)
from hubguards.targets import KEY_TOOLS, window_keys

KEY_CODE = "window_changed_since_read"
KEY_HINT = "read the window again"
INCOMPLETE_CODE = "too_many_windows"   # the coordinate guard's code for a list cut at its cap (incomplete_refusal)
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
# Roles whose click can open a window or change a title, as role_kind writes them (letters and digits, lower case):
# the driver's generic names (button, link, menuitem) and the accessibility toolkit's spellings it also takes (push
# button, toggle button, menu item, check menu item, radio menu item). A platform's own role names aren't listed here.
BUTTON_ROLES = {"button", "pushbutton", "togglebutton", "link", "menuitem", "checkmenuitem", "radiomenuitem"}
# A press on the desktop at x,y (pixel_target "desktop"): clicks, keys and typing with x,y (they click there first) and
# the pointer's drags and button presses (the coordinate guard's PRESS_TOOLS and DRAG_TOOLS); not a button's release.
DESKTOP_PRESS_TOOLS = (PRESS_TOOLS | DRAG_TOOLS) - {"mouse_button_up"}
RAISE_TOOLS = ("launch_app", "bring_to_front")   # calls that bring a window to the top themselves


def role_kind(role):
    """A role as BUTTON_ROLES holds it: its letters and digits, lower case ("Menu Item", "menu_item", "menuitem")."""
    return "".join(ch for ch in str(role or "").lower() if ch.isalnum())


def focus_key(tool, a):
    """For a key tool's args: "focus" (keys that go to a window's focus), "desktop" (scope or a target desktop, with no
    pid or window named: the focused app's), or None (x,y: the coordinate guard's; an element: its own target;
    anything else). Desktop scope with a pid or a window named is input to that window (the driver's contract, and
    targets.target_view's)."""
    if tool not in KEY_TOOLS or not isinstance(a, dict):
        return None
    if pixel_target(tool, a) is not None or a.get("x") is not None:
        return None                              # it clicks a point first: the coordinate guard checks it
    if any(a.get(k) not in (None, "") for k in ELEMENT_KEYS):
        return None
    t = a.get("target") if isinstance(a.get("target"), dict) else None
    if (a.get("scope") == "desktop" or (t is not None and t.get("kind") == "desktop")) and not call_window(a):
        return "desktop"
    return "focus"


def call_window(args):
    """The window a call names, as a step_windows spec (pid, window_id, app, window, element_token; a nested window
    target folded in: window_keys)."""
    v = window_keys(args)
    return {k: v[k] for k in ("pid", "window_id", "app", "window", "element_token") if v.get(k) not in (None, "")}


def all_keys(a):
    """The keys a press_key or hotkey sends, its held modifiers included, lowercased."""
    return key_names(a) + held_keys(a)


def may_change(tool, a, dwid=None, batch=None):
    """Can this run_steps step open or close a window or change a window's title (a few words), or None? Key steps
    after one aren't checked: what such a step does (a dialog its button closes, a page its Return loads) would make a
    check at dispatch refuse keys the batch meant for after it. Counted: Return (a typed newline too), Space and the
    menu key; a click on a button, a menu item or a link named by role; Ctrl+T, Ctrl+Tab, Ctrl+PageUp or PageDown,
    Ctrl+R, Alt+Left or Right (another page); and what the coordinate guard counts (geometry_step: a double click, a
    drag, a click with a window-manager key held, a press on the desktop, a dialog's or the window's own button,
    Escape, function keys, window-manager keys, Ctrl+N/W/Q/O/S/P, modifiers given as a list too). Not counted, as for
    the coordinate guard, because ordinary batches click a field and type: a plain click (by element token, at x,y, or
    on a field by role and name), typing, Tab, arrows, Backspace, Ctrl+A/C/V/X/Z, Ctrl+L, scroll, set_value; a plain
    click can still press a button the hub can't name (SECURITY.md says what's left). Also what the own-keys exception
    to rule (b) asks of the session's own keys."""
    if not isinstance(a, dict):
        return None
    if tool not in BATCH_TOOLS:
        return f"a {clean(tool, 30)} step can open a window or change a title"
    why = geometry_step(tool, a, dwid, batch)
    if why:
        return why
    if tool in ("click", "double_click") and role_kind(a.get("role")) in BUTTON_ROLES:
        return f"a click on a {clean(a.get('role'), 20)} can open a window or change a title"
    if tool == "type_text":
        text = a.get("text")
        return "a typed newline is Return" if isinstance(text, str) and ("\n" in text or "\r" in text) else None
    if tool in ("press_key", "hotkey"):
        keys = all_keys(a)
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
    """(known, the id of the frontmost visible window or None when none is visible). Not known when a visible window
    has no stacking order (z_index null): the driver's contract says never to infer one from the list's order."""
    vis = [w for w in windows if _visible(w)]
    if any(w.get("z_index") is None for w in vis):
        return False, None
    if not vis:
        return True, None
    return True, max(vis, key=lambda w: w["z_index"])["window_id"]


def top_name(windows, wid):
    return "no window" if wid is None else _name([windows], wid)


def window_change(rec_ws, live, wid, own_keys):
    """What changed for focus-based keys aimed at window wid since its read (rules a to c), or None; with the window's
    pid when a list shows it. own_keys: every acting call sent since the read was this session's keys or typing in wid,
    one of them able to change a title (the exception to rule b)."""
    w0, w1 = _find(rec_ws, wid), _find(live, wid)
    if w0 is None:
        return None                              # the read's list didn't show it (a popup menu): nothing to compare
    pid = (w1 or {}).get("pid") or w0.get("pid")
    if w1 is None:
        return {"change": "gone", "detail": "it's no longer open", "pid": pid}
    if not _visible(w1) and _visible(w0):
        how = "minimized" if w1.get("minimized") else "off screen"
        return {"change": how.replace(" ", "_"), "detail": f"it's {how} now", "pid": pid}
    t0, t1 = w0.get("title") or (None, None), w1.get("title") or (None, None)
    if t0[0] != t1[0] and t0[1] != t1[1] and not own_keys:
        return {"change": "title", "detail": "its title changed", "pid": pid}
    f0, f1 = app_front(rec_ws, wid), app_front(live, wid)
    if f0 is not None and f1 is not None and f1 - f0:
        new = sorted(f1 - f0)
        return {"change": "window_in_front", "now_in_front": new, "pid": pid,
                "detail": "; ".join(f"{_name([live], x)} of the same app is now in front of it" for x in new[:2])}
    return None


def _in_step(step, tool):
    return f" (step {step + 1}, {tool})" if step is not None else ""


def key_refusal(change, wid, step, tool, sess):
    """(text, structured) for focus-based keys refused because their window changed since the session's read. The read
    to make next names the refused window's own pid (from the window lists or the hub's records), never the call's;
    with no pid known there's no next_call, and the words say to read the window."""
    nxt = None
    if wid is not None:
        what = f"window {wid} changed since your last read of it: {change['detail']}"
        pid = change.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool):
            nxt = {"tool": "get_window_state", "arguments": {"pid": pid, "window_id": wid, "include_screenshot": False}}
        how = "Read the window again (get_window_state with its pid and window_id) and send the keys after that"
    else:
        what = f"the desktop changed since your last get_desktop_state: {change['detail']}"
        nxt = {"tool": "get_desktop_state", "arguments": {}}
        how = "Read the desktop again (get_desktop_state) and send the keys after that"
    if nxt is not None and sess:
        nxt["arguments"]["session"] = sess
    text = (f"Refused by the metacomputer bridge (key guard){_in_step(step, tool)}: {what}. Keys and typing with no "
            f"element or point go wherever the focus is now, which may not be where you read it, so nothing was sent. "
            f"{how}, or aim them at the field by element token or role and name.")
    sc = {"code": KEY_CODE, "effect": "refused", "hint": KEY_HINT,
          "change": dict({k: v for k, v in change.items() if k not in ("detail", "pid")}, window_id=wid)}
    if nxt is not None:
        sc["next_call"] = nxt
    if step is not None:
        sc["failed_step"] = step
    return text, sc


def incomplete_refusal(wid, step, tool):
    """(text, structured) for focus-based keys the guard can't check (KEY_GUARD=on): a window list was cut at its cap,
    and a window left out could be the one in front of the keys' window. The coordinate guard's code and hint."""
    where = f"window {wid}" if wid is not None else "the desktop"
    text = (f"Refused by the metacomputer bridge (key guard){_in_step(step, tool)}: more than {MAX_LAYOUT_WINDOWS} "
            f"windows are open, so it can't check that {where} is still as your last read showed it, and nothing was "
            "sent. Aim the keys at the field by element token or role and name (those aren't affected), or close "
            "windows you don't need and read the window again.")
    sc = {"code": INCOMPLETE_CODE, "effect": "refused", "max_windows": MAX_LAYOUT_WINDOWS,
          "hint": "use role/name or element-token targets, or close windows"}
    if step is not None:
        sc["failed_step"] = step
    return text, sc


def key_note(change, wid, step, tool):
    """The note on an answer (KEY_GUARD=note): the keys went, and their window had changed since the read, or the
    hub couldn't check it."""
    where = f"window {wid}" if wid is not None else "the desktop"
    if change["change"] == INCOMPLETE_CODE:
        return (f"metacomputer bridge (key guard){_in_step(step, tool)}: more than {MAX_LAYOUT_WINDOWS} windows are open, "
                f"so it couldn't check {where} against your last read; the keys were sent anyway (KEY_GUARD=note) and "
                "went wherever the focus was: read the window again to see where they landed")
    if change["change"] == "stacking_unknown":
        return (f"metacomputer bridge (key guard){_in_step(step, tool)}: the window list gives no stacking order, so it "
                "couldn't compare the top window with your last get_desktop_state; the keys were sent and went to the "
                "focused app: read the desktop again to see where they landed")
    what = (f"window {wid} changed since your last read of it ({change['detail']})" if wid is not None else
            f"the desktop changed since your last get_desktop_state ({change['detail']})")
    return (f"metacomputer bridge (key guard){_in_step(step, tool)}: {what}; the keys were sent anyway (KEY_GUARD=note) "
            "and went wherever the focus was: read the window again to see where they landed")


class KeyGuard:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: key_mode, key_records and key_pending
    (cleared for a new driver runtime), key_acts, key_n, key_lock."""

    def key_targets(self, name, args):
        """[(step, tool, window_id or None for the desktop)] for the focus-based keys of a call (each run_steps step by
        the step model, step_windows: a step's inherited window counts as its window, a desktop-scope step's too; only
        those before the first step that can open a window or change a title); windows the hub can't put an id to (a
        pid alone, an unclear step) aren't checked."""
        out = []
        if name in KEY_TOOLS:
            form = focus_key(name, args)
            if form is not None:
                spec = call_window(args)
                if not spec:
                    out.append((None, name, None))   # no window at all: the focused app's
                else:
                    out += [(None, name, wid) for wid in (self.window_ids([spec]) or [])]
        elif name == "run_steps":
            dwid = args.get("window_id")
            for i, t, a, wins in self.step_windows(args):
                if focus_key(t, a) is not None:
                    if not wins:
                        out.append((i, t, None))
                    else:
                        out += [(i, t, wid) for wid in (self.window_ids(wins) or [])]
                if may_change(t, a, dwid, args):
                    break                        # later key steps meet windows the batch may have changed
        seen, uniq = set(), []
        for i, t, wid in out:
            if wid not in seen:
                seen.add(wid)
                uniq.append((i, t, wid))
        return uniq
    def call_steps(self, name, args):
        """[(step, tool, args, windows)] for a call: its run_steps steps by the step model, or the call itself."""
        if name == "run_steps":
            return self.step_windows(args)
        return [(None, name, args, [call_window(args)] if call_window(args) else [])]
    def keys_window(self, name, args):
        """(the one window a call sends only keys or typing to (no x,y: those click), else None; whether one of its
        keys can change a title, may_change): what the own-keys exception to rule (b) asks of every acting call since
        a read."""
        if name not in KEY_TOOLS and name != "run_steps":
            return None, False
        found, changing, dwid = None, False, args.get("window_id")
        for _i, t, a, wins in self.call_steps(name, args):
            if t not in KEY_TOOLS or not isinstance(a, dict) or a.get("x") is not None:
                return None, False
            ids = self.window_ids(wins) if wins else None
            if not ids or len(ids) != 1 or (found is not None and ids[0] != found):
                return None, False
            found = ids[0]
            changing = changing or bool(may_change(t, a, dwid, args if name == "run_steps" else None))
        return found, changing
    def raises_window(self, name, args):
        """Can this call bring another window to the top of the desktop: a press on the desktop that targets no window
        (a click, keys or typing at x,y, which click there first, a drag or a button press: DESKTOP_PRESS_TOOLS),
        desktop keys that can change a window, launch_app, bring_to_front? After the session's own such call, its
        desktop record is the list asked right after it (rule d). A call or step that names or inherits a window (a
        pid, a window) isn't one, even with desktop coordinates: the driver delivers it to that window, without
        raising anything, so a refresh after it would adopt a top window the session didn't bring up."""
        if name in RAISE_TOOLS:
            return True
        dwid = args.get("window_id") if name == "run_steps" else None
        for _i, t, a, wins in self.call_steps(name, args):
            if not isinstance(a, dict) or wins:
                continue                         # aimed at a window: not a raise from the desktop
            if t in DESKTOP_PRESS_TOOLS:
                tg = pixel_target(t, a, dwid, args if name == "run_steps" else None)
                if tg and tg[0] == "desktop":
                    return True
            if focus_key(t, a) is not None and may_change(t, a, dwid, None):
                return True
        return False
    def own_keys_since(self, kn, sess, wid):
        """Was every acting call sent since count kn this session's keys or typing in window wid, at least one of
        them able to change a title (may_change: its own Return, a save)? False when none was, when one only typed
        text, or when the remembered calls don't reach back that far. Calls that never went (a failed send) don't
        count."""
        with self.key_lock:
            if kn is None or self.key_n <= kn:
                return False
            since = [e for e in self.key_acts if e["n"] > kn]
            if len(since) != self.key_n - kn:
                return False
            sent = [e for e in since if e["sent"]]
            return (bool(sent) and all(e["sess"] == sess and e["to"] == wid for e in sent)
                    and any(e["changing"] for e in sent))
    def key_unsent(self, key):
        """The send of request key failed: its acting call (if the key guard counted it) never went."""
        with self.key_lock:
            for e in reversed(self.key_acts):
                if e["key"] == key:
                    e["sent"] = False
                    return
    def key_check(self, sess, targets, since=0.0):
        """[(step, tool, window_id, change)] for each target whose window changed since the session's read of it (or
        the desktop since its get_desktop_state), against a live list read after `since` (the call's arrival: the
        coordinate guard's for the same call, else a fresh one). A list cut at its cap (more windows than it keeps)
        is a change of its own (too_many_windows: the check couldn't run), as is a desktop with no stacking order
        (stacking_unknown: rule d isn't checked). A target with no read this session, or a read whose list didn't
        come, passes unchecked (logged in hub.log), as do all of them when the live list doesn't come."""
        live, found = None, []
        for i, t, wid in targets:
            rec = self.key_records.get((sess, "desktop") if wid is None else (sess, "w", wid))
            if rec is None:
                continue                         # no read of it this session: nothing the keys were aimed from
            lst = rec.get("list")
            if lst is None or not lst["ready"].wait(LAYOUT_WAIT_S) or lst.get("windows") is None:
                self.note(f"key guard: no window list for the read of {'the desktop' if wid is None else f'window {wid}'}"
                          f"; passing {t} on unchecked", kind="key guard")
                continue
            if live is None:
                live = self.live_windows(since)
                if live is None:
                    self.note("key guard: list_windows failed; passing the call on unchecked", kind="key guard")
                    return found
            ws = lst["windows"]
            if not getattr(ws, "complete", True) or not getattr(live, "complete", True):
                found.append((i, t, wid, {"change": INCOMPLETE_CODE, "detail": "more windows than a list keeps"}))
                continue                         # a window left out could be the one in front of the keys' window
            if wid is None:
                k0, top0 = top_window(ws)
                k1, top1 = top_window(live)
                if not (k0 and k1):
                    found.append((i, t, None, {"change": "stacking_unknown", "detail": "no stacking order"}))
                elif top1 != top0:
                    found.append((i, t, None, {"change": "top_window", "was": top0, "now": top1,
                                               "detail": f"the top window was {top_name(ws, top0)} and is now "
                                                         f"{top_name(live, top1)}"}))
                continue
            change = window_change(ws, live, wid, self.own_keys_since(rec.get("kn"), sess, wid))
            if change:
                if change.get("pid") is None:
                    change["pid"] = getattr(self, "window_pid", {}).get(wid)   # what the hub learned of its pid
                found.append((i, t, wid, change))
        return found
    def key_record(self, key, lst, kn):
        """The session's read of a window ((sess, "w", wid)) or of the desktop ((sess, "desktop")): the window list
        asked for with it (a layout record: ready, windows) and the key guard's count of acting calls when it was
        asked."""
        self._remember(self.key_records, key, {"list": lst, "kn": kn}, MAX_KEY_RECORDS)
        self._trim_key_records()
    def _trim_key_records(self):
        """At most MAX_LAYOUT_WINDOWS_TOTAL windows in the lists the records hold (a list two records share counts
        once; one still being asked for counts as a full list, MAX_LAYOUT_WINDOWS): the oldest records go first. Run
        as each record is kept and as each list comes (the capture callbacks)."""
        while True:
            lists = {id(r["list"]): r["list"] for r in list(self.key_records.values()) if r.get("list") is not None}
            total = sum(len(x.get("windows") or []) if x["ready"].is_set() else MAX_LAYOUT_WINDOWS
                        for x in lists.values())
            if total <= MAX_LAYOUT_WINDOWS_TOTAL or not self.key_records:
                return
            try:
                self.key_records.popitem(last=False)
            except KeyError:
                return


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def check(hub, call):
    """ACTING, after the coordinate guard: focus-based keys aimed at a window that changed since the session's read of
    it are refused (KEY_GUARD=on) or sent with a note (note). A list cut at its cap refuses too (on) or notes that the
    check couldn't run (note); a desktop with no stacking order passes (on: logged) or notes it (note)."""
    if hub.key_mode == "off":
        return None
    targets = hub.key_targets(call.name, call.args)
    if not targets:
        return None
    found = hub.key_check(call.sess, targets, call.t0)
    if not found:
        return None
    on = hub.key_mode == "on"
    for i, t, wid, change in found[:3]:
        hub.note(f"key guard: {'the desktop' if wid is None else f'window {wid}'}: {change['change']}"
                 f"{'' if on else ' (noted, sent)'}", kind="key guard")
    stop = [f for f in found if f[3]["change"] != "stacking_unknown"] if on else []
    if stop:
        i, t, wid, change = stop[0]
        text, sc = (incomplete_refusal(wid, i, t) if change["change"] == INCOMPLETE_CODE else
                    key_refusal(change, wid, i, t, call.sess))
        return Refusal(text, sc)
    if not on:
        for i, t, wid, change in found[:3]:
            call.note(key_note(change, wid, i, t))
    return None


def acted(hub, call):
    """ACTING, before the coordinate guard's count: an acting call passed every guard. It's counted as it goes to the
    driver (call.pre, inside the send: a refusal at SEND or a handoff means it never went, and a failed send marks it
    unsent, key_unsent), with its session, the one window it only sends keys to (if so) and whether one of those keys
    can change a title: the own-keys exception to rule (b)."""
    if hub.key_mode == "off":
        return None
    keys_to, changing = hub.keys_window(call.name, call.args)
    prev, sess = call.pre, call.sess

    def pre(key):
        if prev is not None:
            prev(key)
        with hub.key_lock:
            hub.key_n += 1
            hub.key_acts.append({"n": hub.key_n, "sess": sess, "to": keys_to, "changing": changing, "key": key,
                                 "sent": True})
    call.pre = pre
    return None


def ask_record(hub, call):
    """EVERY, after the coordinate guard's: a read of a window (get_window_state but a display-only picture) asks for
    the window list right before it goes, the one the coordinate guard asks for a screenshot when there is one (the
    same layout record); with it, the key guard's count of acting calls then. (verify_state's list is asked when it
    returns, keep_record: it can wait for the window to change.)"""
    if hub.key_mode == "off" or call.name != "get_window_state" or call.args.get("display_only"):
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


def _wid(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _asked_now(hub):
    """A window list asked for now, with the key guard's count of acting calls as it's asked."""
    lst = {"ready": threading.Event(), "windows": None}
    with hub.key_lock:
        kn = hub.key_n
    hub.capture_after(lst)
    return lst, kn


def keep_record(hub, r):
    """RESULT, after the coordinate guard's: the session's read of a window kept with its window list (a
    get_window_state's, asked as it went; a verify_state's or a run_steps observation's, asked now, as it returned);
    get_desktop_state's windows; after the session's own call that can raise a window from the desktop, its desktop
    record is the list asked now (rule d). An answer that is an error (isError) keeps nothing."""
    mine = hub.key_pending.pop(r.msg.get("id"), None)   # an answer always takes its own, whatever the mode
    if hub.key_mode == "off":
        return None
    tool, sc, sess, res, args = r.tool, r.sc, r.sess, r.res, r.args
    if res.get("isError"):
        return None
    if tool == "get_window_state":
        lst, wid = (r.rec if r.rec is not None else mine), _wid(sc.get("window_id"))
        if lst is not None and wid is not None:
            hub.key_record((sess, "w", wid), lst, lst.get("kn"))
    elif tool == "verify_state":
        wid = _wid(args.get("window_id"))
        if wid is not None:
            lst, kn = _asked_now(hub)
            hub.key_record((sess, "w", wid), lst, kn)
    elif tool == "get_desktop_state" and isinstance(sc.get("windows"), list):
        ws = compact_windows(sc["windows"])
        if ws is not None:
            lst = {"ready": threading.Event(), "windows": ws}
            lst["ready"].set()
            hub.key_record((sess, "desktop"), lst, None)
    if tool == "run_steps":
        obs = sc.get("observation") if isinstance(sc.get("observation"), dict) else {}
        state = obs.get("state") if isinstance(obs.get("state"), dict) else {}
        wid = _wid(state.get("window_id"))
        if wid is not None:
            if r.layout is not None:             # the coordinate guard's, asked just now (keep_layout)
                with hub.key_lock:
                    lst, kn = r.layout, hub.key_n
            else:
                lst, kn = _asked_now(hub)
            hub.key_record((sess, "w", wid), lst, kn)
    if (sess, "desktop") in hub.key_records and tool not in ("get_desktop_state",) and isinstance(args, dict) \
            and hub.raises_window(tool, args):
        lst, kn = _asked_now(hub)
        hub.key_record((sess, "desktop"), lst, kn)
    return None


def new_state():
    """The key guard's state on a new hub (Hub.__init__): its records, its reads in flight, the acting calls it
    counted, the lock on its count."""
    return (collections.OrderedDict(), collections.OrderedDict(), collections.deque(maxlen=MAX_KEY_ACTS),
            threading.Lock())
