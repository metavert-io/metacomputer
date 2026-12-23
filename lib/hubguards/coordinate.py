"""The coordinate guard (COORD_GUARD; SECURITY.md "The hub and its guards", "The coordinate guard").

Pixel input is aimed from a screenshot. Cua Driver (0.52.1, 0.53.0) maps window-local x,y
through the window's live position and refuses a point outside the window, or a
background press under another app's window; it doesn't notice that the window
was resized (the content reflowed) or that a window now covers the point for a
foreground press or an AT-SPI hit, and desktop pixels aren't checked at all. So
the hub records the window layout (list_windows) at each screenshot-bearing read
and compares it with the live layout before passing on pixel input. The keyboard
tools count when they carry x,y: type_text, press_key and hotkey then pixel-click
that point to focus it before the keys go."""
import math
import re
import threading
import time

import pacing
from hubguards import Refusal, clean, title_digests
from hubguards.targets import TOKEN_RE, _num

LAYOUT_WAIT_S = 5                   # the coordinate guard waits this long for a screenshot's window layout
LIVE_WINDOWS_TTL_S = 1.0            # list_windows reused within one batch, never across an action
MAX_LAYOUTS = 512                   # screenshot layouts kept for the coordinate guard
MAX_LAYOUT_WINDOWS = 256            # windows kept per layout (only their checked geometry)
MAX_LAYOUT_WINDOWS_TOTAL = 32768    # windows kept in all layouts together
PIXEL_TOOLS = {"click", "double_click", "right_click", "drag", "scroll", "move_cursor", "type_text",
               "press_key", "hotkey", "mouse_button_down", "mouse_drag", "mouse_button_up"}
COORD_CODE = "windows_changed_since_screenshot"
# Inside one run_steps batch the hub can't look between steps, so a pixel step that comes after a step able to
# move, resize, open, close or raise a window is refused before the batch runs (geometry_step below says which).
BATCH_CODE = "pixels_after_window_change"
UNCLEAR_CODE = "pixel_window_unclear"   # a batch pixel step that could land in several windows, one without an id
PIXEL_ANY_WINDOW = -1                   # pixel_target's default window in a batch: the window comes from step_windows
PRESS_TOOLS = {"click", "right_click", "double_click", "type_text", "press_key", "hotkey"}
DRAG_TOOLS = {"drag", "mouse_drag", "mouse_button_down", "mouse_button_up", "parallel_mouse_drag"}
WM_MODIFIERS = ("super", "meta", "win", "hyper", "alt", "cmd", "command", "option", "mod1", "mod4")
CTRL_NAMES = {"ctrl", "control", "ctrl_l", "ctrl_r", "control_l", "control_r"}
CTRL_WINDOW_KEYS = {"n", "w", "q", "o", "s", "p"}     # new, close, quit; the open, save and print dialogs
FKEY_RE = re.compile(r"^f(?:[1-9]|[12][0-9]|3[0-5])$")
# Buttons that open or close a dialog, when a step names its target by role and name.
DIALOG_BUTTON_RE = re.compile(r"^(?:ok|cancel|close|save|save as\W*|open|apply|yes|no|insert|print|delete|replace all|"
                              r"don.?t save|discard|keep current format|use .{1,40} format!?|done|finish|next)\b", re.I)
# A window's own controls, when a step names one by role and name (a title bar's buttons, an app's full-screen button).
WINDOW_BUTTON_RE = re.compile(r"^(?:maximi[sz]e|minimi[sz]e|restore|unmaximi[sz]e|full ?screen|exit full ?screen)\b",
                              re.I)


# --- pixel geometry ------------------------------------------------------------------------
def geometry(b):
    """A window frame from the driver as {x, y, width, height} of finite, sane numbers, or None."""
    if not isinstance(b, dict):
        return None
    try:
        vals = [float(b[k]) for k in ("x", "y", "width", "height")]
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    if not all(math.isfinite(v) and abs(v) < 1e7 for v in vals) or vals[2] < 0 or vals[3] < 0:
        return None
    return dict(zip(("x", "y", "width", "height"), vals))


def shot_size(w, h):
    return (w if _num(w) else None, h if _num(h) else None)


class WindowList(list):
    """A compacted window list; complete is False when it had more windows than a layout keeps, and then the
    coordinate guard refuses the pixels it would check against it (it can't tell what it left out)."""
    complete = True


def compact_windows(ws):
    """The part of a window list the coordinate guard compares (id, stacking, frame, visibility, a short app name),
    and the key guard (key_guard.py) too (its pid, its title as digests: title_digests, never the text), for at most
    MAX_LAYOUT_WINDOWS windows with a valid frame (more: complete is False). Anything else a result carried isn't
    kept. None when there's no list."""
    if not isinstance(ws, list):
        return None
    out = WindowList()
    for w in ws:
        if not isinstance(w, dict):
            continue
        wid = w.get("window_id")
        if not isinstance(wid, int) or isinstance(wid, bool):
            continue
        g = geometry(w.get("bounds") if isinstance(w.get("bounds"), dict) else w)
        if g is None:
            continue
        if len(out) >= MAX_LAYOUT_WINDOWS:
            out.complete = False                 # one more than a layout keeps: comparisons against it would miss it
            break
        z, pid = w.get("z_index"), w.get("pid")
        out.append({"window_id": wid, "z_index": z if _num(z) else None, "bounds": g,
                    "is_on_screen": w.get("is_on_screen") is not False, "minimized": bool(w.get("minimized")),
                    "app_name": clean(w.get("app_name"), 40),
                    "pid": pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
                    "title": title_digests(w.get("title"))})
    return out


def pixel_target(tool, a, default_wid=None, batch=None):
    """("window", window_id, points, from_zoom) or ("desktop", None, points, False) for pixel-addressed input;
    None for anything else (element tokens, role/name targets, keys, the cursor overlay)."""
    if tool not in PIXEL_TOOLS or not isinstance(a, dict):
        return None
    if tool == "drag":
        pts = [(a["from_x"], a["from_y"]), (a["to_x"], a["to_y"])] if all(
            _num(a.get(k)) for k in ("from_x", "from_y", "to_x", "to_y")) else []
    else:
        pts = [(a["x"], a["y"])] if _num(a.get("x")) and _num(a.get("y")) else []
    if not pts:
        return None
    target = a.get("target") if isinstance(a.get("target"), dict) else None
    scope = a.get("scope") or (batch or {}).get("scope")
    desktop = (scope == "desktop" or a.get("coordinate_frame") == "desktop"
               or (target is not None and target.get("kind") == "desktop"))
    if tool == "move_cursor" and target is None and scope != "desktop":
        return None                              # moves only the agent-cursor overlay, not input
    if desktop:
        return ("desktop", None, pts, False)
    wid = a.get("window_id")
    if wid is None and target is not None:
        wid = target.get("window_id")
    if wid is None:
        wid = default_wid
    if not isinstance(wid, int) or isinstance(wid, bool):
        return None                              # a window named by title: the driver resolves it
    return ("window", wid, pts, bool(a.get("from_zoom")))


def key_names(a):
    """The key names a press_key / hotkey step sends, lowercased ("ctrl+s" and ["ctrl", "s"] alike)."""
    out = []
    for v in (a.get("keys"), a.get("key")):
        if isinstance(v, str):
            v = re.split(r"[+\s]+", v)
        if isinstance(v, list):
            out += [str(x).strip().lower() for x in v if str(x).strip()]
    return out


def held_keys(a):
    """The modifiers a step holds ("modifier" or "modifiers", a list or one name), lowercased."""
    out = []
    for k in ("modifier", "modifiers"):
        v = a.get(k)
        if isinstance(v, str):
            v = [v]
        if isinstance(v, list):
            out += [str(m).strip().lower() for m in v if str(m).strip()]
    return out


def geometry_step(tool, a, default_wid=None, batch=None):
    """Why a run_steps step can move, resize, open, close or raise a window, or open or close a dialog over it (a
    few words), or None. Pixels in a later step of the same batch were aimed from a screenshot taken before it, so
    the hub refuses them and asks for a fresh screenshot. Equivalent spellings count the same (a click with count 2
    is a double click). Not counted, because ordinary batches put pixel clicks after them (click a field, type,
    Return, click the next field): a single plain click inside a window except on a dialog's or the window's own
    button named by role and name, typing (newlines too), set_value, scroll, and keys such as Return, Tab or
    Ctrl+A, even though a click or Return can open or close a dialog. Counting single clicks would refuse 10 of
    the 373 recorded benchmark batches, Return 3 and typed newlines 2 (SECURITY.md says what's left)."""
    if not isinstance(a, dict):
        return None
    if tool == "double_click":
        return "a double click can maximize a window"
    count = a.get("count")
    if tool == "click" and _num(count) and count >= 2:
        return "a double click (click with count 2) can maximize a window"
    if tool in DRAG_TOOLS:
        return "a drag can move or resize a window"
    held = held_keys(a)
    if tool in ("click", "right_click", "double_click") and any(m.startswith(WM_MODIFIERS) for m in held):
        return f"a click with {'+'.join(held)[:30]} held can move or resize a window"
    if tool in ("click", "right_click") and str(a.get("button") or "").lower() == "middle":
        return "a middle click on a title bar can raise or lower a window"
    if tool in PRESS_TOOLS:
        tg = pixel_target(tool, a, default_wid, batch)
        if tg and tg[0] == "desktop":
            return "a press on the desktop can hit a window's title bar, buttons or edge"
    if tool in ("click", "double_click") and str(a.get("role") or "").lower() in ("button", "push button") \
            and DIALOG_BUTTON_RE.match(str(a.get("name") or "").strip()):
        return f"a click on \"{clean(a.get('name'), 30)}\" can open or close a dialog"
    if tool in ("click", "double_click") and str(a.get("role") or "").lower() in ("button", "push button",
                                                                                   "toggle button") \
            and WINDOW_BUTTON_RE.match(str(a.get("name") or "").strip()):
        return f"a click on \"{clean(a.get('name'), 30)}\" can maximize, minimize or restore a window"
    if tool in ("press_key", "hotkey"):
        keys = key_names(a) + held                # press_key's modifiers list too (ctrl+s as key "s", ["ctrl"])
        combo = "+".join(keys)[:40]
        if any(k.startswith(WM_MODIFIERS) for k in keys):
            return f"{combo} can move, resize or switch windows"
        if any(FKEY_RE.match(k) for k in keys):
            return f"{combo} can make a window full screen or open one"
        if any(k in CTRL_NAMES for k in keys) and any(k in CTRL_WINDOW_KEYS for k in keys):
            return f"{combo} can open or close a window"
        if any(k in ("escape", "esc") for k in keys):
            return f"{combo} can close a dialog or menu"
    return None


def zoom_region(a):
    """A zoom call's region in screenshot pixels, (x1, y1, x2, y2)."""
    if all(_num(a.get(k)) for k in ("x1", "y1", "x2", "y2")):
        return (a["x1"], a["y1"], a["x2"], a["y2"])
    if all(_num(a.get(k)) for k in ("x", "y", "width", "height")):
        return (a["x"], a["y"], a["x"] + a["width"], a["y"] + a["height"])
    return None


def _b(w):
    b = w.get("bounds") if isinstance(w.get("bounds"), dict) else w
    try:
        return (float(b["x"]), float(b["y"]), float(b["width"]), float(b["height"]))
    except (KeyError, TypeError, ValueError):
        return None


def _visible(w):
    if w.get("is_on_screen") is False or w.get("minimized"):
        return False
    b = _b(w)
    return b is not None and b[2] > 0 and b[3] > 0


def _hits(b, rect):
    """Does window box b = (x, y, w, h) touch rect = (x1, y1, x2, y2) (a point when x1 == x2)?"""
    x1, y1, x2, y2 = rect
    return b[0] <= x2 and x1 < b[0] + b[2] and b[1] <= y2 and y1 < b[1] + b[3]


def covering(windows, wid, rect):
    """Ids of the windows above window wid (in this list's stacking order) that touch rect."""
    z = {w.get("window_id"): w.get("z_index") for w in windows if isinstance(w, dict)}
    zt = z.get(wid)
    out = set()
    for w in windows:
        if not isinstance(w, dict) or w.get("window_id") == wid or not _visible(w):
            continue
        if not _hits(_b(w), rect):
            continue
        zw = w.get("z_index")
        if zt is not None and zw is not None and zw <= zt:
            continue                             # below the target
        out.add(w.get("window_id"))
    return out


def _find(windows, wid):
    return next((w for w in windows if isinstance(w, dict) and w.get("window_id") == wid), None)


def _name(windows_lists, wid):
    for ws in windows_lists:
        w = _find(ws, wid)
        if w:
            return f"{clean(w.get('app_name') or 'a window', 40)} (window {wid})"
    return f"window {wid}"


def window_change(rec, live, wid, pts, region=None, zoomed=False):
    """What changed for window-local pixels of window wid since its screenshot, or None."""
    w1 = _find(live, wid)
    b0 = _b({"bounds": rec["bounds"]}) if rec.get("bounds") else None
    if w1 is None or b0 is None:
        return None                              # gone or unknown: the driver refuses or decides
    b1 = _b(w1)
    if b1 is None:
        return None
    if abs(b0[2] - b1[2]) > 1 or abs(b0[3] - b1[3]) > 1:
        return {"change": "resized", "window_id": wid,
                "detail": f"window {wid} was {int(b0[2])}x{int(b0[3])} and is now {int(b1[2])}x{int(b1[3])}"}
    shot_w = (rec.get("shot") or (None, None))[0]
    scale = (shot_w / b0[2]) if _num(shot_w) and shot_w and b0[2] else 1.0   # screenshot px per window px
    if zoomed:
        if not region:
            region = (0, 0, b0[2] * scale, b0[3] * scale)   # unknown zoom: the whole window
        rects0 = [(b0[0] + region[0] / scale, b0[1] + region[1] / scale, b0[0] + region[2] / scale,
                   b0[1] + region[3] / scale)]
        rects1 = [(b1[0] + region[0] / scale, b1[1] + region[1] / scale, b1[0] + region[2] / scale,
                   b1[1] + region[3] / scale)]
    else:
        rects0 = [(b0[0] + x / scale, b0[1] + y / scale) * 2 for x, y in pts]
        rects1 = [(b1[0] + x / scale, b1[1] + y / scale) * 2 for x, y in pts]
    for r0, r1 in zip(rects0, rects1):
        c0, c1 = covering(rec["windows"], wid, r0), covering(live, wid, r1)
        if c0 != c1:
            new, gone = sorted(c1 - c0), sorted(c0 - c1)
            parts = [f"{_name([live], x)} now covers that point" for x in new[:2]] + \
                    [f"{_name([rec['windows']], x)} no longer covers it" for x in gone[:2]]
            return {"change": "covered" if new else "uncovered", "window_id": wid, "now_covering": new,
                    "no_longer_covering": gone, "detail": "; ".join(parts)}
    return None


def desktop_change(rec, live, pts):
    """What changed under desktop pixels since the get_desktop_state screenshot, or None."""
    sw, sh = rec.get("shot") or (None, None)
    W, H = (rec.get("bounds") or {}).get("width"), (rec.get("bounds") or {}).get("height")
    sx = (W / sw) if _num(W) and _num(sw) and sw else 1.0
    sy = (H / sh) if _num(H) and _num(sh) and sh else 1.0

    def stack(ws, p):
        hit = [w for w in ws if isinstance(w, dict) and _visible(w) and _hits(_b(w), (p[0], p[1], p[0], p[1]))]
        hit.sort(key=lambda w: -(w.get("z_index") if _num(w.get("z_index")) else -1))
        return [(w.get("window_id"), tuple(round(v) for v in _b(w))) for w in hit]
    for x, y in pts:
        p = (x * sx, y * sy)
        s0, s1 = stack(rec["windows"], p), stack(live, p)
        if s0 != s1:
            top0, top1 = (s0[0][0] if s0 else None), (s1[0][0] if s1 else None)
            if top0 != top1:
                detail = (f"the top window at ({int(p[0])}, {int(p[1])}) was {_name([rec['windows']], top0)} and is now "
                          f"{_name([live], top1)}")
            else:
                detail = f"a window at ({int(p[0])}, {int(p[1])}) moved or was resized"
            return {"change": "desktop", "detail": detail, "point": [int(p[0]), int(p[1])]}
    return None


def coord_refusal(change, wid, step, tool, args, sess):
    where = f"window {wid}" if wid is not None else "the desktop"
    in_step = f" (step {step + 1}, {tool})" if step is not None else ""
    if wid is not None:
        nxt = {"tool": "get_window_state", "arguments": {"window_id": wid, "include_accessibility_tree": False}}
        pid = args.get("pid") if _num(args.get("pid")) else None
        if pid is not None:
            nxt["arguments"]["pid"] = pid
        how = ("Take a fresh screenshot of that window (get_window_state with the default screenshot, or "
               "include_accessibility_tree:false for just the image) and aim from that image.")
    else:
        nxt = {"tool": "get_desktop_state", "arguments": {}}
        how = "Take a fresh get_desktop_state screenshot and aim from that image."
    if sess:
        nxt["arguments"]["session"] = sess
    text = (f"Refused by the metacomputer bridge (coordinate guard){in_step}: the windows changed since your "
            f"screenshot of {where}: {change['detail']}. These pixels may not land where you aimed, so no input "
            f"was sent. {how}")
    sc = {"code": COORD_CODE, "effect": "refused", "hint": "the windows changed since your screenshot; take a fresh one",
          "change": {k: v for k, v in change.items() if k != "detail"}, "next_call": nxt}
    if step is not None:
        sc["failed_step"] = step
    return text, sc


def incomplete_refusal(wid, step, tool):
    """(text, structured) for pixel input the guard can't check: more windows were open than a layout keeps."""
    where = f"window {wid}" if wid is not None else "the desktop"
    in_step = f" (step {step + 1}, {tool})" if step is not None else ""
    text = (f"Refused by the metacomputer bridge (coordinate guard){in_step}: more than {MAX_LAYOUT_WINDOWS} windows "
            f"are open, so it can't check that pixels aimed at {where} still land where you aimed, and no input was "
            "sent. Target by role and name or element token instead (those aren't affected), or close windows you "
            "don't need and take a fresh screenshot.")
    sc = {"code": "too_many_windows", "effect": "refused", "max_windows": MAX_LAYOUT_WINDOWS,
          "hint": "use role/name or element-token targets, or close windows"}
    if step is not None:
        sc["failed_step"] = step
    return text, sc


def unclear_refusal(step, tool):
    """(text, structured) for a pixel step that could land in more than one window, one of which the hub can't put an
    id to: it can't check them all, so it refuses (fails closed)."""
    text = (f"Refused by the metacomputer bridge (coordinate guard) (step {step + 1}, {tool}): this step could run in "
            "more than one window (its own target and the window it inherits), and the hub can't tell which one for "
            "all of them, so it can't check that the pixels land where you aimed; no step was run. Name the window "
            "with pid and window_id on the step (or the batch), or target the element by role and name.")
    sc = {"code": UNCLEAR_CODE, "effect": "refused", "failed_step": step,
          "hint": "name the step's window with pid and window_id, or target by role and name"}
    return text, sc


def batch_refusal(changer, step, tool, sess):
    """(text, structured) for a pixel step that comes after a step able to change the windows (geometry_step)."""
    ci, ct, why = changer
    text = (f"Refused by the metacomputer bridge (coordinate guard) (step {step + 1}, {tool}): step {ci + 1} ({ct}) "
            f"comes before it in this batch, and {why}. Pixels aimed from a screenshot taken before the batch may "
            f"not land where you aimed, so no step was run. Send the steps up to step {ci + 1} on their own, take a "
            f"fresh screenshot, then aim the pixel steps from that image (or target them by role and name).")
    sc = {"code": BATCH_CODE, "effect": "refused", "failed_step": step, "window_step": ci,
          "hint": "a step before this pixel step can change the windows; run it on its own, then take a fresh screenshot"}
    if sess:
        sc["session"] = sess
    return text, sc


class Coordinate:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: coord_on, layouts, layout_pending,
    zooms, _live and act_seq (a window list read for one acting call is never reused for the next)."""

    def window_ids(self, wins):
        """The window ids of a step's possible windows (step_windows): a window_id, an element token's read's window, or
        for one named by app or title the window the driver would pick (resolve_named, the best match). [] when there's
        no window, or one window the hub can't put an id to (the driver's own checks apply, as for any such step); None
        when there are several and one of them has no id (the coordinate guard can't check them all, so it refuses)."""
        ids, unknown = [], 0
        for w in wins:
            wid = w.get("window_id")
            if not (isinstance(wid, int) and not isinstance(wid, bool)):
                tok = w.get("element_token")
                m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
                snap = self.snapshots.get(m.group(1)) if m else None
                wid = snap[1] if snap and isinstance(snap[1], int) else None
            if wid is None and (w.get("app") or w.get("window")):
                rec = self.named_record()                 # one record: the list and whether it's whole
                pool = self.resolve_named(w, rec=rec)     # a pixel step runs in the best match (locate.rs window)
                if pool is None or not rec.complete:
                    return None                           # the driver may pick a window the hub couldn't see (whole)
                wid = pool[0]["window_id"] if pool else None
            if wid is None:
                unknown += 1
            elif wid not in ids:
                ids.append(wid)
        if unknown and len(wins) > 1:
            return None
        return ids
    def capture_layout(self, key):
        """Just before a screenshot read goes to the driver: ask for the window layout it will show."""
        rec = {"ready": threading.Event(), "windows": None, "bounds": None, "shot": None, "t": time.time()}
        self.layout_pending[key] = rec

        def got(m):
            self.saw_windows(m)                 # (the windows it lists count as listed: secretmask windows_seen)
            rec["windows"] = compact_windows((((m or {}).get("result") or {}).get("structuredContent") or {}).get("windows"))
            rec["ready"].set()
            self._trim_layouts()
            self._trim_key_records()
        self.ask_up_async("tools/call", {"name": "list_windows", "arguments": {}}, got)
    def capture_after(self, rec):
        """A screenshot that came back inside a batch: its layout, asked for right away."""
        def got(m):
            self.saw_windows(m)
            rec["windows"] = compact_windows((((m or {}).get("result") or {}).get("structuredContent") or {}).get("windows"))
            rec["ready"].set()
            self._trim_layouts()
            self._trim_key_records()
        self.ask_up_async("tools/call", {"name": "list_windows", "arguments": {}}, got)
    def _trim_layouts(self):
        """Layouts keep only checked geometry (compact_windows), at most MAX_LAYOUT_WINDOWS_TOTAL windows in all:
        the oldest go first."""
        while True:
            total = sum(len(r.get("windows") or []) for r in list(self.layouts.values()))
            if total <= MAX_LAYOUT_WINDOWS_TOTAL or not self.layouts:
                return
            try:
                self.layouts.popitem(last=False)
            except KeyError:
                return
    def live_windows(self, since=0.0):
        """The live window list: the one read last when it's under LIVE_WINDOWS_TTL_S old, no acting call has passed
        since and it was read after `since` (the key guard's call arrived: a list from before it may predate the read
        it compares with), else a fresh one."""
        t, seq, ws = self._live
        if ws is not None and seq == self.act_seq and time.time() - t < LIVE_WINDOWS_TTL_S and t >= since:
            return ws
        t, seq = time.time(), self.act_seq        # as of the request: the answer may show the windows as they were then
        r = self.ask_up("tools/call", {"name": "list_windows", "arguments": {}}, timeout=10)
        self.saw_windows(r)
        ws = compact_windows((((r or {}).get("result") or {}).get("structuredContent") or {}).get("windows"))
        if ws is None:
            return None
        self._live = (t, seq, ws)
        return ws
    def coord_guard(self, client, name, args, sess):
        """(text, structured) to refuse pixel input aimed from a screenshot whose window layout has changed,
        else None. Only pixel-addressed calls pay for a list_windows."""
        if not self.coord_on:
            return None
        targets = []
        if name == "run_steps":
            dwid = args.get("window_id")
            # Which window each step's pixels land in: the same model as the Chrome guard and pacing (step_windows).
            wins = {i: w for i, _t, _a, w in self.step_windows(args)}
            changer = None                       # the first step that can move, resize, open or close windows
            for i, st in enumerate(args.get("steps") or []):
                t, a = pacing.step_parts(st)
                if t is None:
                    continue
                tg = pixel_target(t, a, PIXEL_ANY_WINDOW, args)   # frame and points; the window comes from the model
                if tg and changer is not None:
                    # The hub can't look between steps: these pixels were aimed before the batch started.
                    return batch_refusal(changer, i, t, sess)
                if tg and tg[0] == "desktop":
                    targets.append((i, t, tg))
                elif tg:
                    ids = self.window_ids(wins.get(i, []))
                    if ids is None:
                        return unclear_refusal(i, t)
                    targets += [(i, t, ("window", wid, tg[2], tg[3])) for wid in ids]
                if changer is None:
                    why = geometry_step(t, a, dwid, args)
                    if why:
                        changer = (i, t, why)
        else:
            tg = pixel_target(name, args)
            if tg:
                targets.append((None, name, tg))
        if not targets:
            return None
        live = None
        # The live layout is read fresh for each call it checks: a list kept from an earlier call (one that was refused,
        # so no action moved act_seq on) may no longer show the windows. Pacing then reuses this one in the same call.
        self._live = (0.0, -1, None)
        for i, t, (frame, wid, pts, zoomed) in targets:
            key = (sess, "desktop") if frame == "desktop" else (sess, "w", wid)
            rec = self.layouts.get(key)
            if rec is None:
                continue                         # no screenshot the hub saw: the driver's own checks apply
            if not rec["ready"].wait(LAYOUT_WAIT_S) or rec.get("windows") is None or not rec.get("bounds"):
                self.note(f"coordinate guard: no layout for {key}; passing {t} on unchecked")
                continue
            if live is None:
                live = self.live_windows()
                if live is None:
                    self.note("coordinate guard: list_windows failed; passing the call on unchecked")
                    return None
            if not getattr(rec["windows"], "complete", True) or not getattr(live, "complete", True):
                return incomplete_refusal(wid, i, t)  # a window left out could be the target or what covers it
            if frame == "desktop":
                change = desktop_change(rec, live, pts)
            else:
                region = self.zooms.get((sess, wid)) if zoomed else None
                change = window_change(rec, live, wid, pts, region, zoomed)
            if change:
                return coord_refusal(change, wid, i, t, args, sess)
        return None
    def note_layout(self, tool, res, sc, sess, args, rec):
        """A screenshot's layout (and a zoom's region), kept for the guard; returns the layout it kept for a window (the
        key guard reuses its window list), else None. Every part of the answer is read only in the shape it should have
        (content a list, observation and its state objects): any other shape is no layout."""
        content = res.get("content") if isinstance(res.get("content"), list) else []
        has_image = any(isinstance(c, dict) and c.get("type") == "image" for c in content)
        if tool == "get_window_state" and rec is not None:
            wid = sc.get("window_id")
            if (res.get("isError") or not (has_image or sc.get("screenshot_file_path")) or not isinstance(wid, int)
                    or sc.get("screenshot_frame_valid") is False):
                return None
            rec.update(bounds=geometry(sc.get("window_bounds")),
                       shot=shot_size(sc.get("screenshot_width"), sc.get("screenshot_height")))
            self._remember(self.layouts, (sess, "w", wid), rec, MAX_LAYOUTS)
            self.zooms.pop((sess, wid), None)
            self._trim_layouts()
            return rec
        elif tool == "get_desktop_state" and not res.get("isError") and isinstance(sc.get("windows"), list):
            r = {"ready": threading.Event(), "windows": compact_windows(sc["windows"]), "t": time.time(),
                 "bounds": geometry({"x": 0, "y": 0, "width": sc.get("screen_width"), "height": sc.get("screen_height")}),
                 "shot": shot_size(sc.get("screenshot_width"), sc.get("screenshot_height"))}
            r["ready"].set()
            self._remember(self.layouts, (sess, "desktop"), r, MAX_LAYOUTS)
            self._trim_layouts()
        elif tool == "run_steps":
            obs = sc.get("observation") if isinstance(sc.get("observation"), dict) else {}
            state = obs.get("state") if isinstance(obs.get("state"), dict) else {}
            wid = state.get("window_id")
            bounds = geometry(state.get("window_bounds"))
            if has_image and isinstance(wid, int) and state.get("screenshot_frame_valid") and bounds:
                r = {"ready": threading.Event(), "windows": None, "t": time.time(), "bounds": bounds,
                     "shot": shot_size(state.get("screenshot_width"), state.get("screenshot_height"))}
                self._remember(self.layouts, (sess, "w", wid), r, MAX_LAYOUTS)
                self.zooms.pop((sess, wid), None)
                self.capture_after(r)
                return r
        elif tool == "zoom" and not res.get("isError") and isinstance(args.get("window_id"), int):
            region = zoom_region(args)
            if region:
                self._remember(self.zooms, (sess, args["window_id"]), region, MAX_LAYOUTS)
        return None


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def check(hub, call):
    """ACTING: pixel input aimed from a screenshot whose windows changed is refused."""
    refusal = hub.coord_guard(call.client, call.name, call.args, call.sess)
    if refusal:
        text, sc = refusal
        return Refusal(text, sc)
    return None


def acted(hub, call):
    """ACTING, last: an acting call passed every guard; a window list read before it is stale now."""
    hub.act_seq += 1
    return None


def ask_layout(hub, call):
    """EVERY: a screenshot read asks for the window layout right before it goes."""
    args = call.args
    if hub.coord_on and call.name == "get_window_state" and args.get("include_screenshot", True) is not False \
            and not args.get("display_only"):
        call.pre = lambda key: hub.capture_layout(key)  # noqa: E731  (list_windows goes just before the read)
    return None


def keep_layout(hub, r):
    """RESULT: a screenshot's layout (and a zoom's region) is kept for the guard (r.layout: a window's, for the key
    guard)."""
    if hub.coord_on:
        r.layout = hub.note_layout(r.tool, r.res, r.sc, r.sess, r.args, r.rec)
    return None
