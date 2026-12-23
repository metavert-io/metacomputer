"""Human pacing (BROWSER_PACING; SECURITY.md "Human mode and human pacing"; lib/pacing.py makes the plans).

After every guard has passed a call, a type_text or run_steps aimed at the window of a browser whose manifest asks for
it (PACED_RE) gets a person's delays, its long typing split into runs, and pointer moves toward its pixel clicks. It
changes only delays and adds moves, never fails a call (anything unexpected leaves it as it came), and hub.log gets
counts, never text."""
import math
import re

import pacing
from browserkit import manifests as browsers  # (browsers/<name>/manifest.json: which windows are paced)
from hubguards.coordinate import _find, pixel_target
from hubguards.targets import _num, target_view

PACED_RE = re.compile(browsers.apps(browsers.paced()), re.I)   # human pacing's browsers' windows (lib/pacing.py)


class Pacing:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: pacing_on, pace_rng."""

    def pace(self, name, args, sess, out=None):
        """Human pacing for a type_text or run_steps aimed at a paced browser's window (PACED_RE), run after every
        guard: it changes only the call's delays and adds pointer moves before pixel clicks (lib/pacing.py). It never fails a
        call: anything unexpected leaves the call as it was. hub.log gets counts, never text. Returns a note for the
        result when steps were added (their numbers in the driver's report shift), else None; out (a dict) gets the
        batch's origin, for each step sent the index of the caller's step it came from (the replay guard's)."""
        try:
            if name == "type_text":
                v = target_view(args)
                plan = pacing.pace_type(args, self.pace_rng) \
                    if v is not None and self.app_verdict(v, None, PACED_RE, strict=False)[0] is True else None
            else:
                browser, limit = self.browser_steps(args)
                if not browser:
                    return None
                moves_on = not self.bounded_mode         # a bounded manifest may not list move_cursor
                targets = self.pointer_targets(args, browser, sess) if moves_on else {}
                plan = pacing.pace_batch(args, browser, targets, self.pace_rng, moves_on=moves_on, limit=limit)
        except Exception as e:                           # never let pacing break a call
            self.note(f"pacing skipped: {type(e).__name__}", kind="pacing failed")
            return None
        if not plan:
            return None
        if out is not None and isinstance(plan.get("origin"), list):
            out["origin"] = plan["origin"]
        self.note(pacing.describe(plan), kind="pacing")
        return pacing.note_of(plan)
    def browser_steps(self, args):
        """(indexes of the run_steps steps aimed at a paced browser's window, the first index from which nothing
        may be split or added), from step_targets: a step counts only when every window it could run in is a
        browser, and one aimed at the desktop (a desktop target, or scope "desktop" with no window) never counts.
        The first action step that doesn't count ends what may be added."""
        out, limit = set(), None
        for i, tool, a, cands in self.step_targets(args, PACED_RE, strict=False):
            if target_view(a) is not None and all(v[0] is True for v in cands):
                out.add(i)
            elif limit is None:
                limit = i
        steps = args.get("steps") or []
        return out, len(steps) if limit is None else limit
    def pointer_targets(self, args, browser, sess):
        """For each pixel click among the browser steps: (where the pointer is, the screen point the click lands on).
        The point comes from the screenshot the click was aimed from (the coordinate guard's layout, so only with
        COORD_GUARD=on) and the window's live position; a click whose point can't be worked out, or a pointer the
        driver doesn't report, gets no path."""
        dwid, clicks = args.get("window_id"), {}
        for i, st in enumerate(args.get("steps") or []):
            tool, a = pacing.step_parts(st)
            if i not in browser or tool not in pacing.CLICK_TOOLS:
                continue
            tg = pixel_target(tool, a, dwid, args)
            pt = self.screen_point(tg, sess) if tg and not tg[3] else None
            if pt:
                clicks[i] = pt
        if not clicks:
            return {}
        r = self.ask_up("tools/call", {"name": "get_cursor_position", "arguments": {}}, timeout=5)
        sc = (((r or {}).get("result") or {}).get("structuredContent") or {})
        cur = (sc.get("x"), sc.get("y"))
        if not all(_num(v) and 0 <= v <= 1e5 for v in cur):
            return {}
        out = {}
        for i in sorted(clicks):
            out[i] = (cur, clicks[i])
            cur = clicks[i]
        return out
    def screen_point(self, tg, sess):
        """The screen point of a pixel target (pixel_target's tuple) from the layout of the screenshot it was aimed
        from: window pixels scaled to the window and placed at its live position; desktop pixels scaled to the
        screen. None when there's no such layout."""
        frame, wid, pts, _ = tg
        rec = self.layouts.get((sess, "desktop") if frame == "desktop" else (sess, "w", wid))
        b, shot = (rec or {}).get("bounds"), (rec or {}).get("shot") or (None, None)
        if not b or not _num(shot[0]) or not _num(shot[1]) or shot[0] <= 0 or shot[1] <= 0:
            return None
        x, y = pts[0]
        sx, sy = b["width"] / shot[0], b["height"] / shot[1]
        ox, oy = (0.0, 0.0) if frame == "desktop" else (b["x"], b["y"])
        if frame != "desktop":
            live = _find(self.live_windows() or [], wid)
            g = live.get("bounds") if live else None
            if g:
                ox, oy = g["x"], g["y"]
        p = (ox + x * sx, oy + y * sy)
        return p if all(math.isfinite(v) and 0 <= v <= 1e5 for v in p) else None


# --- its step (lib/hubguards/registry.py) ---------------------------------------------------------------------------
def pace_call(hub, call):
    """ACTING, after every guard: human pacing (only delays and pointer moves)."""
    if hub.pacing_on and call.name in ("type_text", "run_steps"):
        # after every guard: it changes only delays and adds moves (where each step sent came from: call.step_origin)
        out = {}
        call.note(hub.pace(call.name, call.args, call.sess, out))
        call.step_origin = out.get("origin")
    return None
