"""Where a call's input goes, as the hub knows it (not a guard: the model the guards that ask read; lib/hubguards/).

What the hub learns from the driver's answers (learn: apps by pid, windows by id, and whose element tokens a read
handed out), the driver's window list read once per call (named_record) and its rules for a window named by app or
title (resolve_named), the step model of a run_steps batch (step_windows: every window each step could run in, by the
driver's own rules) and app_verdict, which the Chrome guard (strict: any window it could be, or one it can't tell) and
human pacing (only when every window it could be) both ask. The coordinate guard and the bot check read step_windows
too, so the guards agree on which window a step reaches."""
import collections
import re
import threading
import time

import batch_steps
import pacing

# What the hub learns from results is capped (the driver could send endless ids): oldest out first.
MAX_SNAPSHOTS = 2048                # snapshot ids remembered (an element token -> the window and app it came from)
MAX_APPS = 4096                     # pid -> app name
MAX_WINDOW_PIDS = 4096              # window id -> pid
MAX_BROWSER_TARGETS = 256           # a page tool's target id -> the window get_browser_state bound it to
TOKEN_RE = re.compile(r"^(s[0-9a-f]{8}):[0-9]+$")    # an element token: <snapshot_id>:<row>
# The window list one call read (Targets.named_record): built once, read as one.
NamedList = collections.namedtuple("NamedList", "seq windows complete asked_at")
# The input tools, and those that send keys (the Chrome guard, foreground-only input and the bot check read them).
INPUT_TOOLS = {"click", "double_click", "right_click", "drag", "type_text", "press_key", "hotkey", "scroll",
               "mouse_button_down", "mouse_drag", "mouse_button_up", "parallel_mouse_drag"}
KEY_TOOLS = {"type_text", "press_key", "hotkey"}
TARGET_KEYS = ("app", "window", "pid", "window_id", "element_token")


def window_keys(a):
    """A call's or step's target keys with a nested `target: {kind: "window", pid, window_id}` folded into pid and
    window_id, so every guard reads the window it names (a copy when it folds anything; the original isn't changed,
    and the guards write their changes, such as delivery_mode, to the original)."""
    t = a.get("target") if isinstance(a, dict) and isinstance(a.get("target"), dict) else None
    if t is None or t.get("kind") != "window" or all(t.get(k) is None for k in ("pid", "window_id")):
        return a
    v = dict(a)
    for k in ("pid", "window_id"):
        if v.get(k) is None and t.get(k) is not None:
            v[k] = t[k]
    return v


def names_target(a):
    """Does a call or a run_steps step name its own target (else a step runs in the window it inherits)? A nested
    `target: {kind: "window", ...}` counts."""
    return isinstance(a, dict) and any(window_keys(a).get(k) not in (None, "") for k in TARGET_KEYS)


def target_view(a):
    """For human pacing: a call's or step's target keys (window_keys); None when it's aimed at the desktop (a desktop
    target, or scope "desktop" with no window), which pacing leaves alone."""
    t = a.get("target") if isinstance(a.get("target"), dict) else None
    if t is not None and t.get("kind") != "window":
        return None
    if t is None and a.get("scope") == "desktop" and not names_target(a):
        return None
    return window_keys(a)


def steps_of(args):
    """(tool, args) for each run_steps step, in every step form. The args dict is the one the driver reads, so a
    change to it (delivery_mode) changes the step; nothing is added to a step that didn't have it. None for any other
    call's `steps` (a drag's is a number: its moves)."""
    out, steps = [], args.get("steps")
    for st in steps if isinstance(steps, list) else ():
        if not isinstance(st, dict):
            continue
        if "tool" in st:
            a = st.get("args")
            out.append((st.get("tool"), a if isinstance(a, dict) else st))
        else:
            for k, v in st.items():
                if k not in ("wait_for", "expect", "timeout_ms") and isinstance(v, dict):
                    out.append((k, v))
    return out


def labels_of(args):
    """The labels a call names its driver sessions and cursors by: its own, its batch's steps' and its drags' (the agent's
    own words: secretmask's CaptureState.know_labels)."""
    objs = [args] + [a for _t, a in steps_of(args)]
    objs += [d for a in objs for d in (a["drags"] if isinstance(a.get("drags"), list) else []) if isinstance(d, dict)]
    return [a[k] for a in objs for k in ("session", "cursor_id") if isinstance(a.get(k), str)]


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _int(v):
    """Whether v is a whole number, as an id is: in Python true and false are 1 and 0 too, and they're no window's."""
    return isinstance(v, int) and not isinstance(v, bool)


class Targets:
    """Its part of the hub (lib/mcp_hub.py's Hub is made of the guards' parts: registry.PARTS); self is the hub. Its
    state there: app_of, window_pid, window_seen, window_title, snapshots (what it learned, capped; cleared for a new
    driver runtime), call_seq, _named (the window list one call read: named_record) and _named_lock."""
    _named_lock = threading.Lock()          # (the hub sets its own; this one is for stand-ins)
    @staticmethod
    def _remember(table, key, value, cap):
        table[key] = value
        table.move_to_end(key)
        while len(table) > cap:
            table.popitem(last=False)
    def saw_window(self, wid):
        """An answer shows a window with this id: when, as the hub numbers its requests (secretmask next_seq), so that only a
        list asked for after it can say that window closed (chrome_guard window_closed)."""
        cap, seen = getattr(self, "capture", None), getattr(self, "window_seen", None)
        if cap is not None and seen is not None and _int(wid):
            self._remember(seen, wid, cap.next_seq(), MAX_WINDOW_PIDS)
    def learn_apps(self, obj, depth=0, by_name=True, owner=None):
        """pid -> app name, window id -> pid and snapshot id -> (pid, window id, app name), from a result.
        by_name: a "name" beside a pid is the app's (list_apps); in batch results it can be an element's, unless a list of
        windows is there too. owner: the pid beside the list of windows this is in, for the windows that say none
        themselves (launch_app says it once, for all of them)."""
        if depth > 6:
            return
        if isinstance(obj, dict):
            pid = obj.get("pid")
            pid = pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None
            own = pid and (by_name or isinstance(obj.get("windows"), list))
            pid, name = pid or owner, obj.get("app_name") or (obj.get("name") if own else None)
            if pid and isinstance(name, str) and name:
                self._remember(self.app_of, pid, name[:200], MAX_APPS)
            wid = obj.get("window_id") if _int(obj.get("window_id")) else None
            if wid is not None:
                self.saw_window(wid)
            if pid and wid is not None:
                self._remember(self.window_pid, wid, pid, MAX_WINDOW_PIDS)
                title = obj.get("title") if isinstance(obj.get("title"), str) else obj.get("window_title")
                titles = getattr(self, "window_title", None)
                if by_name and isinstance(title, str) and titles is not None:
                    # (its app and title as the driver matches a name: for the windows a call names, site_secrets)
                    app = self.app_of.get(pid, "") if not isinstance(name, str) else name
                    self._remember(titles, wid, (app[:400].strip().lower(), title[:2000].strip().lower()),
                                   MAX_WINDOW_PIDS)
            sid = obj.get("snapshot_id")
            if isinstance(sid, str) and re.fullmatch(r"s[0-9a-f]{8}", sid) and (pid or wid is not None):
                app = obj.get("app_name") if isinstance(obj.get("app_name"), str) else None
                self._remember(self.snapshots, sid, (pid, wid, app[:200] if app else None), MAX_SNAPSHOTS)
            for k, v in obj.items():
                if isinstance(v, (dict, list)):
                    self.learn_apps(v, depth + 1, by_name, pid if k == "windows" else None)
        elif isinstance(obj, list):
            for v in obj[:400]:
                self.learn_apps(v, depth + 1, by_name, owner)
    def saw_windows(self, r):
        """The windows a list of the driver's (or launch_app's answer) showed, for the hub's shields (secretmask
        windows_seen): a window a list once named is taken off display when an unfiltered list no longer names it.
        r: the driver's whole reply (well formed, not an error: only then) or its result."""
        cap = getattr(self, "capture", None)
        if cap is None or not isinstance(r, dict):
            return
        if "jsonrpc" in r or "id" in r:
            if r.get("method") is not None or "error" in r or not isinstance(r.get("result"), dict):
                return
            r = r["result"]
        if r.get("isError"):
            return
        sc = r.get("structuredContent")
        if not isinstance(sc, dict):
            return
        ws = sc.get("windows") if isinstance(sc.get("windows"), list) else [sc] if "window_id" in sc else []
        ids = [w.get("window_id") for w in ws if isinstance(w, dict)]
        cap.windows_seen(ids)
        for wid in ids:
            self.saw_window(wid)
    def app_name(self, pid):
        """The app of a pid: from what the hub has seen, else from the window list this call reads (named_record). ""
        when its windows have no name; None when the driver doesn't say (no list, or no window of it: one that's still
        starting). Only a name is remembered, so whatever else it was is asked again at the next call."""
        if not isinstance(pid, int) or isinstance(pid, bool):
            return None
        if pid not in self.app_of:
            apps = [w["app"][:200] for w in self.named_record().windows or [] if w["pid"] == pid]
            name = next((a for a in apps if a), None)
            if name is None:
                return "" if apps else None
            self._remember(self.app_of, pid, name, MAX_APPS)
        return self.app_of.get(pid)
    def window_owner(self, wid):
        """The pid of window wid: from what the hub has seen, else from one list_windows; None when the driver
        doesn't list it."""
        pid = self.window_pid.get(wid)
        if pid is None and self.connected():
            r = self.ask_up("tools/call", {"name": "list_windows", "arguments": {}}, timeout=10)
            self.saw_windows(r)
            self.learn_apps((((r or {}).get("result") or {}).get("structuredContent") or {}))
            pid = self.window_pid.get(wid)
        return pid
    def named_record(self):
        """The driver's window list with app names and titles, for resolving a target named by app or title
        (resolve_named), as one record built once: NamedList(seq, windows, complete, asked_at). seq (the call it's
        for: call_seq) and asked_at (when it was asked for: what it shows is no older than that) are taken before the
        request is sent; windows is None when it can't be read; complete says every window is listed, none skipped, each
        with its number, no name or title cut short (when it isn't, a name may match a window the hub didn't see, or saw
        only part of).
        Read once per call; stored in one assignment under _named_lock (never held across the request). A caller reads
        the list, its completeness and its time from the one record it got, never from the cache again: concurrent
        calls replace it. Bounded: at most MAX_WINDOW_PIDS windows, names and titles cut short (they're only matched,
        never shown)."""
        seq = self.call_seq
        with self._named_lock:
            cached = self._named
        if cached is not None and cached.seq == seq:
            return cached
        asked = time.time()
        r = self.ask_up("tools/call", {"name": "list_windows", "arguments": {}}, timeout=10) if self.connected() else None
        self.saw_windows(r)
        ws = (((r or {}).get("result") or {}).get("structuredContent") or {}).get("windows")
        out, complete = None, False
        if isinstance(ws, list):
            out, complete = [], len(ws) <= MAX_WINDOW_PIDS
            for order, w in enumerate(ws[:MAX_WINDOW_PIDS]):
                if not isinstance(w, dict) or not (isinstance(w.get("pid"), int) and not isinstance(w.get("pid"), bool)):
                    complete = False                 # a window the hub can't place could be the one a name matches
                    continue
                z, wid = w.get("z_index"), w.get("window_id") if _int(w.get("window_id")) else None
                app, title = str(w.get("app_name") or ""), str(w.get("title") or "")
                if wid is None or len(app) > 400 or len(title) > 2000:
                    complete = False                 # no number to place it by, or cut short: the driver matches it all
                out.append({"pid": w["pid"], "window_id": wid, "app": app[:400], "title": title[:2000],
                            "on_screen": w.get("is_on_screen") is not False, "z": z if _num(z) else None,
                            "order": order})
        rec = NamedList(seq, out, complete and out is not None, asked)
        with self._named_lock:
            self._named = rec
        return rec
    def resolve_named(self, spec, every=False, rec=None):
        """The windows a spec that names an app or a title can resolve to, by the driver's own rules (locate.rs
        listed_windows and search_windows, 0.53.0): the pid's windows if it names one; an app matches a window whose app
        name contains it, a title one whose title contains it (both trimmed, case folded); the window_id if named; the
        on-screen ones if any match, else the rest, best first (on screen, then frontmost). [] when nothing matches here
        (the driver may still find the app through list_apps), None when the list can't be read: both count as
        unresolved. rec: the window list record (named_record) the caller reads its completeness from too."""
        ws = (rec if rec is not None else self.named_record()).windows
        if ws is None:
            return None
        cands = list(ws)
        pid, wid = spec.get("pid"), spec.get("window_id")
        if isinstance(pid, int) and not isinstance(pid, bool):
            cands = [w for w in cands if w["pid"] == pid]
        app = spec.get("app").strip().lower() if isinstance(spec.get("app"), str) else ""
        if app:
            cands = [w for w in cands if app in w["app"].strip().lower()]
        if isinstance(wid, int) and not isinstance(wid, bool):
            cands = [w for w in cands if w["window_id"] == wid]
        title = spec.get("window").strip().lower() if isinstance(spec.get("window"), str) else ""
        if title:
            cands = [w for w in cands if title in w["title"].strip().lower()]
        on = [w for w in cands if w["on_screen"]]
        pool = cands if every else (on or cands)   # every: off-screen matches too (a step can bring one forward)
        return sorted(pool, key=lambda w: (-(w["z"] if w["z"] is not None else -(1 << 62)), w["order"]))
    def app_verdict(self, args, outer, rx, strict=True):
        """guarded_verdict for the apps whose names match rx (PACED_RE: the paced browsers', for pacing). A target named
        by app or title is resolved against the live window list (resolve_named). strict (the Chrome guard): it counts
        as matching when any window it could resolve to matches, or when it can't be resolved (fails closed). Not strict
        (pacing): only when every window it could resolve to matches. A pid whose app the driver doesn't say (app_name)
        can't be told: (None, "app")."""
        if not isinstance(args, dict):
            return False, None
        args = window_keys(args)                 # a nested window target names the window too; only read here
        outer = window_keys(outer) if isinstance(outer, dict) else outer
        own = names_target(args)
        layer = args if own or not isinstance(outer, dict) else outer
        for k in ("app", "window"):
            v = layer.get(k)
            if isinstance(v, str) and v and rx.search(v):
                return True, None
        if any(isinstance(layer.get(k), str) and layer.get(k).strip() for k in ("app", "window")):
            pinned = any(isinstance(layer.get(k), int) and not isinstance(layer.get(k), bool) for k in ("pid", "window_id"))
            rec = self.named_record()            # one record: what's checked below is what the name resolves against
            if strict and not pinned:
                # Named without a numeric pid or window_id: the driver resolves the name again at each step. Titles
                # change (a page loads, a wait_for passes), so a window named by title gets the app's rules while any
                # window of that app is open; app names don't change, so one named only by app is resolved below. Either
                # way, a list that can't be read whole (windows skipped, names cut short) gets the app's rules.
                ws = rec.windows
                titled = isinstance(layer.get("window"), str) and layer.get("window").strip()
                if ws is None or not rec.complete or (titled and any(rx.search(w["app"]) for w in ws)):
                    return True, None
            # strict: every window the name matches, off-screen ones too (a minimised browser window that a step in
            # the batch brings forward is one the driver can resolve the name to later)
            pool = self.resolve_named({k: layer.get(k) for k in ("pid", "window_id", "app", "window")}, every=strict,
                                      rec=rec)
            if not pool:
                return (True, None) if strict else (False, None)
            hits = [bool(rx.search(w["app"])) for w in pool]
            if (any(hits) if strict else all(hits)):
                return True, None
            if not strict:
                return False, None
        hints = set()
        pid = layer.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool):
            hints.add(pid)
        wid = layer.get("window_id")
        wpid = None
        if isinstance(wid, int) and not isinstance(wid, bool):
            wpid = self.window_owner(wid)
            if wpid is not None:
                hints.add(wpid)
        apps = {p: self.app_name(p) for p in hints}
        if any(rx.search(a or "") for a in apps.values()):
            return True, None                    # matching by what the call names: the stricter handling applies
        if wid is not None and wpid is None and isinstance(wid, int) and not isinstance(wid, bool):
            return None, "window"
        if len(hints) > 1:
            return None, "conflict"              # the pid and the window_id belong to different apps
        tok_pid = None
        tok = layer.get("element_token")
        if tok is not None and tok != "":
            m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
            snap = self.snapshots.get(m.group(1)) if m else None
            if snap is None:
                return None, "token"
            tok_pid, twid, tapp = snap
            if tapp and rx.search(tapp):
                return True, None
            if tok_pid is None and twid is not None:
                tok_pid = self.window_owner(twid)
            if tok_pid is None:
                return None, "token"
            if tok_pid not in apps:
                apps[tok_pid] = self.app_of.get(tok_pid) or tapp or self.app_name(tok_pid)
        if any(rx.search(a or "") for a in apps.values()):
            return True, None
        if tok_pid is not None and any(h != tok_pid for h in hints):
            return None, "conflict"              # every hint must agree with the token's app, not just one
        if None in apps.values():
            return None, "app"                   # (its window isn't there yet, or no list came: it could be one)
        return False, None
    def step_windows(self, args):
        """[(index, tool, args, windows)] for each action step of a run_steps batch: every window the step could run in,
        as a spec (a dict of pid, window_id, app, window and element_token keys), by Cua Driver 0.53.0's own rules for
        the window a step inherits (batch_tools.rs run, run_step):
        - the inherited window starts as the batch's own pid, window_id, app or window, else none;
        - a read written as a step between actions (get_window_state and the like) is skipped: it changes nothing;
        - a wait_for that names a window (pid, window_id, app or window) makes it the inherited window;
        - an action whose own args name a window (pid, window_id, app or window) makes it the inherited window and runs
          there; a nested `target` doesn't change the inherited window, and when there is one the driver adds its
          pid and window_id beside the target (both count); an element token runs in its own read's window (and, with
          an inherited window, that one counts too), and when nothing is inherited yet, later steps inherit it;
        - an expect that names a window makes it the inherited window only on a step with no action.
        windows is empty for a step with no window at all (nothing named, nothing inherited). The Chrome guard, the
        coordinate guard and pacing all read this one model (step_targets, coord_guard, browser_steps)."""
        return [(i, tool, a, wins) for kind, i, tool, a, wins in self.step_walk(args) if kind == "act"]

    def step_walk(self, args):
        """step_windows' walk with what it passes over kept, as [(kind, index, tool, args, windows)] in step order:
        - "act": each action step, exactly as step_windows gives it;
        - "read": a read written as a step that the driver runs as one (batch_steps.reads_run: a zoom after the last
          action; a read between actions is skipped, and a later one is the observation or dropped): the window it
          names, else the inherited one (it changes nothing);
        - "wait_for": a step's precondition, checked before its action: the window it names, else the inherited one
          and, on a step with an action, the action's windows too (any of them);
        - "expect": each check of a step's expect, after its action: the window it names, else the action's windows,
          or on a step with no action the inherited one.
        tool and args are the step's (None for a check). The replay guard reads it (lib/hubguards/replay.py): which
        window a batch's own check or read looked at."""
        steps = args.get("steps") or []
        if not isinstance(steps, list):
            return []
        reads = [batch_steps.read_step(st) for st in steps]
        acts = any(rd is None for rd in reads)
        runs = set(batch_steps.reads_run(steps))                             # the reads the driver runs as steps
        win_keys = ("pid", "window_id", "app", "window")

        def window(d):
            return {k: d[k] for k in win_keys if isinstance(d, dict) and d.get(k) not in (None, "")}

        ctx = window(args) or None                                            # None: no inherited window yet
        out = []
        for i, st in enumerate(steps):
            if not isinstance(st, dict):
                continue
            if reads[i] is not None:
                if i in runs:
                    rd_own = window(reads[i][1])
                    out.append(("read", i, reads[i][0], reads[i][1],
                                [rd_own] if rd_own else [ctx] if ctx is not None else []))
                if acts:
                    continue                                                  # a read between actions: skipped
            wf = st.get("wait_for")
            before = ctx
            if window(wf):
                ctx = window(wf)
            tool, a = pacing.step_parts(st)
            wins = None
            if tool is not None:
                own = window(a)
                if own:
                    ctx = own
                tok = a.get("element_token")
                t = a.get("target") if isinstance(a.get("target"), dict) else None
                if tok not in (None, ""):
                    spec = dict(own, element_token=tok)
                    wins = [spec] + ([ctx] if ctx is not None and not own else [])
                    if ctx is None:
                        ctx = spec
                elif own:
                    wins = [own]
                elif t is not None and t.get("kind") == "window" and window(t):
                    wins = [window(t)] + ([ctx] if ctx is not None else [])
                else:
                    wins = [ctx] if ctx is not None else []
                out.append(("act", i, tool, a, wins))
            if isinstance(wf, dict) and wf:
                out.append(("wait_for", i, None, wf, [window(wf)] if window(wf) else
                            ([before] if before is not None else []) + (wins or [])))
            ex = st.get("expect")
            checks = ex if isinstance(ex, list) else [ex] if isinstance(ex, dict) else []
            for c in checks:
                if isinstance(c, dict) and c:
                    out.append(("expect", i, None, c, [window(c)] if window(c) else
                                wins if wins is not None else [ctx] if ctx is not None else []))
            if tool is None:
                for c in checks:
                    if window(c):
                        ctx = window(c)
        return out
    def learn_target(self, args, res):
        """A page tool's target id -> the window get_browser_state bound it to. Only its bind mode teaches it: the call
        names a window_id and no target_id or tab_id, and the answer (not an error, not a snapshot) binds exactly
        (binding_quality "exact") and names no other window. A snapshot names a target the call gave, whatever window_id
        came with it. A target id bound to two windows is kept as None: it can't be placed."""
        sc = res.get("structuredContent") if isinstance(res, dict) and not res.get("isError") else None
        if not isinstance(sc, dict) or not isinstance(args, dict):
            return
        tid, wid = sc.get("target_id"), args.get("window_id")
        if not (isinstance(tid, str) and 0 < len(tid) <= 200 and isinstance(wid, int) and not isinstance(wid, bool)):
            return
        said = sc.get("window_id", wid)
        if (any(args.get(k) not in (None, "") for k in ("target_id", "tab_id")) or sc.get("mode") == "snapshot"
                or sc.get("binding_quality") != "exact"
                or not (isinstance(said, int) and not isinstance(said, bool) and said == wid)):
            return
        if tid in self.browser_targets and self.browser_targets[tid] != wid:
            wid = None
        self._remember(self.browser_targets, tid, wid, MAX_BROWSER_TARGETS)
    def page_window(self, args):
        """The window a page tool's target_id was bound to (learn_target), or None when the hub can't place it."""
        tid = args.get("target_id") if isinstance(args, dict) else None
        return self.browser_targets.get(tid) if isinstance(tid, str) else None
    def step_targets(self, args, rx, strict=True):
        """[(index, tool, args, verdicts)]: step_windows with each window's app_verdict for rx (strict as there); a step
        with no window at all counts as not matching."""
        return [(i, t, a, [self.app_verdict(w, None, rx, strict) for w in wins] or [(False, None)])
                for i, t, a, wins in self.step_windows(args)]


# --- its step (lib/hubguards/registry.py) ---------------------------------------------------------------------------
def learn(hub, r):
    """RESULT: what the hub learns from an answer (apps, windows, whose element tokens a read handed out, which window
    a page tool's target was bound to)."""
    tool = r.tool
    if tool in ("list_windows", "launch_app", "get_window_state", "list_apps", "get_desktop_state", "run_steps",
                "get_browser_state", "page"):
        saw = getattr(hub, "saw_windows", None)
        if saw is not None and tool in ("list_windows", "launch_app") and not (r.res or {}).get("isError"):
            saw(r.res)                       # (windows a list showed: lib/secretmask.py windows_seen)
        # also whose element tokens a read handed out (guarded_target)
        hub.learn_apps(r.sc, by_name=tool not in ("get_desktop_state", "run_steps", "get_browser_state", "page"))
    if tool == "get_browser_state":
        hub.learn_target(r.args, r.res)             # which window a page tool's target is (the bot check)
    return None
