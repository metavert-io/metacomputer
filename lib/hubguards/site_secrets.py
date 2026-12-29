"""Keys a site makes (SECURITY.md "Keys a site makes (capture)"; lib/secretmask.py finds and holds them).

Right after the card masks, every message from the driver has its secrets masked: each becomes a handle whose value
stays in the hub (in memory only, for minutes, bound to the computer, the window and the site), a message the check
can't finish isn't passed on, and a window newly showing one stops the driver's recording (its folders quarantined).
While a window shows a secret (or a `secrets capture --begin` shield is on), no screenshot of it or of the desktop is
taken, no driver recording starts and no script runs, in a call or in any step of a batch; a read's screenshot is
turned off instead, with a note. The hub's own text with the VM's words in it is masked with every value it holds."""
import collections
import json

import hub_notes
import secretmask
from guestkit import manifests as _guest_manifests, registry as _guests
from hubguards import DONE, Refusal, answer_ok
from hubguards.targets import TOKEN_RE, steps_of, window_keys

SECRET_CHECK_FAILED = ("metacomputer couldn't check this answer for secrets a site made, so it isn't passed on. Call the "
                       "tool again; if it keeps failing, the hub log says why (metacomputer hub status)")
# The tools a read of one window answers: its result is about that window alone (a screenshot in it is that window's).
# Any other result (a batch, a script) may hold any window's text or pixels: it counts as every window's.
ONE_WINDOW_READS = ("get_window_state", "verify_state", "get_browser_state", "page", "zoom")
# The tools whose result can hold any window's text or pixels with no window named: unsure (strong while any rule or
# shield exists), as a call aimed at a window the hub can't place is.
FROM_NO_WINDOW = ("clipboard_read", "run_script", "parse_visual_regions", "get_desktop_state")


# list_windows' arguments that don't filter what it lists (config/driver-mcp-cache.json: app, pid and on_screen_only
# filter; session doesn't).
LIST_QUIET_ARGS = ("session",)


def tab_snapshot(tool, args):
    """Whether a call works on a browser tab chosen by its tab_id or target_id (get_browser_state's second mode, and
    every tab tool: browser_click, browser_type, browser_navigate...; a batch's steps too): it may be a background tab
    or another window's, so it says nothing of what its window_id shows."""
    if not isinstance(args, dict):
        return False
    objs = [args] + [a for _t, a in steps_of(args) if isinstance(a, dict)] if tool == "run_steps" else [args]
    return any(o.get(k) not in (None, "") for o in objs for k in ("tab_id", "target_id"))


MAX_TARGETS = 256       # browser targets whose pid the hub remembers (oldest out first; cleared on a reconnect)


def tab_targets(tool, args):
    """The target ids a browser tab's call names (its own, its batch steps'); None stands for a step with a tab_id and
    no target_id (its browser can't be told)."""
    if not isinstance(args, dict):
        return []
    objs = [args] + [a for _t, a in steps_of(args) if isinstance(a, dict)] if tool == "run_steps" else [args]
    out = []
    for o in objs:
        t, b = o.get("target_id"), o.get("tab_id")
        if t not in (None, ""):
            out.append(t[:200] if isinstance(t, str) else None)
        elif b not in (None, ""):
            out.append(None)
    return out


# The guest's own desktop windows (its manifest's desktop_apps): a read of one that shows no text counts as read for
# every window's shield (desktop_blank). The driver's code for a read that recovered only the window's metadata (no
# accessibility tree: one element, the window itself), and what a read may not carry to count.
METADATA_ONLY = "x11_property_fallback_partial"
DESK_NOT = ("query", "since", "max_depth", "display_only")
# The only markdown such a read may hold, each exactly one line with the window's title in the hub's own list: a read
# with no element names its frame; the metadata fallback names the window, with its one action or none.
DESK_FRAME_LINE = '- frame = "{title}"'
DESK_WINDOW_LINES = ('- [0] window "{title}"', '- [0] window "{title}" [actions=[activate]]')
MAX_LISTED_APPS = 4096      # windows whose app and title the hub keeps from its lists (oldest out first); a list
                            # longer than this shapes no desktop window (desktop_shapes)
# The fields an element of the metadata fallback may carry (anything else fails closed), its one action, and the most a
# strip of a panel measures across (px).
FALLBACK_KEYS = {"role", "label", "description", "depth", "element_index", "element_token", "frame", "actions"}
FALLBACK_ACTIONS = ["activate"]
STRIP_PX = 8
# The shape each kind of desktop app's window must have in a whole list to count (desktop_shapes).
KIND_SHAPE = {"desktop": "desktop", "panel": "strip"}


def desktop_apps(env=None):
    """{app name, lowercased: {"titles", "kind"}} of this computer's own desktop, from its guest's manifest (the guest
    from env: the hub's own); none for a guest that names none, or when it can't be read."""
    try:
        apps = _guest_manifests.manifest(_guests.of_env(env)).get("desktop_apps") or ()
        return {a["app"].strip().lower(): {"titles": tuple(a["titles"]), "kind": a["kind"]}
                for a in apps if isinstance(a, dict) and isinstance(a.get("app"), str) and a["app"].strip()}
    except Exception:      # noqa: BLE001  (no manifest: no desktop windows)
        return {}


def desk_key(rec, apps):
    """(pid, app, title, shape) of the hub's record of a window (remember_listed) when it's one of the desktop's
    windows as its list gave it: a desktop app's, with one of its titles, shaped as its kind; else None."""
    spec = apps.get(rec["app"]) if isinstance(rec, dict) else None
    if spec is None or rec["title"] not in spec["titles"] or rec["shape"] is None:
        return None
    if KIND_SHAPE.get(spec["kind"]) != rec["shape"]:
        return None
    return (rec["pid"], rec["app"], rec["title"], rec["shape"])


def desktop_shapes(rows, apps):
    """{window id: "desktop" | "strip"} for the windows of a whole list (rows: (id, pid, app, title, bounds, z)) shaped
    as their desktop app's kind: a desktop app's only window in the list, at 0,0, its box at least as wide and as high
    as every other window's and every other window's box overlapping it (a window partly past an edge of the screen
    still does), with a stacking index under every other window's that has one; a panel's window at most STRIP_PX high
    or wide. Anything the list doesn't say (no bounds, no index) shapes nothing, and neither does a list of more than
    MAX_LISTED_APPS windows. Linear: the windows are counted per app once, and each desktop app's only window checked
    against the others in one pass."""
    if not isinstance(rows, list) or len(rows) > MAX_LISTED_APPS:
        return {}

    def box(b):
        if not isinstance(b, dict):
            return None
        v = [b.get(k) for k in ("x", "y", "width", "height")]
        return v if all(isinstance(x, int) and not isinstance(x, bool) for x in v) else None

    def index(z):
        return z if isinstance(z, int) and not isinstance(z, bool) else None
    names = [r[2].strip().lower() if isinstance(r[2], str) else None for r in rows]
    boxes = [box(r[4]) for r in rows]
    count = collections.Counter(names)
    out, desks = {}, []
    for i, r in enumerate(rows):
        spec = apps.get(names[i]) if names[i] is not None else None
        bx = boxes[i]
        if spec is None or bx is None:
            continue
        if spec["kind"] == "panel" and 0 < min(bx[2], bx[3]) <= STRIP_PX:
            out[r[0]] = "strip"
        elif spec["kind"] == "desktop" and count[names[i]] == 1:
            desks.append(i)         # (its app's only window: at most one per desktop app)
    for i in desks:
        x, y, w, h = boxes[i]
        z = index(rows[i][5])
        if x != 0 or y != 0 or w <= 0 or h <= 0 or z is None:
            continue
        ok = True
        for j, r in enumerate(rows):
            if j == i:
                continue
            b, zj = boxes[j], index(r[5])
            if (b is None or b[2] > w or b[3] > h or not (b[0] < w and b[1] < h and b[0] + max(b[2], 1) > 0
                                                         and b[1] + max(b[3], 1) > 0)
                    or (zj is not None and zj <= z)):
                ok = False
                break
        if ok:
            out[rows[i][0]] = "desktop"
    return out


def whole_list(ids):
    """Whether the ids of an unfiltered list_windows reply say something of every window: at least one, each a whole
    number. An empty list says nothing of any window (a transient or odd answer is likelier than a desktop with no
    window at all), as secretmask's windows_listed reads it: it records, resolves and drops nothing."""
    return (isinstance(ids, list) and bool(ids)
            and all(isinstance(i, int) and not isinstance(i, bool) for i in ids))


def _int(v):
    """v when it's a whole number (not a bool), else None."""
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def tab_call_alone(tool, args):
    """Whether a call is a browser tab's call and nothing else: get_browser_state or a browser_* tab tool naming its
    tab (tab_id or target_id), not a batch, not browser_prepare, and naming no pid, window_id, app, window or element
    token. Only such a call's key leaves every window's display to its browsers alone; any other (a batch with a tab
    step, a call naming a window too) also needs the window reads."""
    return (isinstance(args, dict) and isinstance(tool, str) and tool not in ("run_steps", "browser_prepare")
            and (tool == "get_browser_state" or tool.startswith("browser_")) and tab_snapshot(tool, args)
            and all(args.get(k) in (None, "") for k in ("pid", "window_id", "app", "window", "element_token")))


def single_tab(res, tool):
    """Whether a bind read's answer lists its window's tabs as exactly one (or lists none at all, a page tool's url
    answer): only then may the site it shows bind a handle. With more, a key in any tab's title or url would be bound
    to the active one's site."""
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    tabs = sc.get("tabs")
    return tool not in secretmask.URL_SITE_TOOLS or "tabs" not in sc or (isinstance(tabs, list) and len(tabs) == 1)


def unfiltered_list(args):
    """Whether a list_windows call lists every window: no app, no pid (0 and "0" are filters too), on_screen_only absent
    or exactly false, and no other argument but a session."""
    return (args.get("app") is None and args.get("pid") is None
            and (args.get("on_screen_only") is None or args.get("on_screen_only") is False)
            and all(v is None for k, v in args.items() if k not in LIST_QUIET_ARGS + ("app", "pid", "on_screen_only")))


def _name(v):
    """A target's app or window name as the driver matches it (trimmed, case folded); "" when it names none."""
    return v.strip().lower() if isinstance(v, str) else ""


def _spec_windows(hub, spec, unresolved=None):
    """The windows a target spec (pid, app, window name) can be, from what the hub knows without asking the driver:
    a pid's windows (window_pid), an app's by name (app_of, the titles it learned from lists and reads: window_title,
    and the last window list the guards read: _named), a window's by its title (likewise). Names are trimmed and case
    folded, as the driver matches them; a match is containment: more windows, never fewer. A spec with a window_id
    names that window alone (the driver aims there, and so does the action log): its pid, app or name add nothing.
    unresolved: a list that gets the spec whenever it names a pid, an app or a window's title (with no window_id)."""
    ids = set()
    if not isinstance(spec, dict):
        return ids
    wid = spec.get("window_id")
    if isinstance(wid, int) and not isinstance(wid, bool):
        return ids                                   # (its window_id is counted by named_windows itself)
    pid, app, win = spec.get("pid"), _name(spec.get("app")), _name(spec.get("window"))
    pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else None
    if hub is None or (pid is None and not app and not win):
        return ids
    owners_ = dict(getattr(hub, "window_pid", None) or {})
    titles = dict(getattr(hub, "window_title", None) or {})
    cached = getattr(hub, "_named", None)
    listed = cached[1] if isinstance(cached, tuple) and len(cached) > 1 and isinstance(cached[1], list) else []
    known = [(w, a, t) for w, (a, t) in titles.items()] + [
        (w.get("window_id"), _name(str(w.get("app", ""))), _name(str(w.get("title", "")))) for w in listed
        if isinstance(w, dict) and isinstance(w.get("window_id"), int) and not isinstance(w.get("window_id"), bool)]
    missed = False
    # A pid's, an app's or a title's windows the hub knows count, and the target stays unresolved: what it has seen
    # can't prove there's no other window (a new one, a popup) the name or pid now means (as the action log reads it).
    if pid is not None:
        ids |= {w for w, p in owners_.items() if p == pid}
        missed = True
    if app:
        pids = {p for p, a in dict(getattr(hub, "app_of", None) or {}).items() if app in _name(str(a))}
        ids |= {w for w, p in owners_.items() if p in pids} | {w for w, a, _t in known if app in a}
        missed = True
    if win:
        # A title the hub saw can't prove which live window a name matches now (titles change: the guards and the
        # action log don't trust them either): its matches count, and the name stays unresolved.
        ids |= {w for w, _a, t in known if win in t}
        missed = True
    if missed and unresolved is not None:
        unresolved.append(spec)
    return ids


def named_windows(hub, tool, args, res=None, unresolved=None):
    """Every window a call names, as the guards read a call (hubguards/targets.py: window_keys, step_windows): its own
    window_id (a nested target too), pid, app and window name (where no window_id is beside them: _spec_windows) and,
    for a batch, each step's (its action's, its wait_for's and expect's), its observation's, its steps' specs, and the
    window its result says it observed; an element token's window too (the read that handed it out: hub.snapshots).
    unresolved: a list that gets each spec that names a pid, an app or a window's title with no window_id beside it,
    or whose element token's read the hub doesn't know (or named no window). hub None (the
    action-log relay): without the hub's model of the batch, its snapshots or what it knows of pids and names, the ids
    the call and its steps name."""
    objs = [window_keys(args)]
    if tool == "run_steps":
        objs += [window_keys(a) for _t, a in steps_of(args) if isinstance(a, dict)]
        try:
            if hub is not None:
                objs += [w for _i, _t, _a, wins in hub.step_windows(args) for w in wins if isinstance(w, dict)]
        except Exception:      # noqa: BLE001  (the model of a batch the hub can't read: the steps' own ids still count)
            pass
        for st in args.get("steps") or [] if isinstance(args.get("steps"), list) else []:
            for k in ("wait_for", "expect"):
                v = st.get(k) if isinstance(st, dict) else None
                objs += [window_keys(c) for c in (v if isinstance(v, list) else [v]) if isinstance(c, dict)]
        obs = args.get("observe")
        if isinstance(obs, dict):
            objs.append(window_keys(obs))
    ws = [o.get("window_id") for o in objs]
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    ob = sc.get("observation") if isinstance(sc.get("observation"), dict) else {}
    state = ob.get("state") if isinstance(ob.get("state"), dict) else {}
    cap_src = (sc.get("capture") or {}).get("source") if isinstance(sc.get("capture"), dict) else None
    ws += [sc.get("window_id"), ob.get("window_id"), state.get("window_id"),
           cap_src.get("window_id") if isinstance(cap_src, dict) else None]
    snaps = getattr(hub, "snapshots", None) if hub is not None else None
    for o in objs:
        ws += list(_spec_windows(hub, o, unresolved))
        tok = o.get("element_token")
        m = TOKEN_RE.match(tok) if isinstance(tok, str) else None
        snap = snaps.get(m.group(1)) if m and snaps is not None else None
        if snap and isinstance(snap[1], int) and not isinstance(snap[1], bool):
            ws.append(snap[1])
        elif tok not in (None, "") and unresolved is not None:
            unresolved.append(o)        # (a token whose read the hub no longer knows, or that named no window)
    return {w for w in ws if isinstance(w, int) and not isinstance(w, bool)}


class SiteSecrets:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: capture (the handles and shields:
    secretmask.CaptureState, made after the hub's core limit is 0), recording_dirs, the sweeping thread."""

    def mask_secrets(self, msg):
        """A message from the driver with its secrets as handles, in place: (how many, whether a window newly shows a
        secret, how many screenshots were taken out). The call it answers (or the hub's own read for a capture) says
        which window it's about: a read of one window (ONE_WINDOW_READS) is that window's; any other result (a batch,
        a script, a notification) is every window's. Its site comes only from what the browser says in a read of a
        window or a page tool's result (secretmask.site_of), read before anything is masked."""
        mid = msg.get("id")
        key = mid if isinstance(mid, str) else (json.dumps(mid) if isinstance(mid, int) and not isinstance(mid, bool) else None)
        # Only a reply is bound to the call it answers (no method, a result or an error, well formed): the driver's own
        # request with a pending call's id, or a malformed answer, ends no display, drains nothing and sets no site.
        if not (msg.get("method") is None and ("result" in msg or "error" in msg) and answer_ok(msg)):
            key = None
        pend = self.pending.get(key) if key is not None else None
        ctx = pend if pend else (self.capture_ctx.get(key) if key is not None else None)
        tool = (ctx or {}).get("tool")
        args = (ctx or {}).get("args") if isinstance((ctx or {}).get("args"), dict) else {}
        gen = (ctx or {}).get("gen")    # (the driver connection its call went out on: an older one changes nothing)
        seq = (ctx or {}).get("seq") or 0      # (its request's number; 0: none of the hub's, which ends nothing)
        res = msg.get("result") if isinstance(msg.get("result"), dict) else None
        one = tool in ONE_WINDOW_READS
        wid, pid = secretmask.window_of(args, res if one else None)
        own = (ctx or {}).get("as_window")
        if isinstance(own, int) and not isinstance(own, bool):
            # The hub's own read for a capture from a window (its clipboard): that window's, never every window's.
            one, wid = True, own
        site = secretmask.site_of(res, tool) if res is not None else None
        listed, seen_ids, listed_pids, list_rows = None, None, None, None
        if tool in ("list_windows", "launch_app") and res is not None and not res.get("isError"):
            sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
            ws = sc.get("windows") if isinstance(sc.get("windows"), list) else [sc] if tool == "launch_app" else None
            if isinstance(ws, list):
                seen_ids = [w.get("window_id") if isinstance(w, dict) else None for w in ws]
                if tool == "list_windows":
                    list_rows = [(w.get("window_id"), w.get("pid"), w.get("app_name"), w.get("title"), w.get("bounds"),
                                  w.get("z_index")) for w in ws if isinstance(w, dict)]
                if tool == "list_windows" and unfiltered_list(args):
                    listed = seen_ids
                    pairs = [(w.get("window_id"), w.get("pid")) if isinstance(w, dict) else (None, None) for w in ws]
                    # ({window id: pid} for every listed window, or None when one has none: then no browser can be
                    # said to be gone)
                    listed_pids = (dict(pairs) if all(
                        isinstance(i, int) and not isinstance(i, bool) and isinstance(p, int) and not isinstance(p, bool)
                        and p > 0 for i, p in pairs) else None)
        problem = (secretmask.read_problem(args, res) if one and tool == "get_window_state" and own is None
                   else "not a whole read (only get_window_state's can be)")
        # (whether it newly put a window on display is judged inside mask_message, under the lock, as it does)
        unresolved = []         # (a pid, app or name the call gives that matches no window the hub knows: strong)
        shows = named_windows(self, tool, args, res, unresolved)
        # Only a read of one window whose call and result name no other window says what that window shows: its site
        # binds its handles and is remembered. A batch, a script or any other reply binds no handle to a window or a
        # site (bind None: a capture of one refuses until a read of its window shows it), whatever windows it names.
        # A browser tab's snapshot (get_browser_state by tab_id or target_id) may be any tab's, not the window's.
        clean = (one and wid is not None and not (shows - {wid}) and not unresolved
                 and not tab_snapshot(tool, args))
        # A bind read binds handles to the site it shows only when it lists one tab: with more, a key in another
        # tab's title or url isn't the active tab's (strength still counts every tab it lists).
        bind_site = site if clean and single_tab(res, tool) else None
        # A browser tab's call: the browsers its tabs are in (the bind read that minted each target said; None: can't
        # be told). A key it shows keeps every window's display on until a list shows none of them. A reply on an older
        # driver connection than the current one looks nothing up: its target ids are that runtime's, and the tables
        # now hold the new runtime's (a reused id would be another browser), so its browsers can't be told.
        with self.desk_lock:            # (the targets, read for a tab call's reply)
            tab_pids = (({self.target_browser(t) for t in tab_targets(tool, args)} if self.same_gen(gen) else {None})
                        if tab_snapshot(tool, args) else None)
        # A read of one of the guest's own desktop windows that shows no text: read, for every window's shield alone
        # (its record's request number and the record: desktop_blank; none for a reply on an older connection).
        desk = self.desktop_blank(tool, args, res, wid, own, gen) if clean else None
        # The pid the call names (a nested target's too) and the one its reply names: a page tool's browser is the
        # hub's own pid for its window only when neither disagrees (browser_of).
        sc_ = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"),
                                                                                  dict) else {}
        call_pid, reply_pid = _int(window_keys(args).get("pid")), _int(sc_.get("pid"))
        # A read of a browser window that lists its tabs (their urls and titles: a background tab's, or the address
        # bar's, which no window read shows): a key it shows keeps every window's display on until that browser goes.
        # Any other reply of a page tool (one that isn't a tab's call alone: a read with a pid only, a token of another
        # window, a stray target id) adds its window's browser, or one the hub can't tell, and needs the reads too. One
        # that names a pid and no window holds that pid when its reply names the same one or none.
        bind_pids = None
        if tool in secretmask.URL_SITE_TOOLS and not tab_call_alone(tool, args):
            if wid is not None:
                bind_pids = {self.browser_of(wid, call_pid, reply_pid)}
            elif call_pid is not None and call_pid > 0 and reply_pid in (None, call_pid):
                bind_pids = {call_pid}
            else:
                bind_pids = {None}
        # (an unclean read is a reply from no one window: it drains no display and counts no window as read whole; its
        # own site still counts for strength)
        n, _made, newly = self.capture.mask_message(msg, wid if clean else None, pid, bind_site,
                                                    whole=clean and res is not None and problem is None,
                                                    bind=None, tool_answer=bool(tool), shows=shows,
                                                    seq=seq, partial=problem,
                                                    unsure=bool(unresolved) or tab_snapshot(tool, args)
                                                    or tool in FROM_NO_WINDOW or (one and wid is None and not shows)
                                                    or secretmask.tabs_unread(res, tool),
                                                    capture=key is not None and key in self.capture_ctx,
                                                    shown_site=site, more_sites=secretmask.tab_sites(res, tool),
                                                    tab_pids=tab_pids, tab_only=tab_call_alone(tool, args),
                                                    bind_pids=bind_pids, desk_read=desk)
        desk_now = None         # ({window id: its desk_key} by this list: what its closing list says of each window)
        if list_rows is not None:
            desk_now = self.remember_listed(list_rows, n, seq, whole=whole_list(listed), gen=gen)
        # What a reply says of windows changes the hub's state only once it was checked (mask_message raises when it
        # can't be: nothing changes then). The reply's own site went to mask_message directly. The hub's own read
        # learns the site it showed (read before anything was masked) only now, and only from a result that isn't an
        # error: a reply refused as unchecked tells a capture nothing.
        if isinstance((ctx or {}).get("seen"), dict):
            ctx["seen"]["site"] = site if clean and res is not None and not res.get("isError") else None
            ctx["seen"]["clean"] = bool(clean)
        if clean and res is not None and not res.get("isError"):
            if site:
                self.capture.saw_site(wid, site, seq)
            elif tool == "get_window_state" and self.whole_read(args, res):
                self.capture.forget_site(wid, seq)     # a whole read that shows no site the hub trusts
        if seen_ids is not None:
            self.capture.windows_seen(seen_ids)
        # The browser targets (target_pid, target_win) change only under desk_lock, and only for a reply on the driver
        # connection that's current: a reconnect clears them under the same lock, so an old connection's reader still
        # finishing a reply leaves nothing behind (same_gen).
        with self.desk_lock:            # (the targets: a bind read's, a list's)
            live = self.same_gen(gen)
            if live and clean and tool == "get_browser_state" and res is not None and not res.get("isError"):
                # A bind read: the target it minted is that window's browser's (the hub's own pid for the window, never
                # the call's alone). Its pid not known yet (a bind read before any list, after a reconnect): its window
                # is kept, and a later list of every window gives that window's pid.
                target = sc_.get("target_id")
                if isinstance(target, str) and target:
                    b = self.browser_of(wid, call_pid, reply_pid)
                    if isinstance(b, int) and not isinstance(b, bool):
                        self._keep_target(self.target_pid, target[:200], b)
                        self.target_win.pop(target[:200], None)
                    else:
                        # Its window's pid not known yet, or the call's or the reply's disagrees with it (a reused
                        # window id): its window, this read's request number and the reply's pid, for a later list.
                        self._keep_target(self.target_win, target[:200], (wid, seq, b[2]))
                        self.target_pid.pop(target[:200], None)
            # A list of every window counts only once its own reply was checked, only when it showed nothing (a key in
            # a window's title keeps every display as it was), and only when it names a window (whole_list).
            if live and not n and whole_list(listed):
                now_pids = set(listed_pids.values()) if listed_pids is not None else None
                for t, (w, s_, rp) in list(self.target_win.items()):
                    if seq <= s_:
                        continue                # (a list sent before the bind read: it says nothing of its window)
                    if listed_pids is not None and w in listed_pids:    # (its window's pid, from the hub's own list)
                        if rp is None or rp == listed_pids[w]:
                            self._keep_target(self.target_pid, t, listed_pids[w])
                            self.target_win.pop(t, None)
                    elif w not in listed:
                        # (its window closed: a window given its id later is another one. Its browser is the reply's
                        # pid while that pid has a window, or when the list can't say; else it's gone, and so is the
                        # target.)
                        if rp is not None and (now_pids is None or rp in now_pids):
                            self._keep_target(self.target_pid, t, rp)
                        self.target_win.pop(t, None)
        if listed is not None and not n:
            self.capture.windows_listed(set(listed), seq, complete=whole_list(listed), pids=listed_pids,
                                        desk=desk_now)
        shots = 0
        # A message that showed a secret loses its own screenshots whatever is on display after it (a value no handle
        # holds, too long for one, puts no window on display for long); and any while a window is.
        # (a tab's call keeps no picture while any shield is on or any value is held: secretmask's held())
        tab_call = tab_snapshot(tool, args)
        if res is not None and (n or (self.capture.shielded(wid) if clean else
                                      self.capture.any_shield() or (tab_call and self.capture.held()))):
            shots = secretmask.strip_screens(res)
        return n, newly, shots
    def remember_listed(self, rows, n, seq, whole=False, gen=None):
        """What a list_windows reply (its request numbered seq) says of each window it names: {pid, app, title, shape},
        the hub's own record for desktop_blank, kept only from a whole list (every window, each with an id). A reply
        to an older request than a window's record changes nothing for it; one that showed a key or kept value leaves
        each window it names unrecorded; a whole list leaves unrecorded every window it doesn't name, and those had closed
        when it was asked for (closed_windows: chrome_guard window_closed). Returns, for a whole list that showed nothing,
        {window id: its desk_key} for each window it shows as one of the desktop's (what windows_listed checks the windows
        counted through the exemption against); else None. gen: the driver connection its call went out on: a reply on an
        older one records nothing (same_gen)."""
        apps = desktop_apps(self.env)
        named = set()
        shapes = desktop_shapes(rows, apps) if whole and not n else {}
        now = {} if whole and not n else None
        with self.desk_lock:
            if not self.same_gen(gen):
                return None             # (an old connection's reader, after a reconnect cleared the records)

            def put(wid, rec):
                old = self.listed_apps.get(wid)
                if old is not None and old[0] > seq:
                    return              # (an older reply)
                self.listed_apps[wid] = (seq, rec)
                self.listed_apps.move_to_end(wid)
            for wid, pid, app, title, _b, _z in rows:
                if not isinstance(wid, int) or isinstance(wid, bool):
                    continue
                named.add(wid)
                ok = (not n and whole and isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                      and isinstance(app, str) and isinstance(title, str))
                if ok:
                    rec = {"pid": pid, "app": app.strip().lower(), "title": title, "shape": shapes.get(wid)}
                    put(wid, rec)
                    key = desk_key(rec, apps)
                    if key is not None:
                        now[wid] = key
                elif n or whole or (wid in self.listed_apps and self.listed_apps[wid][1] is not None
                                    and (self.listed_apps[wid][1]["pid"], self.listed_apps[wid][1]["title"])
                                    != (pid, title)):
                    put(wid, None)      # (a key in it, or a window that changed: unrecorded)
            if whole and not n:
                self.closed_windows = {w: seq for w, (s_, r_) in self.listed_apps.items() if w not in named and s_ < seq}
                for wid in self.closed_windows:
                    self.listed_apps[wid] = (seq, None)
            while len(self.listed_apps) > MAX_LISTED_APPS:
                self.listed_apps.popitem(last=False)
        return now
    def desktop_blank(self, tool, args, res, wid, own, gen=None):
        """(its record's request number, its desk_key) when a read is of one of the guest's own desktop windows and
        shows no text, at least as strictly as a whole read (secretmask.read_problem) bar the missing tree; else None.
        The window is trusted by what the hub's list says of it (its app name, which is its WM_CLASS, its title, its
        place and its stacking), which a program in the guest sets for itself (SECURITY.md: out of scope):
        - the window: the hub's own record from a whole list for that window id (never the call's or the reply's
          words), its app one of the manifest's desktop_apps, its title one of that app's, shaped as its kind
          (desktop_shapes); every window's shield counts it only when that list was sent after the shield (re)started
          (mask_message), and the list that ends the shield must still show it so (windows_listed);
        - the read: get_window_state with no query, since, max_depth, display_only or capture_mode vision, its tree
          asked for, an element cap above its count, not an error; truncated false, no since or since_status, its
          counts whole numbers and equal, its window_title (when given) the listed title, its pid and window its own;
        - a desktop's: no element (its elements complete, its tree there: an element list or markdown), the markdown
          empty or exactly the frame's line with the title;
        - a panel's strip: only the driver's metadata fallback (its degraded_reason code, one element: the window, with
          only FALLBACK_KEYS, its actions absent, none or exactly FALLBACK_ACTIONS, labelled with the title), the
          markdown empty or exactly the window's line with the title and that action or none.
        Anything else fails closed, and so does a reply on an older driver connection than the current one (gen: its
        call's; the records are the new runtime's). Such a read counts for every window's shield alone: it ends no
        window's own display, binds no handle and sets no site."""
        if tool != "get_window_state" or own is not None or not isinstance(res, dict) or res.get("isError"):
            return None
        if not isinstance(wid, int) or isinstance(wid, bool):
            return None
        if any(args.get(k) not in (None, False, "") for k in DESK_NOT) or args.get("max_depth") is not None:
            return None
        if args.get("include_accessibility_tree") is False or args.get("capture_mode") == "vision":
            return None
        with self.desk_lock:
            if not self.same_gen(gen):
                return None             # (a reply on an older driver connection: the records are the new runtime's)
            ent = self.listed_apps.get(wid)
            rec_seq, rec = (ent[0], dict(ent[1])) if ent is not None and ent[1] is not None else (None, None)
        key = desk_key(rec, desktop_apps(self.env)) if rec else None
        if key is None:
            return None
        found = (rec_seq, key)
        lpid, title, want = rec["pid"], rec["title"], rec["shape"]
        sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
        if args.get("pid") not in (None, lpid) or sc.get("pid") not in (None, lpid) or sc.get("window_id") not in (None,
                                                                                                                  wid):
            return None
        if sc.get("truncated") is not False or sc.get("since") or sc.get("since_status"):
            return None
        if sc.get("window_title") is not None and sc.get("window_title") != title:
            return None
        total, got = sc.get("total_element_count"), sc.get("returned_element_count")
        if not (isinstance(total, int) and isinstance(got, int) and not isinstance(total, bool)
                and not isinstance(got, bool) and got == total):
            return None
        cap = args.get("max_elements")
        if cap is not None and not (isinstance(cap, int) and not isinstance(cap, bool) and cap > total):
            return None
        els = sc.get("elements")
        md = sc.get("tree_markdown")
        lines = [x for x in md.splitlines() if x != ""] if isinstance(md, str) else []
        if want == "desktop":
            if total != 0 or sc.get("elements_complete") is not True or els not in (None, []):
                return None
            if not (isinstance(els, list) or isinstance(md, str) and md != ""):
                return None            # (no tree in the answer: a read that timed out says nothing)
            return found if not lines or (len(lines) == 1 and lines[0] == DESK_FRAME_LINE.format(title=title)) else None
        reason = sc.get("degraded_reason")
        if not isinstance(reason, str) or reason.split(":", 1)[0].strip() != METADATA_ONLY or total != 1:
            return None
        if els is not None:
            if not (isinstance(els, list) and len(els) == 1 and isinstance(els[0], dict)):
                return None
            e = els[0]
            if (set(e) - FALLBACK_KEYS or str(e.get("role", "")).strip().lower() != "window" or e.get("label") != title
                    or e.get("actions") not in (None, [], FALLBACK_ACTIONS)):
                return None
        if len(lines) > 1 or (els is None and not lines):
            return None
        return found if not lines or lines[0] in [f.format(title=title) for f in DESK_WINDOW_LINES] else None
    def browser_of(self, wid, call_pid=None, reply_pid=None):
        """The browser a window is in, for every window's display: the hub's own pid for it when neither the call nor
        its reply names another pid; else ("w", window id, the reply's pid or None), which a later list of every window
        gives a pid (windows_listed: the window's, or once the window has closed, the reply's)."""
        bp = self.window_pid.get(wid)
        if isinstance(bp, int) and not isinstance(bp, bool) and call_pid in (None, bp) and reply_pid in (None, bp):
            return bp
        return ("w", wid, reply_pid if _int(reply_pid) is not None and reply_pid > 0 else None)
    def target_browser(self, target):
        """The browser a tab's target is in: its pid (the bind read that minted it), ("w", its window id, the bind
        reply's pid or None) when only its window is known yet, None when the hub can't tell. Called under desk_lock
        (the target tables' lock)."""
        if target is None:
            return None
        if target in self.target_pid:
            return self.target_pid[target]
        w = self.target_win.get(target)
        return ("w", w[0], w[2]) if isinstance(w, tuple) and len(w) == 3 and _int(w[0]) is not None else None
    def same_gen(self, gen):
        """Whether a reply's call went out on the driver connection that's current (its pending entry's gen): only then
        may it change what the hub keeps of one driver runtime (its window records, its browser targets). Taken under
        desk_lock, which a reconnect's clear of them takes too (mcp_hub _reset_runtime, after the new gen is set)."""
        return gen is not None and gen == getattr(self, "up_gen", None)
    @staticmethod
    def _keep_target(table, target, value):
        table[target] = value
        table.move_to_end(target)
        while len(table) > MAX_TARGETS:
            table.popitem(last=False)
    @staticmethod
    def whole_read(args, res):
        """Whether a get_window_state answer is a whole read of its window (secretmask.read_problem says why not)."""
        return secretmask.read_problem(args, res) is None
    def shield_words(self, text):
        """A screenshot note or a refusal as it is: here they already say what holds the computer (why(), with how
        every window's shield ends and what's left when it's on)."""
        return text
    def mask_own_text(self, text):
        """Text of the hub's own (a reason, a note, the closing notice it logs) with every value it holds, what every
        window's shield saw and every key the detectors find masked (every long random string while any shield or
        hold is on)."""
        try:
            box = [text]
            self.capture.scrub(box)
            # (and what every window's shield saw, and every long random string while any shield or hold is on)
            self.capture.mask_texts(box, strong=self.capture.any_shield() or self.capture.held(), words_ok=False)
            return secretmask.mask_text(box[0], extra=self.capture.held_values())
        except Exception:      # noqa: BLE001
            return "[withheld]"
    def _capture_sweep_run(self):
        """Every few seconds: expired handles go (their values dropped), and the shields' record (RUN_DIR/
        capture-shields.jsonl, which `record stop` and `shot` read) is closed for windows nothing covers any more and
        told what's still open (secretmask BEAT_S)."""
        while not self._ack_stop.wait(5):
            try:
                self.capture.sweep()
            except Exception:  # noqa: BLE001  (never let bookkeeping stop the hub)
                pass
    def stop_recordings_for_secret(self):
        """A secret is on screen: the driver's own recording, which lives in the VM where nothing can blank it, stops
        now, whether or not this hub started it (the desktop recording is blanked when it's saved instead:
        lib/recording.py blank). Its folders are quarantined (secretmask.CaptureState.quarantine): nothing metacomputer
        copies from the computer takes them without the owner. True when the hub knew of one running."""
        known = bool(self.recordings)
        dirs = [d for d in self.recording_dirs.values() if d]
        placed = known and all(self.recording_dirs.get(label) for label in self.recordings)     # (every folder known)
        self.recordings.clear()
        self.recording_dirs.clear()
        if dirs:
            self.capture.quarantine(dirs)

        def stopped(m):
            res = (m or {}).get("result") if isinstance(m, dict) else None
            if not isinstance(res, dict) or res.get("isError"):
                if known and not placed:
                    self.capture.quarantine([None])
                return
            sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
            said = [sc.get(k) for k in ("output_dir", "dir", "path") if isinstance(sc.get(k), str)]
            if said:
                self.capture.quarantine(said)
            elif not placed and (known or sc.get("was_recording") is True):
                self.capture.quarantine([None])
        self.ask_up_async("tools/call", {"name": "stop_recording", "arguments": {}}, stopped)
        if known:
            self.note("stopped the driver's recording: a secret is on screen", kind="secrets")
        return known
    def shield_refusal(self, what, where, extra=""):
        """A refusal while a window shows a secret: what isn't done, and what holds it now (secretmask why(): each
        handle's kind, the rule that found it, its age and when it ends, and the owner's commands)."""
        return secretmask.SHIELD_REFUSAL.format(what=what, where=where) + extra + " " + self.capture.why()

    def shield_note(self):
        """The note on a read whose screenshot was withheld, with what holds it now."""
        return secretmask.SHIELD_NOTE + " " + self.capture.why()

    def capture_screens(self, name, args):
        """While a window shows a secret (or a --begin shield is on): (refusal, None) for a screenshot of a shielded
        window or of the desktop, a screenshot file, a driver recording or a script (which can take any of them), in
        a call or in any step of a batch; (None, note) once a read's screenshot was turned off (args changed in place);
        (None, None) otherwise. A browser tab's call (tab_id, target_id) gets no picture while any shield is on or any
        value held: its window_id says nothing of the tab it pictures (a background tab, another window's)."""
        note = None

        def files(a):
            return any(isinstance(a.get(k), str) and a.get(k) for k in ("screenshot_out_file", "output_dir", "dir"))
        if self.capture.any_shield() or self.capture.held():
            tabbed = [(name, args)] + (list(steps_of(args)) if name == "run_steps" else [])
            for tool, a in tabbed:
                if isinstance(a, dict) and tab_snapshot(tool, a) and tool == "zoom":
                    return self.shield_refusal("a zoom isn't taken", "a browser tab"), None
                if isinstance(a, dict) and tab_snapshot(tool, a) and files(a) and tool != "run_steps":
                    return self.shield_refusal("a screenshot file isn't written", "a browser tab"), None
            for tool, a in tabbed:
                if isinstance(a, dict) and tab_snapshot(tool, a) and a.get("include_screenshot") is not False:
                    asked = bool(a.get("include_screenshot"))   # (get_browser_state's default is no picture)
                    if tool == "get_browser_state" or asked:
                        a["include_screenshot"] = False
                        if asked:
                            note = self.shield_note()
        if not self.capture.any_shield():
            return None, note

        def shielded(w):
            return self.capture.shielded(w) if isinstance(w, int) and not isinstance(w, bool) else True
        calls = [(name, args, args.get("window_id"))]
        if name == "run_steps":
            calls += [(t, a, a.get("window_id", args.get("window_id"))) for t, a in steps_of(args)]
            obs = args.get("observe")
            if isinstance(obs, dict):
                calls.append(("get_window_state", obs, obs.get("window_id", args.get("window_id"))))
        for tool, a, w in calls:
            if not isinstance(a, dict):
                continue
            if tab_snapshot(tool, a):
                w = None                # (a tab's call: its window_id says nothing of what it pictures)
            if tool == "run_script":
                return self.shield_refusal(what="a script (which can take a screenshot or start a recording) doesn't "
                                                "run", where="this computer"), None
            if tool in ("start_recording", "replay_trajectory"):
                return self.shield_refusal(what="a driver recording doesn't start", where="this computer"), None
            if tool in ("get_desktop_state", "parse_visual_regions"):
                return self.shield_refusal(what=f"{tool} (a screenshot of the desktop) isn't taken", where="a window",
                                           extra=" list_windows lists the windows."), None
            if tool == "zoom" and (shielded(w) or tool != name):
                return self.shield_refusal(what="a zoom isn't taken", where="that window"), None
            if files(a) and tool != "run_steps" and (shielded(w) or tool != name):
                return self.shield_refusal(what="a screenshot file isn't written", where="that window"), None
            if tool in ("get_window_state", "verify_state", "get_browser_state") and (shielded(w) or tool != name):
                if a.get("include_screenshot", tool == "get_window_state") is not False:
                    a["include_screenshot"] = False
                    note = self.shield_note()
        return None, note


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def screens(hub, call):
    """EVERY, first: no screenshot, recording or script while a window shows a secret."""
    # While a secret's handle (or a --begin shield) is live, no screenshot of its window or of the desktop is
    # taken, and no driver recording starts (lib/secretmask.py: pixels can't be masked).
    refusal, shot_note = hub.capture_screens(call.name, call.args)
    if refusal:
        return Refusal(hub.shield_words(refusal), {"code": "secret_on_screen", "effect": "refused",
                                 "hint": "read without a screenshot; capture the handle or let it expire"})
    call.note(hub.shield_words(shot_note) if shot_note else shot_note)
    return None


def mask(hub, m):
    """MESSAGE, second: keys a site makes, as handles (likewise); a recording stops."""
    msg = m.msg
    # Keys a site makes (lib/secretmask.py), right after the card masks and before anything else sees the message:
    # each becomes a handle whose value stays here, and screenshots of a window with a live handle are taken out.
    # A message the check can't finish isn't passed on (an answer becomes an error saying so).
    try:
        sec_n, sec_new, shots = hub.mask_secrets(msg)
        m.sec_n, m.sec_new, m.shots = sec_n, sec_new, shots
    except Exception as e:                      # never pass a message on as checked when the check failed
        hub.note(f"secret check failed: {type(e).__name__}", kind="secrets")
        if m.method is not None or m.mid is None:
            return DONE
        m.msg = {"jsonrpc": "2.0", "id": m.mid, "error": {"code": -32000, "message": SECRET_CHECK_FAILED}}
    if m.sec_n:
        hub.note(f"hid {m.sec_n} secret(s) in a message from the driver as handles", kind="secrets")
    # A window newly showing a secret: the driver's own recording stops (whether or not this hub started it).
    m.rec_stopped = bool(m.sec_new) and hub.stop_recordings_for_secret()
    return None


def notes(hub, a):
    """ANSWER: the secret masks' notes, in front."""
    msg, m = a.msg, a.m
    if isinstance(msg.get("result"), dict):
        if m.shots:
            hub_notes.add(msg["result"], hub.shield_note(), front=True)
        if m.rec_stopped:
            hub_notes.add(msg["result"], secretmask.RECORDING_NOTE, front=True)
        if m.sec_n:
            hub_notes.add(msg["result"], secretmask.SECRET_NOTE.format(n=m.sec_n), front=True)
    return None


def mask_text(hub, t):
    """TEXT: the hub's own text with every value it holds masked."""
    t.text = hub.mask_own_text(t.text)
    return None
