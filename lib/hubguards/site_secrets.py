"""Keys a site makes (SECURITY.md "Keys a site makes (capture)"; lib/secretmask.py finds and holds them).

Right after the card masks, every message from the driver has its secrets masked: each becomes a handle whose value
stays in the hub (in memory only, for minutes, bound to the computer, the window and the site), a message the check
can't finish isn't passed on, and a window newly showing one stops the driver's recording (its folders quarantined).
While a window shows a secret (or a `secrets capture --begin` shield is on), no screenshot of it or of the desktop is
taken, no driver recording starts and no script runs, in a call or in any step of a batch; a read's screenshot is
turned off instead, with a note. The hub's own text with the VM's words in it is masked with every value it holds."""
import json

import hub_notes
import secretmask
from hubguards import DONE, Refusal
from hubguards.targets import steps_of

SECRET_CHECK_FAILED = ("metacomputer couldn't check this answer for secrets a site made, so it isn't passed on. Call the "
                       "tool again; if it keeps failing, the hub log says why (metacomputer hub status)")
# The tools a read of one window answers: its result is about that window alone (a screenshot in it is that window's).
# Any other result (a batch, a script) may hold any window's text or pixels: it counts as every window's.
ONE_WINDOW_READS = ("get_window_state", "verify_state", "get_browser_state", "page", "zoom")


def named_windows(tool, args):
    """Every window a call names: its own window_id and, for a batch, each step's and its observation's."""
    ws = [args.get("window_id")]
    if tool == "run_steps":
        ws += [a.get("window_id") for _t, a in steps_of(args) if isinstance(a, dict)]
        obs = args.get("observe")
        if isinstance(obs, dict):
            ws.append(obs.get("window_id"))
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
        pend = self.pending.get(key) if key is not None else None
        ctx = pend if pend else (self.capture_ctx.get(key) if key is not None else None)
        tool = (ctx or {}).get("tool")
        args = (ctx or {}).get("args") if isinstance((ctx or {}).get("args"), dict) else {}
        res = msg.get("result") if isinstance(msg.get("result"), dict) else None
        one = tool in ONE_WINDOW_READS
        wid, pid = secretmask.window_of(args, res if one else None)
        site = secretmask.site_of(res, tool) if res is not None else None
        if isinstance((ctx or {}).get("seen"), dict):
            ctx["seen"]["site"] = site            # the hub's own read: what it showed, before anything is masked
        if wid is not None and one and res is not None and not res.get("isError"):
            if site:
                self.capture.saw_site(wid, site)
            elif tool == "get_window_state" and self.whole_read(args, res):
                self.capture.forget_site(wid)          # a whole read that shows no site the hub trusts
        if tool == "list_windows" and res is not None and not res.get("isError") and not any(
                args.get(k) not in (None, False, "") for k in ("app", "pid", "on_screen_only")):
            sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
            ws = sc.get("windows")
            if isinstance(ws, list):
                self.capture.windows_listed({w.get("window_id") for w in ws if isinstance(w, dict)})
        # (whether it newly put a window on display is judged inside mask_message, under the lock, as it does)
        n, _made, newly = self.capture.mask_message(msg, wid if one else None, pid, site if one else None,
                                                    whole=one and res is not None and self.whole_read(args, res),
                                                    bind=wid, tool_answer=bool(tool),
                                                    shows=() if one else named_windows(tool, args))
        shots = 0
        # A message that showed a secret loses its own screenshots whatever is on display after it (a value no handle
        # holds, too long for one, puts no window on display for long); and any while a window is.
        if res is not None and (n or (self.capture.shielded(wid) if one and wid is not None else self.capture.any_shield())):
            shots = secretmask.strip_screens(res)
        return n, newly, shots
    @staticmethod
    def whole_read(args, res):
        """Whether a get_window_state answer is a whole read of its window: no query, no diff, no depth cap, no element
        cap below the window's whole tree, nothing cut, every element in it (the driver's returned_element_count equal
        to its total_element_count: a read that doesn't say isn't whole), its tree in it. Only such a read can show that a
        window no longer shows a secret; a partial one (max_elements 1 says truncated false, 1 of 53) can't."""
        if not isinstance(res, dict) or res.get("isError"):
            return False
        if any(args.get(k) not in (None, "") for k in ("query", "since", "max_depth")) or args.get("display_only"):
            return False
        if args.get("capture_mode") == "vision" or args.get("include_accessibility_tree") is False:
            return False
        sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
        if sc.get("truncated") is not False or sc.get("elements_complete") is False:
            return False
        if sc.get("since") or sc.get("since_status"):
            return False
        got, total = sc.get("returned_element_count"), sc.get("total_element_count")
        if not (isinstance(got, int) and isinstance(total, int) and not isinstance(got, bool) and got == total and total > 0):
            return False
        cap = args.get("max_elements")
        if cap is not None and not (isinstance(cap, int) and not isinstance(cap, bool) and cap > total):
            return False
        return isinstance(sc.get("elements"), list) or bool(isinstance(sc.get("tree_markdown"), str) and sc["tree_markdown"])
    def mask_own_text(self, text):
        """Text of the hub's own (a reason, a note) with every value it holds and every key the detectors find masked."""
        try:
            box = [text]
            self.capture.scrub(box)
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
        self.recordings.clear()
        self.recording_dirs.clear()
        if dirs:
            self.capture.quarantine(dirs)

        def stopped(m):
            res = (m or {}).get("result") if isinstance(m, dict) else None
            if not isinstance(res, dict) or res.get("isError"):
                if known and not dirs:
                    self.capture.quarantine([None])
                return
            sc = res.get("structuredContent") if isinstance(res.get("structuredContent"), dict) else {}
            said = [sc.get(k) for k in ("output_dir", "dir", "path") if isinstance(sc.get(k), str)]
            if said:
                self.capture.quarantine(said)
            elif known and not dirs or sc.get("was_recording") is True:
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
        (None, None) otherwise."""
        if not self.capture.any_shield():
            return None, None

        def shielded(w):
            return self.capture.shielded(w) if isinstance(w, int) and not isinstance(w, bool) else True

        def files(a):
            return any(isinstance(a.get(k), str) and a.get(k) for k in ("screenshot_out_file", "output_dir", "dir"))
        note = None
        calls = [(name, args, args.get("window_id"))]
        if name == "run_steps":
            calls += [(t, a, a.get("window_id", args.get("window_id"))) for t, a in steps_of(args)]
            obs = args.get("observe")
            if isinstance(obs, dict):
                calls.append(("get_window_state", obs, obs.get("window_id", args.get("window_id"))))
        for tool, a, w in calls:
            if not isinstance(a, dict):
                continue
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
        return Refusal(refusal, {"code": "secret_on_screen", "effect": "refused",
                                 "hint": "read without a screenshot; capture the handle or let it expire"})
    call.note(shot_note)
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
