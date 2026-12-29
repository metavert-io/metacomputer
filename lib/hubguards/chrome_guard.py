"""The Chrome guard (docs/chrome-investigation.md; SECURITY.md "The hub and its guards").

Background input that Cua Driver routes through its virtual X devices (a
"CUA v1..." master pointer/keyboard pair) is ignored by some browsers, and
while such a pair exists they ignore ALL keyboard input, even foreground
keys. Their manifests say so ("guards": browsers/<name>/manifest.json). So:
input aimed at one of their windows is sent in the foreground; set_value and
run_script aimed at one are refused with the route to use instead; and
before one gets keyboard input, a pair left by any earlier background
action is removed (`metacomputer input-reset`). Which windows those are, and
their names in the messages, come from the manifests (lib/browserkit); what
the guard decides is all here.
Its refusals are the guard's own words; the event chrome_input_refused tells the user."""
import json
import re

import input_reset
import owners
from browserkit import manifests as browsers  # (browsers/<name>/manifest.json: which windows get which guard)
from hubguards import CLI, MCOMP_CLI, Refusal, fails_closed
from hubguards.runtime_ids import SID_WORD
from hubguards.targets import INPUT_TOOLS, KEY_TOOLS, names_target

MPX_RE = re.compile(r"mpx_(?:uinput|pointer)|click_type_mpx|virtual master (?:keyboard|pointer)")
# The whole numbers in a script that count as a window's id: one beside window_id or windowId, and any other from
# LOOSE_WINDOW_ID up. On some computers a window's id is as small as any number a script has (a pause, a row, a size).
NUMBER_RE = re.compile(r"\b(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})\b")
WINDOW_NUMBER_RE = re.compile(r"window_?id[\"'`\]\s]*[:=,][=\"'`\s]*" + NUMBER_RE.pattern, re.I)
LOOSE_WINDOW_ID = 1 << 16
GUARDED = browsers.guarded()                              # the browsers whose windows get this guard
GUARDED_RE = re.compile(browsers.apps(GUARDED), re.I)     # their windows, by the driver's app names
G = browsers.labels(GUARDED)                              # their name in the guard's messages
SET_VALUE_REFUSED = (
    f"Refused by the metacomputer bridge: set_value on a {G} page types through the driver's virtual keyboard, "
    f"which {G} ignores and which then blocks {G}'s keyboard. Page-level mode: browser_type with a ref "
    "from get_browser_state. Human-like mode: a click on the field, then type_text without element_token, "
    "both with delivery_mode \"foreground\" (run_steps works).")
SCRIPT_REFUSED = (
    f"Refused by the metacomputer bridge: run_script can't keep {G}'s input in the foreground, and background "
    f"input to {G} blocks its keyboard. For {G} use run_steps with delivery_mode \"foreground\", or the "
    "browser_* page tools; run_script is fine for other apps.")
TOKEN_UNKNOWN = (
    "Refused by the metacomputer bridge: this element_token isn't from a window read the bridge has seen on this "
    f"connection, so it can't tell which app it belongs to (input to {G} has to go in the foreground, and set_value "
    f"to {G} is refused), and a pid or window_id next to it doesn't say. Read the window again (get_window_state) "
    "and use a token from that read.")
TOKEN_CODE = "element_token_unknown"
WINDOW_UNKNOWN = (
    "Refused by the metacomputer bridge: the driver doesn't list this window_id, so the bridge can't tell which app "
    f"the call is aimed at (input to {G} has to go in the foreground, and set_value to {G} is refused). Run "
    "list_windows and use a current window_id with its pid.")
TARGET_CONFLICT = (
    "Refused by the metacomputer bridge: the pid, window_id and element_token this call names belong to different "
    "apps, so it can't tell where the input would go. Read the window again (get_window_state) and use that read's "
    "tokens with its own pid and window_id.")
APP_UNKNOWN = (
    "Refused by the metacomputer bridge: the driver doesn't say which app this pid is (no window of it in its list, or "
    f"no list), so the bridge can't tell whether the call is aimed at {G} (input there has to go in the foreground, and "
    "set_value is refused). Run list_windows and use a current window_id with its pid; for an app with no window open, "
    "run list_apps, then send this again.")
UNKNOWN_TARGET = {"token": (TOKEN_UNKNOWN, TOKEN_CODE), "window": (WINDOW_UNKNOWN, "window_unknown"),
                  "conflict": (TARGET_CONFLICT, "target_conflict"), "app": (APP_UNKNOWN, "app_unknown")}


def strictest(verdicts):
    """Of several of the Chrome guard's verdicts, the one that asks for the most care (stricter, over all of them)."""
    out = (False, None)
    for v in verdicts:
        out = stricter(out, v)
    return out


def stricter(v1, v2):
    """Of two of the Chrome guard's verdicts ((True|False|None, reason)), the one that asks for more care: guarded, then
    unknown."""
    for want in (True, None):
        for v in (v1, v2):
            if v[0] is want:
                return v
    return v1


class ChromeGuard:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: guard_lock (its input resets, one at a
    time), mpx_dirty (whether a virtual-device route was used since the last reset; unknown for a new runtime),
    closed_windows (window id -> the request number of the last list of every window, which no longer had it:
    site_secrets remember_listed)."""
    closed_windows = {}

    def guarded_verdict(self, args, outer=None):
        """Is a call (or a run_steps step; outer = its batch, whose target applies when the step names none) aimed at
        a window the Chrome guard applies to (GUARDED_RE)? (True, None) or (False, None) when that's known; (None,
        reason) when it can't be told, which the guard refuses: an element token whose read the hub never saw
        ("token"; the token carries its pid to the
        driver, not to the hub), a window id the driver doesn't list ("window"), a pid whose app it doesn't say
        ("app"), or a token whose app disagrees with
        the pid or window the call also names ("conflict"). Naming something else never makes a target safe."""
        return self.app_verdict(args, outer, GUARDED_RE)
    def guarded_target(self, args, outer=None):
        """True, False, or None (can't be told: see guarded_verdict)."""
        return self.guarded_verdict(args, outer)[0]
    def is_guarded(self, args):
        return bool(self.guarded_target(args))
    def input_reset(self):
        """The Chrome guard's reset: the driver's leftover virtual device pairs removed in the guest (lib/input_reset.py),
        the way every reset is made. Under the dispatch lock held exclusively (no client of any hub sends meanwhile) and
        this hub's send gate; not while the user has the computer (the call it was for is refused at its dispatch then);
        never while a call is still running in the driver (or, with MCP_HUB=off, when other bridges' calls can't be
        seen); recorded before it starts, so the next call that may use the devices gets a fresh driver first
        (before_send). Returns a note or None."""
        later = f"if {G} ignores typing, run `{CLI} input-reset` once nothing else is running"
        if self.local or input_reset.outside_connections(self.pid) is not False:
            return ("left the driver's leftover virtual input devices as they are: another connection to the driver (a "
                    "bridge with MCP_HUB=off, a script with a hub of its own) may be running a call, which removing "
                    f"them could cut off; {later}.")
        try:
            with owners.dispatch(shared=False, timeout=owners.DISPATCH_WAIT_S):
                if owners.open_handoff():
                    return None
                with self.send_gate:
                    if any(p.get("acting") for p in list(self.pending.values())):
                        return ("left the driver's leftover virtual input devices as they are: a call is still "
                                f"running in it, which removing them could cut off; {later}.")
                    n, why = input_reset.reset_now([MCOMP_CLI, "ssh", "ops"],
                                                   env=self.cli_env(MCOMP_HUB_PID=str(self.pid)), capture_err=True)
        except (OSError, TimeoutError) as e:
            return f"could not check for leftover virtual input devices ({type(e).__name__}); {later}."
        if n is None:
            return f"could not remove leftover virtual input devices ({why}); {later}."
        self.mpx_dirty = False
        if n:
            self.note(f"input-reset removed {n} pair(s)")
            return (f"removed {n} leftover virtual input device pair(s) so {G} accepts "
                    "the keyboard. The driver connection starts again before its next background input to another "
                    "app (its old pair is gone); read that window again then, since element tokens from before are stale.")
        return None
    def window_closed(self, wid):
        """Whether the last list of every window no longer had this one, and was asked for after the last answer that showed it
        (targets saw_window): a window opened later can have the same id."""
        return getattr(self, "window_seen", {}).get(wid, float("inf")) < self.closed_windows.get(wid, 0)
    def script_guarded(self, script):
        """Does a run_script's script name a guarded browser: by its name, its pid, the id of one of its open windows or an
        element token (or snapshot id) of a read of it? What the hub has learned of them; what a script finds out for
        itself while it runs can't be seen here."""
        if GUARDED_RE.search(script):
            return True
        pids = {p for p, app in list(self.app_of.items()) if GUARDED_RE.search(app or "")}
        if any(re.search(rf"\b{p}\b", script) for p in pids):
            return True
        wids = {w for w, p in list(self.window_pid.items()) if p in pids and not self.window_closed(w)}
        numbers = ([(n, 0) for n in WINDOW_NUMBER_RE.findall(script)]
                   + [(n, LOOSE_WINDOW_ID) for n in NUMBER_RE.findall(script)])
        if any(w in wids and w >= least for w, least in ((int(n, 16 if n[1:2] in ("x", "X") else 10), least)
                                                         for n, least in numbers)):
            return True
        reads = [self.snapshots.get(s) or (None, None, None) for s in set(SID_WORD.findall(script))]
        return any(p in pids or w in wids or GUARDED_RE.search(app or "") for p, w, app in reads)
    def chrome_guard(self, name, args):
        """Adjust or refuse a call aimed at a window the Chrome guard applies to (GUARDED_RE). Returns (error, note)."""
        if not isinstance(args, dict):
            return None, None
        notes, keyboard = [], False
        if name == "run_script":
            script = args.get("script") or ""
            if not isinstance(script, str):
                script = json.dumps(script)
            return (SCRIPT_REFUSED if self.script_guarded(script) else None), None
        if name == "set_value":
            target, why = self.guarded_verdict(args)
            return (UNKNOWN_TARGET[why][0] if target is None else SET_VALUE_REFUSED if target else None), None
        if name in INPUT_TOOLS:
            target, why = self.guarded_verdict(args)
            if target is None:
                return UNKNOWN_TARGET[why][0], None
            if not target:
                return None, None
            if args.get("delivery_mode") != "foreground":
                args["delivery_mode"] = "foreground"
                notes.append(f"sent in the foreground (background input to {G} is ignored)")
            keyboard = name in KEY_TOOLS
        elif name == "run_steps":
            # Each step's window by the driver's own rules (step_targets); where more than one window could be the
            # one, the stricter verdict counts (guarded over unknown over not guarded). A batch whose default window
            # is guarded counts every step as guarded.
            default = self.guarded_verdict(args) if names_target(args) else (False, None)
            top_guarded = default[0] is True
            guarded_steps = []
            for _i, t, a, cands in self.step_targets(args, GUARDED_RE):
                target, why = (True, None) if top_guarded else strictest(cands)
                if target is None and (t in INPUT_TOOLS or t == "set_value"):
                    return UNKNOWN_TARGET[why][0], None
                if target:
                    guarded_steps.append((t, a))
            if not guarded_steps:
                return None, None
            if any(t == "set_value" for t, _ in guarded_steps):
                return SET_VALUE_REFUSED, None
            if top_guarded and args.get("delivery_mode") != "foreground":
                args["delivery_mode"] = "foreground"
                notes.append(f"batch sent in the foreground (background input to {G} is ignored)")
            for t, a in guarded_steps:
                # a step's own mode counts, else its batch's: anything but foreground
                if t in INPUT_TOOLS and (a if "delivery_mode" in a else args).get("delivery_mode") != "foreground":
                    a["delivery_mode"] = "foreground"
                    if not top_guarded and not notes:
                        notes.append(f"{G} steps sent in the foreground (background input to {G} is ignored)")
            keyboard = any(t in KEY_TOOLS for t, _ in guarded_steps)
        else:
            return None, None
        if keyboard and self.mpx_dirty is not False:
            with self.guard_lock:
                n = self.input_reset() if self.mpx_dirty is not False else None
            if n:
                notes.append(n)
        note = (f"metacomputer bridge ({G}): " + "; ".join(notes)) if notes else None
        return None, note


# --- its steps (lib/hubguards/registry.py) --------------------------------------------------------------------------
def check(hub, call):
    """ACTING: the Chrome guard (foreground input, its refusals, the input reset; an event when it refuses)."""
    client, name = call.client, call.name
    err, note = hub.chrome_guard(name, call.args)
    unknown = next((code for text, code in UNKNOWN_TARGET.values() if err == text), None)
    if unknown:
        return Refusal(err, {"code": unknown, "effect": "refused",
                             "hint": "read the window again and use its pid, window_id and tokens"})
    if err:
        tool = re.sub(r"[^A-Za-z0-9_.-]", "", str(name))[:40] or "a tool"
        return Refusal(err, after=lambda: hub.event(
            client, "security", "chrome_input_refused",
            f"The bridge refused {tool} aimed at {G} (background input there would block "
            f"{G}'s keyboard)", data={"tool": tool}, debounce=f"bridge{client.peer_pid}:{tool}"))
    call.note(note)
    return None


def devices_used_failed(hub, r):
    """devices_used's failure step (run_each): whether the route was used can't be told, so it counts as used (the
    guarded browser's next keyboard input gets an input reset first)."""
    hub.mpx_dirty = True


@fails_closed(devices_used_failed)
def devices_used(hub, r):
    """RESULT: an answer showing the driver's virtual-device route marks the devices as used."""
    tool = r.tool
    if tool and MPX_RE.search(json.dumps(r.res)[:200000]):
        hub.mpx_dirty = True
        hub.note(f"virtual-device route used by {tool}")
    return None
