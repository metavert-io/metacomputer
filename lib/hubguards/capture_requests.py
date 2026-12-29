"""The capture requests (`metacomputer secrets capture`, lib/capture.py; SECURITY.md "Keys a site makes (capture)").

Not a step of the pipeline: the hub's answer to metacomputer/capture, under the same rules as an acting call (the
controller's, capture_owner_problem: not another session's, not during a handoff or the owner's sitting). A handle's
value, or a field's, the clipboard's or the selection's, is handed only to the vault's socket (lib/mcp_hub.py
vault_request), which stores it under the owner's rules and destinations; the page's site is read again first, in a
read of the hub's own. No answer ever holds a value."""
import json
import re
import subprocess
import threading
import time

import cardmask
import owners
import secretmask
from guestkit import manifests as _guest_manifests, registry as _guests
from hubguards import CLI, clean

# A capture's answer from the vault: an approval may wait 2 minutes (the vault's promptTimeout), then its destinations'
# checks and deliveries 3 minutes in all (vault/Capture.swift captureDeliveryBudget), then its record and audit.
CAPTURE_VAULT_S = 360
CAPTURE_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z")  # vault/Capture.swift
DEST_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}\Z")
CAPTURE_ANSWER = ("ok", "status", "reason", "name", "chars", "fingerprint", "capture_id", "kind", "site", "dests", "rule",
                  "rotated", "previous_kept", "asked", "request_id")
PLACEHOLDER = ("that value holds metacomputer's own words, not a key ([secret hidden by metacomputer], a card mask "
               "like [card number hidden by metacomputer], a handle ⟦secret …⟧, or its brackets): nothing was captured. "
               "Read the window again for a fresh handle and capture that")
CLIPBOARD_CLEARED = "[cleared by metacomputer]"     # what the VM's clipboard holds after a capture from it
# The hub's own words that can stand in a value: its mask, the card masks (which run first, so they can be inside a
# key a read found, or a field's or the clipboard's text) and what it leaves on the clipboard.
OWN_WORDS = (secretmask.MASK, cardmask.CARD_MASK, cardmask.EXP_MASK, cardmask.CVC_MASK, cardmask.ZIP_MASK,
             cardmask.NAME_MASK, CLIPBOARD_CLEARED)


def placeholder(value):
    """Whether a value a capture would store holds the hub's own words: a mask (OWN_WORDS), a handle (one the hub
    couldn't put back), or its brackets (which the VM's own text never holds: secretmask.neutral)."""
    return (any(w in value for w in OWN_WORDS) or secretmask.HANDLE_RE.search(value) is not None
            or secretmask.OPEN in value or secretmask.CLOSE in value)
_GUEST = _guests.of_env()               # the guest this hub's VM runs (its manifest's copy_keys)


OWNER_ONLY = ("only the owner lists or ends holds (`metacomputer secrets held`, `secrets release`), at their own "
              "terminal: not through an agent, the MCP tools, `metacomputer call` or a script. Nothing was changed.")


def _tty_of(pid):
    """The controlling terminal ps names for a process ("??" for none; "" when it can't be told)."""
    r = subprocess.run(["/bin/ps", "-o", "tty=", "-p", str(pid)], capture_output=True, text=True, timeout=5,
                       stdin=subprocess.DEVNULL)
    return r.stdout.strip() if r.returncode == 0 else ""


def owner_terminal_peer(pid, table=None, tty_of=_tty_of):
    """Whether the process at the other end of a connection runs at the owner's own terminal as far as the hub can tell:
    it has a terminal of its own, its whole ancestry up to launchd can be read, and neither it nor anything above it is
    an agent session (any registered agent's, or one that can't be identified). Fails closed. (The command checks its own standard input is
    a terminal too: owners.at_user_terminal. Like every check against your own account, it stops an agent from passing
    by accident, not a program that sets out to: SECURITY.md.)"""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    try:
        table = owners.ps_table(strict=True) if table is None else table
        if (not owners.ancestry_complete(pid, table) or owners.agent_of(pid, table) is not None
                or owners.claude_of(pid, table) is not None):
            return False
        tty = tty_of(pid)
        return bool(tty) and tty not in ("??", "?", "-")
    except Exception:       # noqa: BLE001  (fail closed)
        return False


def refusal_code(res):
    """The driver's refusal code in an error result's structured fields (structuredContent.refusal.code, or .code), as
    Hub.driver_refusal reads them: never any text of the reply (a page's title can say anything)."""
    sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
    ref = sc.get("refusal")
    c = ref.get("code") if isinstance(ref, dict) else sc.get("code")
    return c if isinstance(c, str) else None


class CaptureRequests:
    """Its part of the hub (registry.PARTS); self is the hub. Its state there: capture_ctx (the hub's own reads for a
    capture, by request id)."""

    def ask_for_capture(self, tool, args, timeout=15, seen=None, as_window=None):
        """One read or step of the hub's own for a capture; its answer (or None). Masked like every message (as an
        answer to this call: its window's), and never passed to a client. seen: a dict that gets what the read showed
        before it was masked (its site: mask_secrets). as_window: the window a read from no window (the clipboard) is
        about: masked as that window's, never every window's."""
        if self.connect():
            return None
        iid = f"mcomp-hub-{next(self.ids)}"
        ev, box = threading.Event(), []
        self.capture_ctx[iid] = {"tool": tool, "args": dict(args), "seen": seen, "as_window": as_window,
                                 "seq": self.capture.next_seq(), "gen": self.up_gen}
        self.internal[iid] = (ev, box, None, self.up_gen)
        try:
            if not self.send_up({"jsonrpc": "2.0", "id": iid, "method": "tools/call",
                                 "params": {"name": tool, "arguments": args}}):
                return None
            ev.wait(timeout)
            return box[0] if box else None
        finally:
            self.internal.pop(iid, None)
            self.capture_ctx.pop(iid, None)
    def window_read(self, window, pid, tree_only=False):
        """(ok, the site window shows now, its element list) from reads of the hub's own, now: its whole tree with its
        elements (secretmask.site_of: the browser's own address bar in its toolbar, never its title or the page's
        text) and, when that shows no site, the browser's own answer for its tab. A read counts only when its reply
        was well formed, not an error, checked and clean (about this window alone: mask_secrets).
        - The toolbar's address bar counts whenever the tree was well formed (a tree cut after it still had it).
        - The browser's answer counts when it gives the tab's url (its own, or the one active tab's in a bind read's
          list of tabs).
        - "No site" is proven only by a whole tree with no address bar AND the browser route saying this window isn't
          a browser's (browser_route_unavailable). Any other answer (an error, needing setup or consent, a timeout, one
          withheld as unchecked, one with no url) proves nothing: ok is False then (fail-closed).
        tree_only: the site must come from the tree read itself (its toolbar's address bar), the read whose elements
        are returned (--from field: the field and its site from one read); the browser's answer, a later read, never
        gives it then (a site it shows makes ok False, the site None)."""
        pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else self.window_pid.get(window)
        if not isinstance(pid, int):
            return False, None, None
        # The whole tree (no query), elements and all: the address bar counts only inside the toolbar, before the
        # page's document. (The read is masked as every message is; a field's value is put back by the hub alone.)
        seen = {}
        args = {"pid": pid, "window_id": window, "include_screenshot": False, "tree_format": "both", "full_output": True}
        r = self.ask_for_capture("get_window_state", args, seen=seen)
        res = (r or {}).get("result")
        tree_wf = (isinstance(r, dict) and "error" not in r and isinstance(res, dict) and not res.get("isError")
                   and seen.get("clean") is True)
        sc = res.get("structuredContent") if tree_wf and isinstance(res.get("structuredContent"), dict) else {}
        els = sc.get("elements") if isinstance(sc.get("elements"), list) else None
        tree_ok = tree_wf and secretmask.read_problem(args, res) is None
        site = seen.get("site") if tree_wf else None
        if site:
            return True, site, els
        # The url the browser reports for the window's tab, read now too (page mode, a cut tree).
        seen2 = {}
        r2 = self.ask_for_capture("get_browser_state", {"pid": pid, "window_id": window, "include_screenshot": False},
                                  seen=seen2)
        res2 = (r2 or {}).get("result")
        wf2 = isinstance(r2, dict) and "error" not in r2 and isinstance(res2, dict) and seen2.get("clean") is True
        if wf2 and not res2.get("isError"):
            site2 = seen2.get("site")       # (a bind read's one active tab too: secretmask.site_of, before masking)
            if site2 and tree_only:
                return False, None, els         # (a site from another read than the one that gave the elements)
            if site2:
                return True, site2, els
            return False, None, els             # (an answer with no url proves nothing)
        if tree_ok and wf2 and res2.get("isError") and refusal_code(res2) == "browser_route_unavailable":
            return True, None, els               # (a whole tree with no bar, in a window that isn't a browser's)
        return False, None, els
    def window_site(self, window, pid):
        return self.window_read(window, pid)[1]
    def capture_field(self, els, window, role, label):
        """(value, None) of the one field among a read's elements whose role and accessible name are these (the
        vault's fill in reverse: the value is never returned), or (None, why not)."""
        if els is None:
            return None, f"window {window} couldn't be read"

        def norm(s):
            return " ".join(str(s or "").split()).lower()
        hits = [e for e in els if isinstance(e, dict) and norm(e.get("role")) == norm(role)
                and norm(e.get("label") or e.get("name")) == norm(label)]
        if len(hits) != 1:
            return None, (f"{len(hits)} fields in window {window} are a {clean(role, 40)} named "
                          f"\"{clean(label, 80)}\"; exactly one must be (read the window to see their names)")
        raw = hits[0].get("value")
        if not isinstance(raw, str) or not raw.strip():
            return None, "that field is empty"
        value = self.capture.unmask(raw, strict=True)
        if value is None:
            return None, (f"that field in window {window} shows a handle the hub no longer holds (pushed out by others, "
                          "or its page moved on): read the window again for a fresh handle and capture that")
        if not isinstance(value, str) or not value.strip():
            return None, "that field is empty"
        return value, None
    def clear_clipboard(self, window, pid):
        """The VM's clipboard overwritten (CLIPBOARD_CLEARED). Whether it was."""
        w = self.ask_for_capture("clipboard_write", {"text": CLIPBOARD_CLEARED})
        ok = isinstance((w or {}).get("result"), dict) and not w["result"].get("isError")
        if not ok:
            self.note("couldn't clear the VM's clipboard", kind="secrets")
        return ok
    def read_clipboard(self, window=None):
        r = self.ask_for_capture("clipboard_read", {"include_text": True}, as_window=window)
        res = (r or {}).get("result")
        sc = res.get("structuredContent") if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict) else {}
        if not isinstance(sc.get("text"), str):
            return None
        text = self.capture.unmask(sc["text"], strict=True)
        return sc["text"] if text is None else text     # (a handle it couldn't put back stays: placeholder() refuses)
    def capture_clipboard(self, window, pid, copy, said):
        """(value, None) from the VM's clipboard, which is then cleared; or (None, why not). For a selection, the
        clipboard is cleared first, the guest's own copy chord (its manifest's copy_keys) goes to the window, and only
        what arrived after counts. Acts on the VM: under the dispatch lock (a handoff refuses). said: what the capture's
        answer says besides, whatever becomes of the value: from when the clipboard may hold it, clipboard_cleared,
        whether it was cleared since."""
        if copy:
            pid = pid if isinstance(pid, int) and not isinstance(pid, bool) else self.window_pid.get(window)
            if not isinstance(pid, int):
                return None, f"the hub doesn't know window {window}'s app: read it once (list_windows) or pass --pid"
            if not self.clear_clipboard(window, pid):
                return None, "the VM's clipboard couldn't be cleared first, so a copy couldn't be told from what was there"
            keys = list(_guest_manifests.manifest(_GUEST).get("copy_keys") or ("ctrl", "c"))
            said["clipboard_cleared"] = False
            r = self.ask_for_capture("hotkey", {"keys": keys, "pid": pid, "window_id": window,
                                                "delivery_mode": "foreground"})
            if not isinstance((r or {}).get("result"), dict) or r["result"].get("isError"):
                said["clipboard_cleared"] = self.clear_clipboard(window, pid)       # (it may have gone through)
                return None, f"the copy key to window {window} failed"
            time.sleep(0.3)
        said["clipboard_cleared"] = False
        text = self.read_clipboard(window)
        said["clipboard_cleared"] = self.clear_clipboard(window, pid)
        if not text or not text.strip() or text.strip() == CLIPBOARD_CLEARED:
            return None, ("nothing new arrived on the clipboard: select the key first" if copy else
                          "the clipboard holds no text")
        return text.strip(), None
    def on_capture(self, client, msg):
        """metacomputer/capture (lib/capture.py: `metacomputer secrets capture`; lib/capture_gate.py): a handle's value,
        or a field's, the clipboard's or the selection's, handed to the vault, which stores it under the owner's rules
        and destinations (vault/Capture.swift); a --begin shield on or off; the live handles; what the commands outside
        the hub ask (state: whether a value is held or a shield is on, and its record; mask: text with what the hub
        holds masked). No answer ever holds a value."""
        with self.capture.lending():            # (released values its own reads put back: secretmask _lend)
            self._on_capture(client, msg)

    def _on_capture(self, client, msg):
        p = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        action = p.get("action")
        said = {}                                # (every answer's from then on: capture_clipboard)

        def answer(d):
            self.capture.scrub(d)                # never a value the hub holds, whatever the answer carries
            self.reply(client, msg, d)

        def no(status, why, **extra):
            answer({"ok": False, "status": status, "reason": why, **said, **extra})
        if action == "status":
            return answer({"ok": True, "status": "ok", "vm": self.capture.vm, **self.capture.status()})
        if action == "state":
            return answer({"ok": True, "status": "ok", **self.capture.state(p.get("since"))})
        if action == "mask":
            texts = p.get("texts")
            if not isinstance(texts, list) or len(texts) > 64 or not all(isinstance(t, str) for t in texts) \
                    or sum(len(t) for t in texts) > (16 << 20):
                return no("error", "mask takes texts: up to 64 strings, 16 MB in all")
            strong = self.capture.any_shield() or self.capture.held()
            box = list(texts)
            try:
                n = self.capture.mask_texts(box, strong=strong)
            except Exception:       # noqa: BLE001  (text that can't be checked isn't passed back)
                return no("error", "the text couldn't be checked for secrets")
            out = {"ok": True, "status": "ok", "texts": box, "hidden": n, "strong": bool(strong)}
            if strong:
                out["why"] = self.capture.why()     # what holds it, in words (never a value)
            return self.reply(client, msg, out)
        if action in ("held", "release"):
            # The owner's own (`metacomputer secrets held|release`): never the controller's or an agent's, so before
            # capture_owner_problem; at the owner's terminal only (the peer process, checked here, fails closed). Asked
            # over a status connection, which never restarts a hub on other settings (that would drop what it lists).
            if not owner_terminal_peer(client.peer_pid):
                self.note(f"secrets {action} refused: not at the owner's own terminal", kind="secrets")
                return no("denied", secretmask.for_this_computer(OWNER_ONLY))
            if action == "held":
                return answer({"ok": True, "status": "ok", "vm": self.capture.vm, **self.capture.status()})
            which = p.get("handle")
            if which == "--all":
                gone, ended, full = self.capture.release(None)
            elif isinstance(which, str) and secretmask.HANDLE_ID_RE.match(which):
                gone, ended, full = self.capture.release(which)
                if full:
                    return no("denied", full)
                if not gone:
                    return no("denied", secretmask.for_this_computer(
                        f"no live handle {which} on computer {self.capture.vm} (`metacomputer secrets held` lists them)"))
            else:
                return no("error", "release takes a handle (like h7kq2mf) or --all")
            if full:
                return no("denied", full)
            for g in gone:
                self.note(f"released {g['handle']} at the owner's terminal: {g['kind']}, found by {g['found_by']}, "
                          f"window {g['window_id']}", kind="secrets")
            if ended:
                self.note("off display at the owner's terminal: " + ", ".join(
                    f"window {w}" if isinstance(w, int) else w for w in ended), kind="secrets")
            return answer({"ok": True, "status": "ok", "vm": self.capture.vm, "released": gone, "ended": ended,
                           **self.capture.state()})
        if client.kind == "status":
            return no("error", "a status connection to the metacomputer hub can only read")
        if action not in ("begin", "end", "handle", "field", "clipboard", "selection"):
            return no("error", "unknown capture action")
        why = self.capture_owner_problem(client)
        if why:
            return no("denied", why)
        if action == "end":
            # Only the controller ends a shield (capture_owner_problem: not another session, not during a handoff).
            return answer({"ok": True, "status": "ok", "ended": self.capture.end()})
        w = p.get("window_id")
        window = w if isinstance(w, int) and not isinstance(w, bool) else None
        pid = p.get("pid") if isinstance(p.get("pid"), int) and not isinstance(p.get("pid"), bool) else None
        if action == "begin":
            want = None
            if p.get("site") is not None:
                want = secretmask.origin_of(str(p.get("site")))
                if not want:
                    return no("error", "--site: a page's site, like https://console.example.com")
                if window is None:
                    return no("error", "--site needs --window-id: the window whose page is checked against it")
            site = None
            if window is not None:
                site = self.window_site(window, pid)
                if want and site != want:
                    return no("denied", f"window {window} shows {secretmask.safe_site(site) or 'no site the hub can read'}, "
                                        f"not {want}: nothing was shielded")
            stopped = self.stop_recordings_for_secret()
            shield = self.capture.begin(window, site, p.get("for_s"))
            # The VM's clipboard is cleared as the shield starts: a --from clipboard capture inside it takes only what
            # was copied after (lib/capture.py).
            try:
                with owners.acting():
                    cleared = self.clear_clipboard(window, pid)
            except owners.HandoffOpen as e:
                self.handoff_seen = time.time()
                self.capture.end()
                return no("denied", owners.handoff_refusal(e.rec))
            except (OSError, TimeoutError) as e:
                self.note(f"dispatch lock: {type(e).__name__}")
                cleared = False
            with self.capture.lock:
                if self.capture.begun:
                    self.capture.begun["clipboard_cleared"] = cleared
            return answer({"ok": True, "status": "ok", "shield": shield, "recording_stopped": stopped,
                           "clipboard_cleared": cleared})
        name = p.get("name")
        dests = p.get("dests") if isinstance(p.get("dests"), list) else []
        if not isinstance(name, str) or not CAPTURE_NAME_RE.match(name):
            return no("error", "--as NS/NAME: a namespace and a name, letters, digits, '.', '_' and '-' (like "
                               "myproject/API_KEY)")
        if len(dests) > 8 or not all(isinstance(d, str) and DEST_NAME_RE.match(d) for d in dests):
            return no("error", "--to DEST: a destination's name (`metacomputer secrets capture --rules` lists them)")
        hid = None
        if action == "handle":
            h, why = self.capture.take(p.get("handle"), window)
            if h is None:
                return no("denied", why)
            if h.window is not None:
                # The page's site, checked now: the window read again, whole, in a read of the hub's own; then the
                # handle taken again (it may have expired, been pushed out or learned its site meanwhile), and only
                # what that says is used. A handle with a site needs its window to show that site now (a read that
                # shows another drops it; one that shows none, or can't be made, refuses); one with no site needs
                # the read to succeed and show none (its value may be another page's).
                ok, now, _els = self.window_read(h.window, h.pid if h.pid is not None else pid)
                h2, why = self.capture.take(h.hid, window)
                if h2 is None:
                    return no("denied", why)
                h = h2
                if h.site:
                    if not ok or now != h.site:
                        shows = secretmask.safe_site(now) if ok and now else "no site the hub can read now"
                        return no("denied", f"window {h.window} doesn't show {h.shown} now (it shows {shows}): "
                                            "nothing was captured")
                elif not ok:
                    return no("denied", f"window {h.window} couldn't be read whole now, so the site it shows isn't "
                                        "known: nothing was captured (read it again, then capture)")
                elif now:
                    return no("denied", secretmask.NO_SITE_READ.format(hid=h.hid, site=secretmask.safe_site(now)
                                                                       or "a site not shown"))
            site = h.site
            hid, value, kind, window = h.hid, h.value, h.kind, h.window
            if not value:
                return no("denied", f"no live handle {hid}: read the page again for a fresh one")
            if placeholder(value):
                return no("denied", PLACEHOLDER)
        else:
            if window is None:
                return no("error", f"--from {action} needs --window-id: the window whose page the value comes from")
            if action == "field":
                # Reads only: the window's address bar and the field, from one read (the same page).
                role, label = p.get("role"), p.get("label")
                if not isinstance(role, str) or not isinstance(label, str) or not role or not label:
                    return no("error", "--from field needs --role and --name (the field's accessible name)")
                ok, site, els = self.window_read(window, pid, tree_only=True)
                if not ok and not site:
                    return no("denied", f"window {window} couldn't be read now with its site in the same read as the "
                                        "field (its address bar in the tree: a browser in page mode shows none), so "
                                        "the site the field is on isn't known: nothing was captured (capture from the "
                                        "clipboard or the selection inside a --begin shield instead)")
                value, why = self.capture_field(els, window, role, label)
            else:
                b = self.capture.begun_on(window)
                if action == "clipboard" and not (b and b.get("clipboard_cleared")):
                    return no("denied", "--from clipboard works only inside a shield on that window, which clears the "
                                        "VM's clipboard as it starts: `metacomputer secrets capture --begin --window-id "
                                        f"{window}` before the key is copied, then copy it, then capture")
                # The copy key and clearing the clipboard act on the VM: under the dispatch lock, a handoff refuses.
                try:
                    with owners.acting():
                        ok, site, _els = self.window_read(window, pid)
                        if not ok and not site:
                            return no("denied", f"window {window} couldn't be read now, so the site it shows isn't "
                                                "known: nothing was captured (read it again, then capture)")
                        if b and b.get("site") and site != b["site"]:
                            return no("denied", f"window {window} doesn't show the shield's site now: nothing was "
                                                "captured")
                        value, why = self.capture_clipboard(window, pid, action == "selection", said)
                except owners.HandoffOpen as e:
                    self.handoff_seen = time.time()
                    return no("denied", owners.handoff_refusal(e.rec))
                except (OSError, TimeoutError) as e:
                    self.note(f"dispatch lock: {type(e).__name__}")
                    return no("error", f"couldn't check whether the user has the computer; check `{CLI} handoff status`")
            if value is None:
                return no("denied", why)
            if placeholder(value):
                # The hub's own read couldn't put a handle back, or the page shows the hub's words: never stored as if
                # it were the key.
                return no("denied", PLACEHOLDER)
            with self.capture.lock:
                why = self.capture.cant_take(value)     # (too short, too long, or one more than it keeps track of)
                if why is None:
                    kind = secretmask.kind_of(value) or f"a value from the {action}"
                    # Held as a handle from now on, before any further answer could show it: masked wherever it shows, and
                    # its window on display (no screenshot of it) until a whole read of it shows no secret.
                    hid = self.capture.register(value, window, pid, site, kind).hid
            if why:
                return no("denied", why)
            self.stop_recordings_for_secret()   # (a key is on screen: the driver's own recording stops, as for a read)
        req = {"op": "capture", "value": value, "name": name, "dests": dests, "site": site or "", "kind": kind,
               "vm": self.capture.vm, "source": action, "on_behalf_pid": client.peer_pid}
        if window is not None:
            req["window_id"] = window

        def last_look():
            # Right before the value leaves: the user hasn't taken the computer, this client still holds it.
            why = self.capture_owner_problem(client)
            return {"ok": False, "status": "denied", "reason": why} if why else None
        res = self.vault_request(req, CAPTURE_VAULT_S, before_send=last_look)
        req["value"] = ""
        # Only the fields a capture answers with, and never one that holds the value (the vault never sends it: a
        # second check), nor a site that spells a secret.
        out = {k: res[k] for k in CAPTURE_ANSWER if k in res}
        if "site" in out:
            out["site"] = secretmask.safe_site(out["site"] if isinstance(out["site"], str) else "", [value]) or ""
        held = (value, *secretmask.other_forms(value)) if value else ()
        if any(f in s for s in secretmask._strings(out) for f in held):
            out = {"ok": False, "status": "error", "reason": "the vault's answer was withheld: it held the value"}
        if out.get("ok") and hid:
            self.capture.mark_captured(hid, name, value)
        value = held = None
        out.update({"source": action, "window_id": window, **said})
        if hid:
            out["handle"] = hid
        self.note(f"capture {name} ({action}): {out.get('status')}", kind="secrets")
        answer(out)
