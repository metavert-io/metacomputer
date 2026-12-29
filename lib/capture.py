#!/usr/bin/env python3
"""`metacomputer secrets capture`: a key a site made in the VM, into the owner's stores, without anyone seeing it.

The hub (lib/mcp_hub.py) holds the value: a read that showed a key handed the agent a handle instead
(lib/secretmask.py), and this command asks the hub to pass that handle's value, or a field's, the clipboard's or the
selection's, to the vault (vault/Capture.swift), which checks the owner's capture rules (the page's site, the name,
the destination, new or a rotation) and sends it to the destinations the owner defined. What comes back is the name,
its length, a fingerprint, what it looked like, the site and where it went: never the value.

  capture.py HANDLE --as NS/NAME [--to DEST ...] [--window-id W] [--json]
  capture.py --from field --role ROLE --name NAME --window-id W [--pid P] --as NS/NAME [--to DEST ...] [--json]
  capture.py --from clipboard|selection --window-id W [--pid P] --as NS/NAME [--to DEST ...] [--json]
  capture.py --begin [--window-id W [--site https://SITE]] [--pid P] [--for 10m] [--json]
  capture.py --end [--json] | --status [--json]
  capture.py --held [--json] | --release HANDLE [--json] | --release-all [--json]
                                    the owner's own, at their own terminal (`metacomputer secrets held`, `secrets
                                    release HANDLE|--all`): what holds the computer (each live handle: what it looked
                                    like, the rule that found it, its window, its age, when it ends; never a value),
                                    and ending a hold now (recorded in the action log, never the value)

Exit: 0 stored (or done), 2 refused (the reason says why: a rule, the site, a name, a destination, an expired handle)
or a usage error (it says "usage"), 3 the vault is locked, 4 an error (the hub or the vault couldn't be reached).
(`--rules` and `rollback` are the vault's own: bin/metacomputer hands them to it.)
"""
import argparse
import json
import os
import re
import sys

LIB = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LIB)
import strictargs  # noqa: E402
import termsafe  # noqa: E402

EXIT = {"ok": 0, "denied": 2, "locked": 3, "error": 4}
DURATION = re.compile(r"^([0-9]{1,5})([smh]?)$")


def parser():
    p = strictargs.Parser(prog="metacomputer secrets capture", description=__doc__.replace("capture.py ", "metacomputer secrets capture "),
                          formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("handle", nargs="?", help="a handle a read showed (⟦secret h…⟧): its id, like h7kq2mf")
    p.add_argument("--as", dest="name", help="NS/NAME to store it as (a namespace and a name)")
    p.add_argument("--to", dest="dests", action="append", default=[], help="a destination by name (repeatable)")
    p.add_argument("--from", dest="source", choices=("field", "clipboard", "selection"))
    p.add_argument("--role", help="--from field: the field's role (entry, text, password text ...)")
    p.add_argument("--name", dest="label", help="--from field: the field's accessible name")
    p.add_argument("--window-id", type=int)
    p.add_argument("--pid", type=int)
    p.add_argument("--site", help="--begin: the page's site the window must show")
    p.add_argument("--for", dest="duration", help="--begin: how long the shield lasts (default 10m, at most 30m)")
    p.add_argument("--begin", action="store_true", help="shield the window before a site shows a key")
    p.add_argument("--end", action="store_true", help="end the --begin shield")
    p.add_argument("--status", action="store_true", help="the live handles and the shield (never values)")
    p.add_argument("--held", action="store_true", help="the owner's: what holds the computer (never values)")
    p.add_argument("--release", metavar="HANDLE", help="the owner's: end that handle's hold now")
    p.add_argument("--release-all", action="store_true", help="the owner's: end every hold now")
    p.add_argument("--json", action="store_true")
    return p


def usage(msg):
    print(f"metacomputer secrets capture: usage: {msg} (metacomputer secrets capture --help)", file=sys.stderr)
    return 2


def seconds(v):
    m = DURATION.match(v or "")
    if not m:
        return None
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


def request_of(a):
    """The hub request for a command line, or (None, usage message)."""
    modes = [x for x in (a.begin, a.end, a.status, a.source is not None, a.handle is not None, a.held,
                         a.release is not None, a.release_all) if x]
    if len(modes) != 1:
        return None, "give one of HANDLE, --from, --begin, --end, --status, --held, --release or --release-all"
    if a.held or a.release is not None or a.release_all:
        if any(v is not None for v in (a.name, a.label, a.role, a.window_id, a.pid, a.site, a.duration)) or a.dests:
            return None, "held and release take only a handle (or --all) and --json"
        if a.held:
            return {"action": "held"}, None
        return {"action": "release", "handle": "--all" if a.release_all else a.release}, None
    if a.end or a.status:
        if any(v is not None for v in (a.name, a.label, a.role, a.window_id, a.pid, a.site, a.duration)) or a.dests:
            return None, "--end and --status take only --json"
        return {"action": "end" if a.end else "status"}, None
    if a.begin:
        if a.name or a.dests or a.label or a.role:
            return None, "--begin takes --window-id, --site, --pid and --for"
        req = {"action": "begin"}
        if a.duration is not None:
            s = seconds(a.duration)
            if s is None or not 10 <= s <= 1800:
                return None, "--for: like 90s, 10m or 30m (at most 30m)"
            req["for_s"] = s
        if a.site is not None:
            req["site"] = a.site
        if a.window_id is not None:
            req["window_id"] = a.window_id
        if a.pid is not None:
            req["pid"] = a.pid
        return req, None
    if a.site is not None or a.duration is not None:
        return None, "--site and --for go with --begin"
    if not a.name:
        return None, "--as NS/NAME is required: the name the value is stored as"
    req = {"name": a.name, "dests": list(a.dests)}
    if a.window_id is not None:
        req["window_id"] = a.window_id
    if a.pid is not None:
        req["pid"] = a.pid
    if a.handle is not None:
        if a.label or a.role:
            return None, "--role and --name go with --from field"
        req.update(action="handle", handle=a.handle)
        return req, None
    if a.source == "field":
        if not a.role or not a.label:
            return None, "--from field needs --role and --name (the field's role and accessible name)"
        req.update(role=a.role, label=a.label)
    elif a.label or a.role:
        return None, "--role and --name go with --from field"
    if a.window_id is None:
        return None, f"--from {a.source} needs --window-id (the window whose page the value comes from)"
    req["action"] = a.source
    return req, None


def words(res, req):
    """The answer as a line for a person (or an agent): never a value (there is none in it). A refusal or an error
    says why, whatever was asked."""
    act = req.get("action")
    # (a capture that read the clipboard, stored or refused, and couldn't overwrite it: the hub's capture_clipboard)
    left = (". The VM's clipboard couldn't be cleared, so it may still hold what was copied: put something else on it"
            if act in ("clipboard", "selection") and res.get("clipboard_cleared") is False else "")
    if not res.get("ok"):
        what = {"status": "no status", "end": "the shield wasn't ended", "begin": "no shield", "held": "not listed",
                "release": "nothing released"}.get(act, "not captured")
        return f"{what}: {res.get('reason') or res.get('status') or 'no answer'}{left}"
    if act == "held":
        hs = res.get("handles") or []
        lines = [f"{len(hs)} hold(s) on {res.get('vm') or 'this computer'}:"]
        for h in hs:
            lines.append(f"  {h.get('handle')}  {h.get('kind')}, found by {h.get('found_by')}, window "
                         f"{h.get('window_id')}, {h.get('age_s')} s ago, ends in {h.get('expires_in_s')} s"
                         + ("" if h.get("renewed_by_reads") is False else " (or later: each read that shows it renews it)")
                         + (f", captured as {h['captured_as']}" if h.get("captured_as") else ""))
        shown = res.get("on_display") or []
        lines.append("windows showing a secret (no screenshots of them, `get` refused, until a whole read shows none): "
                     + ", ".join(f"window {w}" if isinstance(w, int) else str(w) for w in shown) if shown
                     else "windows showing a secret: none")
        sh = res.get("shield")
        if sh:
            lines.append(f"shield: on window {sh.get('window_id') or 'every window'}, {sh.get('ends_in_s')} s left "
                         "(`metacomputer secrets capture --end` ends it)")
        if hs or shown:
            lines.append(for_this_computer("End a hold: `metacomputer secrets release HANDLE` (or `--all`)"))
        if res.get("note"):                 # (no hub: what the shields' record says is all there is)
            lines.append(res["note"] + (". " + res["why"] if res.get("why") else ""))
        return "\n".join(lines)
    if act == "release":
        gone = res.get("released") or []
        lines = [f"released {g.get('handle')} ({g.get('kind')}, found by {g.get('found_by')}, window "
                 f"{g.get('window_id')})" + (f", the same secret as {g['same_as']} in another form" if g.get("same_as") else "")
                 for g in gone]
        ended = res.get("ended") or []
        if ended:
            lines.append("off display: " + ", ".join(f"window {w}" if isinstance(w, int) else str(w) for w in ended))
        if not lines:
            lines.append("nothing was held")
        if res.get("note"):
            lines.append(res["note"])
        lines.append("still held or shown: " + (res.get("why") or "nothing") if res.get("held") or res.get("shielded")
                     else "nothing is held or shown on this computer now")
        return "\n".join(lines)
    if act == "status":
        hs = res.get("handles") or []
        lines = [f"{len(hs)} live handle(s) on {res.get('vm') or 'this computer'} (each lives {res.get('ttl_s')} s after "
                 "its value was last read):"]
        for h in hs:
            lines.append(f"  {h.get('handle')}  {h.get('chars')} chars, looks like {h.get('kind')}, {h.get('site') or 'no site'},"
                         f" window {h.get('window_id')}, {h.get('expires_in_s')} s left"
                         + (f", captured as {h['captured_as']}" if h.get("captured_as") else ""))
        sh = res.get("shield")
        lines.append(f"shield: on window {sh.get('window_id') or 'every window'} ({sh.get('site') or 'no site'}), "
                     f"{sh.get('ends_in_s')} s left" if sh else "shield: none")
        shown = res.get("on_display") or []
        lines.append("showing a secret (no screenshots of them until a whole read shows none): "
                     + ", ".join(f"window {w}" if isinstance(w, int) else str(w) for w in shown) if shown
                     else "showing a secret: no window")
        return "\n".join(lines)
    if act == "end":
        return "shield ended" if res.get("ended") else "no shield was on"
    if act == "begin":
        sh = res.get("shield") or {}
        return (f"shield on {('window ' + str(sh.get('window_id'))) if sh.get('window_id') is not None else 'every window'}"
                f" ({sh.get('site') or 'no site'}) for {sh.get('seconds')} s: reads are masked at full strength, no "
                "screenshots, recordings paused" + ("; the driver's recording was stopped" if res.get("recording_stopped") else "")
                + ("" if res.get("clipboard_cleared") else "; the VM's clipboard couldn't be cleared, so --from "
                   "clipboard won't work in this shield") + ". End it with --end.")
    dests = res.get("dests") or []
    went = ", ".join(f"{d.get('name')}" + ("" if d.get("ok") else f" (failed: {d.get('reason') or 'error'})")
                     for d in dests if isinstance(d, dict))
    how = f"rule {res['rule']}" if res.get("rule") else ("your approval" if res.get("asked") else "")
    return (f"stored {res.get('name')}: {res.get('chars')} chars, fingerprint {res.get('fingerprint')}, looks like "
            f"{res.get('kind')}, from {res.get('site') or 'no site'}, in {went or 'nothing'}"
            + (f", under {how}" if how else "")
            + ((" (a rotation: the previous value is kept for capture rollback)" if res.get("previous_kept") else
                " (a rotation; it wasn't captured before, so nothing was kept for capture rollback)") if res.get("rotated") else "")
            + left + ".")


def log_capture(req, res):
    """The signed action log (ACTION_LOG=on): what was captured, as metadata (name, fingerprint, kind, site, where it
    went, the rule), never the value (there is none here). Never fails the command."""
    try:
        import actionlog  # noqa: E402
        dests = ",".join(str(d.get("name")) + ("" if d.get("ok") else ":may_hold" if d.get("may_hold") else ":failed")
                         for d in res.get("dests") or [] if isinstance(d, dict))
        actionlog.record_event("secrets_capture", {
            "ok": bool(res.get("ok")), "status": str(res.get("status") or ""), "name": str(res.get("name") or req.get("name") or ""),
            "fingerprint": str(res.get("fingerprint") or ""), "looks_like": str(res.get("kind") or ""), "site": str(res.get("site") or ""),
            "dests": dests, "rule": str(res.get("rule") or ""), "source": str(req.get("action") or ""),
            "handle": str(res.get("handle") or ""), "chars": int(res["chars"]) if isinstance(res.get("chars"), int) else 0,
            "reason": str(res.get("reason") or "")[:300], "vm": os.environ.get("MCOMP_VM_NAME", "")})
    except Exception:       # noqa: BLE001  (the log is optional: never let it stop the command)
        pass


def log_release(res):
    """The signed action log (ACTION_LOG=on): each hold the owner ended, by its handle, what it looked like and the rule
    that found it (never a value: there is none here), and each window it took off display (its window, or 0 with what
    "every window"). Never fails the command."""
    try:
        import actionlog  # noqa: E402
        events = []
        for g in res.get("released") or []:
            events.append({
                "ok": True, "status": "released", "handle": str(g.get("handle") or ""),
                "looks_like": str(g.get("kind") or ""), "found_by": str(g.get("found_by") or ""),
                "window_id": g["window_id"] if isinstance(g.get("window_id"), int) else 0,
                "vm": os.environ.get("MCOMP_VM_NAME", "")})
        for w in res.get("ended") or []:
            one = isinstance(w, int) and not isinstance(w, bool)
            events.append({
                "ok": True, "status": "off display", "what": f"window {w}" if one else "every window",
                "window_id": w if one else 0, "vm": os.environ.get("MCOMP_VM_NAME", "")})
        actionlog.record_events("secrets_release", events)      # (one command, one signed file)
    except Exception:       # noqa: BLE001  (the log is optional: never let it stop the command)
        pass


def for_this_computer(text):
    import secretmask  # noqa: E402
    return secretmask.for_this_computer(text)


def owner_request(req):
    """`secrets held` and `secrets release`: the hub's answer, asked as the other commands outside it ask
    (lib/capture_gate.py): a connection that never starts a hub, nor restarts one on other settings (its values would go
    with it). No hub: nothing is held, said so. MCP_HUB=off: each client keeps its own in its own process, which this
    command can't reach."""
    import capture_gate  # noqa: E402
    import mcp_hub  # noqa: E402
    import mcomp_sdk  # noqa: E402
    vm = os.environ.get("MCOMP_VM_NAME", "")
    try:
        env = mcomp_sdk.resolve_env()
        if mcp_hub.mode(env) == "off":
            return {"ok": False, "status": "error", "reason": "MCP_HUB=off on this computer: each client keeps what it "
                    "read in its own process, which this command can't reach. A hold there ends with that client's "
                    "session (or as its reads stop showing it)"}
        res = capture_gate.ask(req, env, refusals=True)
        if res is None:
            _held, shown, why = capture_gate.live_why(env)
            return {"ok": True, "status": "ok", "vm": vm, "handles": [], "on_display": [], "released": [], "ended": [],
                    "held": False, "shielded": shown, "why": why,
                    "note": "no hub runs for this computer, so no value is held"}
        if not res.get("ok"):
            hint = capture_gate.stale_hint(env)
            if hint:
                res["reason"] = f"{res.get('reason') or 'no answer'}; {hint}"
        return res
    except (capture_gate.Unknown, mcp_hub.HubError) as e:
        return {"ok": False, "status": "error", "reason": f"the metacomputer hub: {capture_gate.unknown_words(e)}"}


OWNER_ONLY = ("only the owner lists or ends holds, at their own terminal (`metacomputer secrets held`, `metacomputer "
              "secrets release HANDLE|--all`), not through an agent or a script. An agent sees the live handles with "
              "`metacomputer secrets capture --status`. Nothing was changed.")


def main(argv):
    a = parser().parse_args(argv)         # a usage error exits 2 here (lib/strictargs.py), as a refusal does
    req, err = request_of(a)
    if err:
        return usage(err)
    if req["action"] in ("held", "release"):
        # The owner's own: refused under an agent session or without a terminal (owners.at_user_terminal, as `handoff
        # done`); the hub checks this process again (lib/hubguards/capture_requests.py owner_terminal_peer).
        import owners  # noqa: E402
        if not owners.at_user_terminal((0,)):
            print(f"metacomputer secrets {req['action']}: refused: {for_this_computer(OWNER_ONLY)}", file=sys.stderr)
            return 2
    if req["action"] in ("held", "release"):
        res = owner_request(req)
    else:
        import mcomp_sdk  # noqa: E402  (only once the command line is checked)
        try:
            # Longer than the hub's own wait for the vault (lib/hubguards/capture_requests.py CAPTURE_VAULT_S: an approval,
            # then the destinations).
            with mcomp_sdk.Hub(kind="call", timeout=420, env=mcomp_sdk.resolve_env()) as h:
                res = h.request("metacomputer/capture", req, timeout=420) or {}
        except mcomp_sdk.HubError as e:
            res = {"ok": False, "status": "error", "reason": f"the metacomputer hub: {e}"}
    if not isinstance(res, dict):
        res = {"ok": False, "status": "error", "reason": "no answer from the metacomputer hub"}
    status = res.get("status") if res.get("status") in EXIT else ("ok" if res.get("ok") else "error")
    if req.get("action") == "release":
        log_release(res)
    elif req.get("action") not in ("status", "held"):
        log_capture(req, res)
    if a.json:
        print(json.dumps(res, sort_keys=True))
    else:
        print(termsafe.escape_for_terminal(words(res, req)), file=sys.stdout if res.get("ok") else sys.stderr)
    return EXIT[status] if not res.get("ok") or status != "ok" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
