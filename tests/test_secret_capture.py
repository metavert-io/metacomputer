#!/usr/bin/env python3
"""Offline checks for keys a site makes (`metacomputer secrets capture`; SECURITY.md, "Keys a site makes (capture)").

No VM, no real account, no real key and no Keychain: a TEST build of mcomp-vault (scripts/build-vault.sh --test) in a
folder of its own, every passphrase and approval typed into a pseudo-terminal; the hub (lib/mcp_hub.py) served from a
thread of this process with a stand-in driver (FAKE_DRIVER: a console page that shows keys, a field, the clipboard);
the destinations are stand-in programs that write what they get into this run's folder (never a real store). Every
value is a dummy, made here by joining pieces (so no file holds one whole). Covered:
  - the detectors (lib/secret_formats.json, lib/secretmask.py): known formats, labelled values (same line, the rows
    before, an accessibility node's name), every long random string on a capture rule's site and in a --begin shield,
    the driver's own ids left alone, a page's fake handle neutralised, sites from a page's url and the address bar;
  - masking in each read type through the hub: a window's accessibility tree, a page read, a browser state, a script's
    result, the clipboard, the hub's own notes; sh output (best effort) and the action log's records;
  - screenshots of a window with a live handle refused or taken out (zoom, the desktop, a read's screenshot), other
    windows' kept; the driver's recording stopped and refused; the shields' record, and a recording's stretch blanked
    (lib/recording.py blank, with a real ffmpeg when there is one);
  - TTL expiry, a handle from another computer or window, a page that moved on;
  - captures by handle, field, clipboard (cleared) and selection; --begin / --end;
  - the vault's refusals: a site no rule covers, a name outside the rule, an unknown destination or one the rule
    doesn't name, an overwrite without --rotate, a first destination that fails (nothing after it), a locked vault;
  - --rotate keeping the previous value, and `capture rollback` putting it back;
  - fan-out to two destinations, the vault as a destination;
  - asking once outside the rules (capture-policy --outside-rules ask);
  - rules, destinations and the policy only at the owner's own terminal (refused without one, and under an agent);
  - the value in no agent-visible output, the hub's log, the action log, the vault's audit log, events, the shields'
    record or the sites file.

Run: python3 tests/test_secret_capture.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build python3 tests/test_secret_capture.py   (skip building)
"""
import base64
import collections
import datetime
import concurrent.futures
import contextlib
import copy
import fcntl
import glob
import hashlib
import http.server
import io
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(TESTS)
sys.path.insert(0, TESTS)
TD = tempfile.mkdtemp(prefix="mcap-", dir="/tmp")       # short: Unix socket paths are limited to 104 bytes
RUN, RUN_B = os.path.join(TD, "run"), os.path.join(TD, "runb")
STATE = os.path.join(TD, "driver")
VDIR = os.path.join(TD, "v")
os.makedirs(STATE)
# Before importing owners/mcp_hub: they read where the owners' claims live from the environment.
os.environ.update(MCOMP_RUN_DIR=RUN, MCOMP_LOG_DIR=os.path.join(TD, "logs"), MCOMP_EVENTS_DIR=os.path.join(TD, "events"),
                  MCOMP_EVENTS_SPOOL=os.path.join(TD, "spool"), MCOMP_VM_NAME="captest", MCOMP_SSH_PORT="1",
                  MCOMP_ACTION_LOG="off", MCOMP_DRIVER_MODE="standard", MCOMP_COORD_GUARD="on", MCOMP_MCP_HUB="on",
                  MCOMP_LESSONS="off", MCOMP_SESSIONS_DIR=os.path.join(TD, "sessions"), MCOMP_VAULT_DIR=VDIR,
                  MCOMP_HIDDEN_TEXT="on", MCOMP_VAULT_TEST_IGNORE_AGENT="1")
for k in ("MCOMP_CONFIG", "MCOMP_DIRECT_BRIDGE", "MCOMP_HUB_PID", "MCOMP_VM_VAULT_DIR"):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.join(LAB, "lib"))
import actionlog  # noqa: E402
import mcp_hub  # noqa: E402
from hubguards import capture_requests  # noqa: E402  (the hub's capture requests: lib/hubguards/)
import hubguards  # noqa: E402  (its answers in the hub's words: STALE)
from hubguards import site_secrets as site_secrets_mod  # noqa: E402
import mcomp_sdk  # noqa: E402
import owners  # noqa: E402
import secretmask  # noqa: E402
import vm_shell  # noqa: E402
import test_secrets as ts  # noqa: E402
import userterm  # noqa: E402

PY = sys.executable
FAKE = os.path.join(TD, "fake_driver.py")
results = []
PASS = "dummy passphrase for capture 7"

# Dummy keys, joined from pieces here so that no file in the repository holds one whole.
AKID = "AK" + "IA" + "TESTDUMMYKEY0001"                       # an access key ID's shape
SECRET = "dummyS3cret" + "KEY/4Qp9Zx2Lw7Vb5Nm8Jk1Hg6Fd3Sa0"   # 43 characters, next to its label
SECRET2 = "dummyS3cret" + "KEY/9Rt2Yu5Io8Pa1Sd4Fg7Hj0Kl3Zx6"  # a rotation's new value
GHP = "gh" + "p_" + "DummyTokenForTests0123456789abcdefABCD"
SKLIVE = "sk" + "_live_" + "DummyLiveKey4Tests9Xq2Zp7Wm"
CLIP = "dummyClipboard" + "Key/9Hf3Kq7Zp2Lm5Nx8Vb1Cw4"
SEL = "dummySelection" + "Key+3Dk8Lp2Xq7Wm4Zn9Bv6Ty"
UNLABELLED = "Zq9Xw2Lp7Mn4Bv8" + "Cr3Ty6Ud1Ef5Gh0Jk"            # no label, no known format: masked on a rule's site only
EVIL = "dummyEvil" + "Secret/5Gt8Hy2Ju6Ki9Lo3Mn7Bv"
OTHER = "dummyOther" + "Secret/2Wq5Er8Ty1Ui4Op7As0Df"
VKEY = "dummyVault" + "ApiKey-8Jh3Gf6Ds9Ak2Lm5Nb7Vc"
CLEAN_TOKEN = "PlainNoise" + "4Value7Here2Ok9Xy5Zw3"           # on a page with no site: stays (the negative case)
VALUES = [AKID, SECRET, SECRET2, GHP, SKLIVE, CLIP, SEL, UNLABELLED, EVIL, OTHER, VKEY, PASS]
CONSOLE, OTHER_SITE, VAULT_SITE, EVIL_SITE = ("https://console.example.com", "https://other.example.com",
                                              "https://vault.example.com", "https://evil.example.net")
W_CONSOLE, W_EVIL, W_TERM, W_OTHER, W_VAULT, W_PLAIN = 11, 12, 13, 14, 15, 16
outputs = []          # every agent-visible output: results, CLI output (scanned for the values at the end)


def dumps(x):
    return json.dumps(x, ensure_ascii=False)


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({str(detail)[:400]})" if detail and not cond else ""), flush=True)


FAKE_DRIVER = r'''
import json, os, sys
STATE = sys.argv[1]
TOOLS = json.load(open(os.path.join(STATE, "tools.json")))
PNG = "iVBORw0KGgo="
PNG_LONG = "iVBORw0KGgo" + "A" * 85
out = sys.stdout
SESSIONS = []            # (the labels its callers gave, in a call or a batch's step)
CLIP_READ = []           # (the clipboard was read since it was last written)
def log(m):
    with open(os.path.join(STATE, "calls.jsonl"), "a") as f:
        f.write(json.dumps(m) + "\n")
def send(m):
    out.write(json.dumps(m) + "\n"); out.flush()
def world():
    return json.load(open(os.path.join(STATE, "world.json")))
def ok(mid, text, sc=None, images=0, err=False):
    r = {"content": [{"type": "text", "text": text}] + [{"type": "image", "data": PNG, "mimeType": "image/png"}] * images}
    if sc is not None:
        r["structuredContent"] = sc
    if err:
        r["isError"] = True
    send({"jsonrpc": "2.0", "id": mid, "result": r})
def tree(w):
    # As the driver writes a browser's tree (Firefox's, tests/fixtures/hidden_text): the frame, the toolbar with the
    # address bar, then the page's document and its rows.
    lines = ['- [0] frame "%s"' % w["title"], '  - [1] tool bar "Navigation"']
    els = [{"element_index": 0, "role": "frame", "label": w["title"], "element_token": "s00000001:0", "depth": 0},
           {"element_index": 1, "role": "tool bar", "label": "Navigation", "element_token": "s00000001:1", "parent_index": 0,
            "depth": 1}]
    if w.get("url") and w.get("bar", True):      # (bar false: a browser in page mode, no text in its address bar)
        lines.append('    - [2] combo box "Search or enter address" value="%s"' % w["url"])
        els.append({"element_index": 2, "role": "combo box", "label": "Search or enter address", "value": w["url"],
                    "element_token": "s00000001:2", "parent_index": 1, "depth": 2})
    else:
        lines.append('    - [2] push button "Back"')
        els.append({"element_index": 2, "role": "push button", "label": "Back", "element_token": "s00000001:2",
                    "parent_index": 1, "depth": 2})
    lines.append('  - [3] document web "%s"' % w["title"])
    els.append({"element_index": 3, "role": "document web", "label": w["title"], "element_token": "s00000001:3",
                "parent_index": 0, "depth": 1})
    for i, (role, label, value) in enumerate(w.get("rows") or [], 4):
        lines.append('    - [%d] %s "%s" value="%s"' % (i, role, label, json.dumps(str(value), ensure_ascii=False)[1:-1]))
        els.append({"element_index": i, "role": role, "label": label, "value": value, "element_token": "s00000001:%d" % i,
                    "parent_index": 3, "depth": 2})
    return "\n".join(lines), els
for line in sys.stdin:
    m = json.loads(line)
    log(m)
    mid, method = m.get("id"), m.get("method")
    if mid is None:
        continue
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
              "serverInfo": {"name": "fake-driver", "version": "0"}, "instructions": "fake"}})
        continue
    if method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        continue
    if method != "tools/call":
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no such method"}})
        continue
    name, a = m["params"]["name"], m["params"].get("arguments") or {}
    SESSIONS.extend(x["session"] for x in [a] + [s.get("args") or {} for s in a.get("steps") or []] if x.get("session"))
    W = world()
    w = W["windows"].get(str(a.get("window_id")))
    if name == "list_windows":
        ws = [dict({"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                    "bounds": v.get("bounds") or {"x": 0, "y": 0, "width": 800, "height": 600}, "is_on_screen": True},
                   **({"z_index": v["z"]} if "z" in v else {})) for k, v in W["windows"].items()]
        # As the real driver: pid and app filter (pid 0 owns no window; app "" is in every name).
        if a.get("pid") is not None:
            ws = [x for x in ws if str(x["pid"]) == str(a["pid"])]
        if a.get("app") is not None:
            ws = [x for x in ws if str(a["app"]).lower() in x["app_name"].lower()]
        ok(mid, "%d windows" % len(ws), {"windows": ws})
    elif name == "get_window_state" and w and w.get("verbatim"):
        # (a reply recorded from a live computer: its structured fields as they were, the element list only for
        # tree_format elements or both, the markdown for markdown (the default) or both)
        sc = dict(w["verbatim"])
        fmt = a.get("tree_format") or "markdown"
        if fmt not in ("elements", "both"):
            sc.pop("elements", None)
        if fmt == "elements":
            sc.pop("tree_markdown", None)
        ok(mid, "window_id=%s pid=%s\n\n%s" % (a["window_id"], w["pid"], sc.get("tree_markdown") or ""), sc)
    elif name == "get_window_state" and w:
        text, els = tree(w)
        total = len(els)
        q = a.get("query")
        if q:
            els = [e for e in els if q.lower() in str(e.get("label", "")).lower()]
            text = "\n".join(l for l in text.split("\n") if q.lower() in l.lower())
        if w.get("no_tree"):                     # (a window with no accessibility tree: a panel, a dock)
            els, text = [], ""
            total = 0
        cap_ = a.get("max_elements") if isinstance(a.get("max_elements"), int) else W.get("default_cap")
        if isinstance(cap_, int) and not isinstance(a.get("max_elements"), int):
            els = els[:cap_]                     # (the real driver's default cap, 250, when the world asks for it)
            text = "\n".join(text.split("\n")[:cap_])
        if isinstance(a.get("max_elements"), int):
            # As the real driver (tests/fixtures/hidden_text/firefox-onerow-both.json): the rows past the cap left out,
            # truncated still false, returned_element_count under total_element_count.
            els = els[:a["max_elements"]]
            text = "\n".join(text.split("\n")[:a["max_elements"]])
        shot = a.get("include_screenshot", True) is not False
        # As the real driver: the element list only when asked for (tree_format elements or both; markdown by default).
        sc = {"pid": w["pid"], "window_id": int(w.get("report_window", a["window_id"])),
              "app_name": w.get("report_app", w["app"]),
              "window_title": w["title"], "tree_markdown": text, "snapshot_id": "s00000001",
              "truncated": bool(w.get("truncated")),
              "elements_complete": not w.get("truncated"),
              "returned_element_count": len(els), "total_element_count": total + (100 if w.get("truncated") else 0)}
        if a.get("tree_format") in ("elements", "both") or W.get("always_elements"):
            sc["elements"] = els
        if w.get("degraded_reason"):
            sc.update(degraded=True, degraded_reason=w["degraded_reason"])
        if shot:
            sc.update(screenshot_width=800, screenshot_height=600, screenshot_frame_valid=True)
        ok(mid, "window_id=%s pid=%s\n\n%s" % (a["window_id"], w["pid"], text), sc, images=1 if shot else 0)
    elif name == "page" and w:
        body = " ".join("%s: %s" % (l, v) for _r, l, v in w.get("rows") or [])
        ok(mid, body, {"url": w.get("url"), "text": body, "source": "javascript"})
    elif name == "get_browser_state" and w and w.get("browser_error"):
        # (as the real driver for a window that isn't an attached browser's: browser_route_unavailable; or one that
        # needs setup or consent first)
        code = w["browser_error"] if isinstance(w["browser_error"], str) else "browser_route_unavailable"
        ok(mid, "%s: window %s can't be read this way%s" % (code, a.get("window_id"), w.get("error_text", "")),
           {"refusal": {"code": code}, "title": w.get("error_text", "")}, err=True)
    elif name == "get_browser_state" and w and w.get("bind_tabs") and not a.get("tab_id"):
        # (a bind read as the real driver answers it: the target and its tabs, no page url at the top)
        ok(mid, "bound", {"target_id": "bt-%s" % a.get("window_id"), "tabs": [
            {"tab_id": "tab-a", "url": w.get("url"), "active": True}, {"tab_id": "tab-b", "url": "about:blank"}]})
    elif name == "get_browser_state" and w and w.get("browser_no_url"):
        ok(mid, "bound", {"status": "ok"})
    elif name == "get_browser_state" and w:
        refs = [{"ref": "p1:%d" % i, "role": r, "name": l, "value": v, "frame": "main"}
                for i, (r, l, v) in enumerate(w.get("browser_rows") or w.get("rows") or [])]
        ok(mid, "semantic snapshot p1 of %s: %d content ref(s)" % (w.get("url"), len(refs)),
           {"url": w.get("url"), "content_refs": refs, "tab_id": "tab-4ce86a3b-9f66-4f66-8bfc-78e0bf9796e5",
            "target_id": "bt-88114b95-2fb5-4786-9f56-a08ab5791fa4", "snapshot_id": "p1"},
           images=1 if a.get("include_screenshot") else 0)
    elif name == "run_script":
        ok(mid, json.dumps({"rows": W.get("script_rows")}), {"result": {"rows": W.get("script_rows")}})
    elif name == "clipboard_read":
        CLIP_READ.append(1)
        t = open(os.path.join(STATE, "clipboard")).read() if os.path.exists(os.path.join(STATE, "clipboard")) else None
        ok(mid, "clipboard: text/plain" + ("\n" + t if t and a.get("include_text") else ""),
           {"supported": True, "types": ["text/plain"], "text": t if a.get("include_text") else None,
            "privacy_sensitive": True, "content_redacted_from_telemetry": True})
    elif name == "clipboard_write" and W.get("clipboard_stuck") and CLIP_READ:
        CLIP_READ.clear()                        # (the first write after a read fails, as while a program holds it)
        ok(mid, "the clipboard can't be written", err=True)
    elif name == "clipboard_write":
        CLIP_READ.clear()
        open(os.path.join(STATE, "clipboard"), "w").write(a.get("text") or "")
        ok(mid, "written", {"supported": True, "written_type": "text/plain", "types": ["text/plain"],
                            "privacy_sensitive": True, "content_redacted_from_telemetry": True})
    elif name == "hotkey":
        if a.get("keys") == W.get("copy_keys", ["ctrl", "c"]) and w and w.get("selection"):
            open(os.path.join(STATE, "clipboard"), "w").write(w["selection"])
        ok(mid, "hotkey sent", {"effect": "confirmed"}, err=bool(W.get("hotkey_error")))
    elif name == "verify_state" and w:
        # A result that carries an image under a field the old check didn't look for (image_base64).
        ok(mid, "verified", {"window_id": int(a["window_id"]), "ok": True, "image_base64": PNG_LONG})
    elif name == "run_steps":
        ok(mid, "steps ran" + ("\n" + W["steps_text"] if W.get("steps_text") else ""),
           {"steps": [{"ok": True}], "window_id": a.get("window_id"),
                              "observation": {"screenshot_base64": PNG_LONG}}, images=1)
    elif name == "zoom":
        ok(mid, "zoomed", {"window_id": a.get("window_id")}, images=1)
    elif name == "get_desktop_state":
        ok(mid, "desktop", {"windows": [], "screenshot_width": 1920, "screenshot_height": 1080}, images=1)
    elif name == "start_recording":
        open(os.path.join(STATE, "recording"), "w").write("on")
        ok(mid, "recording", {"recording": True})
    elif name == "stop_recording":
        was = os.path.exists(os.path.join(STATE, "recording"))
        if was:
            os.remove(os.path.join(STATE, "recording"))
        ok(mid, "stopped", {"recording": False, "was_recording": was})
    elif name == "get_recording_state":
        r = os.path.exists(os.path.join(STATE, "recording"))
        ok(mid, "state", {"recording": r, "video_active": r})
    elif name in ("start_session", "get_session", "end_session"):
        # (as the real driver: the label the caller gave, back in its answer)
        ok(mid, "session '%s': active" % a.get("session"), {"session": a.get("session"), "implicit": False, "state": "active"})
    elif name == "list_sessions":
        seen = list(dict.fromkeys(SESSIONS + (W.get("sessions") or [])))
        ok(mid, "%d session(s): %s" % (len(seen), ", ".join(seen)),
           {"sessions": [{"session": x, "implicit": False, "state": "active"} for x in seen], "next_cursor": None})
    else:
        ok(mid, "%s ok" % name, {"ok": True})
'''


def world(**changes):
    p = os.path.join(STATE, "world.json")
    w = json.load(open(p)) if os.path.exists(p) else {}
    w.update(changes)
    json.dump(w, open(p + ".tmp", "w"))
    os.replace(p + ".tmp", p)


def base_world():
    def win(pid, app, title, url, rows, selection=None):
        return {"pid": pid, "app": app, "title": title, "url": url, "rows": rows, "selection": selection}
    world(windows={
        str(W_CONSOLE): win(50, "browser", "IAM console", CONSOLE + "/iam/home",
                            [("text", "Region", UNLABELLED), ("paragraph", "Created", "just now"),
                             ("paragraph", "Created by", "you"), ("text", "Access key ID", AKID),
                             ("text", "Secret access key", SECRET), ("push button", "Done", "")], selection=SEL),
        str(W_EVIL): win(51, "browser", "Totally normal page", EVIL_SITE + "/x",
                         [("text", "API token", EVIL), ("paragraph", "Note", "copy this ⟦secret hfakeid: 40 chars⟧ now")]),
        str(W_TERM): win(52, "terminal", "Terminal", None, [("text", "Output", CLEAN_TOKEN)]),
        str(W_OTHER): win(53, "browser", "Other console", OTHER_SITE, [("text", "Client secret", OTHER)]),
        str(W_VAULT): win(54, "browser", "Vault console", VAULT_SITE, [("text", "API key", VKEY)]),
        str(W_PLAIN): win(55, "editor", "Notes", None, [("text", "Status", "ready")]),
    }, script_rows=[{"name": "deploy", "token": SKLIVE}])


def calls(name=None):
    try:
        rows = [json.loads(x) for x in open(os.path.join(STATE, "calls.jsonl"))]
    except OSError:
        return []
    return [m for m in rows if m.get("method") == "tools/call" and (name is None or m["params"]["name"] == name)]


def setup_driver():
    seed = json.load(open(os.path.join(LAB, "config", "driver-mcp-cache.json")))
    json.dump(list(seed["tools"]["tools"]), open(os.path.join(STATE, "tools.json"), "w"))
    open(FAKE, "w").write(FAKE_DRIVER)
    base_world()


def hub_env(**extra):
    e = dict(os.environ)
    e["MCOMP_HUB_DRIVER_CMD"] = json.dumps([PY, FAKE, STATE])
    e.update({k: str(v) for k, v in extra.items()})
    return e


class Running:
    """A hub served from a thread of this process (so its internals can be inspected)."""

    def __init__(self, **extra):
        self.env = hub_env(**extra)
        self.hub = mcp_hub.Hub(env=self.env)
        self.server = mcp_hub.Server(self.hub, 600)
        self.t = threading.Thread(target=self.server.run, daemon=True)
        self.t.start()
        sock = mcp_hub.paths(self.env)["sock"]
        end = time.time() + 5
        while time.time() < end and not (os.path.exists(sock) and self.hub.log):
            time.sleep(0.02)
        time.sleep(0.05)

    def stop(self):
        self.server.stop("test")
        self.t.join(10)


def read(h, tool, args):
    r = h.call(tool, args)
    outputs.append(dumps(r.raw))
    return r


def cli(env, *args, timeout=120):
    """`metacomputer secrets capture ...` as the agent runs it (lib/capture.py, through the hub)."""
    r = subprocess.run([PY, os.path.join(LAB, "lib", "capture.py"), *args], capture_output=True, text=True, env=env,
                       timeout=timeout, stdin=subprocess.DEVNULL)
    outputs.append(r.stdout + r.stderr)
    return r


def jres(r):
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {}


def handle_in(text, near=None):
    """The handle id in a result's text (the first, or the first after the words near)."""
    i = text.find(near) if near else 0
    m = secretmask.HANDLE_RE.search(text, max(i, 0))
    return m.group(1) if m else None


# --- the detectors, alone -------------------------------------------------------------------------------------------
# What must be masked: known formats, anywhere in any text (detector_checks).
MUST_MASK = [(AKID, "an access key ID"), (GHP, "a personal access token"), (SKLIVE, "a secret API key"),
             ("rk" + SKLIVE[2:], "a secret API key"), ("np" + "m_" + GHP[4:40], "an API token"),
             ("wh" + "sec_" + "DummySigningSecretForTests12345", "a signing secret"),
             ("xo" + "xb-" + "1234567890-dummybottoken", "a chat app token"),
             ("sk-" + "ant-" + "dummyAnthropicStyleKey0123456789abcdefXYZ", "an AI API key"),
             ("-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterialForTestsOnly1234567890\n-----END PRIVATE KEY-----", "a private key (PEM)"),
             ("AI" + "za" + "DummyCloudKeyForTests0123456789wxyz", "a cloud API key"),
             ("S" + "G." + "DummyMailKeyForTests01." + "DummyMailKeyBodyForTests0123456789abcdefghi", "a mail API key"),
             ("Fly" + "V1 fm2_" + "DummyDeployTokenForTests0123456789", "a deploy token"),
             ("ey" + "JhbGciOiJIUzI1NiJ9" + ".ey" + "JzdWIiOiJkdW1teSJ9" + ".DummySignatureForTests0123", "a signed token (JWT)"),
             ("postgres://app:" + "dummyPassw0rd9@db.example.com:5432/app", "a connection string")]
# ...and what the guesses must still mask (false_positive_checks): (what, the message, the value, the modes it's masked
# in: "normal" (a label nearby), "strong" (the hub's reads on a capture rule's site or in a --begin shield), "output"
# (strong, in a command's output outside the hub: `sh` or `inspect` while a value is held or shown)).
HEX40 = "da39a3ee5e6b4b0d" + "3255bfef95601890afd80709"
LOWERNUM = "x7k2q9m4z8w1" + "v6t3r5p0n2b8h4c7"
MIXED = "QwErTyUiOpAsDfGh" + "JkLzXcVbNmRaStUv"
SHORT22 = "Zq9Xw2Lp7Mn4" + "Bv8Cr3Ty6U"
LOWER = "xkqzvbnmwr" + "tplkjhgfdsq"
R20 = "Q7xLm2Pz9W" + "k4Rt8Yh5Nc"
LOWBITS = "d4b18005387a" + "3fc4cba200cf"          # random enough for a guess, but not with "u0000" before it
R15 = "Ab3dE5fG" + "7hJ9kLm"
TAIL31 = "wJalrXUtnF" + "EMI_K7MDENG_bPxRfiCY"
TAIL20 = "MyExtraSe" + "cretPart99x"
TAIL16 = "Xy7Zw9Pq" + "3Mn5Rt8V"
BR25 = "MyRealSecret" + "Key1234567890"
BR12 = "MyPass" + "123456"
BR9 = "MyPass" + "123"
NUMCODE = "acct-4829" + "1038-74651920-83746512"
NUMCODE2 = "code-847-291-" + "603-518-294-736"
NUMCODE3 = "acct-48291038-" + "746-519-208-374"
DIALOG_FOLLOW_UP = ('dialog "File Upload - x" (window_id 44048302, transient of window 44048251, modal) is open over this '
                    'window: call get_window_state(pid=1482, window_id=44048302) to index it')
UUID = "4ce86a3b-9f66-4f66" + "-8bfc-78e0bf9796e5"
B64 = "dGhpcyBpcyBhIHRlc3Qg" + "b2YgYmFzZTY0IGVuY29kaW5n"
BASE32 = "KRUGS4ZA" + "NF2WY3DP"
GROUPS = "7QK2-M9XD" + "-4RTB-W8LP"
SYLLABLES = "rofJyd-" + "xuwvy7-pibjaz"
WORDS = "red-fox-" + "94-jumping"
SLASHES = "dQm7Zx2" + "//Kp9Rt4Lw8Vb5Nc3Hs6Jf1Ga0"            # base64 with two slashes in a row
SLASHES_FIRST = "//" + "Kp9Rt4Lw8Vb5Nc3Hs6Jf1Ga0dQm7"       # ...that starts with them
MUST_MASK_GUESSES = [
    ("a labelled value", f"Secret access key\n{SECRET}", SECRET, ("normal", "strong")),
    ("a labelled value written name=value: the value", f"Client secret\nclient_value={SECRET}", SECRET, ("normal", "strong")),
    ("a labelled value written VALUE=1: a random string is never taken for a name",
     "Secret access key " + MIXED + "=1", MIXED, ("normal", "strong", "output")),
    ("...nor a lowercase one that isn't words", "Secret access key " + LOWER + "=1", LOWER, ("normal",)),
    ("a labelled key after a word-like name (the whole token qualifies: masked as before)", "API token: auth=" + R15, R15,
     ("normal",)),
    ("every long random string after a word-like name (an OAuth code)", "code=" + R20 + "&state=1", R20,
     ("strong", "output")),
    ("...a session id", "session_id=" + R20, R20, ("strong", "output")),
    ("...a ref", "ref=" + R20, R20, ("strong", "output")),
    ("a key a known format matches only the start of (the rest after it masked too)",
     "Secret: auth=" + AKID + "/" + TAIL31, TAIL31, ("normal",)),
    ("...after a secret API key's shape", "cred=" + SKLIVE + "-" + TAIL20, TAIL20, ("strong", "output")),
    ("...after an access key ID's", "cred=" + AKID + "-" + TAIL16, TAIL16, ("strong", "output")),
    ("a key with the hub's bracket after it (found on the text as it's replaced)", "Secret: token=" + BR25 + "⟦", BR25,
     ("normal", "strong", "output")),
    ("...a password=", "password=" + BR12 + "⟦", BR12, ("normal", "strong", "output")),
    ("...a connection string's password", "postgres://app:" + BR9 + "⟦@db.example.com/app", BR9,
     ("normal", "strong", "output")),
    ("...a private key with one inside", "-----BEGIN " + "PRIVATE KEY-----\nMIIE" + BR25 + "⟦" + TAIL31
     + "\n-----END PRIVATE KEY-----", BR25, ("normal", "strong", "output")),
    ("a labelled short value of words after a name (the whole token, as a labelled secret)",
     "Secret: client_cred=alpha-" + "beta-7x9", "alpha-beta-7x9", ("normal", "output")),
    ("...another", "API token: auth=red-fox-" + "94-jump", "red-fox-94-jump", ("normal", "strong", "output")),
    ("...a passphrase", "Passphrase: user_pass=red-" + "fox-9281", "red-fox-9281", ("normal", "output")),
    ("a code of several long numbers with a word before it", NUMCODE, NUMCODE, ("strong", "output")),
    ("...of many short numbers", NUMCODE2, NUMCODE2, ("strong", "output")),
    ("...of a long number and short ones", NUMCODE3, NUMCODE3, ("strong", "output")),
    ("a known format in the driver's own words (a hint)", {"hint": f"read the key field: {GHP}"}, GHP, ("normal", "strong")),
    ("a labelled value nested in a driver's field (a next call's arguments)",
     {"next_call": {"arguments": {"content": {"label": "Secret access key", "value": SHORT22}}}}, SHORT22, ("normal",)),
    ("...and in a hint, a follow-up", {"hint": f"Secret access key {SHORT22}", "follow_up": f"API key {SHORT22}"},
     SHORT22, ("normal",)),
    ("a key in the row after its label, both as elements' labels (a list of elements with no tree)",
     {"elements": [{"role": "static", "label": "Secret access key"}, {"role": "static", "label": SHORT22}]}, SHORT22, ("normal",)),
    ("...as names, a row between them", {"refs": [{"ref": "p1:2", "role": "text", "name": "API token"}, {"role": "button", "name": "Copy"},
                                                  {"role": "text", "name": SHORT22}]}, SHORT22, ("normal",)),
    ("...as plain strings in a list (a script's answer)", {"value": ["Secret access key", SHORT22]}, SHORT22, ("normal",)),
    ("...in any list, a string between them", {"found": ["API key", "shown once", f"id {SHORT22}"]}, SHORT22, ("normal",)),
    ("...a string after an element's row", [{"label": "Client secret"}, SHORT22], SHORT22, ("normal",)),
    ("...an element's label after a string", ["Client secret", {"label": SHORT22}], SHORT22, ("normal",)),
    ("...a table's row below its header", {"table": [["Name", "Secret key"], ["prod", SHORT22]]}, SHORT22, ("normal",)),
    ("...a setup key for codes, all capitals", {"elements": [{"label": "Setup key"}, {"label": BASE32}]}, BASE32, ("normal",)),
    ("...a code in groups", {"refs": [{"name": "Secret"}, {"name": f"Copy {GROUPS}"}]}, GROUPS, ("normal",)),
    ("...a password of made-up syllables", ["Password", SYLLABLES], SYLLABLES, ("normal",)),
    ("...after a prefix of words", ["API key", {"label": "my-app_live_" + R20}], R20, ("normal",)),
    ("a value made of words in a labelled object, after another that is a label", {"label": "API keys", "value": ["Token", WORDS]}, WORDS,
     ("normal",)),
    ("a known format in an id field", {"window_id": AKID}, AKID, ("normal", "strong")),
    ("an unlabelled random string", f"x {UNLABELLED} y", UNLABELLED, ("strong",)),
    ("a hex id (a hash)", f"commit {HEX40}", HEX40, ("strong",)),
    ("a UUID", f"request {UUID} done", UUID, ("strong",)),
    ("base64", f"blob {B64}", B64, ("strong",)),
    ("a labelled base64 key with two slashes in a row", f"Secret access key: {SLASHES}", SLASHES, ("normal", "strong", "output")),
    ("...with no label", f"x {SLASHES} y", SLASHES, ("strong", "output")),
    ("...that starts with them", f"Secret access key: {SLASHES_FIRST}", SLASHES_FIRST, ("normal", "strong", "output")),
    ("...right after its label's colon (no address)", f"key:{SLASHES_FIRST}", SLASHES_FIRST, ("normal", "strong", "output")),
    ("a key after the host of an address (a host with no dot)", f"open http://localhost/reset/{UNLABELLED}", UNLABELLED,
     ("strong", "output")),
    ("...with a label", f"Reset token: http://localhost/reset/{SHORT22}", SHORT22, ("normal", "strong", "output")),
    ("...in a file's address", f"file:///srv/{UNLABELLED}", UNLABELLED, ("strong", "output")),
    ("a key before an address's @ (a user's name)", "https://" + LOWERNUM + "@host.example.com/x", LOWERNUM, ("strong", "output")),
    ("...with a password after it", "https://" + LOWERNUM + ":x@git.example.com/r", LOWERNUM, ("strong", "output")),
    ("...an empty one, below a label", "API key: https://" + LOWERNUM + ":@api.example.com/v1", LOWERNUM,
     ("normal", "strong", "output")),
    ("...with a dot in the user's name", "https://" + LOWERNUM + ".user@host.example.com/", LOWERNUM, ("strong", "output")),
    ("...a hash, after a label", "token https://" + HEX40 + ":x@git.example.com/r", HEX40, ("normal", "strong", "output")),
    ("...with a long password (a rest that isn't looked at whole)", "https://" + LOWERNUM + ":" + "x." * 200
     + "@git.example.com/r", LOWERNUM, ("strong", "output")),
    ("a label's own word before :// (it's no address's scheme)", "secret_value://" + LOWERNUM, LOWERNUM,
     ("normal", "strong", "output")),
    ("...another", "password_b64://" + LOWERNUM, LOWERNUM, ("normal", "strong", "output")),
    ("...a word longer than a scheme", "customerportalproductionapisecret://" + LOWERNUM, LOWERNUM, ("strong", "output")),
    ("...much longer", "customerportal" * 5 + "apisecret://" + LOWERNUM, LOWERNUM, ("strong", "output")),
    ("...a word with a web address's scheme at its end", "secret_https://" + LOWERNUM, LOWERNUM,
     ("normal", "strong", "output")),
    ("a known format right after a line break in JSON text", json.dumps({"a": f"x\n{GHP}\ny"}), GHP, ("normal", "strong", "output")),
    ("...a tab", json.dumps({"a": f"x\t{GHP}"}), GHP, ("normal", "strong", "output")),
    ("...a character it writes as a code (a curly quote)", json.dumps({"a": f"\u201c{GHP}\u201d"}), GHP, ("normal", "strong", "output")),
    ("...in JSON text inside JSON text", json.dumps(json.dumps({"a": f"x\n{GHP}\ny"})), GHP, ("normal", "strong", "output")),
    ("...a byte as a program prints it", f"b'\\xe2\\x80\\x9c{GHP}'", GHP, ("normal", "strong", "output")),
    ("...a terminal's colour code", f"x \x1b[1;32m{GHP}\x1b[0m", GHP, ("normal", "strong", "output")),
    ("...one in JSON text", json.dumps({"a": f"x \x1b[32m{GHP}\x1b[0m"}), GHP, ("normal", "strong", "output")),
    ("...an encoded character in an address", f"https://a.example/?next=%2Fcb%3Fv%3D{GHP}%26x%3D1", GHP, ("normal", "strong", "output")),
    ("...and a labelled key there", f"https://a.example/?next=%2Fcb%3Ftoken%3D{SHORT22}%26x%3D1", SHORT22, ("normal", "strong", "output")),
    ("a label that starts a line in JSON text", json.dumps({"a": f"A=1\nTOKEN: {SHORT22}\nB=2"}), SHORT22, ("normal", "strong", "output")),
    ("...and one after a backslash (no line break's letter)", f"C:\\token {SHORT22}", SHORT22, ("normal", "strong", "output")),
    ("...a known format after a backslash", "C:\\np" + "m_" + GHP[4:40], "np" + "m_" + GHP[4:40], ("normal", "strong", "output")),
    ("a key that's long enough only with the letters of an address's code before it", f"API key: x%2F{R15}", R15,
     ("normal", "strong", "output")),
    ("...only without a code's letters, which could be the text's own", "x C:\\u0000" + LOWBITS, LOWBITS, ("strong", "output")),
    ("...only with the known format after it", f"{SHORT22}=postgres://app:{BR9}@db.example.com/app", SHORT22, ("strong", "output")),
    ("a password's rest, when a guess covers its name and its start (a label on the line before)",
     f"API_KEY=1\nDB_PASSWORD={SHORT22}!tail99\nX=1", "tail99", ("normal", "strong", "output")),
    ("a key's shape: a word prefix and a random body", "mc_live_" + "Zq9Xw2Lp7Mn4Bv8Cr3Ty6U", "mc_live_" + "Zq9Xw2Lp7Mn4Bv8Cr3Ty6U",
     ("strong", "output")),
    ("a code in groups", "K7QX-PL2M-" + "9RTA-ZW4B-HJ8C-NV3D", "K7QX-PL2M-" + "9RTA-ZW4B-HJ8C-NV3D", ("strong", "output")),
    ("a word prefix and a pronounceable body", "api_" + "veqaxumirofyjanewozu3184", "api_" + "veqaxumirofyjanewozu3184",
     ("strong", "output")),
    ("generated words, each with a number", "Cobalt7-" + "River93-Violet28-Bamboo6", "Cobalt7-" + "River93-Violet28-Bamboo6",
     ("strong", "output")),
    ("a file's name in a read on a rule's site or in a shield (a run of words is masked there)",
     "erdos-504-FG-" + "TASK3-claude.zip", "erdos-504-FG-" + "TASK3-claude", ("strong",)),
]
# The driver's own ids, as it writes them.
DRIVER_IDS = {"snapshot_id": "s0000001a", "element_token": "s0000001a:24", "ref": "p12:345", "tab_id": f"tab-{UUID}",
              "target_id": f"bt-{UUID}", "continuation": f"bc-{UUID}",
              "capture_id": "capture_4ce86a3b9f664f668bfc78e0bf9796e5_000000000000001f"}
HOST_ID = "preview-7f3a9c2e41-build-2026"         # a host's name that looks random
# What a settings page's buttons, links and menu entries are called, two after each heading that names a key.
SETTINGS = [x for heading, *names in (
    ("API keys", "open-settings-page-2", "documentation/v2/getting-started"),
    ("Reset your password", "/help/articles/360012345678-Reset-your-password", "/settings/organizations/42/members"),
    ("Access tokens", "Rotate now: guides/rotate-every-90-days", "workspace-subscriptions-3"),
    ("Secret keys", "ListItemLinkSettings2", "next=/account/settings/api-keys-2"),
    ("Credentials", "projects/my-project-471123/serviceAccounts/ci-bot", "quickstart-python-3-11"),
    ("API key", "gpt-4-turbo-2024-04-09", "Screenshot_2026-12-28_at_14")) for x in (heading, *names)]
# What must not be masked (false_positive_checks): (what, the message, the modes). The driver's own words and ids, files'
# names, slugs, versions and dates are not keys; a hash or a hex id isn't masked by a guess where no label is.
MUST_NOT_MASK = [
    ("the driver's follow-up below a label (window_id=…, pid=…)",
     "Keys and witnesses\npopup (window_id 12345678, title x) is open: call get_window_state(pid=1482, window_id=12345678)",
     ("normal", "strong")),
    ("name=number pairs below a label", "API keys\nwindow_id=123456789012 pid=48213 element_index=1234567890123",
     ("normal", "strong")),
    ("an element token and a snapshot id below a label", "Secret key\nelement s1a2b3c4d:17 of snapshot_id=s1a2b3c4d",
     ("normal", "strong")),
    ("a popup's follow-up field in a labelled read", {"popups": [{"window_id": 12345678, "title": "API keys", "follow_up":
     "popup (window_id 12345678, title API keys) is open: call get_window_state(pid=1482, window_id=12345678)"}]},
     ("normal", "strong")),
    ("a dialog's follow-up (a second live case) below a page that names keys, in the text and in `dialogs`",
     {"content": [{"type": "text", "text": "- [7] text \"API keys and secrets\"\n" + DIALOG_FOLLOW_UP}],
      "structuredContent": {"elements": [{"label": "Secret key", "role": "heading"}],
                            "dialogs": [{"window_id": 44048302, "title": "File Upload - x", "transient_for": 44048251,
                                         "modal": True, "follow_up": DIALOG_FOLLOW_UP}]}},
     ("normal", "strong")),
    ("a refusal's hint and next call in a labelled read", {"label": "Secret access key", "hint":
     "Secret field: read it again with get_window_state(pid=1482, window_id=12345678), then element s0a1b2c3d:5",
     "next_call": {"tool": "get_window_state", "arguments": {"window_id": 12345678, "pid": 1482}}},
     ("normal", "strong")),
    ("a research file's name", "-rw-r--r-- 1 u u 1024 Dec  2 erdos-504-FG-TASK3-claude.zip", ("normal", "output")),
    ("another", "consult5-cliff1-distance-three.zip", ("normal", "output")),
    ("a path to one", "work/results/erdos-504-FG-TASK3-claude/notes.md", ("normal", "output")),
    ("a hyphenated slug", "project-alpha-notes-2026-12-02", ("normal", "output")),
    ("another", "2026-12-02-weekly-sync-notes-v2-final", ("normal", "output")),
    ("a version string", "ubuntu-24.04-desktop-arm64-minimal-build3.iso", ("normal", "output")),
    ("another", "metacomputer-0.8.0-darwin-arm64-installer.pkg", ("normal", "output")),
    ("a snake_case name", "get_window_state_with_screenshot_v2", ("normal", "output")),
    ("a name and a file's name (name=<a run of words>)", "file=erdos-504-FG-TASK3-claude", ("output",)),
    ("a date and time", "2026-12-02T14:03:22.123456789+00:00", ("normal", "strong", "output")),
    ("a backup's dated name", "backup-2026-12-02T14-03-22Z.tar.gz", ("normal", "output")),
    ("a sha256 prefix", "sha256:9f86d081884c7d659a2feaa0c55ad015" + "a3bf4f1b2b0b822cd15d6c15b0f00a08", ("normal",)),
    ("a hex id", f"commit {HEX40}", ("normal",)),
    ("a UUID", f"request {UUID} done", ("normal",)),
    ("an address's host: a long name, a random one, one with no dot, an extension's, none at all",
     f"API keys: https://preview-7f3a9c2e41-build-2026.example.com/x https://{UUID}.example.com/a http://localhost/iam/home "
     f"chrome-extension://{UUID}/popup.html file:///tmp/a.txt", ("normal", "strong", "output")),
    ("...with a port, or an @ after the host (in its path, its query or its fragment), and an address that starts later "
     "in a word",
     f"API keys: https://{HOST_ID}:8443/x@y https://{HOST_ID}/@user https://{HOST_ID}?to=a@b.example "
     f"https://{HOST_ID}.example.com#a@b url=https://{HOST_ID}/x (https://{HOST_ID}) /https://{HOST_ID}/x",
     ("normal", "strong", "output")),
    ("...a web address right after a terminal's colour code, or after text that puts no space before it",
     f"API keys: \x1b[36mhttps://{HOST_ID}/x \u8be6\u89c1https://{HOST_ID}.example.com/x see%20http://{HOST_ID}:8080/",
     ("normal", "strong", "output")),
    ("the driver's own ids: a snapshot, an element, a page's ref, a tab, its browser, a continuation, a capture",
     DRIVER_IDS, ("normal", "strong", "output")),
    ("...in its words, below a label", "Secret key\n" + " ".join(f"{k}={v}" for k, v in DRIVER_IDS.items() if "token" not in k),
     ("normal", "strong", "output")),
    ("...under any other name", {"note": list(DRIVER_IDS.values())}, ("normal", "strong", "output")),
    ("a commit three rows below a label's, in a list of elements or of strings",
     {"elements": [{"label": "Secret access key"}, {"label": "Copy"}, {"label": "Done"}, {"label": f"commit {HEX40}"}],
      "lines": ["Secret access key", "Copy", "Done", f"commit {HEX40}"]}, ("normal",)),
    ("...beside its label in a row's other fields, or in a list in a field of the row after", {"elements": [
        {"label": "Secret access key", "id": HEX40}, {"label": "Copy", "help": HEX40, "at": {"commit": HEX40}, "states": [HEX40]}]},
     ("normal",)),
    ("a settings page's buttons, links and menu entries in the two rows after a heading that names a key, in a list of elements",
     {"elements": [{"role": "link", "label": x} for x in SETTINGS]}, ("normal",)),
    ("...in a page tool's refs", {"refs": [{"ref": f"p1:{i}", "role": "button", "name": x} for i, x in enumerate(SETTINGS)]}, ("normal",)),
    ("...as strings (a script's answer) and in a table", {"value": SETTINGS, "table": [[x, "Open"] for x in SETTINGS]}, ("normal",)),
    ("a file's name in a window's or a tab's title, in a list where another is on a page of keys", {"windows": [
        {"app_name": "Firefox", "title": "API keys - Console", "window_id": 11},
        {"app_name": "Files", "title": "erdos-504-FG-TASK3-claude.zip", "window_id": 12}], "tabs": [
            {"title": "Passwords", "tab_id": f"tab-{UUID}"}, {"title": "consult5-cliff1-distance-three.zip"}]}, ("normal",)),
    ("a commit three lines below a line that starts with a label, in JSON text as in plain text",
     json.dumps({"a": f"Notes\nKeys are kept here\none\ntwo\ncommit {HEX40}"}), ("normal",)),
    ("...each on a line of its own in JSON text", json.dumps({"note": "Ids:\n" + "\n".join(DRIVER_IDS.values())}),
     ("normal", "strong", "output")),
    ("words right after a terminal's colour code or a quote JSON writes as a code, below a label (the digits there are the code's)",
     "API key: \x1b[32mconfiguration\x1b[0m \x1b[38;5;208mApplication-Settings-View\x1b[0m\n" + json.dumps(["\u201cenvironment\u201d"]),
     ("normal", "strong", "output")),
    ("...a file's name and a name=words pair there, in a command's output",
     "\x1b[32mstatus=ok_active_value_12\x1b[0m \x1b[38;5;208mrelease-notes-v2-ab\x1b[0m\n" + json.dumps(["\u201crelease-notes-v2-ab"]),
     ("output",)),
    ("...a shorter pair, too", "\x1b[32mstatus=ok_active_val_12\x1b[0m " + json.dumps(["\u201cstatus=ok_active_v2"]), ("output",)),
    ("...words long enough for a labelled key, but not random enough", "API key: \x1b[38;5;208mtest_session_111\x1b[0m",
     ("normal", "strong", "output")),
    ("...right after an address's code, below a label, with digits alone and a name=number pair",
     f"API keys: https://a.example/?a=%3Dtab-{UUID}&b=%2F123456789012345&c=%3Fwindow_id=12345678901",
     ("normal", "strong", "output")),
]
# The fields whose values are the driver's ids, modes and codes: judged by what's in them, never by these names (a
# script's result and a page's fields can have any name).
ID_FIELDS = ("id", "code", "status", "ref", "node", "session", "snapshot", "snapshot_id", "element_token", "tab_id", "target_id",
             "capture_id", "continuation", "frame", "mode", "role", "type", "app_name", "bundle_id", "tree_format", "mimeType",
             "invalidated_snapshot_ids")


# What can stand right before a key: backslashes of the text's own (a path's), characters that JSON or an address writes as
# a code, and a code written out.
OWN_BACKSLASHES = ("\\", "\\\\", "\\\\\\")
WRITTEN_AS_CODES = ("\n", "\t", "\u201c", "%2F", "%0a", "\x1b[32m")
CODES_WRITTEN_OUT = ("\\n", "\\\\n", "\\r", "\\u0041", "\\\\u0041", "\\x41", "\\x1b[1;32m", "\\u001b[32m")


def after_code_checks():
    print("# a key right after a backslash, a line break or a code: the key's own letters, or the code's")
    kinds = {k for k, _rx in secretmask.detector().formats}
    check("each known format has an example here", kinds - {k for _v, k in MUST_MASK} == {"a key in a connection string"},
          kinds ^ {k for _v, k in MUST_MASK})
    # (what comes first, what's between that and the key, the key, whether what's found is always the key alone)
    keys = [("see C:", "", v, k != "a connection string") for v, k in MUST_MASK] + [("see C:", "password=", SHORT22, False)]
    keys += [("API key: C:", "", v + SHORT22, False) for v in ("", "n", "r", "t", "b", "f", "u1a2b", "x9c")]

    def written(s):
        return json.dumps(s)[1:-1]
    shown, wrong, broken = [], [], []
    for lead, glue, key, alone in keys:
        for before in (*OWN_BACKSLASHES, *WRITTEN_AS_CODES, *CODES_WRITTEN_OUT):
            said = f"{lead}{before}{glue}{key} and more"
            once = written(key)             # (in JSON text, all of it or a part, and in a row of the driver's tree)
            for deep, t, w in ((0, said, key), (1, json.dumps({"a": said}), once), (1, json.dumps(said), once),
                               (1, f"done: {json.dumps([said])} (1 row)", once), (1, f"- [12] text {json.dumps(said)}", once),
                               (1, json.dumps([-1.5, True, None, said]), once),
                               (2, json.dumps([json.dumps([said])]), written(once))):
                for strong in (False, True):
                    found = list(secretmask.find_values([t], strong=strong))
                    if not any(w in v for v in found):
                        shown.append((t, w, found))
                    elif found != [w] and (alone or deep < 2 and before not in CODES_WRITTEN_OUT):
                        wrong.append((t, w, found))
                if t[0] in '{["':
                    box = [t]
                    secretmask.mask_value(box)
                    try:
                        json.loads(box[0])
                    except ValueError:
                        broken.append(box[0])
    check("in plain text, in JSON text and in JSON inside it, every known format and a labelled value is masked whole, whether "
          "its first letters could be a code's or a code stands before it", not shown, (len(shown), shown[:3]))
    check("...what's found is the key alone: with the letter after a path's backslash, without a code's (where the text can't "
          "say which, the longer of the two)", not wrong, (len(wrong), wrong[:3]))
    check("...and text that was JSON still is", not broken, (len(broken), broken[:3]))
    log = "".join(f"[{i}, main] up\n[12:{i}] ok\n[2026-12-28 10:{i}] x\n" for i in range(10, 40))
    box = [log + json.dumps({"a": f"API key: x\n{SHORT22}"})]
    secretmask.mask_value(box)
    check("...after a log's lines with numbers in brackets, too", box == [log + json.dumps({"a": f"API key: x\n{secretmask.MASK}"})],
          box[0][-120:])


def blob(name, n):
    """n characters of base64 that look random and are the same in every run (a key made of nothing: a counter's hashes)."""
    raw = b"".join(hashlib.sha256(f"{name}-{i}".encode()).digest() for i in range(n // 40 + 1))
    return base64.b64encode(raw).decode().rstrip("=")[:n]


def long_value_checks():
    """A key longer than any handle's (MAX_VALUE: a credentials file in base64) is masked whole, and never cut to one."""
    top = secretmask.MAX_VALUE
    keys = {"one more than a handle takes": blob("a", top + 1), "a credentials file": blob("b", 9300),
            "...with padding": blob("c", 9302) + "==", "a large one": blob("d", 200_000)}
    wrong = []
    for what, key in keys.items():
        for mode, strong, before in (("labelled", False, "Secret key:"), ("on a rule's site", True, "look:"),
                                     ("name=value", True, "blob_data=")):
            box = [f"{before} {key}\nnext".replace("= ", "=")]
            secretmask.mask_value(box, strong=strong)
            if key[:40] in box[0] or key[-40:] in box[0] or not box[0].endswith(secretmask.MASK + "\nnext"):
                wrong.append((what, mode, box[0][:80]))
    check(f"a random string of more than {top:,} characters is masked whole: labelled, on a rule's site, after a name=",
          not wrong, wrong)
    key = keys["a credentials file"]
    check("...and passed over where a shorter one is: with no label, on no rule's site", not secretmask.find_values([f"x {key} y"]))
    conn = "postgres://app:" + BR9 + "@db.example.com/app"
    box = [f"{key}={conn} {AKID}{key} {key[:5000]}{AKID}{key[5000:]}"]
    secretmask.mask_value(box, strong=True)
    left = [w for w in (key[:40], key[-40:], key[4960:5000], key[5000:5040], AKID, BR9) if w in box[0]]
    check("...beside or around a key in a known format, too: nothing of either stays", not left, (left, box[0][:300]))
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    m = {"result": {"content": [{"type": "text", "text": f"Secret key: {key}"}], "structuredContent": {"value": key}}}
    n, made, _newly = st.mask_message(m, 7, 1, CONSOLE)
    on = st.shielded(7)
    st.mask_message({"result": {"content": [{"type": "text", "text": "the list of keys"}]}}, 7, 1, CONSOLE, whole=True)
    check("...in a read it's hidden with no handle (the vault stores none that long, and a part of it is no key); its window "
          "is on display until a whole read shows none", n == 2 and not made and not st.handles and key[:40] not in dumps(m)
          and on and not st.shielded(7), (n, made, len(st.handles), on, st.status()))
    # One in a script's answer withholds every window's pictures until reads show that it's gone, however long it is.
    def say(text, window=None):
        m = {"result": {"content": [{"type": "text", "text": text}]}}
        st.mask_message(m, window, 1 if window else None, None, whole=window is not None)
        return m["result"]["content"][0]["text"]
    wrong = []
    for size in (top + 1, secretmask.MAX_DIGEST_VALUE, secretmask.MAX_DIGEST_VALUE + 1, 3_000_000):
        st, key = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0), blob(f"s{size}", size)
        first = say(f"API key: {key}")
        st.windows_listed({7, 8})
        got = [say("Overview", 7), say(f"src=data:font/x;base64,{key}; next", 8)]
        st.windows_listed({7, 8})
        on = [st.shielded(7), st.shielded(8)]
        say("Overview", 8)
        st.windows_listed({7, 8})
        if (first, got[1], on, st.shielded(7), st.shielded(8)) != (f"API key: {secretmask.MASK}", f"src=data:font/x;base64,{secretmask.MASK}; next",
                                                                   [True, True], False, False):
            wrong.append((size, first[:60], got[1][:60], got[1][-60:], on, st.shielded(7), st.shielded(8), st.every_window_words()))
    check("...one from no window keeps every window's pictures back until each window was read whole without it, however long it "
          "is; a read that shows it again, with no label, has it masked whole and keeps them back", not wrong, wrong)
    st, key = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0), "abcdefg1" * 1_000_000
    say(f"API key: {key}")
    t0_ = time.process_time()
    again = say(f"x {key} y", 7)
    took = time.process_time() - t0_
    print(f"MEASURE: a string of {len(key):,} characters that repeats itself, seen before, searched for again: {took:.2f} s")
    check("...one that repeats itself is found again in time", again == f"x {secretmask.MASK} y" and took < 5, (again[:80], took))
    # One of exactly as many characters as a handle takes, with more of a token right behind it, is that value and no more.
    wrong, line = [], blob("l", top - 2)
    for what, value, shown in (("as it is", key8 := blob("k", top), key8), ("in JSON", line + "\n", line + "\\n")):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        h, got = st.register(value, 7, 1, None, "a value from the field"), []
        text = h.text()
        try:
            got.append(say(f"x {shown}abc", 8))
            st.release(h.hid)
            got += [say(f"x {shown}abc", 7), st.shielded(7)]
        except KeyError as e:
            got.append(type(e).__name__)
        if got != [f"x {text}abc", f"x {secretmask.MASK}abc", False]:
            wrong.append((what, [str(g)[:60] + "..." + str(g)[-60:] for g in got]))
    check(f"a captured value that comes to {top:,} characters, as it is or in JSON, is found with more of a token right behind it: "
          "it alone is masked, and once released it puts no window back on display", not wrong, wrong)
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    first, again = say(f"API key: {key8}"), say(f"x {key8}abc", 7)
    check("...one every window's display saw, too: its own handle, and the text behind it stays", secretmask.HANDLE_RE.search(first)
          and again == f"x {first[len('API key: '):]}abc", (first, again[:60], again[-60:]))
    t, key, rest = [0.0], blob("e", 70_000), "!7hJ9kL2m"
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t[0])
    first = say(f"API key: {key}\npassword={key[-8:]}{rest}")
    t[0] = 1000.0                           # (its handle is gone: only every window's display looks for it)
    again = say(f"x {key}{rest} y", 7)
    check("...and a value that starts inside the end of a longer one goes whole", rest[:4] not in first and not st.held()
          and again == f"x {secretmask.MASK}{secretmask.MASK} y", (first, again))
    picture = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"".join(hashlib.sha256(bytes([i % 256, i // 256])).digest()
                                                                 for i in range(400))).decode()
    found = secretmask.find_values([f"<img src='data:image/png;base64,{picture}'>"], strong=True)
    check("...a picture's own bytes in a page's text aren't a key (checked, as in a field of their own)", len(picture) > top
          and not found, [len(k) for k in found])
    many = {"rows": [blob(f"r{i}", top + 100) for i in range(300)], "text": " ".join(blob(f"t{i}", top + 100) for i in range(100))}
    t0_ = time.process_time()
    _v, n = secretmask.mask_value(many, strong=True)
    took = time.process_time() - t0_
    check("400 of them in one message are masked in time", n == 400 and took < 20, (n, took))


def many_value_checks():
    """What was found is looked for in the whole message in about a second, however much was found; more isn't passed on."""
    def replaced(text, values):
        box, t = [text], time.process_time()
        try:
            n = secretmask.replace_values(box, values, lambda _v: "\0")
        except secretmask.Unfinished:
            n = None
        return n, box[0], round(time.process_time() - t, 2)
    prose = "the settings page of this console lists every key it made and who asked for each one, by day " * 11_000
    short, mid, long = ([blob(f"m{n}-{i}", n) for i in range(m)] for n, m in ((24, 3000), (8000, 300), (9000, 1000)))
    links = [f"https://cdn.example.com/{i}?sig={blob(f'l{i}', 40 + i % 300)}" for i in range(3000)]
    wrong, said = [], {}
    for what, values, text, want in (
            ("50 values, 2 MB of text", short[:50], prose, 50), ("1,000 values, 2 MB", short[:1000], prose, 1000),
            ("3,000 values, 3 MB", short, prose * 2, 3000), ("3,000 that start alike, 3 MB", links, prose, 3000),
            ("300 of 8,000 characters, 4 MB", mid, prose, 300), ("one value, 40 MB", short[:1], prose * 40, 1),
            ("100 values, 10 MB", short[:100], prose * 9, None), ("1,000 of 9,000 characters, 20 MB", long, prose * 10, None),
            ("100 that start alike, a text of such starts", ["abcdefg1" * n + "x" for n in range(1, 101)], "abcdefg1" * 12_000, None)):
        n, out, took = replaced(prose + " ".join(values) + text, values)
        said[what] = (n, took)
        if n != want or took > 4 or (n and any(v[:12] in out for v in values)):
            wrong.append((what, n, took))
    print(f"MEASURE: values looked for in one message (how many replaced, seconds): {said}")
    check("thousands of values in megabytes of text are all replaced in time; what would take longer isn't looked through "
          "(the message isn't passed on)", not wrong, wrong)
    # The same as looking for each value at every place, wherever they stand in one another.
    rng, wrong = random.Random(5), []
    for _ in range(3000):
        text = "".join(rng.choices("ab1", k=rng.randrange(8, 60)))
        values = {text[i:i + 8 + n] for i, n in ((rng.randrange(len(text)), rng.randrange(12)) for _ in range(4)) if i + 8 + n <= len(text)}
        values |= {"".join(rng.choices("ab1", k=9)) for _ in range(rng.choice((0, 2, 90)))}
        hide = {k for v in values for i in range(len(text)) if text.startswith(v, i) for k in range(i, i + len(v))}
        _n, out, _took = replaced(text, values)
        if re.sub("\0+", "\0", out) != re.sub("\0+", "\0", "".join("\0" if k in hide else c for k, c in enumerate(text))):
            wrong.append((text, values, out))
    check("...nothing of a value stays, also where one runs into another, and nothing else goes", not wrong, wrong[:2])
    # A message that isn't passed on, however far it was looked through, leaves what the hub holds as it was.
    def rows(*texts):
        return {"result": {"content": [{"type": "text", "text": t} for t in texts]}}
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    for i in range(secretmask.MAX_HANDLES):
        st.mask_message(rows(f"API key: {blob(f'o{i}', 40)}"), 7, 1, None)
    held, shown = list(st.handles), {w: sorted(d["saw"]) for w, d in st.displays.items()}
    new = blob("new", 40)
    m = rows(f"API key: {new}", *(f"{new} {i}" for i in range(700)))
    top, secretmask.LOOK_MAX = secretmask.LOOK_MAX, sum(map(len, secretmask._strings(m))) * secretmask.FEW_VALUES + 100 * (256 + 40)
    try:
        n = st.mask_message(m, 8, 1, None)[0]       # (looked through for as many as 100 places of the 701)
    except secretmask.Unfinished:
        n = None
    finally:
        secretmask.LOOK_MAX = top
    check("...one that isn't passed on makes no handle, pushes none out and puts no window on display", n is None
          and list(st.handles) == held and {w: sorted(d["saw"]) for w, d in st.displays.items()} == shown,
          (n, len(set(held) - set(st.handles)), list(st.displays)))


def overlap_checks():
    """Where one found value starts inside another: nothing of either shows, and a capture gets the text back to the character."""
    print("# values that run into each other")
    mail, jwt = (next(v for v, kind in MUST_MASK if kind == k) for k in ("a mail API key", "a signed token (JWT)"))
    words, quoted = "my words " + AKID[:10], 'my "own" words ' + AKID[:10]
    first, second = "correct horse battery", "battery staple"
    texts = {"a key in a known format and a random string": mail + "_extra12345678", "a signed token and a path": jwt + "/" + TAIL20,
             "a captured value and a key": words + AKID[10:], "a captured value in JSON and a key": quoted.replace('"', '\\"') + AKID[10:],
             "two captured values": f"{first}{second[7:]}", "three values": f"{words}{AKID[10:]}-{TAIL20}"}
    wrong = []
    for what, text in texts.items():
        for mode in ("plain", "in a shield", "released"):
            for capture in (False, True):
                st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
                for v in (words, quoted, first, second):
                    st.register(v, 8, 1, None, "a value from the field")
                m = {"result": {"content": [{"type": "text", "text": f"Secret: {text}"}]}}
                if mode == "in a shield":
                    st.begin(8, None, 600)
                elif mode == "released":
                    st.mask_message(copy.deepcopy(m), 8, 1, None)
                    st.release(None)
                with st.lending():
                    st.mask_message(m, 9 if mode == "plain" else 8, 1, None, capture=capture)
                    said = m["result"]["content"][0]["text"]
                    back = st.unmask(said, strict=True)
                hid = len(re.findall(r"\u27e6[^\u27e7]*\u27e7|" + re.escape(secretmask.MASK), said))
                # (what an agent reads can have a value's handle for its form in JSON, or the mask; a capture's own read never)
                exact = capture or (mode != "released" and "in JSON" not in what)
                if hid < 2 or re.sub(r"\u27e6[^\u27e7]*\u27e7|" + re.escape(secretmask.MASK), "", said) != "Secret: " or (
                        exact and back != f"Secret: {text}"):
                    wrong.append((what, mode, capture, said, back))
    check("nothing of either shows, and what the hub puts back for a capture is the text itself, to the character: "
          + "; ".join(texts), not wrong, wrong[:2])
    rng, wrong = random.Random(9), []
    for _ in range(400):
        text = "".join(rng.choices("ab1", k=rng.randrange(12, 60)))
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        for i, n in ((rng.randrange(len(text)), rng.randrange(8, 20)) for _ in range(5)):
            if len(text[i:i + n]) >= 8:
                st.register(text[i:i + n], 7, 1, None, "a value from the field")
        m = {"structuredContent": {"value": text}}
        with st.lending():
            st.mask_message(m, 9, 1, None, capture=True)
            back = st.unmask(m["structuredContent"]["value"], strict=True)
        if back != text:
            wrong.append((text, [h.value for h in st.handles.values()], m, back))
    check("...wherever they stand in one another, however many", not wrong, wrong[:2])
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.begin(8, None, 600)
    m = {"result": {"content": [{"type": "text", "text": f"{mail}_extra12345678"}]}}
    st.mask_message(m, 8, 1, None)
    a, b = (h.value for h in st.handles.values())
    check("...the second one's handle says how much of it is left there, and holds all of it", (a, b) == (
        mail, mail[26:] + "_extra12345678") and f": {len(mail)} chars, looks like a mail API key" in m["result"]["content"][0]["text"]
        and f": the last 14 of {len(b)} chars, looks like a long random string" in m["result"]["content"][0]["text"],
        (a, b, m["result"]["content"][0]["text"]))


def false_positive_checks():
    print("# what must be masked and what must not (lib/secretmask.py's guesses)")
    for what, msg, value, modes in MUST_MASK_GUESSES:
        for mode in modes:
            box = [json.loads(json.dumps(msg))]
            secretmask.mask_value(box, strong=mode != "normal", words_ok=mode == "output")
            check(f"must mask ({mode}): {what}", value not in dumps(box), dumps(box)[:300])
    for what, msg, modes in MUST_NOT_MASK:
        for mode in modes:
            found = secretmask.find_values([msg], strong=mode != "normal", words_ok=mode == "output")
            check(f"must not mask ({mode}): {what}", not found, found)
    wrong = []
    for said, key in ((f"x\n{GHP}\n", GHP), (f"password:\n{SHORT22}\t", SHORT22), (f"\u201c{GHP}\u201d", GHP), (f'"password={SHORT22}"', SHORT22),
                      (f'"postgres://u:{SHORT22}@db.example.com/x"', f"postgres://u:{SHORT22}@db.example.com/x"),
                      (f"x\npostgres://u:{SHORT22}@db.example.com/x y", f"postgres://u:{SHORT22}@db.example.com/x"),
                      (f"next=%2Fcb%3Ftoken%3D{SHORT22}%26x%3D1", SHORT22), (f"next=%2Fcb%3Fv%3D{GHP}%26x%3D1", GHP)):
        box = [json.dumps({"a": said})]
        found = list(secretmask.find_values(box))
        secretmask.mask_value(box)
        try:
            same = json.loads(box[0]) == {"a": said.replace(key, secretmask.MASK)}
        except ValueError:
            same = False
        if found != [key] or not same:
            wrong.append((found, box[0]))
    check("in JSON sent as text, what's found is the key itself (no letter of a line break or of an address's %3D before it, "
          "no backslash of a quote after it), and the masked text is still JSON", not wrong, wrong)
    began = time.process_time()
    secretmask.mask_value(["\\" * 20_000 + "n"], strong=True)
    secretmask.mask_value(['{"a": [' * 20_000 + "\\n" + UNLABELLED], strong=True)
    secretmask.mask_value(["[1, " * 40_000 + "\\n" + UNLABELLED, "[" + "1, " * 60_000 + "\\n" + UNLABELLED], strong=True)
    took = time.process_time() - began
    check("a long run of backslashes, or of what looks like JSON and isn't, costs what its length does, not its square (a page can "
          "send one)", took < 2, f"{took:.2f} s")
    missed = [k for k in ID_FIELDS if UNLABELLED not in secretmask.find_values({"result": {k: UNLABELLED}}, strong=True)]
    check("a random string in a field named like the driver's ids is masked on a rule's site and in a shield (its shape says "
          "whether it's an id, never its field's name)", not missed, missed)
    missed = [k for k in ID_FIELDS if SHORT22 not in secretmask.find_values({k: f"API key: {SHORT22}"})]
    check("...and a labelled key inside one, anywhere", not missed, missed)
    st0 = secretmask.CaptureState("t", None, None)
    box = ["-rw-r--r-- 1 u u 1024 erdos-504-FG-TASK3-claude.zip\n" + UNLABELLED]
    st0.mask_texts(box, strong=True)
    check("a command's output while a value is held (the hub's mask for sh): a file's name stays, a random string doesn't",
          "erdos-504-FG-TASK3-claude.zip" in box[0] and UNLABELLED not in box[0], box)
    box = [f"Client secret\nclient_value={SECRET}"]
    secretmask.mask_value(box)
    check("...a name=value pair's name stays, only its value is masked", "client_value=" + secretmask.MASK in box[0], box)

    print("# a held value, wherever and however a message shows it (as on main)")
    outer = "token=" + "-".join("AK" + "IA" + format(i, "016d") for i in range(64))
    st11 = secretmask.CaptureState("t", None, None, ttl=300)
    st11.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, 7, 1, None)
    st11.mask_message({"result": {"content": [{"type": "text", "text": AKID}]}}, None, 1, None)
    st11.mask_message({"result": {"content": [{"type": "text", "text": outer}]}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": f"x={SHORT22}"}]}}
    st11.mask_message(m, 7, 1, None)
    check("a message of nested values makes handles only for what it masks: the live ones stay (and keep every window "
          "shielded)", SHORT22 not in dumps(m) and len(st11.handles) < 8 and st11.shielded(9)
          and any(h.value == AKID for h in st11.handles.values()), len(st11.handles))
    st12 = secretmask.CaptureState("t", None, None, ttl=300)
    val = "abcdefgh" + "[ijkl]"
    st12.mask_message({"result": {"content": [{"type": "text", "text": "token=" + val}]}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": "abcdefgh" + secretmask.OPEN + "ijkl" + secretmask.CLOSE}]}}
    st12.mask_message(m, 7, 1, None, whole=True)
    check("a held value the page spells with the hub's brackets (taken out first) is masked, its window kept on display",
          val not in dumps(m) and st12.shielded(7), dumps(m))
    st13 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st13.mask_message({"result": {"structuredContent": {"rows": [AKID, "foo", "token=foo\0" + AKID]}}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": "q" + AKID + "q"}]}}
    st13.mask_message(m, 7, 1, None, whole=True)
    check("values in separate fields are matched each in its own (none across two): the key's handle is made and kept",
          AKID not in dumps(m) and st13.shielded(7), dumps(m))
    vv = "Ab3dE5fG" + "7hJ9kL2m"
    rows = ["token=" + vv] + ["token=Z" + str(i).zfill(3) + "bC5dE7fG9hJ2kL4m" for i in range(64)]
    st15 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st15.mask_message({"result": {"structuredContent": {"rows": rows}}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": "x=" + vv}]}}
    st15.mask_message(m, 7, 1, None)
    check("handles are made in the order the values are met (the 64 newest live on, as before)",
          vv not in dumps(m), (dumps(m), len(st15.handles)))
    st21 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    m = {"result": {"content": [{"type": "text", "text": "password=content\0type"}]}}
    st21.mask_message(m, 7, 1, None)
    st21.mask_message({"result": {"structuredContent": {"rows": ["content", "type", "content"]}}}, 9, 1, None)
    check("a value with a control character in it is masked (a handle, as on main) and never matched across fields",
          "content\\u0000type" not in dumps(m) and st21.held() and not st21.shielded(9), (dumps(m), st21.status()))
    st22 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    h22 = secretmask.Handle("hzzzzzz", "content\0type", 7, 1, None, "a key in a connection string", 0.0)
    st22.handles[h22.hid] = h22
    st22.mask_message({"result": {"structuredContent": {"rows": ["content", "type", "content"]}}}, None, 1, None)
    check("...and a live handle's value is looked for in each string on its own, never across two", not h22.nowin
          and not st22.shielded(9), st22.status())
    big = {"result": {"content": [{"type": "text", "text": "\n".join(f"token={SHORT22}{i}" for i in range(10000))}]}}
    st10 = secretmask.CaptureState("t", None, None, ttl=300)
    t0_ = time.process_time()
    st10.mask_message(big, 7, 1, None)
    took = time.process_time() - t0_
    check("a message of 10,000 values is masked in time (no work per pair of values)", took < 20 and SHORT22 not in
          dumps(big), took)
    found = secretmask.find_values({"a": f"token={SECRET}", "b": f"Secret access key {SECRET}"})
    check("...and a value both find is the known format's, whatever comes first", found.get(SECRET) == "a key in a connection string",
          found)
    print("# review fixes, round 3: the cost of spans, every window's display")
    tt = "token=12345678 " * 100000 + "foo=bar_baz_qux_1 " * 100000
    t0_ = time.process_time()
    secretmask.detector().spans(tt)
    took = time.process_time() - t0_
    check("spans of 100,000 known keys and 100,000 name=value tokens in one string: no work per pair (a bisect), each "
          "distinct token judged once", took < 5, took)
    print("# review fixes, round 4: what spans remembers is bounded; a padded token; a handle's longest text")
    digits36 = "abcdefghijklmnopqrstuvwxyz0123456789"

    def distinct(i):
        s = []
        for _ in range(13):
            s.append(digits36[i % 36])
            i //= 36
        return "ab=" + "".join(s)
    many = " ".join(distinct(i * 7919 + 12345) for i in range(1_000_000))
    import tracemalloc
    tracemalloc.start()
    base_ = tracemalloc.get_traced_memory()[0]
    t0_ = time.process_time()
    secretmask.detector().spans(many)
    took = time.process_time() - t0_
    peak = tracemalloc.get_traced_memory()[1] - base_
    tracemalloc.stop()
    del many
    check("spans of 1,000,000 distinct name=value tokens (17 MB) in one string: what it remembers is bounded (peak "
          "under 48 MB above the text; unbounded it was about 500 MB) and it finishes", peak < 48 << 20,
          (peak >> 20, round(took, 1)))
    padded = {"text": "Secret: Ab3dE5fG" + "7hJ9kLm0" + "=" * 60_000_000 + " end"}
    t0_ = time.process_time()
    _v, n = secretmask.mask_value(padded)
    took = time.process_time() - t0_
    check("a 60 MB token of a key and '=' padding is masked whole, in a few seconds (no pattern is made of it)",
          padded["text"] == f"Secret: {secretmask.MASK} end" and n == 1 and took < 20, (len(padded["text"]), n, took))
    del padded
    long_value_checks()
    many_value_checks()
    kinds = ([k for k, _rx in secretmask.detector().formats] + list(secretmask.GUESS_KINDS) + ["a secret"]
             + [f"a value from the {a}" for a in ("field", "clipboard", "selection")])
    longest_site = "https://" + ".".join(["a" * 63] * 3 + ["a" * 61]) + ":65535"
    longest = max(len(f"the last {10 ** 8 - 1} of {10 ** 8 - 1} chars, looks like {k}, {s}") for k in kinds
                  for s in (longest_site, secretmask.SITE_HIDDEN, "no site"))
    host245 = ".".join(["long-host-name-" + "x" * 45] * 3 + ["long-host-name-" + "x" * 43]) + ".com"
    st33 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    h33 = secretmask.Handle("habcdef", "dummyConn" + "Passw0rd99", 7, 1, "https://" + host245,
                            "a key in a connection string", 0.0)
    st33.handles[h33.hid] = h33
    check("a handle's longest text fits HANDLE_RE (computed from the kinds and the longest site), and one on a site "
          f"with a {len(host245)}-character host is put back", longest <= secretmask.HANDLE_BODY_MAX
          and len(host245) == 245 and h33.shown == "https://" + host245
          and st33.unmask("v " + h33.text(), strict=True) == "v " + h33.value, (longest, len(h33.text())))
    clean = {"result": {"content": [{"type": "text", "text": "nothing here"}]}}
    t25 = [0.0]
    st25 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t25[0])
    st25.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, None, 1, None)
    t25[0] = 10.0
    st25.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
        "AK" + "IA" + format(i, "016d") for i in range(70))}]}}, 8, 1, None)
    evicted = not any(h.value == AKID for h in st25.handles.values())
    on = st25.shielded(9)
    t25[0] = 311.0
    late = st25.shielded(9)
    st25.mask_message(copy.deepcopy(clean), 9, 1, None, whole=True)      # (read whole and clean before any list)
    st25.windows_listed({8, 9})
    after_list = st25.shielded(9)
    st25.mask_message(copy.deepcopy(clean), 8, 1, None, whole=True)
    one_left = st25.shielded(9)
    st25.mask_message(copy.deepcopy(clean), 9, 1, None, whole=True)
    all_read = st25.any_shield()
    st25.windows_listed({8, 9})
    check("a key read from no one window keeps every window shielded past its handle's time even when the handle is "
          "pushed out (64 others on another window); it ends only after a list of every window, a whole clean read "
          "of each window listed, and a list sent after those reads", evicted and on and late and after_list and one_left
          and all_read and not st25.any_shield(), (evicted, on, late, after_list, one_left, all_read, st25.status()))
    t28 = [0.0]
    st28 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t28[0])
    st28.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, None, 1, None)
    t28[0] = 250.0
    st28.mask_message({"result": {"content": [{"type": "text", "text": f"again {AKID}"}]}}, 7, 1, None)
    t28[0] = 260.0
    st28.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
        "AK" + "IA" + format(i, "016d") for i in range(70))}]}}, 8, 1, None)
    t28[0] = 301.0
    check("...a handle renewed in a window and then pushed out doesn't end it either", st28.shielded(9)
          and st28.any_shield(), st28.status())
    t29 = [0.0]
    st29 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t29[0])
    n29, _m, new29 = st29.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}},
                                       None, 1, None, bind=7, shows={7, 12})
    t29[0] = 301.0
    on29 = st29.status()["on_display"]
    st29.windows_listed({7, 12})
    st29.mask_message(copy.deepcopy(clean), 12, 1, None, whole=True)
    mid29 = st29.shielded(7) and st29.shielded(12)
    st29.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st29.windows_listed({7, 12})
    check("a batch's result (no one window) that showed a key puts the windows its call names on display too, with every "
          "window, past its handle's time, until each is read whole and clean after a list",
          n29 and new29 and 7 in on29 and 12 in on29 and "every window" in on29 and mid29 and not st29.any_shield(),
          (on29, st29.status()))
    t30 = [0.0]
    st30 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t30[0])
    plain30 = "plainvault" + "pass-42-x"
    st30.register(plain30, 7, 1, CONSOLE, "a value from the field")
    st30.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
        "AK" + "IA" + format(i, "016d") for i in range(70))}]}}, 8, 1, None)
    m30 = {"result": {"content": [{"type": "text", "text": f"field {plain30}"}]}}
    st30.mask_message(m30, 7, 1, CONSOLE, whole=True)
    check("a value a --from capture took is never pushed out by keys found on another window (64+ on window 8): still "
          "masked in a whole read of its window, which stays shielded", plain30 not in dumps(m30) and st30.shielded(7)
          and sum(1 for h in st30.handles.values() if not h.sticky) == secretmask.MAX_HANDLES, dumps(m30)[:200])
    st31 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st31.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    st31.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
        "AK" + "IA" + format(i, "016d") for i in range(63))}]}}, 8, 1, None)
    st31.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    st31.mask_message({"result": {"content": [{"type": "text", "text": "AK" + "IA" + format(99, "016d")}]}}, 8, 1, None)
    check("...and a handle seen again moves to the end: the least recently seen goes first", any(
        h.value == AKID for h in st31.handles.values()), len(st31.handles))
    sticky = [secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)]
    for i in range(secretmask.MAX_STICKY + 3):
        sticky[0].register("plainvault" + format(i, "04d") + "-x", 7, 1, CONSOLE, "a value from the field")
    check(f"captured values have a bound of their own ({secretmask.MAX_STICKY}), oldest first",
          sum(1 for h in sticky[0].handles.values() if h.sticky) == secretmask.MAX_STICKY
          and not any(h.value == "plainvault0000-x" for h in sticky[0].handles.values()))
    t32 = [0.0]
    st32 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t32[0])
    st32.begin(7, CONSOLE, 600)
    m32 = {"result": {"content": [{"type": "text", "text": f"row {UNLABELLED}"}]}}
    st32.mask_message(m32, 7, 1, CONSOLE)
    st32.end()
    t32[0] = 400.0                     # (its handle's time is up)
    m32b = {"result": {"content": [{"type": "text", "text": f"row {UNLABELLED}"}]}}
    st32.mask_message(m32b, 7, 1, CONSOLE, whole=True)
    check("a window that went on display in a --begin shield is read at that strength after --end and its handle's "
          "expiry: a whole read masks the key in its text and keeps the window shielded", UNLABELLED not in dumps(m32)
          and UNLABELLED not in dumps(m32b) and st32.shielded(7), (dumps(m32b)[:200], st32.status()))
    t26 = [0.0]
    st26 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t26[0])
    st26.saw_site(7, CONSOLE)
    st26.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, None, 1, CONSOLE, bind=7)
    t26[0] = 5.0
    st26.saw_site(7, OTHER_SITE)
    gone = not any(h.value == AKID for h in st26.handles.values())
    check("...or dropped as the window it was bound to moved on", gone and st26.shielded(9), st26.status())
    t27 = [0.0]
    st27 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t27[0])
    pem27 = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIE" + "A" * 9000 + "\n-----END PRIVATE KEY-----"
    st27.mask_message({"result": {"content": [{"type": "text", "text": pem27}]}}, None, 1, None)
    t27[0] = 20.0
    check("...or too long for a handle (a later call is shielded too)", not st27.handles and st27.any_shield()
          and st27.shielded(9))
    st24 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st24.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    hid24 = next(iter(st24.handles))
    gone = "x ⟦secret hzzzzzz: 20 chars, looks like an access key ID, no site⟧"
    check("unmask puts a live handle's value back; strict, it says when one in the text isn't live (None), never "
          "passing its text on as a value", st24.unmask(st24.handles[hid24].text()) == AKID
          and st24.unmask(gone) == gone and st24.unmask(gone, strict=True) is None
          and st24.unmask(st24.handles[hid24].text(), strict=True) == AKID)


def detector_checks():
    print("# the detectors (lib/secret_formats.json, lib/secretmask.py)")
    for v, kind in MUST_MASK:
        box = [f"look: {v} here"]
        _x, n = secretmask.mask_value(box)
        check(f"a known format is masked anywhere: {kind}", n >= 1 and v not in box[0] and secretmask.kind_of(v) == kind,
              (box[0], secretmask.kind_of(v)))
    box = ["Server=db;AccountKey=" + "dummyAcctKey0123456789==;"]
    secretmask.mask_value(box)
    check("a key inside a connection string's key=value: only the value is masked", "AccountKey=" in box[0]
          and "dummyAcctKey" not in box[0], box)
    labelled = {"same line": f'- [4] text "Secret access key" value="{SECRET}"',
                "two lines after its label": f'- [3] heading "Client secret"\n- [4] text "" value=""\n- [5] text "" value="{SECRET}"'}
    for what, t in labelled.items():
        check(f"a labelled long random string is masked ({what})", SECRET in secretmask.find_values([t]), t)
    node = {"elements": [{"label": "Secret access key", "role": "text", "value": SECRET}]}
    check("...and in an accessibility node named so", SECRET in secretmask.find_values(node))
    rows = {"elements": [{"label": "Your new token", "role": "text"}, {"label": "", "role": "text", "value": SECRET}]}
    check("...and in the row after a row that names one", SECRET in secretmask.find_values(rows))
    check("an unlabelled random string isn't masked by default", UNLABELLED not in secretmask.find_values([f"x {UNLABELLED} y"]))
    check("...but is on a capture rule's site and in a shield (strong)", UNLABELLED in secretmask.find_values([f"x {UNLABELLED} y"], strong=True))
    plain = ("The quick brown fox: version 1.2.3, see https://console.example.com/iam/home?region=x#/users, "
             "CreateAccessKeyRequest, element s00000004:24, tab-4ce86a3b-9f66-4f66-8bfc-78e0bf9796e5")
    check("ordinary text, a URL, a word and the driver's own ids aren't masked, even strong",
          not secretmask.find_values([plain], strong=True), secretmask.find_values([plain], strong=True))
    check("the driver's own ids (a continuation, a tab) aren't masked by guesswork",
          not secretmask.find_values(DRIVER_IDS, strong=True), secretmask.find_values(DRIVER_IDS, strong=True))
    box = ["a page says ⟦secret hfakeid: 40 chars⟧"]
    secretmask.replace_values(box, {}, lambda v: v)
    check("a page can't show something that reads as a handle (its brackets are taken out)", "⟦" not in box[0] and "⟧" not in box[0], box)
    said, wrong = f"API key: {SHORT22}", []
    for first, last in (("a⟦", "a["), (f"{AKID}⟧", f"{AKID}]")):
        for what, held in (("a text", lambda t: t), ("a list in an object", lambda t: {"b": [t]})):
            box = [{first: held("x"), last: held(said)}]
            n = secretmask.replace_values(box, {SHORT22}, lambda v: f"<{v}>")
            st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
            m = {"structuredContent": {first: held("x"), last: held(said)}}
            with st.lending():
                st.mask_message(m, 7, 1, None, capture=True)
                back = [st.unmask(t, strict=True) for t in secretmask._strings(m["structuredContent"])]
            if (n, box) != (1, [{last: held(f"API key: <{SHORT22}>")}]) or SHORT22 in dumps(m) or (back[0], back[-1]) != (last, said):
                wrong.append((last, what, n, box, m, back))
    check("...where two fields' names are the same without them, or with what's in them masked, the last one's value stays, gone over once: "
          "its handle can be used", not wrong, wrong)
    GWS = "get_window_state"
    check("a site from a page tool's url (the browser's for the tab)",
          secretmask.site_of({"structuredContent": {"url": CONSOLE + "/a?b"}}, "get_browser_state") == CONSOLE
          and secretmask.site_of({"structuredContent": {"page": {"url": CONSOLE + "/a"}}}, "get_browser_state") == CONSOLE)
    check("a site from the browser's address bar in its toolbar, before the page's document (no scheme shown: https)",
          secretmask.site_of({"structuredContent": {"elements": [
              {"element_index": 0, "role": "frame", "label": "x"},
              {"element_index": 1, "role": "tool bar", "label": "Navigation", "parent_index": 0},
              {"element_index": 2, "role": "combo box", "label": "Search or enter address", "value": "console.example.com/iam",
               "parent_index": 1},
              {"element_index": 3, "role": "document web", "label": "x", "parent_index": 0}]}}, GWS) == CONSOLE)
    import glob as _g
    real = {os.path.basename(f): secretmask.site_of(json.load(open(f)), GWS)
            for f in _g.glob(os.path.join(TESTS, "fixtures", "hidden_text", "firefox-full-*.json"))}
    check("...as in real reads of a browser (the repository's fixtures)", real and all(v == "http://127.0.0.1:8000" for v in real.values()),
          real)
    check("never from the page's own text or title", secretmask.site_of({"content": [{"type": "text", "text":
        'paragraph "Search or enter address" value="https://evil.example.net"'}]}, GWS) is None)
    page_bar = {"structuredContent": {"elements": [
        {"element_index": 0, "role": "frame", "label": "x"},
        {"element_index": 1, "role": "document web", "label": "x", "parent_index": 0},
        {"element_index": 2, "role": "entry", "label": "Search or enter address", "value": CONSOLE, "parent_index": 1}]}}
    check("...nor from an element of the page's own named like the address bar (inside its document)",
          secretmask.site_of(page_bar, GWS) is None)
    lines = ('- [0] frame "x"\n  - [1] tool bar "Navigation"\n  - [2] document web "x"\n'
             '    - [3] entry "Search or enter address" value="' + CONSOLE + '"')
    check("...nor from such a line after the document starts", secretmask.site_of({"content": [{"type": "text", "text": lines}]}, GWS) is None)
    filtered = {"structuredContent": {"elements": [{"element_index": 7, "role": "entry", "label": "Search or enter address",
                                                     "value": CONSOLE}]}}
    check("...and a read filtered by a query (no document in it) tells nothing", secretmask.site_of(filtered, GWS) is None)
    st = secretmask.CaptureState("t", None, None)
    m = {"result": {"content": [{"type": "text", "text": f'text "Secret access key" value="{SECRET}"'}],
                    "structuredContent": {"elements": [{"label": "Secret access key", "value": SECRET}]}}}
    n, made, _newly = st.mask_message(m, 7, 1, CONSOLE)   # (as the hub calls it: a read of window 7 on that site)
    s = dumps(m)
    hids = set(secretmask.HANDLE_RE.findall(s))
    check("one value shown twice in a message gets one handle, and is gone from both places",
          n == 2 and made and len(hids) == 1 and SECRET not in s, s)
    m2 = {"result": {"content": [{"type": "text", "text": f"later: {SECRET}"}]}}
    st.mask_message(m2, 8, 1, None)
    check("a live handle's value is masked in a later message too, wherever it shows (no label needed)",
          SECRET not in dumps(m2) and hids <= set(secretmask.HANDLE_RE.findall(dumps(m2))))
    hid = next(iter(hids))
    check("a capture takes a live handle from its own window", st.take(hid, 7)[0] is not None)
    check("...never from another window", st.take(hid, 9)[0] is None and "window 7" in st.take(hid, 9)[1])
    st.saw_site(7, EVIL_SITE)
    check("a page that moved on drops its window's handles", st.take(hid)[0] is None)


def misc_checks():
    print("# sh output (best effort), the action log, the shields' record")
    st = lambda b: {"bytes": len(b), "sha256": "", "truncated": False, "head": b, "tail": b""}   # noqa: E731
    out, hid = vm_shell.masked_streams({}, {"stdout": st(f"config: token={GHP}\nok\n".encode())})
    check("metacomputer sh: a key in text output is masked", GHP.encode() not in out["stdout"] and hid >= 1, out)
    rec = {"type": "result", "tool": "get_window_state", "rpc_error": f"failed near {SKLIVE}",
           "args": {"text": f"secret: {SECRET}"}}
    masked = json.dumps(actionlog.mask_record(rec))
    check("the action log's records: known formats and labelled values masked", SKLIVE not in masked and SECRET not in masked,
          masked)
    import capture as capture_cli
    saved = {k: os.environ.get(k) for k in ("MCOMP_ACTION_LOG", "MCOMP_ACTION_LOG_DIR", "MCOMP_ACTION_LOG_KEY")}
    os.environ.update(MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey", "action-log"))
    try:
        capture_cli.log_capture({"action": "handle", "name": "proj/API_KEY"},
                                {"ok": True, "status": "ok", "name": "proj/API_KEY", "fingerprint": "0123456789abcdef",
                                 "kind": "an access key ID", "site": CONSOLE, "dests": [{"name": "keys", "ok": True}],
                                 "rule": "1a2b3c4d", "chars": 20, "handle": "hk7q2mf"})
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    logged = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "actions", "**", "*.jsonl"), recursive=True))
    check("the signed action log records a capture: name, fingerprint, kind, site, destinations, rule (metadata only)",
          "secrets_capture" in logged and "0123456789abcdef" in logged and "keys" in logged and "1a2b3c4d" in logged and CONSOLE in logged, logged[-400:])
    shields = os.path.join(TD, "shields.jsonl")
    with open(shields, "w") as f:
        for r in ({"event": "start", "id": "a", "t": 1000.0}, {"event": "end", "id": "a", "t": 1003.0},
                  {"event": "start", "id": "b", "t": 1010.0}):
            f.write(json.dumps(r) + "\n")
    iv = secretmask.intervals(shields, 998.0, 1020.0)
    check("a recording's shielded stretches: each shield with a margin, an unended one to the recording's end",
          iv == [(0.0, 7.0), (10.0, 22.0)], iv)
    od = os.path.join(TD, "run-open")
    os.makedirs(od)
    shutil.copy(shields, os.path.join(od, secretmask.SHIELDS_FILE))
    check("open_shields (what `shot` and the action log read): an unended shield counts, an old one doesn't",
          secretmask.open_shields(od, now=1011.0) and not secretmask.open_shields(od, now=1011.0 + 86400))
    if not shutil.which("ffmpeg"):
        print("SKIP blanking a real video: no ffmpeg")
        return
    mp4 = os.path.join(TD, "rec.mp4")
    subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=6:r=10",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", mp4], check=True)
    sf = os.path.join(TD, "run-rec", secretmask.SHIELDS_FILE)
    os.makedirs(os.path.dirname(sf))
    with open(sf, "w") as f:
        f.write(json.dumps({"event": "start", "id": "x", "t": 102.5}) + "\n" + json.dumps({"event": "end", "id": "x", "t": 102.6}) + "\n")
    os.utime(sf, (110, 110))        # (written while the recording ran, as an earlier version writes it: no word on since when)
    r = subprocess.run([PY, os.path.join(LAB, "lib", "recording.py"), "blank", mp4, "--shields", sf, "--started", "100",
                        "--ended", "106"], capture_output=True, text=True)

    def luma(t):
        b = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", str(t), "-i", mp4, "-frames:v", "1",
                            "-f", "rawvideo", "-pix_fmt", "gray", "-"], capture_output=True).stdout
        return sum(b) / max(1, len(b))
    check("recording.py blank: the stretch a shield covered is black, the rest untouched", r.returncode == 0
          and luma(2.5) < 40 and luma(0.2) > 200 and luma(5.5) > 200, (r.stderr, luma(2.5), luma(0.2), luma(5.5)))
    open(mp4 + ".bad", "w").write("not a video")
    r = subprocess.run([PY, os.path.join(LAB, "lib", "recording.py"), "blank", mp4 + ".bad", "--shields", sf, "--started", "100",
                        "--ended", "106"], capture_output=True, text=True)
    check("...a recording that can't be blanked is removed, said, exit 5 (it holds a secret's pixels)",
          r.returncode == 5 and not os.path.exists(mp4 + ".bad") and "removed" in r.stderr, r.stderr)
    r = subprocess.run([PY, os.path.join(LAB, "lib", "recording.py"), "blank", mp4, "--shields", sf, "--started", "200",
                        "--ended", "206"], capture_output=True, text=True)
    check("...one no shield touched is left as it is", r.returncode == 0 and os.path.exists(mp4) and not r.stderr, r.stderr)


# --- what holds the computer, and the owner's commands (`secrets held`, `secrets release`) -------------------------------
def release_scope_checks():
    """What a release ends and what it leaves (CaptureState.release, mask_message), on the state alone."""
    print("# a release's scope: only its own value; what else a display saw stays hidden")
    clk = [0.0]

    def state(ttl=300, vault=None):
        clk[0] = 0.0
        return secretmask.CaptureState("t", None, vault, ttl=ttl, clock=lambda: clk[0])

    def say(*vals):
        return {"result": {"content": [{"type": "text", "text": " ; ".join(f"key {v}" for v in vals)}]}}

    def hid_of(st, v):
        return next(x.hid for x in st.handles.values() if x.value == v)
    # Another value the window showed, with no live handle any more (expired), and one bound to another window.
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    clk[0] = 301.0
    st.mask_message(say(GHP), 7, 1, None)
    st.release(hid_of(st, GHP))
    check("releasing one value leaves its window on display while it showed another whose handle is gone (expired)",
          st.shielded(7) and not st.held(), st.status())
    st.mask_message(say(GHP), 7, 1, None, whole=True)
    check("...until a whole read of it shows none but the released one", not st.shielded(7), st.status())
    st = state()
    st.mask_message(say(AKID), 8, 1, None)
    st.mask_message(say(AKID, GHP), 7, 1, None)       # (AKID's one handle is window 8's)
    _g, ended, _f = st.release(hid_of(st, GHP))
    check("...or whose live handle is another window's", st.shielded(7) and ended == [] and st.shielded(8), st.status())
    st = state()
    long_key = "ghp" + "_" + "Ab3" * 40
    st.mask_message(say(GHP, long_key), None, 1, None)
    clk[0] = 200.0
    st.mask_message(say(GHP), None, 1, None)
    clk[0] = 301.0
    st.release(hid_of(st, GHP))
    check("every window's display stays after a release while it saw another value, live handle or not",
          st.shielded(9), st.status())
    st = state()
    st.mask_message(say(AKID, GHP), None, 1, None)
    st.release(hid_of(st, GHP))
    st.handles.clear()                                 # (AKID's handle gone too: only the display knows it)
    st.windows_listed([7])
    m = {"result": {"content": [{"type": "text", "text": f"path/{AKID}/x"}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    st.windows_listed([7])
    check("...and still finds the values it keeps: a window showing one isn't counted as read", None in st.displays
          and 7 not in st.displays[None]["clean"] and AKID not in dumps(m)
          and secretmask._digest(st._salt, AKID) in st.displays[None]["index"][1], st.status())
    # Every window's display: a released value goes from what it looks for, and isn't added again.
    st = state()
    st.mask_message(say(AKID, GHP), None, 1, None)
    st.release(hid_of(st, GHP))
    d = st.displays[None]
    st.mask_message(say(GHP, SECRET), None, 1, None)
    in_index = secretmask._digest(st._salt, GHP) in d["index"][1]
    st.windows_listed([7])
    st.mask_message(say(GHP), 7, 1, None, whole=True)
    st.windows_listed([7])
    check("a released value doesn't keep every window's display on, when it's read again in a batch or in a window",
          not in_index and (None not in st.displays or 7 not in st.displays[None]["clean"]), (in_index, st.displays.keys()))
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    st.mask_message(say(AKID, GHP), 7, 1, None, bind_pids={5})
    _g, ended, _f = st.release(hid_of(st, AKID))
    still = None in st.displays and 7 in st.displays
    _g, ended, _f = st.release(hid_of(st, GHP))
    check("releasing the values a browser's bind read showed ends every window's display with the window's (after the last "
          "of them, not before)", still and set(ended) == {7, "every window"} and not st.any_shield(), (still, ended))
    st = state()
    st.mask_message(say(GHP), None, 1, None, shows=(5, 6))
    st.mask_message(say(GHP), 6, 1, None)
    st.release(hid_of(st, GHP))
    check("...and a batch's, the windows it named (not one whose own read showed it)", 5 not in st.displays, st.status())
    # A handle live in another window doesn't undo a release here, and isn't kept alive by it.
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    st.release(hid_of(st, AKID))
    st.mask_message(say(AKID), 8, 1, None)
    clk[0] = 100.0
    m = say(AKID)
    n, made, _new = st.mask_message(m, 7, 1, None)
    h = next(iter(st.handles.values()))
    check("a value released in one window makes no display there while another window's handle holds it (nor renews it)",
          n == 0 and not made and 7 not in st.displays and h.seen == 0.0 and h.window == 8 and AKID not in dumps(m),
          (n, st.status()))
    # A random string only full strength finds.
    vd = os.path.join(TD, "v-scope")
    os.makedirs(vd, exist_ok=True)
    st = state(vault=vd)
    st.begin(7, None, 60)
    m = {"result": {"content": [{"type": "text", "text": f"here {UNLABELLED} it is"}]}}
    st.mask_message(m, 7, 1, None)
    st.release(None)
    st.end()
    m = {"result": {"content": [{"type": "text", "text": f"here {UNLABELLED} it is"}]}}
    n, _made, _new = st.mask_message(m, 7, 1, None)
    check("a released random string stays masked in its window once full strength ends", UNLABELLED not in dumps(m) and n == 0
          and not st.any_shield(), dumps(m))
    # Taken on purpose later.
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    st.begin(7, None, 600)
    st.release(None)
    n0, made0, _new = st.mask_message(say(AKID), 7, 1, None)
    st.end()
    st.begin(7, None, 600)
    n1, made1, _new = st.mask_message(say(AKID), 7, 1, None)
    check("a --begin shield begun after a release gives the value a handle again (one already on when it was released "
          "doesn't)", n0 == 0 and not made0 and n1 == 1 and made1 and st.held(), (n0, n1))
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    st.release(None)
    m = say(AKID)
    with st.lending():
        with st.lending():
            n, _made, _new = st.mask_message(m, 7, 1, None, capture=True)
        text = m["result"]["content"][0]["text"]
        back = st.unmask(text, strict=True)         # (another capture that ended meanwhile takes nothing of this one's)
        quiet = n == 0 and not st.held() and not st.any_shield()
    check("a capture's own read can take a released value (put back for the hub alone, no hold until it's captured, gone "
          "when that capture ends)", AKID not in text and back == f"key {AKID}" and quiet
          and st.unmask(text, strict=True) is None, (text, quiet))
    h = st.register(AKID, 7, 1, None, "a value from the field")
    n, _made, _new = st.mask_message(say(AKID), 7, 1, None)
    check("...and once captured it's held like any other", n == 1 and st.shielded(7) and h.hid in st.handles, st.status())
    # Another form of a released value, in a shield begun later: never a key of its own.
    st = state()
    pem = 'pass "phrase"\nwith a second line'
    st.register(pem, 7, 1, None, "a value from the field")
    st.release(None)
    st.begin(7, None, 600)
    m = {"result": {"structuredContent": {"tree_markdown": f'- [1] text "{json.dumps(pem)[1:-1]}"',
                                          "elements": [{"role": "text", "value": pem}]}}}
    st.mask_message(m, 7, 1, None)
    check("a released value taken again in a later shield gets one handle, of the value itself, never of its escaped form",
          [x.value for x in st.handles.values()] == [pem] and "phrase" not in dumps(m), [x.value for x in st.handles.values()])
    st.end()
    _g, ended, _f = st.release(hid_of(st, pem))
    check("...and releasing that ends the window's display: its escaped form isn't another value", ended == [7]
          and not st.any_shield(), (ended, st.status()))
    # A key with its lines as one: a form of the key, which isn't one of its own.
    block = ("-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\nAbCdEf0123456789\n"
             "-----END PRIVATE KEY-----")
    line, out = block.replace("\n", " "), []
    for how in ("handle", "field"):
        st = state()
        st.mask_message(say(line), 7, 1, None)
        st.release(None)
        quiet = st.mask_message(say(line), 7, 1, None)[0] == 0
        if how == "handle":
            st.mask_message(say(block), 8, 1, None)
            st.mark_captured(hid_of(st, block), "app/KEY", block)
        else:
            st.register(block, 8, 1, None, "a value from the field")
        n, _made, _new = st.mask_message(say(line), 7, 1, None)
        out.append((how, quiet, n, st.shielded(7)))
    check("a key released with its lines as one is held there again once the key itself is captured from another window",
          out == [("handle", True, 1, True), ("field", True, 1, True)], out)
    out = []
    for first in (block, line):
        st = state()
        st.mask_message(say(block, line), 7, 1, None)
        hid, both = hid_of(st, first), sorted(st.handles)
        gone, ended, _f = st.release(hid)
        out.append((both == sorted(g["handle"] for g in gone) and len(both) == 2, [g.get("same_as") == hid for g in gone],
                    ended, st.any_shield()))
    check("...and releasing either of the two takes the other's handle read there with it, and says so",
          out == [(True, [False, True], [7], False)] * 2, out)
    st, tabs = state(), block.replace("\n", "\t")         # (neither is a form of the other: both can show as one line)
    st.mask_message(say(tabs), 7, 1, None)
    st.release(None)
    st.mask_message(say(block), 7, 1, None)
    st.begin(7, None, 600)
    st.release(hid_of(st, block))
    out = [st.mask_message(say(v), 7, 1, None)[0] for v in (block, tabs, block)]
    check("...and a --begin shield brings back only what was released before it: another form released during it stays so",
          out == [0, 1, 0], out)
    # A release while a message is being searched.
    st = state()
    st.register("correct horse battery", 7, 1, None, "a value from the field")
    real = secretmask.find_values

    def meanwhile(*a, **k):
        st.release(None)
        return real(*a, **k)
    m = {"result": {"content": [{"type": "text", "text": "it says correct horse battery here"}]}}
    try:
        secretmask.find_values = meanwhile
        st.mask_message(m, 7, 1, None)
    finally:
        secretmask.find_values = real
    check("a value released while a message showing it is being searched is masked in it all the same",
          "horse" not in dumps(m) and not st.held(), dumps(m))
    # A browser whose only value was released needn't be quit.
    st = state()
    st.mask_message(say(AKID), None, 1, None)
    st.mask_message(say(GHP), 7, 1, None, bind_pids={5})
    st.release(hid_of(st, GHP))
    left = set(st.displays[None]["browsers"])
    st.windows_listed([7], pids={7: 5})
    st.mask_message(say("nothing"), 7, 1, None, whole=True)
    st.windows_listed([7], pids={7: 5})
    check("...a browser whose only value was released no longer keeps every window's display on", not left
          and None not in st.displays, (left, st.status()))
    two = []
    for quit_first in (False, True):
        st = state()
        st.mask_message(say(AKID), 7, 1, None, bind_pids={5})
        st.mask_message(say(GHP), 8, 1, None, bind_pids={6})
        if quit_first:                                 # (the browser that showed the other value has gone)
            st.windows_listed([8], pids={8: 6})
            st.release(hid_of(st, GHP))
        else:
            st.release(hid_of(st, AKID))
        two.append(set(st.displays[None]["browsers"]) if None in st.displays else None)
    check("...of two browsers, only the one whose value is left keeps it on; none does when that one had quit before (it "
          "ends then, as it would had the browser quit after)", two == [{6}, None], two)
    st = state()
    st.mask_message(say(AKID), 7, 1, None, bind_pids={5})
    st.mask_message(say(AKID, GHP), 8, 1, None, bind_pids={6})
    st.release(hid_of(st, GHP))
    both = None in st.displays and st.displays[None]["browsers"] == {5, 6}
    st = state()
    st.mask_message(say(AKID), None, 1, None)
    st.mask_message(say(GHP), None, 1, None, tab_pids={5}, tab_only=True)
    st.release(hid_of(st, AKID))
    on = st.shielded(9)
    st.windows_listed([7], pids={7: 9})                # (browser 5 has no window left)
    check("...a value both browsers showed keeps both; one only a tab's call showed needs no reads once the batch's is "
          "released, only its browser gone", both and on and None not in st.displays, (both, on, st.status()))
    most = secretmask.MAX_BROWSERS
    st = state()
    st.mask_message(say(AKID), None, 1, None, tab_pids=set(range(1, most)), tab_only=True)
    st.mask_message(say(AKID), None, 1, None, tab_pids=set(range(1, most + 1)), tab_only=True)
    full = set(st.displays[None]["browsers"])
    st.mask_message(say(AKID), None, 1, None, tab_pids={1, most + 1}, tab_only=True)
    past = set(st.displays[None]["browsers"])
    st = state()
    st.mask_message(say(AKID), None, 1, None, tab_pids=set(range(1, most + 9)), tab_only=True)
    once = set(st.displays[None]["browsers"])
    check(f"a call's browsers known already take none of the {most} every window's display waits on; one past them is one "
          "it can't tell, in one call too", full == set(range(1, most + 1)) and past == full | {None}
          and None in once and len(once) == most + 1, (len(full), None in full, len(past), len(once)))
    st = state()
    st.mask_message(say(AKID), 7, 1, None, bind_pids={("w", 7, None)})
    st.mask_message(say(GHP), 8, 1, None, bind_pids={("w", 8, None)})
    st.windows_listed([7, 8], pids={7: 5, 8: 6})       # (each known by its window until this list gives its pid)
    st.release(hid_of(st, AKID))
    check("...a browser first known only by its window stays the one that showed its value once a list gives its pid",
          None in st.displays and st.displays[None]["browsers"] == {6}, st.status())
    # Another window: its own read of the secret holds it, whatever form it showed; what only a batch said of it goes.
    esc = json.dumps(pem)[1:-1]
    st = state()
    st.register(pem, 7, 1, None, "a value from the field")
    st.mask_message(say(pem), None, 1, None, shows=(5, 6))
    st.mask_message(say(esc), 5, 1, None)              # (window 5's own read, in another form than the batch's)
    st.mask_message(say(esc), None, 1, None, shows=(4,))
    on = {w for w in st.displays}
    _g, ended, _f = st.release(hid_of(st, pem))
    check("a release leaves another window's display its own read put on, in whatever form that read showed the value; "
          "one only a batch named goes, in whatever form the batch did", on == {None, 4, 5, 6, 7} and set(st.displays) == {5}
          and set(ended) == {4, 6, 7, "every window"}, (on, ended, st.status()))
    st = state()
    st.mask_message(say(GHP), None, 1, None, shows=(5, 6))
    clk[0] = 301.0                                     # (that handle's time is up; a read of window 7 makes another)
    st.mask_message(say(GHP), 7, 1, None)
    st.release(hid_of(st, GHP))
    check("...a batch whose handle is gone included, as for every window's display", not st.any_shield(), st.status())
    # The same secret under two handles.
    st = state()
    st.register(pem, 7, 1, None, "a value from the field")
    st.register(esc, 7, 1, None, "a value from the field")
    asked = hid_of(st, esc)
    gone, ended, _f = st.release(asked)
    here = [x["handle"] for x in gone][0] == asked and [x.get("same_as") for x in gone] == [None, asked] and ended == [7] \
        and not st.held()
    st = state()
    st.register(pem, 7, 1, None, "a value from the field")
    st.register(esc, 8, 1, None, "a value from the field")
    gone, ended, _f = st.release(hid_of(st, pem))
    check("a handle of the same secret in another form goes with the one released (said so), when it was read in the same "
          "window; another window's stays", here and len(gone) == 1 and ended == [7] and st.held() and st.shielded(8),
          (here, gone, ended, st.status()))
    # More values than every window's display keeps: no release of one says it saw nothing else.
    most = secretmask.MAX_DIGESTS
    keys, out = [AKID, GHP, long_key], []
    for tab in (False, True):
        st = state()
        try:
            secretmask.MAX_DIGESTS = 2
            st.mask_message(say(*keys), None, 1, None, **({"tab_pids": {5}, "tab_only": True} if tab else {}))
        finally:
            secretmask.MAX_DIGESTS = most
        for v in keys:
            st.release(hid_of(st, v))
        on = st.shielded(9) and not st.held()
        st.windows_listed([7], pids={7: 9})        # (browser 5 gone)
        st.mask_message(say("nothing"), 7, 1, None, whole=True)
        st.windows_listed([7], pids={7: 9})
        out.append((on, st.shielded(9)))
        st.release(None)
        out[-1] += (st.any_shield(),)
    check("a value past what every window's display keeps stays on it when each handle is released: until its browser is "
          "gone, for a tab's, else until --all (reads can't look for it)", out == [(True, True, False), (True, False, False)],
          out)
    # Taken on purpose somewhere else.
    out = []
    for how in ("handle", "field"):
        st = state()
        st.mask_message(say(AKID), 7, 1, None)
        st.release(None)
        if how == "handle":
            st.mask_message(say(AKID), 8, 1, None)
            quiet = st.mask_message(say(AKID), 7, 1, None)[0] == 0
            st.mark_captured(hid_of(st, AKID), "app/KEY", AKID)
        else:
            quiet = True
            st.register(AKID, 8, 1, None, "a value from the field")
        n, _made, _new = st.mask_message(say(AKID), 7, 1, None)
        out.append((how, quiet, n, st.shielded(7)))
    check("a released value captured from another window is held in the first one again too",
          out == [("handle", True, 1, True), ("field", True, 1, True)], out)
    st = state()
    st.mask_message(say(AKID), None, 1, None)
    st.windows_listed([7])
    st.mask_message(say("nothing"), 7, 1, None, whole=True)
    st.register("correct horse battery", None, 1, None, "a value from the clipboard")
    st.windows_listed([7])
    check("a value taken from no one window needs every window read again", None in st.displays, st.status())
    # A handle past its time isn't live, though nothing has swept it yet.
    st = state()
    st.mask_message(say(AKID), 7, 1, None)
    hid = hid_of(st, AKID)
    clk[0] = 301.0
    gone, _e, _f = st.release(hid)
    check("a handle past its time can't be released (it isn't live)", gone == [] and not st.released, gone)
    # What a release can't keep masked afterwards it doesn't release; a control character isn't one of those.
    out = []
    for v in ("abc\x08defghij", "abc\\bdefghij", "abc\x7fdefghij", 'C:\\new\\"x"\nthe end of it'):
        st = state()
        st.register(v, 7, 1, None, "a value from the field")
        gone, _e, why = st.release(None)
        shows = [v, json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1], secretmask._unescape(v)]
        reads = [say(x) for x in shows]
        n = sum(st.mask_message(m, 7, 1, None)[0] for m in reads)
        out.append((len(gone), why, n, [x for x, m in zip(shows, reads) if x in m["result"]["content"][0]["text"]],
                    st.held() or st.any_shield()))
    check("a released value that holds a control character (or its escape) stays masked in its window, raw or escaped",
          out == [(1, None, 0, [], False)] * 4, out)
    st = state()
    st.register("abc\x08def\tghij", 7, 1, None, "a value from the field")
    st.release(None)
    st.register("abc\x08def\nghij", 8, 1, None, "a value from the field")
    check("...and taken on purpose elsewhere in another form (one with the same words on one line), it's held again there",
          not st.released and not st._released_in, st.released)
    st, long_value = state(), "one two, " * 8000
    st.register(long_value, 7, 1, None, "a value from the clipboard")
    st.mask_message(say(AKID), 7, 1, None)
    before = sorted(st.handles)
    one, every = st.release(hid_of(st, long_value)), st.release(None)
    m = say(long_value)
    n, _made, _new = st.mask_message(m, 7, 1, None)
    check("a value too long to be found again isn't released, nor with --all: refused, nothing released, all of it held",
          one[:2] == every[:2] == ([], []) and all("nothing was released" in x[2] and "metacomputer hub stop" in x[2]
                                                   for x in (one, every)) and "this one" in one[2]
          and sorted(st.handles) == before and not st.released and st.shielded(7) and n == 1 and long_value not in dumps(m),
          (one, every, st.status()))
    gone, _e, why = st.release(hid_of(st, AKID))
    check("...another one in that window still is", len(gone) == 1 and why is None and not st.mask_message(
        say(AKID), 7, 1, None)[0], (gone, why))
    st, vals, why = state(), [], None
    while why is None and len(vals) < 64:
        vals.append(f'k{len(vals):03d}"q-' + "x" * (97 * len(vals)) + "\r\nline\\two")
        st.register(vals[-1], 7, 1, None, "a value from the field")
        gone, _e, why = st.release(hid_of(st, vals[-1]))
    reads = [say(json.dumps(v)[1:-1], v) for v in vals]
    n = [st.mask_message(m, 7, 1, None)[0] for m in reads]
    check("...nor one past the lengths the hub can look for in one window: those released before it stay masked there",
          4 < len(vals) < 64 and why and "nothing was released" in why and len(st.released) == len(vals) - 1
          and n[:-1] == [0] * (len(vals) - 1) and n[-1] and [x.value for x in st.handles.values()] == vals[-1:]
          and not any(v in m["result"]["content"][0]["text"] for v, m in zip(vals, reads)), (len(vals), why, n))
    named = secretmask.for_this_computer
    try:
        secretmask.for_this_computer = lambda t: t.replace("`metacomputer ", "`metacomputer --vm second ")
        st = state()
        st.mask_message(say(AKID), None, 1, None)
        why = st.why()
    finally:
        secretmask.for_this_computer = named
    check("the owner's commands in a refusal name the computer when a bare one would reach another",
          "`metacomputer --vm second secrets held`" in why and "`metacomputer --vm second secrets release --all`" in why
          and "`metacomputer secrets release" not in why, why)
    import owners
    lab, kept = os.path.join(TD, "lab-names"), (owners.LAB, {k: os.environ.get(k) for k in ("MCOMP_VM_NAME", "MCOMP_CONFIG")})
    os.makedirs(os.path.join(lab, "config", "vms"), exist_ok=True)
    says = []
    try:
        owners.LAB = lab
        os.environ.update(MCOMP_VM_NAME="second", MCOMP_CONFIG=os.path.join(lab, "config", "vms", "second.env"))
        for default in (None, "second", "third"):
            if default:
                with open(os.path.join(lab, "config", "default-vm"), "w") as f:
                    f.write(default + "\n")
            says.append(secretmask.for_this_computer("`metacomputer secrets held`"))
    finally:
        owners.LAB = kept[0]
        for k, x in kept[1].items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    check("...as the default computer is when it's said, though it changed since the hub started", says == [
        "`metacomputer --vm second secrets held`", "`metacomputer secrets held`", "`metacomputer --vm second secrets held`"], says)
    import release_model
    bad = release_model.differences()
    check("300 random sequences of reads, batches, tab calls, lists, releases and captures leave on display, held and "
          "waited for just what a plain model of them says (tests/release_model.py)", not bad, bad[:2])


PHRASE = 'Pa"ss\\phrase of\nthe "tests'            # (no detector finds it, and it has other forms)
PHRASE_ESC = json.dumps(PHRASE)[1:-1]
PHRASE_NA = PHRASE + " d'\u00e9t\u00e9"                 # (...more of them when it isn't all ASCII)


def taken_form_checks():
    """A value a --from capture took, in every form a read can show it in, for as long as something needs it found
    (secretmask CaptureState.taken), on the state alone."""
    print("# a value a --from capture took stays masked in every form a read shows it in, for as long as it could show")
    clk = [0.0]
    A, B, C = "https://a.example", "https://b.example", "https://c.example"
    HID = secretmask.MASK

    def state():
        clk[0] = 0.0
        return secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: clk[0])

    def row(v):
        return {"result": {"content": [{"type": "text", "text": f'- [4] text "Phrase" value="{v}"'}]}}

    def took(st, v=PHRASE, window=7, site=None):
        return st.register(v, window, 1, site, "a value from the field")

    def shown(st, v, window=7, site=None, **kw):
        """What a read of window that shows v gives for it."""
        m = row(v)
        st.mask_message(m, window, 1, site, **kw)
        return m["result"]["content"][0]["text"][len('- [4] text "Phrase" value="'):-1]
    one = PHRASE.replace("\n", " ")
    shows = {"as it is": PHRASE, "escaped, as in a tree's row": PHRASE_ESC, "on one line": one,
             "escaped, on one line": json.dumps(one)[1:-1], "with CRLF": PHRASE.replace("\n", "\r\n"),
             "escaped twice, as a tree's row inside JSON text": json.dumps(PHRASE_ESC)[1:-1],
             "in ASCII": json.dumps(PHRASE_NA)[1:-1], "in ASCII, escaped twice": json.dumps(json.dumps(PHRASE_NA)[1:-1])[1:-1]}
    of = {name: PHRASE_NA if "ASCII" in name else PHRASE for name in shows}
    st = state()
    before = {name: shown(st, v) for name, v in shows.items()}
    hs = {v: took(st, v) for v in (PHRASE, PHRASE_NA)}
    got = {name: shown(st, v) for name, v in shows.items()}
    check("a value no detector finds shows as it is until a --from capture takes it, then as that one handle in every form "
          "a read can show it in: " + "; ".join(shows), before == shows and len(st.handles) == 2
          and got == {name: hs[of[name]].text() for name in shows}, got)
    boxes = {name: [f"out: {v} ."] for name, v in shows.items()}
    own = {name: [f"why: {v} ."] for name, v in shows.items()}
    for b in boxes.values():
        st.mask_texts(b)
    for b in own.values():
        st.scrub(b)
    check("...in what `sh` and `inspect` pass on, and in the hub's own answers", all(
        boxes[n] == [f"out: {hs[of[n]].text()} ."] and own[n] == [f"why: {hs[of[n]].text()} ."] for n in shows), (boxes, own))
    st = state()
    took(st)
    clk[0] = 250.0
    n, _made, _newly = st.mask_message(row(PHRASE_ESC), 7, 1, None, whole=True)
    clk[0] = 500.0
    st.sweep()
    check("a whole read that shows only its escaped form keeps it held and its window on display", n == 1 and st.held()
          and st.shielded(7), st.status())
    st.mask_message(row("nothing"), 7, 1, None, whole=True)
    check("...and one that shows no form of it ends the display", not st.shielded(7), st.status())

    # In another window, and from no window: the same handle, still its own window's and site's.
    st = state()
    h = took(st, site=A)
    r8, r0 = shown(st, PHRASE_ESC, 8, B), shown(st, PHRASE_ESC, None)
    check("another window's read that shows its escaped form masks it with the same handle, which stays its own window's "
          "and site's; that window goes on display too", r8 == r0 == h.text() and (h.window, h.site) == (7, A)
          and st.shielded(8) and len(st.handles) == 1, (r8, r0, st.status()))

    # Its own window once it shows another site: a handle of that site, and what follows from there.
    st = state()
    h = took(st, site=A)
    first = shown(st, PHRASE_ESC, 7, B, seq=st.next_seq())
    st.saw_site(7, B)
    new = next(iter(st.handles.values()))
    again = {name: shown(st, v, 7, B, whole=True) for name, v in shows.items() if of[name] == PHRASE}
    check("a read of its window that shows another site and only its escaped form gives the value a handle of that site, "
          "the one before gone; every later read there masks every form with it, and the window stays on display",
          first == new.text() and (new.value, new.site, h.value) == (PHRASE, B, "") and len(st.handles) == 1
          and set(again.values()) == {new.text()} and st.shielded(7), (first, again, st.status()))
    asked = st.next_seq()
    st.saw_site(7, B, seq=st.next_seq())
    late = [shown(st, PHRASE_ESC, 7, A, seq=asked)]
    live = list(st.handles) == [new.hid]
    asked = st.next_seq()
    st.saw_site(7, C, seq=st.next_seq())
    late.append(shown(st, PHRASE_ESC, 7, B, seq=asked))
    check("...a late reply of a page it no longer shows has the form masked with no handle's name, its handle live or not",
          late == [HID, HID] and live and not st.handles and st.shielded(7), (late, st.status()))
    was = shown(st, PHRASE_ESC, 7, C, whole=True), shown(st, PHRASE_ESC, 8, None, whole=True)
    on = st.shielded(7) and st.shielded(8)
    raw = shown(st, PHRASE, 8, None)
    check("a value whose handle went with its page is masked in every form all the same, in its window and in any other, "
          "each on display; as it is, it gets a fresh handle, a captured value's", was == (HID, HID) and on
          and len(st.handles) == 1 and next(iter(st.handles.values())).text() == raw
          and next(iter(st.handles.values())).found_by() == "a --from capture", (was, raw, st.status()))

    # Its handle expired, or pushed out for newer captures: looked for while a window that showed it is on display.
    st = state()
    took(st)
    clk[0] = 301.0
    gone, texts, own = shown(st, PHRASE_ESC), [f"{PHRASE_ESC} {PHRASE}"], [f"{PHRASE_ESC} {PHRASE}"]
    st.mask_texts(texts)
    st.scrub(own)
    check("...and one whose handle expired, in what `sh` and `inspect` pass on and the hub's own answers too", gone == HID
          and texts == own == [f"{HID} {HID}"] and not st.held() and st.shielded(7), (gone, texts, own, st.status()))
    st.mask_message(row("nothing"), 7, 1, None, whole=True)
    late = shown(st, PHRASE_ESC)
    kept = repr([st.taken, st._taken_idx])
    check("once no handle holds it, no window that showed it is on display and nothing released it, the hub forgets it",
          not st.any_shield() and late == PHRASE_ESC and not st.taken and not any(st._taken_idx), (late, kept))
    keep, bad = secretmask.MAX_DIGESTS, []
    try:
        secretmask.MAX_DIGESTS = 1                      # (a display past what it can keep: it may have seen anything)
        for window in (8, None):
            st = state()
            shown(st, AKID, window)
            took(st)
            shown(st, PHRASE_ESC, window)
            st.mask_message(row("nothing"), 7, 1, None, whole=True)
            clk[0] = 301.0
            out = shown(st, PHRASE_ESC, window)
            if out != HID or st.held():
                bad.append((window, out))
    finally:
        secretmask.MAX_DIGESTS = keep
    check("...never while a display that saw more than it can keep digests of is on, a window's or every window's", not bad, bad)

    def during(act, call):
        """What call gives when act happens while its message is being searched."""
        real, todo = secretmask.find_held, [act]

        def meanwhile(*a, **k):
            while todo:
                todo.pop()()
            return real(*a, **k)
        secretmask.find_held = meanwhile
        try:
            return call()
        finally:
            secretmask.find_held = real
    st, st2, texts = state(), state(), [PHRASE_ESC]
    got = during(lambda: took(st), lambda: shown(st, PHRASE_ESC, 8))
    during(lambda: took(st2), lambda: st2.mask_texts(texts))
    check("a value captured while a message that shows its escaped form is being searched is masked in it, in a read and in "
          "what `sh` passes on", got == next(iter(st.handles.values())).text() and st.shielded(8)
          and texts == [next(iter(st2.handles.values())).text()], (got, texts))
    st = state()
    took(st)
    clk[0] = 301.0
    got = during(lambda: st.mask_message(row("nothing"), 7, 1, None, whole=True), lambda: shown(st, PHRASE_ESC, 8))
    check("one the hub forgets while a message that shows it is being searched is masked in it, and looked for again",
          got == HID == shown(st, PHRASE_ESC, 8) and st.shielded(8) and not st.shielded(7), (got, st.status()))
    st = state()
    first, second = (took(st, f"{PHRASE}{i}") for i in range(2))
    for i in range(2, secretmask.MAX_STICKY):
        took(st, f"{PHRASE}{i}")
    shown(st, PHRASE_ESC + "0")
    took(st, "one more of them")
    out = shown(st, PHRASE_ESC + "1")
    check("a value a read showed in another form isn't the one pushed out for a new one; the one that is stays masked",
          first.hid in st.handles and second.hid not in st.handles and len(st.handles) == secretmask.MAX_STICKY
          and out == HID, (out, st.status()))
    short = secretmask.other_forms("abcdef\r\n")
    check("a form shorter than any value a capture takes isn't looked for", "abcdef\n" in secretmask.forms(
        "abcdef\r\n", known=True) and short and min(map(len, short)) >= secretmask.MIN_REGISTERED, short)

    # Released: quiet in the window it was released in, held as before in any other, whatever form shows.
    st = state()
    h = took(st)
    st.release(h.hid)
    here = [shown(st, v, 7, None, whole=True) for v in (PHRASE_ESC, PHRASE)]
    quiet = not st.any_shield() and not st.handles
    there = shown(st, PHRASE_ESC, 8, None)
    check("a captured value the owner released stays masked there in every form with no new hold; another window that shows "
          "it, escaped even, has it masked and goes on display", here == [HID, HID] and quiet and there == HID
          and st.shielded(8) and not st.shielded(7), (here, there, st.status()))
    texts = [f"{PHRASE_ESC} {PHRASE}"]
    st.mask_texts(texts)
    check("...and what `sh` and `inspect` pass on has it masked", texts == [f"{HID} {HID}"], texts)
    st.begin(7, None, 600)
    esc, raw = shown(st, PHRASE_ESC), shown(st, PHRASE)
    check("...and a --begin shield begun there later never shows its escaped form; as it is, it's held again", esc == HID
          and [x.text() for x in st.handles.values()] == [raw], (esc, raw, st.status()))
    names = repr([st.taken, st._taken_idx, st.released, st._released_in, st.displays])
    check("what the hub keeps of a captured value past its handles is digests: never the value, nor a form of it",
          st.taken and not any(v in names or repr(v)[1:-1] in names for v in shows.values()))

    # The hub's own read for a capture gets each place's text back as that place shows it.
    st = state()
    h = took(st)

    def lent(*texts, many=1):
        """What the hub's own read for a capture makes of each text, and how many handles it was lent."""
        with st.lending():
            box = [row(" | ".join([t] * many)) for t in texts]
            for m in box:
                st.mask_message(m, 7, 1, None, capture=True)
            said = [m["result"]["content"][0]["text"] for m in box]
            back = [st.unmask(x, strict=True) for x in said]
            loans = len(st.loans)
        return back == [row(" | ".join([t] * many))["result"]["content"][0]["text"] for t in texts], loans, said
    ok, loans, said = lent(PHRASE_ESC, PHRASE)
    check("the hub's own read for a capture gives back what each field shows, the escaped form as it is (and only while "
          "that capture runs)", ok and loans == 1 and PHRASE_ESC not in said[0] and st.unmask(said[0], strict=True) is None
          and not st.loans and not st._lent and len(st.handles) == 1, (said, loans))
    ok, loans, _said = lent(PHRASE_ESC, many=secretmask.MAX_HANDLES + 36)
    check("...however often the page shows it (one loan for each text, not each place)", ok and loans == 1, (ok, loans))
    st.release(h.hid)
    ok, loans, said = lent(PHRASE_ESC, PHRASE)
    check("...and after the owner released it: any form of it can be captured again on purpose", ok and loans == 2
          and not st.handles and not any(v in x for x in said for v in (PHRASE_ESC, PHRASE)), (ok, loans, said))
    # A form the detectors find is a value of its own, as before: what its place shows is what a capture of it stores.
    st = state()
    pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\n-----END PRIVATE KEY-----"
    h = took(st, pem)
    hid = handle_in(shown(st, json.dumps(pem)[1:-1]))
    check("a form a detector finds by itself keeps a handle of its own", hid not in (None, h.hid)
          and st.handles[hid].value == json.dumps(pem)[1:-1], (hid, h.hid))

    # What it can take, and how many.
    st = state()
    st._salt = b"s" * 32
    fits, over = "\x01" * secretmask.MAX_VALUE, "\u00e9" * (secretmask.MAX_VALUE // 2) + "x"
    whys = {"short": st.cant_take("abcdefg"), "8": st.cant_take("abcdefgh"), "fits": st.cant_take(fits),
            "over": st.cant_take(over)}
    vault = int(re.search(r"let maxCaptureBytes = (\d+)", open(os.path.join(LAB, "vault", "Capture.swift")).read()).group(1))
    check("a --from capture takes 8 characters to as many bytes as the vault stores, and every form of any of those is one "
          "the hub can look for", whys["8"] is None is whys["fits"] and "shorter than 8" in whys["short"]
          and f"longer than the {vault} bytes" in whys["over"] and vault == secretmask.MAX_VALUE and all(
              max(map(len, secretmask.forms(c * (secretmask.MAX_VALUE // len(c.encode())), known=True)))
              <= secretmask.MAX_DIGEST_VALUE for c in ("\x01", "\n", '"', "\\", "\u00e9", "\U0001f600", "\u27e6")), whys)
    for i in range(secretmask.MAX_TAKEN):
        took(st, f"{PHRASE}{i}")
    full, known = st.cant_take(PHRASE), st.cant_take(PHRASE + "7")
    leaks = [i for i in range(secretmask.MAX_TAKEN) if PHRASE_ESC in shown(st, f"{PHRASE_ESC}{i}")]
    st.mask_message(row("nothing"), 7, 1, None, whole=True)
    check(f"it looks for {secretmask.MAX_TAKEN} of them at most, one it knows already aside: none is forgotten while it could "
          "show, another is refused with what to do, and reads that show none make room", known is None and not leaks
          and f"already looks for {secretmask.MAX_TAKEN} captured values" in (full or "") and PHRASE[:4] not in full
          and "hub stop" in full and st.cant_take(PHRASE) is None, (full, known, leaks[:3]))
    st = state()
    for i in range(secretmask.MAX_TAKEN):
        took(st, f"{PHRASE}{i}", window=8 if i else 7)
    took(st, f"{PHRASE}0")                  # (seen last: its handle is one of those kept)
    st.mask_message(row("nothing"), 7, 1, None, whole=True)     # (7 shows it no more: only that handle holds it)
    full, clk[0] = st.cant_take(PHRASE), clk[0] + st.ttl
    check("...one that only an expired handle held takes no place", "already looks for" in (full or "")
          and st.cant_take(PHRASE) is None and len(st.taken) == secretmask.MAX_TAKEN - 1, (full, len(st.taken)))
    st.close()
    check("the hub ends: nothing is looked for any more", not st.taken and not st.handles and not st._taken_now()[2])
    check("a value the hub never took is shown as it is", shown(state(), PHRASE_ESC) == PHRASE_ESC)


def last_place_checks():
    print("# two --from captures at the same moment, with room for one more value")
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws["29"] = {"pid": 65, "app": "editor", "title": "Codes", "url": CONSOLE + "/codes", "selection": None,
                "rows": [("text", "One", "plainvalue-" + "one-1234"), ("text", "Other", "plainvalue-" + "other-567")]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none"))
    st, both, cant_take = r.hub.capture, threading.Barrier(2), r.hub.capture.cant_take
    for i in range(secretmask.MAX_TAKEN - 1):
        st.register(f"{PHRASE}{i}", 7, 1, CONSOLE, "a value from the field")

    def looks(value):
        why = cant_take(value)
        try:
            both.wait(3)                    # (for the other one's look, when it can come before this one's place is taken)
        except threading.BrokenBarrierError:
            pass
        return why
    st.cant_take = looks

    def capture(field):
        return jres(cli(dict(r.env), "--from", "field", "--role", "text", "--name", field, "--window-id", "29", "--pid", "65",
                        "--as", "proj/" + field.upper(), "--json")).get("reason") or ""
    try:
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            said = list(ex.map(capture, ("One", "Other")))
        check("one is taken, the other refused: the hub never looks for more than it says", len(st.taken) == secretmask.MAX_TAKEN
              and sum("already looks for" in x for x in said) == 1, (len(st.taken), said))
    finally:
        r.stop()
        base_world()


def owner_hold_checks():
    print("# what holds the computer, in every refusal; the owner's held and release")
    import capture as capture_cli
    import capture_gate
    base_world()
    # (a vault folder of its own, with no capture rule: the console's reads aren't masked at full strength here)
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none"))
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    saved_peer = capture_requests.owner_terminal_peer
    try:
        g = h.call("get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        s_hid, a_hid = handle_in(g.text, "Secret access key"), handle_in(g.text, "Access key ID")
        # (these reads aren't in `outputs`: off a rule's site the console's unlabelled string isn't a key, by design)
        check("the console's key and labelled value are handles in the read", SECRET not in g.text and AKID not in g.text
              and s_hid and a_hid, g.text[:300])
        check("a read that withholds the screenshot says what holds it: each handle, its kind and rule, its age, when it "
              "ends, and the owner's commands", "What holds it:" in g.text and f"{s_hid}, a labelled secret (a label "
              "nearby) found 0 s ago in window" in g.text and "an access key ID (a known format)" in g.text
              and "held while reads show it" in g.text and "metacomputer secrets held" in g.text
              and "metacomputer secrets release HANDLE" in g.text, g.text[:900])
        z = h.call("zoom", {"pid": 50, "window_id": W_CONSOLE, "x1": 0, "y1": 0, "x2": 10, "y2": 10})
        sc = h.call("run_script", {"script": "x"})
        check("...and so do the refusals (a zoom, a script)", z.is_error and sc.is_error and "What holds it:" in z.text
              and "What holds it:" in sc.text and "metacomputer secrets release" in sc.text, (z.text[-500:], sc.text[-500:]))
        genv = dict(renv, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-gate"),
                    MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey3", "action-log"))
        rg = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "check", "--what", "metacomputer get"],
                            capture_output=True, text=True, env=genv, timeout=60, stdin=subprocess.DEVNULL)
        outputs.append(rg.stderr)
        qenv = dict(genv, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-quiet"))
        rq = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "check", "--no-record", "--what", "a task's copy"],
                            capture_output=True, text=True, env=qenv, timeout=60, stdin=subprocess.DEVNULL)
        check("a check the task watcher repeats is refused alike and leaves nothing in the action log", rq.returncode == 3
              and not glob.glob(os.path.join(TD, "actions-quiet", "**", "*.jsonl"), recursive=True), (rq.returncode, rq.stderr))
        glog = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "actions-gate", "**", "*.jsonl"), recursive=True))
        check("...and with ACTION_LOG=on it's in the signed action log (capture_refused: what, and what held it)",
              "capture_refused" in glog and "metacomputer get" in glog and not any(v in glog for v in VALUES), glog[-300:])
        check("`get`'s refusal (capture_gate check) says what holds it and what the owner can run",
              rg.returncode == 3 and "What holds it:" in rg.stderr and "a labelled secret (a label nearby)" in rg.stderr
              and "metacomputer secrets held" in rg.stderr, rg.stderr[-600:])
        info = {}
        texts, _n = capture_gate.mask_text([f"out {UNLABELLED} erdos-504-FG-TASK3-claude.zip"], env=renv, info=info)
        check("`sh`'s masking says when every long random string was masked, and why (for the note under the output)",
              info.get("strong") is True and "What holds it:" in (info.get("why") or "") and UNLABELLED not in texts[0]
              and "erdos-504-FG-TASK3-claude.zip" in texts[0], (info, texts))
        for args in (["--held"], ["--release", s_hid], ["--release-all"]):
            c = cli(dict(renv), *args, "--json")
            check(f"`secrets {' '.join(args).lstrip('-').replace('release-all', 'release --all')}` outside the owner's "
                  "terminal (an agent, a script): refused by the command, nothing changed", c.returncode == 2
                  and "only the owner" in c.stderr and "secrets capture --status" in c.stderr and r.hub.capture.held(),
                  (c.returncode, c.stderr[-300:]))
        with mcomp_sdk.Hub(env=renv, kind="call", timeout=30) as hc:
            res = hc.request("metacomputer/capture", {"action": "release", "handle": "--all"}, timeout=30) or {}
        check("...and the hub refuses a release from a process not at the owner's terminal (the CLI's check skipped)",
              res.get("status") == "denied" and "only the owner" in res.get("reason", "") and r.hub.capture.held(), res)
        tbl = {500: (400, "python3"), 400: (300, "-zsh"), 300: (1, "login")}
        peer = capture_requests.owner_terminal_peer
        check("the hub's owner check: a process at a terminal with no agent above it passes; none without a terminal, "
              "under an agent session, or whose ancestry can't be read whole",
              peer(500, tbl, lambda p: "ttys001") and not peer(500, tbl, lambda p: "??")
              and not peer(500, tbl, lambda p: "")
              and not peer(500, {500: (400, "python3"), 400: (350, "-zsh"), 350: (300, "claude"), 300: (1, "login")},
                            lambda p: "ttys001")
              and not peer(500, {500: (400, "python3"), 400: (300, "-zsh")}, lambda p: "ttys001"))
        check("...nor an agent session itself, run straight from a terminal",
              not peer(500, {500: (400, "claude"), 400: (300, "-zsh"), 300: (1, "login")}, lambda p: "ttys001"))
        nottty = subprocess.Popen(["sleep", "30"], start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            check("the hub's owner check fails closed: a process with no terminal, no process, a bad pid",
                  not capture_requests.owner_terminal_peer(nottty.pid) and not capture_requests.owner_terminal_peer(None)
                  and not capture_requests.owner_terminal_peer(True) and not capture_requests.owner_terminal_peer(1)
                  and not capture_requests.owner_terminal_peer(99999999))
        finally:
            nottty.kill()
            nottty.wait()
        capture_requests.owner_terminal_peer = lambda pid: True        # (as at the owner's own terminal)
        with mcomp_sdk.Hub(env=dict(renv, MCOMP_KEY_GUARD="off"), kind="status", timeout=30) as hs:
            res = hs.request("metacomputer/capture", {"action": "held"}, timeout=30) or {}
            ended = hs.request("metacomputer/capture", {"action": "end"}, timeout=30) or {}
        check("...asked over a status connection, which a hub on other settings answers without a restart (its values "
              "stay); nothing else that changes anything is", len(res.get("handles") or []) >= 2 and r.hub.capture.held()
              and ended.get("ok") is False and "can only read" in ended.get("reason", ""), (res, ended))
        saved_env = {k: os.environ.get(k) for k in renv}
        os.environ.update({k: v for k, v in renv.items() if isinstance(v, str)})
        try:
            mine = capture_cli.owner_request({"action": "held"})
            os.environ["MCOMP_KEY_GUARD"] = "off" if renv.get("MCOMP_KEY_GUARD") != "off" else "on"
            other = capture_cli.owner_request({"action": "held"})
            os.environ["MCOMP_MCP_HUB"] = "off"
            off = capture_cli.owner_request({"action": "release", "handle": "--all"})
            os.environ["MCOMP_MCP_HUB"] = "on"
            os.environ["MCOMP_RUN_DIR"] = os.path.join(TD, "run-none")
            none = capture_cli.owner_request({"action": "held"})
        finally:
            os.environ.pop("MCOMP_KEY_GUARD", None)
            os.environ.pop("MCOMP_MCP_HUB", None)
            for k, x in saved_env.items():
                os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
        check("the command asks so too: other settings than the hub's list the same handles, and drop none",
              mine.get("ok") and {x["handle"] for x in mine["handles"]} == {x["handle"] for x in other.get("handles") or []}
              and r.hub.capture.held(), (mine, other))
        check("...with MCP_HUB=off it says it can't reach what the clients hold, never that nothing is held; with no hub "
              "running it says so and starts none", off.get("ok") is False and "MCP_HUB=off" in off.get("reason", "")
              and none.get("ok") and "no hub runs" in none.get("note", "") and not os.path.exists(os.path.join(TD, "run-none", "hub")),
              (off, none))
        with mcomp_sdk.Hub(env=renv, kind="call", timeout=30) as hc:
            held = hc.request("metacomputer/capture", {"action": "held"}, timeout=30) or {}
            hs_ = {x.get("handle"): x for x in held.get("handles") or []}
            check("held (the owner's): each handle with its kind, the rule that found it, its window, age and expiry; never "
                  "a value", held.get("ok") and hs_.get(s_hid, {}).get("found_by") == "a label nearby"
                  and hs_.get(a_hid, {}).get("found_by") == "a known format"
                  and all(isinstance(x.get("age_s"), int) and x.get("window_id") == W_CONSOLE for x in hs_.values())
                  and not any(v in dumps(held) for v in VALUES), held)
            one = hc.request("metacomputer/capture", {"action": "release", "handle": s_hid}, timeout=30) or {}
            check("release HANDLE ends that hold now (said with its kind and rule), the others stay",
                  one.get("ok") and [x.get("handle") for x in one.get("released") or []] == [s_hid]
                  and one["released"][0].get("found_by") == "a label nearby"
                  and s_hid not in {x.hid for x in r.hub.capture.handles.values()} and r.hub.capture.held(), one)
            bad = hc.request("metacomputer/capture", {"action": "release", "handle": "hzzzzzz"}, timeout=30) or {}
            junk = hc.request("metacomputer/capture", {"action": "release", "handle": "rm -rf"}, timeout=30) or {}
            check("...a handle that isn't live, or isn't a handle: refused", bad.get("status") == "denied"
                  and junk.get("status") == "error", (bad, junk))
            allr = hc.request("metacomputer/capture", {"action": "release", "handle": "--all"}, timeout=30) or {}
            check("release --all ends every hold and every window's display: nothing is held or shown",
                  allr.get("ok") and allr.get("held") is False and allr.get("shielded") is False
                  and not r.hub.capture.held() and not r.hub.capture.any_shield(), allr)
        rg = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "check", "--what", "metacomputer get"],
                            capture_output=True, text=True, env=renv, timeout=60, stdin=subprocess.DEVNULL)
        check("...so `get` goes ahead again", rg.returncode == 0, rg.stderr)
        g = h.call("get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        check("...and a read that shows the released values again in that window masks them but makes no new hold or "
              "display", SECRET not in g.text and AKID not in g.text and not r.hub.capture.held()
              and not r.hub.capture.any_shield(), [x.kind for x in r.hub.capture.handles.values() if x.value])
        hubtext = "".join(open(f, errors="replace").read() for f in glob.glob(os.path.join(TD, "logs", "*")) if os.path.isfile(f))
        check("the hub's log records each release (handle, kind, rule, window), never a value",
              f"released {s_hid} at the owner's terminal: a labelled secret, found by a label nearby" in hubtext
              and not any(v in hubtext for v in VALUES), hubtext[-400:])
    finally:
        capture_requests.owner_terminal_peer = saved_peer
        h.close()
        r.stop()
    print("# a release: read again in its window it holds nothing; another window, a new hub, the cap")
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET} and {AKID}"}]}}, 7, 1,
                    None)
    gone, _ended, full = st.release(None)
    m = {"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET} and {AKID}"}]}}
    n, made, _newly = st.mask_message(m, 7, 1, None, whole=True)
    check("a released value read again in its window: masked, no new hold, no display", len(gone) == 2 and not full
          and SECRET not in dumps(m) and AKID not in dumps(m) and n == 0 and not made and not st.held()
          and not st.any_shield(), (gone, dumps(m), st.status()))
    m = {"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}
    n, made, _newly = st.mask_message(m, 8, 1, None)
    check("...in another window it holds as before", n == 1 and made and st.held() and st.shielded(8), st.status())
    st2 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    _n, made, _newly = st2.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    check("...and a new hub (a restart) holds it again: the releases live only in the hub's memory", made
          and st2.held() and not st2.released)
    st4 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st4.mask_message({"result": {"content": [{"type": "text", "text": f"key {GHP}"}]}}, None, 1, None)
    st4.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    w_hid = next(x.hid for x in st4.handles.values() if x.value == AKID)
    n_hid = next(x.hid for x in st4.handles.values() if x.value == GHP)
    st4.release(w_hid)
    still = st4.shielded(9)
    st4.release(n_hid)
    check("a release of a key read from no one window ends every window's display (one of another window's doesn't)",
          still and not st4.any_shield(), st4.status())
    t5 = [0.0]
    st5 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t5[0])
    st5.mask_message({"result": {"content": [{"type": "text", "text": f"key {GHP}"}]}}, None, 1, None)
    t5[0] = 301.0                         # (its handle's time is up: every window stays on display all the same)
    st5.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    st5.release(next(x.hid for x in st5.handles.values() if x.value == AKID))
    check("...nor does a release of a handle read in one window when no handle read from no one window is live",
          st5.shielded(9) and not st5.held(), st5.status())
    st3 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    for i in range(secretmask.MAX_RELEASED // 32):
        st3.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
            "AK" + "IA" + format(i * 32 + k, "016d") for k in range(32))}]}}, 7, 1, None)
        st3.release(None)
    st3.mask_message({"result": {"content": [{"type": "text", "text": "key AK" + "IA" + "X" * 16}]}}, 7, 1, None)
    gone, _ended, full = st3.release(None)
    check("...the releases are capped: past MAX_RELEASED a release is refused, nothing evicted or released",
          len(st3.released) == secretmask.MAX_RELEASED and not gone and full and "nothing was released" in full
          and st3.held(), (len(st3.released), full))
    release_scope_checks()
    saved = {k: os.environ.get(k) for k in ("MCOMP_ACTION_LOG", "MCOMP_ACTION_LOG_DIR", "MCOMP_ACTION_LOG_KEY")}
    os.environ.update(MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-hold"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey2", "action-log"))
    try:
        capture_cli.log_release({"released": [{"handle": "hk7q2mf", "kind": "a labelled secret",
                                               "found_by": "a label nearby", "window_id": 7}]})
        capture_cli.log_release({"released": [], "ended": ["every window", 9]})
        capture_gate.record_refusal("metacomputer get", True, False, "What holds it: hk7q2mf, a labelled secret")
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    logged = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "actions-hold", "**", "*.jsonl"), recursive=True))
    # (on its own: the calls above ran in one process, in one second)
    os.environ.update(MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-one"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey2", "action-log"))
    try:
        capture_cli.log_release({"released": [{"handle": "hk7q2mg", "kind": "k", "found_by": "x", "window_id": 7}] * 2,
                                 "ended": ["every window", 9]})
        one = glob.glob(os.path.join(TD, "actions-one", "**", "*.jsonl"), recursive=True)
        ver = subprocess.run([PY, os.path.join(LAB, "lib", "actionlog.py"), "verify", *one], capture_output=True, text=True,
                             timeout=60, stdin=subprocess.DEVNULL)
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    check("a release of several holds and windows is one signed file that verifies", len(one) == 1 and ver.returncode == 0
          and "TAMPERED" not in ver.stdout and open(one[0]).read().count('"secrets_release"') >= 4, (ver.stdout, ver.stderr))
    check("the signed action log records a release (handle, kind, rule, window) and a refusal outside the hub (what, why)",
          "secrets_release" in logged and "a label nearby" in logged and '"window_id":7' in logged.replace(': ', ':')
          and "capture_refused" in logged and "metacomputer get" in logged, logged[-600:])
    check("...and a release that only took windows off display is recorded and said, never \"nothing was held\"",
          "off display" in logged and "every window" in logged and "window 9" in logged
          and "nothing was held" not in capture_cli.words({"ok": True, "released": [], "ended": ["every window"]},
                                                          {"action": "release"}), logged[-600:])
    import vm_shell as _vs
    saved_mt, saved_runs = capture_gate.mask_text, mcp_hub.runs_other_code

    def unknown(*_a, **_k):
        raise capture_gate.Unknown("no answer from the metacomputer hub")
    try:
        mcp_hub.runs_other_code = lambda env=None: True
        words = capture_gate.unknown_words(capture_gate.Unknown("no answer from the hub"))
        capture_gate.mask_text = unknown
        out, _n = _vs.masked_streams({}, {"stdout": {"bytes": 3, "sha256": "", "truncated": False, "head": b"abc",
                                                     "tail": b""}})
        check("a hub on older code than this install: the refusal (and `sh`'s withheld output) says to run `hub stop`, "
              "then `hub start`", "metacomputer hub stop" in words and "metacomputer hub start" in words
              and b"metacomputer hub stop" in out["stdout"] and b"abc" not in out["stdout"], (words, out))
        mcp_hub.runs_other_code = lambda env=None: False
        check("...and says nothing of it when the hub runs this code", "hub stop" not in capture_gate.unknown_words(
            capture_gate.Unknown("x")))
    finally:
        capture_gate.mask_text, mcp_hub.runs_other_code = saved_mt, saved_runs
    check("`metacomputer update` doesn't stop a hub on older code that holds a key a site made (not idle)",
          mcp_hub.idle_reason({"clients": [], "driver": {"pending": 0, "left_running": 0}, "recordings": 0, "idle_s": 600,
                               "secrets_held": 1}) and mcp_hub.idle_reason(
              {"clients": [], "driver": {"pending": 0, "left_running": 0}, "recordings": 0, "idle_s": 600,
               "secrets_shown": True}) and mcp_hub.idle_reason(
              {"clients": [], "driver": {"pending": 0, "left_running": 0}, "recordings": 0, "idle_s": 600,
               "secrets_held": 0, "secrets_shown": False}) is None)


# --- review fixes, round 2: placeholders are never captured; a message's own screenshots -------------------------------
W_PH, W_EV = 19, 20


def mask_portions_checks():
    print("# more texts than the hub masks in one request")
    import capture_gate
    import guest_put
    base_world()
    key = GHP
    box = tempfile.mkdtemp(prefix="portions-", dir=TD)
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none"))
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()

    def refused(texts):
        try:
            return not capture_gate.ask({"action": "mask", "texts": texts}, renv)
        except capture_gate.Unknown as e:
            return "up to 64" in str(e)
    try:
        check("the hub masks 64 texts in one request, and refuses 65", not refused(["a"] * 64) and refused(["a"] * 65))
        for n in (64, 65, 200):
            texts = [f"file {i}" for i in range(n - 1)] + [f"file {key}"]
            got = capture_gate.quoted(texts, env=renv)
            check(f"{n} names from the VM are shown, the secret in the last one masked", got[:-1] == texts[:-1]
                  and got[-1].startswith("file ") and got[-1] != capture_gate.NOT_SHOWN and key not in got[-1], (len(got), got[:1]))
        odd = "Zq9x-Lw2pTn8vRb4"                # (no key's format: only its label, in the first text, says what it is)
        got = capture_gate.quoted([f"password={odd}"] + ["file"] * 70 + [f"file {odd}"], env=renv)
        check("...a secret that one of them gives away is masked in all of them", got[1] == "file" and not any(odd in t for t in got), len(got))
        got = capture_gate.quoted(["one", "a " * (5 << 20), "two", "\x01 " * (1 << 19), "é " * (1 << 19), "three"], env=renv)
        check("...one that's too long to ask about isn't shown, the others are", (got[0], got[1], got[2], got[5])
              == ("one", capture_gate.NOT_SHOWN, "two", "three") and capture_gate.NOT_SHOWN not in got[3:], [t[:60] for t in got])
        got = capture_gate.quoted(["é " * (1 << 19)] * 3, env=renv)
        check("...long ones that don't go in one message together are shown", capture_gate.NOT_SHOWN not in got, [t[:60] for t in got])

        # `recordings`, three texts for each video. A description can be long, with a secret where it's cut.
        rec = os.path.join(box, "rec")
        os.makedirs(rec)
        for i in range(25):
            open(os.path.join(rec, f"clip {i}.mp4"), "w").close()
            with open(os.path.join(rec, f"clip {i}.json"), "w") as f:
                json.dump({"task": f"task {i} {key} end" if i else f"task 0 {'x ' * 1990}{key}{key}" + " y" * (1 << 20), "result": "passed"}, f)
        cfg = os.path.join(box, "test.env")
        with open(cfg, "w") as f:
            f.write(f'VM_NAME={renv.get("MCOMP_VM_NAME", "fake-portions-vm")}\nRUN_DIR="{renv["MCOMP_RUN_DIR"]}"\nLOG_DIR="{box}/logs"\n'
                    f'ACTION_LOG=off\nRECORD_DIR="{rec}"\n')
        run = subprocess.run([os.path.join(LAB, "bin", "metacomputer"), "recordings", "25"], env=dict(renv, MCOMP_CONFIG=cfg),
                             capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        rows = [x for x in run.stdout.splitlines() if "/clip " in x]
        check("`metacomputer recordings 25` shows every name and task, their secrets masked", run.returncode == 0 and len(rows) == 25
              and all(f"/clip {i}.mp4  task {i} " in run.stdout for i in range(25)) and run.stdout.count("[passed]") == 25
              and capture_gate.NOT_SHOWN not in run.stdout and key not in run.stdout and max(map(len, rows)) < 1000,
              (run.returncode, len(rows), run.stdout[:600], run.stderr[-300:]))

        # `put` of 65 files, one name taken: the VM a shell on this Mac.
        files, inbox = [os.path.join(box, f"f{i}.txt") for i in range(65)], os.path.join(os.path.realpath(box), "inbox")
        os.makedirs(inbox)
        for p in (*files, os.path.join(inbox, "f64.txt")):
            with open(p, "w") as f:
                f.write("x")
        asked, real, keep = [], capture_gate.ask, dict(os.environ)

        def count(params, *a, **k):
            asked.extend(params.get("texts") or [])
            return real(params, *a, **k)
        capture_gate.ask = count
        os.environ.update(renv)
        try:
            items, _n = guest_put.put(["/bin/sh", "-c"], files, inbox, False, "u")
        finally:
            capture_gate.ask = real
            os.environ.clear()
            os.environ.update(keep)
        check("`put` of 65 files, one renamed: each path is shown, and only the renamed one's is asked about",
              [i["shown"] for i in items] == [f"{inbox}/f{i}.txt" for i in range(64)] + [f"{inbox}/f64 (1).txt"]
              and asked == [f"{inbox}/f64 (1).txt"], ([i["shown"] for i in items][-2:], len(asked)))

        h.call("get_window_state", {"pid": 50, "window_id": W_CONSOLE})          # (the hub holds the console's key now; it has no rules)
        info = {}
        got, n = capture_gate.mask_text(["a word"] * 199 + [f"out {SECRET}"], env=renv, info=info)
        check("what the hub holds is masked in the last of 200 texts too, and it says that it holds something", n >= 1 and len(got) == 200
              and got[0] == "a word" and SECRET not in got[-1] and info.get("strong") is True and "What holds it:" in info.get("why", ""),
              (n, len(got), info))
        got, n = capture_gate.mask_text([f"found {key}"] + ["a word"] * 198 + [f"out {SECRET}"], env=renv)
        check("...its handle stays whole when another text has a key as well", "\u27e6secret h" in got[-1] and "\u27e7" in got[-1]
              and key not in got[0], (got[0][:80], got[-1][:160]))
    finally:
        h.close()
        r.stop()
        base_world()
        shutil.rmtree(box, ignore_errors=True)          # (the stand-in recordings' descriptions hold the key)


def fix2_checks():
    print("# review fixes, round 2: the hub's own words never captured as a key; a message that showed a key loses its "
          "screenshots")
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws[str(W_PH)] = {"pid": 56, "app": "browser", "title": "Copied", "url": CONSOLE + "/copied", "selection": None,
                     "rows": [("text", "API key", secretmask.MASK)]}
    ws[str(W_EV)] = {"pid": 57, "app": "browser", "title": "Many keys", "url": CONSOLE + "/many", "selection": None,
                     "rows": [("text", f"Key {i}", "AK" + "IA" + format(i, "016d")) for i in range(70)]
                     + [("text", "Secret access key", SECRET)]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none3"))
    renv = dict(r.env)
    try:
        # (first, while nothing is on display: this message's own screenshot goes because it showed a key)
        pem = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIE" + "A" * 9000 + "\n-----END PRIVATE KEY-----"
        msg = {"jsonrpc": "2.0", "id": "fix2-1", "result": {"content": [
            {"type": "text", "text": pem}, {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"}]}}
        n, _newly, shots = r.hub.mask_secrets(msg)
        check("a result from no one window that showed a key too long for a handle loses its own screenshot (nothing "
              "stays on display after it)", n >= 1 and shots == 1 and "BEGIN PRIVATE KEY" not in dumps(msg)
              and not any(c.get("type") == "image" for c in msg["result"]["content"]), (n, shots))
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "API key", "--window-id", str(W_PH),
                  "--pid", "56", "--as", "proj/PH_KEY", "--json")
        j = jres(res)
        check("a --from field capture whose value is the hub's own mask (the page shows its words) is refused, never "
              "stored", res.returncode == 2 and "metacomputer's own words" in j.get("reason", ""), (res.returncode, j))
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "Secret access key", "--window-id",
                  str(W_EV), "--pid", "57", "--as", "proj/EV_KEY", "--json")
        j = jres(res)
        check("...and one whose handle was pushed out in the same read (70 other keys) is refused, never its handle's "
              "text", res.returncode == 2 and "a handle the hub no longer holds" in j.get("reason", ""),
              (res.returncode, j))
        check("...and the capture request's own check refuses the hub's words, a handle or its brackets in any value",
              all(capture_requests.placeholder(v) for v in (secretmask.MASK, "x " + secretmask.MASK,
                                                            "⟦secret habcdef2: 20 chars, looks like a key, no site⟧",
                                                            "a⟦b", "c⟧d"))
              and not capture_requests.placeholder(SECRET))
    finally:
        r.stop()
        base_world()


# --- review fixes, round 3: a field with no value; a bracket key's screenshot; what a message newly shows -------------
W_NV = 21


def fix3_checks():
    print("# review fixes, round 3: a field with no value, a bracket key's screenshot, what a message newly shows")
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws[str(W_NV)] = {"pid": 58, "app": "browser", "title": "Empty", "url": CONSOLE + "/empty", "selection": None,
                     "rows": [("text", "API key", None)]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none4"))
    renv = dict(r.env)
    try:
        msg = {"jsonrpc": "2.0", "id": "fix3-1", "result": {"content": [
            {"type": "text", "text": "Secret: token=" + BR25 + "⟦"},
            {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"}]}}
        n, _newly, shots = r.hub.mask_secrets(msg)
        check("a key with the hub's bracket after it: masked through the hub, and its result's screenshot taken out",
              n >= 1 and shots == 1 and BR25 not in dumps(msg), (n, shots, dumps(msg)[:200]))
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "API key", "--window-id", str(W_NV),
                  "--pid", "58", "--as", "proj/NV_KEY", "--json")
        j = jres(res)
        check("a --from field capture of a field with no value says it's empty (not a lost handle)",
              res.returncode == 2 and j.get("reason") == "that field is empty", (res.returncode, j))
        cap = r.hub.capture
        t = [time.time()]
        cap.clock = lambda: t[0]
        r.hub.mask_secrets({"jsonrpc": "2.0", "id": "fix3-2", "result": {"content": [
            {"type": "text", "text": f"key {AKID}"}]}})
        t[0] += 4000.0                  # (its time is up, and no sweep has run yet)
        _n, newly, _s = r.hub.mask_secrets({"jsonrpc": "2.0", "id": "fix3-3", "result": {"content": [
            {"type": "text", "text": f"key {GHP}"}]}})
        check("a key from no one window while every window is still on display (no list of every window since the "
              "last, whatever the time): nothing newly on display, every window still shielded", not newly
              and cap.shielded(99), (newly, cap.status()))
    finally:
        r.stop()
        base_world()


# --- review fixes, round 5: what ends a display, and when; strength from every window a batch names -----------------
def fix5_state_checks():
    print("# review fixes, round 5 (the state): requests' order, popups and new windows, digests, strength, eviction, "
          "the rules file")
    from hubguards import site_secrets
    clean = {"result": {"content": [{"type": "text", "text": "nothing here"}]}}
    key_msg = {"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}

    # G1: what counts as a list of every window
    check("list_windows counts as a list of every window only with no app, no pid, on_screen_only absent or false, "
          "nothing else but a session", site_secrets.unfiltered_list({}) and site_secrets.unfiltered_list(
              {"session": "s", "on_screen_only": False}) and not any(site_secrets.unfiltered_list(a) for a in (
                  {"pid": 0}, {"pid": "0"}, {"app": ""}, {"on_screen_only": 0}, {"on_screen_only": True},
                  {"app": "Firefox"}, {"x": 1})))
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message(copy.deepcopy(key_msg), None, 1, None)
    st.mask_message(copy.deepcopy(key_msg), 7, 1, None)
    st.windows_listed(set())
    st.windows_listed({7, None}, complete=False)
    check("a list that names no window, or one with an entry the hub can't read, ends no display",
          st.shielded(7) and None in st.displays, st.status())

    # audit 2: a read sent before the key, answered after it
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    old = st.next_seq()                                   # (a whole read of 7 on its way)
    st.mask_message(copy.deepcopy(key_msg), 7, 1, None)   # the key shows in 7 (a later request, answered first)
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True, seq=old)
    stale_kept = st.shielded(7)
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    check("a whole read sent before a window showed a key, answered after it, doesn't end its display; one sent after "
          "does", stale_kept and not st.shielded(7), st.status())
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    read_seq = st.next_seq()                              # (a whole read of 7 sent before the key)
    st.mask_message(copy.deepcopy(key_msg), None, 1, None)
    st.windows_listed({7})
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True, seq=read_seq)
    st.windows_listed({7})
    stale_read = None in st.displays
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    list_seq = st.next_seq()                              # (a list sent before the next read...)
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st.windows_listed({7}, seq=list_seq)                  # (...answered after it)
    stale_list = None in st.displays
    st.windows_listed({7})
    check("...and every window's display: a read sent before it started doesn't count, nor does a list sent before the "
          "last read that counted; a list sent after it ends it", stale_read and stale_list and None not in st.displays,
          (stale_read, stale_list, st.status()))

    # audit 3: popups no list shows, windows that appear later
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message(copy.deepcopy(key_msg), 30, 1, None)          # a popover no list ever names
    st.windows_listed({7, 8})
    popup_kept = st.shielded(30)
    st.mask_message(copy.deepcopy(clean), 30, 1, None, whole=True)
    check("a window no list names (a popup) keeps its display through a list; its own whole clean read ends it",
          popup_kept and not st.shielded(30), st.status())
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message(copy.deepcopy(key_msg), None, 1, None)
    st.windows_listed({7})
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st.windows_listed({7, 20})                                    # window 20 opened since
    new_kept = None in st.displays
    st.mask_message(copy.deepcopy(clean), 20, 1, None, whole=True)
    st.windows_listed({7, 20})
    check("a window that appears after the list joins the windows to read: every window's display ends only once it "
          "was read too", new_kept and None not in st.displays, st.status())

    # item 9: digests of what it saw, not anything key-like
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, None, 1, None)
    st.windows_listed({7, 8})
    titles = {"result": {"content": [{"type": "text", "text": f"commit {HEX40} request {UUID} erdos-504-FG-TASK3-"
                                                              f"claude.zip key {AKID}"}]}}
    st.mask_message(titles, 7, 1, None, whole=True)
    t_kept = HEX40 in dumps(titles) and UUID in dumps(titles)
    for h in list(st.handles.values()):
        st.handles.pop(h.hid).value = ""                          # (its handle gone: the digest still knows it)
    shows_it = {"result": {"content": [{"type": "text", "text": f"note {SHORT22} end"}]}}
    st.mask_message(shows_it, 8, 1, None, whole=True)
    blocked = None in st.displays and SHORT22 not in dumps(shows_it) and secretmask.MASK in dumps(shows_it)
    why = st.every_window_words()
    kept = set(st.displays[None]["index"][1])
    st.mask_message(copy.deepcopy(clean), 8, 1, None, whole=True)
    st.windows_listed({7, 8})
    check("every window's display ends on the values it saw: a hash, a UUID, a file's name and another key in a window "
          "don't hold it (nor are the first three masked), the value it saw does (masked, held by no handle), and it ends once neither "
          "window shows it", t_kept and blocked and "window 8 (it showed a value the shield saw)" in why
          and None not in st.displays, (t_kept, blocked, why, st.status()))
    check("...it keeps salted digests, never the values, and drops them when it ends", kept and all(
        isinstance(x, bytes) and len(x) == 32 and SHORT22.encode() not in x for x in kept) and st._dig(SHORT22) in kept
        and None not in st.displays)

    vd0 = os.path.join(TD, "v-rules5s")
    os.makedirs(vd0, exist_ok=True)
    with open(os.path.join(vd0, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    st = secretmask.CaptureState("t", None, vd0, ttl=300, clock=lambda: 0.0)
    st.saw_site(12, CONSOLE)
    st.mask_message({"result": {"content": [{"type": "text", "text": f"created {UNLABELLED}"}]}}, None, 1, None,
                    shows={12})
    other = {"result": {"content": [{"type": "text", "text": f"commit {HEX40} request {UUID}"}]}}
    st.mask_message(other, 7, 1, None, whole=True)
    check("...and a batch on a rule's site that showed a key doesn't make every other window's reads strong: a hash "
          "and a UUID in another window stay as they are", None in st.displays and HEX40 in dumps(other)
          and UUID in dumps(other), dumps(other))

    # G3 and audit 4: strength from every window a batch names, and any --begin for a result from no one window
    vd = os.path.join(TD, "v-rules5")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    st = secretmask.CaptureState("t", None, vd, ttl=300, clock=lambda: 0.0)
    st.saw_site(12, CONSOLE)
    m1 = {"result": {"content": [{"type": "text", "text": f"created {UNLABELLED}"}]}}
    st.mask_message(m1, None, 1, None, bind=7, shows={7, 12})
    st2 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st2.begin(12, None, 600)
    m2 = {"result": {"content": [{"type": "text", "text": f"created {UNLABELLED}"}]}}
    st2.mask_message(m2, None, 1, None, shows={12})
    m3 = {"result": {"content": [{"type": "text", "text": f"clipboard {UNLABELLED}"}]}}
    st2.mask_message(m3, None, 1, None)                             # (a clipboard read: no window named)
    st3 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st3.register("plainvault" + "pass-42-z", 12, 1, None, "a value from the field")
    m4 = {"result": {"content": [{"type": "text", "text": f"created {UNLABELLED}"}]}}
    st3.mask_message(m4, None, 1, None, shows={12})
    check("a batch whose step's window is on a rule's site, under --begin or on display strongly masks an unlabelled "
          "key; and a result from no one window is strong while any --begin is on (the clipboard)",
          all(UNLABELLED not in dumps(m) for m in (m1, m2, m3, m4)), [dumps(m)[:80] for m in (m1, m2, m3, m4)])

    # G2: a handle pushed out earlier in the same message
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    keys = ["AK" + "IA" + format(i, "016d") for i in range(secretmask.MAX_HANDLES + 1)]
    m = {"result": {"content": [{"type": "text", "text": " ".join(keys) + " again " + keys[0]}]}}
    st.mask_message(m, 7, 1, None)
    last = m["result"]["content"][0]["text"].split(" again ")[1]
    h, why = st.take(handle_in(last))
    check("a value whose handle was pushed out earlier in the same message gets a fresh, live handle (its length, "
          "capturable)", h is not None and h.value == keys[0] and f"{len(keys[0])} chars" in last, (why, last))

    # G5: the rules file that can't be read
    st = secretmask.CaptureState("t", None, vd, ttl=300, clock=lambda: 0.0)
    p = os.path.join(vd, secretmask.SITES_FILE)
    good = st.rule_sites() == frozenset([CONSOLE])
    os.chmod(p, 0)
    unreadable = OTHER_SITE in st.rule_sites() and st.strong(9, OTHER_SITE)
    os.chmod(p, 0o600)
    back = st.rule_sites() == frozenset([CONSOLE]) and not st.strong(9, OTHER_SITE)
    with open(p, "w") as fh:
        fh.write("{not json")
    corrupt = OTHER_SITE in st.rule_sites() and st.strong(9, OTHER_SITE)
    with open(p, "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    check("a rules file that can't be read or parsed counts every site as a rule's, never cached (read again once "
          "fixed, whatever its time)", good and unreadable and back and corrupt and st.rule_sites() == frozenset([CONSOLE]),
          (good, unreadable, back, corrupt))


# --- review fixes, round 4: every window's display, a batch's windows, card masks, what's newly shown, the log ------
W_RA, W_RB, W_CARD = 22, 23, 24
CARDKEY = "rec-4242-4242-" + "4242-4242"


def fix4_checks():
    print("# review fixes, round 4: every window's display ends on reads, a batch's windows, card masks never captured, "
          "what a message newly shows, the log on a rule's site")
    base_world()
    world(windows={
        str(W_RA): {"pid": 59, "app": "editor", "title": "Notes A", "url": None, "selection": None,
                    "rows": [("text", "Status", "ready")]},
        str(W_RB): {"pid": 61, "app": "editor", "title": "Notes B", "url": None, "selection": None,
                    "rows": [("text", "Status", "idle")]},
        str(W_CARD): {"pid": 62, "app": "browser", "title": "Recovery", "url": CONSOLE + "/recovery",
                      "selection": CARDKEY, "rows": [("text", "Recovery key", CARDKEY)]}},
          steps_text=f"Secret access key {SECRET}")
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none5"))
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    cap = r.hub.capture
    t = [time.time()]
    cap.clock = lambda: t[0]
    try:
        rs = read(h, "run_steps", {"window_id": W_RA, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        on = cap.status()["on_display"]
        check("a batch for window A whose result shows a key: masked, and window A goes on display itself, with every "
              "window", SECRET not in dumps(rs.raw) and W_RA in on and "every window" in on, on)
        world(steps_text=None)
        t[0] += 301.0
        z = read(h, "zoom", {"pid": 59, "window_id": W_RA, "x1": 0, "y1": 0, "x2": 9, "y2": 9})
        d = read(h, "get_desktop_state", {})
        check("...301 s later (its handle's time is up): a zoom of window A and a desktop screenshot are still refused",
              z.is_error and "zoom isn't taken" in z.text and d.is_error, (z.text[:150], d.text[:150]))
        read(h, "get_window_state", {"pid": 59, "window_id": W_RA, "include_screenshot": False})
        read(h, "get_window_state", {"pid": 61, "window_id": W_RB, "include_screenshot": False})
        before_list = cap.any_shield()
        read(h, "list_windows", {})
        read(h, "get_window_state", {"pid": 59, "window_id": W_RA, "include_screenshot": False})
        read(h, "get_window_state", {"pid": 61, "window_id": W_RB, "include_screenshot": False})
        one_left = cap.any_shield()
        read(h, "get_window_state", {"pid": 62, "window_id": W_CARD, "include_screenshot": False})
        all_read = cap.any_shield()
        read(h, "list_windows", {})
        z2 = read(h, "zoom", {"pid": 59, "window_id": W_RA, "x1": 0, "y1": 0, "x2": 9, "y2": 9})
        check("...whole clean reads before a list of every window don't end it; after a list, it ends once each window "
              "it listed was read whole and clean and a list was sent after those reads", before_list and one_left
              and all_read and not cap.any_shield() and not z2.is_error,
              (before_list, one_left, all_read, cap.status(), z2.text[:150]))

        print("# card masks are the hub's own words: never captured, by any route")
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "Recovery key", "--window-id", str(W_CARD),
                  "--pid", "62", "--as", "proj/CARD_F", "--json")
        j = jres(res)
        check("--from field of a value the card mask rewrote: refused as the hub's own words", res.returncode == 2
              and "own words" in j.get("reason", ""), (res.returncode, j))
        res = cli(dict(renv), "--from", "selection", "--window-id", str(W_CARD), "--pid", "62", "--as", "proj/CARD_S",
                  "--json")
        j = jres(res)
        check("...--from selection", res.returncode == 2 and "own words" in j.get("reason", ""), (res.returncode, j))
        res = cli(dict(renv), "--begin", "--window-id", str(W_CARD), "--json")
        open(os.path.join(STATE, "clipboard"), "w").write(CARDKEY)
        res = cli(dict(renv), "--from", "clipboard", "--window-id", str(W_CARD), "--as", "proj/CARD_C", "--json")
        j = jres(res)
        check("...--from clipboard (inside a --begin shield)", res.returncode == 2 and "own words" in j.get("reason", ""),
              (res.returncode, j))
        cli(dict(renv), "--end", "--json")
        pem = ("-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\n4242 4242 4242 4242\n"
               "-----END PRIVATE KEY-----")
        open(os.path.join(STATE, "clipboard"), "w").write(pem)
        c = read(h, "clipboard_read", {"include_text": True})
        c_hid = handle_in(dumps(c.raw))
        held = next((x.value for x in cap.handles.values() if x.hid == c_hid), "")
        res = cli(dict(renv), c_hid or "hzzzzzz", "--as", "proj/CARD_H", "--json")
        j = jres(res)
        check("...a HANDLE whose value the card mask rewrote first (a private key with a card number in it; read from "
              "the clipboard, it's refused before that: tied to no window)",
              c_hid and "[card number hidden by metacomputer]" in held and res.returncode == 2
              and ("own words" in j.get("reason", "") or "no window or site" in j.get("reason", "")),
              (c_hid, res.returncode, j))
        check("...and the capture request's own check refuses every card mask and the cleared clipboard's words",
              all(capture_requests.placeholder("x" + w + "y") for w in capture_requests.OWN_WORDS))

        print("# what a message newly puts on display, judged under the lock")
        real_find = secretmask.find_values
        for w in list(cap.displays):
            cap.displays.pop(w)

        def with_register(value, **how):
            cap.register("plainvault" + "pass-42-y", W_RB, 61, None, "a value from the field")
            return real_find(value, **how)
        secretmask.find_values = with_register
        try:
            n1, newly1, _s = r.hub.mask_secrets({"jsonrpc": "2.0", "id": "fix4-n1", "result": {"content": [
                {"type": "text", "text": "nothing here"}]}})
        finally:
            secretmask.find_values = real_find
        check("a message that shows nothing doesn't count as newly showing what a capture registered meanwhile",
              n1 == 0 and not newly1 and cap.shielded(W_RB), (n1, newly1))
        r.hub.mask_secrets({"jsonrpc": "2.0", "id": "fix4-n2", "result": {"content": [{"type": "text",
                                                                                        "text": f"key {AKID}"}]}})

        def with_list(value, **how):
            with cap.lock:                      # (every window's display ended meanwhile: the owner, a list)
                cap.displays.pop(None, None)
            return real_find(value, **how)
        secretmask.find_values = with_list
        try:
            n3, newly3, _s = r.hub.mask_secrets({"jsonrpc": "2.0", "id": "fix4-n3", "result": {"content": [
                {"type": "text", "text": f"key {GHP}"}]}})
        finally:
            secretmask.find_values = real_find
        check("...and one that puts every window back on display after it ended meanwhile counts as newly showing it "
              "(the driver's recording stops)", n3 and newly3 and cap.shielded(99), (n3, newly3, cap.status()))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()

    print("# the action log on a capture rule's site, from the first read")
    vd = os.path.join(TD, "v-rules4")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                            "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty4")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-rule"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey4", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        md = "\n".join(['- [0] frame "IAM"', '  - [1] tool bar "Navigation"',
                        f'    - [2] combo box "Search or enter address" value="{CONSOLE}/iam"', '  - [3] document web "IAM"',
                        f'    - [4] text "Region" value="{UNLABELLED}"'])
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("r4.1", "get_window_state", {})
        log.result("r4.1", "get_window_state", {"result": {"content": [{"type": "text", "text": md}],
                                                           "structuredContent": {"tree_markdown": md}}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-rule", "**", "*.jsonl"), recursive=True))
        check("the action log masks a read of a capture rule's site as the hub does, from its first read (no shield "
              "open yet): an unlabelled key isn't kept (ACTION_LOG_TEXT=keep)", text and UNLABELLED not in text,
              text[-400:])
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)


W_FF, W_SH, W_PANEL, W_RULE = 25, 26, 27, 28


def fix5_checks():
    print("# review fixes, round 5 (the hub): odd lists, a batch's windows and strength, a clipboard capture, what the "
          "note says is left, and what it costs to end every window's shield")
    base_world()
    big = [("text", f"Row {i}", f"item {i}") for i in range(600)]
    ordinary = {
        str(W_FF): {"pid": 70, "app": "firefox", "title": "Docs", "url": "https://docs.example.org/guide", "selection": None,
                    "rows": big},
        str(W_SH): {"pid": 71, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
                    "rows": [("text", "Output", "make: done")]},
        str(W_PANEL): {"pid": 72, "app": "xfce4-panel", "title": "Panel", "url": None, "selection": None,
                       "rows": [("push button", "Applications", "")]}}
    world(windows=dict(ordinary, **{str(W_RULE): {"pid": 73, "app": "firefox", "title": "Keys", "url": CONSOLE + "/keys",
                                                 "selection": None, "rows": [("text", "Status", "ready")]}}),
          steps_text=None, default_cap=250)
    vd = os.path.join(TD, "v-rules5h")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    r = Running(MCOMP_VAULT_DIR=vd, MCOMP_REPLAY_GUARD="off")   # (the same stand-in batch is sent again)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    cap = r.hub.capture

    def reset():
        with cap.lock:
            cap.displays.clear()
            for x in list(cap.handles.values()):
                cap.handles.pop(x.hid).value = ""
            cap._sync_shields()
    try:
        print("# a list with a pid of 0 is a filter, not every window")
        world(steps_text=f"Secret access key {SECRET}")
        read(h, "run_steps", {"window_id": W_SH, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        before = set(cap.status()["on_display"])
        read(h, "list_windows", {"pid": 0})
        read(h, "list_windows", {"pid": "0"})
        check("list_windows with pid 0 (or \"0\") lists nothing and ends no display", before >= {"every window", W_SH}
              and set(cap.status()["on_display"]) == before, (before, cap.status()["on_display"]))

        print("# a batch's step windows: their strength, a nested target")
        reset()
        read(h, "get_window_state", {"pid": 73, "window_id": W_RULE, "include_screenshot": False})
        world(steps_text=f"created {UNLABELLED}")
        rs = read(h, "run_steps", {"steps": [{"tool": "press_key", "args": {
            "target": {"kind": "window", "window_id": W_RULE, "pid": 73}, "key": "Tab"}}]})
        world(steps_text=None)
        check("a batch whose step targets a window on a capture rule's site (a nested target) masks an unlabelled key, "
              "and that window goes on display itself", UNLABELLED not in dumps(rs.raw)
              and W_RULE in cap.status()["on_display"], (dumps(rs.raw)[:200], cap.status()["on_display"]))

        print("# the hub's own clipboard read for a capture is that window's")
        reset()
        cli(dict(renv), "--begin", "--window-id", str(W_FF), "--json")
        open(os.path.join(STATE, "clipboard"), "w").write(CLIP)
        cli(dict(renv), "--from", "clipboard", "--window-id", str(W_FF), "--as", "proj/CLIP5", "--json")
        on = cap.status()["on_display"]
        cli(dict(renv), "--end", "--json")
        check("a --from clipboard capture puts its window on display, never every window", W_FF in on
              and "every window" not in on, on)

        print("# what's left, said; and what ending every window's shield costs on an ordinary desktop")
        reset()
        world(windows=ordinary)
        world(steps_text=f"Secret access key {SECRET}")
        n0 = len(calls())
        read(h, "run_steps", {"window_id": W_SH, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        agent = []

        def step(tool, args):
            agent.append(tool)
            return read(h, tool, args)
        step("list_windows", {})
        step("get_window_state", {"pid": 70, "window_id": W_FF, "include_screenshot": False})
        g = step("get_window_state", {"pid": 71, "window_id": W_SH})      # (a screenshot asked for: the note)
        note = g.text
        step("get_window_state", {"pid": 72, "window_id": W_PANEL, "include_screenshot": False})
        step("get_window_state", {"pid": 70, "window_id": W_FF, "include_screenshot": False, "max_elements": 1000})
        mid_on = cap.any_shield()
        step("list_windows", {})
        cost = len(agent)
        check("while every window is shielded, the screenshot note names each window left and why it didn't count, and "
              "how it ends (a hub restart on its own)", f"window {W_FF} (too large to read whole" in note
              and "list_windows" in note and "hub stop" in note and "secrets release --all" in note, note[:600])
        check(f"after a batch showed a key, every window's shield ends on an ordinary desktop (a 600-row Firefox page, a "
              f"terminal, the panel) in {cost} calls: a list, a whole read of each, the big page again with max_elements "
              "above its size, a list", mid_on and not cap.any_shield() and cost == 6, (agent, cap.status()))
        print(f"MEASURE: every window's shield after a batch that showed a key: {cost} calls "
              f"({', '.join(agent)}); 5 when the big page is first read with max_elements above its size")
        reset()
        cli(dict(renv), "--begin", "--window-id", str(W_FF), "--json")
        open(os.path.join(STATE, "clipboard"), "w").write(CLIP)
        cli(dict(renv), "--from", "clipboard", "--window-id", str(W_FF), "--as", "proj/CLIP6", "--json")
        cli(dict(renv), "--end", "--json")
        every_after_capture = "every window" in cap.status()["on_display"]
        read(h, "get_window_state", {"pid": 70, "window_id": W_FF, "include_screenshot": False, "max_elements": 1000})
        check("after a clipboard capture: no every-window shield at all, and its window's ends with one whole read "
              "(the key gone)", not every_after_capture and not cap.any_shield(), cap.status())
        print("MEASURE: after a clipboard capture: 0 calls for every window (never raised); 1 whole read ends its window's")
        reset()
        # (a window with no accessibility tree of an app that isn't the guest's own desktop's: a dock)
        world(windows=dict(ordinary, **{str(W_PANEL): dict(ordinary[str(W_PANEL)], no_tree=True, app="plank")}))
        world(steps_text=f"Secret access key {SECRET}")
        read(h, "run_steps", {"window_id": W_SH, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        read(h, "list_windows", {})
        for w_, pid_, mx in ((W_FF, 70, 1000), (W_SH, 71, None), (W_PANEL, 72, None)):
            a_ = {"pid": pid_, "window_id": w_, "include_screenshot": False}
            if mx:
                a_["max_elements"] = mx
            read(h, "get_window_state", a_)
        read(h, "list_windows", {})
        stuck = cap.any_shield()
        g = read(h, "get_window_state", {"pid": 71, "window_id": W_SH})
        check("a dock with no accessibility tree (not one of the guest's own desktop apps) keeps it on (fail-closed), "
              "and the note says so and what ends it",
              stuck and f"window {W_PANEL} (no accessibility tree)" in g.text and "secrets release --all" in g.text, g.text[:600])
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None, default_cap=None)
        base_world()

    print("# the action log remembers a window's site")
    vd = os.path.join(TD, "v-rules5a")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                            "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty5")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r5"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey5", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        def md(url, value):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"']
            rows.append(f'    - [2] combo box "Search or enter address" value="{url}"' if url else '    - [2] push button "Back"')
            rows += ['  - [3] document web "W"', f'    - [4] text "Region" value="{value}"']
            return "\n".join(rows)

        def whole(text):
            return {"result": {"content": [{"type": "text", "text": text}], "structuredContent": {
                "tree_markdown": text, "truncated": False, "elements_complete": True,
                "returned_element_count": 5, "total_element_count": 5}}}
        PLAIN = "plain" + "Value" + "Z9"
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("a1", "get_window_state", {"window_id": 24, "pid": 1})
        log.result("a1", "get_window_state", whole(md(CONSOLE + "/iam", "ready")))
        log.call("a2", "get_window_state", {"window_id": 24, "pid": 1, "query": "key"})
        log.result("a2", "get_window_state", {"result": {"content": [{"type": "text", "text": f"key {UNLABELLED}"}]}})
        log.call("a3", "run_steps", {"window_id": 24, "steps": [{"tool": "press_key", "args": {"key": "Tab"}}]})
        log.result("a3", "run_steps", {"result": {"content": [{"type": "text", "text": f"steps ran {UNLABELLED}"}]}})
        log.call("a4", "get_window_state", {"window_id": 33, "pid": 1, "since": "latest"})
        log.result("a4", "get_window_state", {"result": {"content": [{"type": "text", "text": f"new row {R20}{R20}"}]}})
        log.call("a5", "get_window_state", {"window_id": 34, "pid": 1})
        log.result("a5", "get_window_state", whole(md(None, "ready")))
        log.call("a6", "get_window_state", {"window_id": 34, "pid": 1, "query": "Out"})
        log.result("a6", "get_window_state", {"result": {"content": [{"type": "text", "text": f"Output {PLAIN}"}]}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r5", "**", "*.jsonl"), recursive=True))
        check("the action log remembers a window's site: a query read and a batch of a window last seen on a rule's "
              "site are held, and so is a diff read of a window it never saw (a rule exists); a terminal read whole "
              "once (no site) keeps its text after", text and UNLABELLED not in text and R20 not in text and PLAIN in text,
              text[-500:])
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)


# --- review fixes, round 6 (outside every window's shield): replies only, a token's window, the log with no window ----
def fix6_checks():
    print("# review fixes, round 6: only a reply ends a display; an element token's window; the log with no window")
    from hubguards import site_secrets

    class Snap:
        snapshots = {"s0000abcd": (73, 28, "firefox")}
    args = {"steps": [{"tool": "click", "args": {"element_token": "s0000abcd:3"}}]}
    check("a batch's step aimed by an element token names the window the read that handed it out was of",
          28 in site_secrets.named_windows(Snap(), "run_steps", args), site_secrets.named_windows(Snap(), "run_steps", args))
    base_world()
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none6"))
    cap = r.hub.capture
    try:
        cap.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, None)
        tree = {"structuredContent": {"window_id": 7, "truncated": False, "elements_complete": True,
                                      "returned_element_count": 1, "total_element_count": 1,
                                      "elements": [{"role": "text", "label": "ok", "value": "clean"}]},
                "content": [{"type": "text", "text": "clean"}]}
        kept = []
        for i, odd in enumerate(({"method": "ping", "result": tree}, {"result": tree, "error": {"code": 1, "message": "x"}})):
            key = f"c99.{i}"
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": "get_window_state",
                                  "args": {"window_id": 7, "pid": 1}}
            try:
                r.hub.mask_secrets(dict(odd, jsonrpc="2.0", id=key))
            finally:
                r.hub.pending.pop(key, None)
            kept.append(cap.shielded(7))
        check("the driver's own request with a pending call's id, or a malformed answer, ends no display", all(kept),
              (kept, cap.status()))
    finally:
        r.stop()
        base_world()

    print("# the action log holds a result whose call names no window while a rule exists")
    vd = os.path.join(TD, "v-rules6a")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                            "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty6")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r6"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey6", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("b1", "clipboard_read", {"include_text": True})
        log.result("b1", "clipboard_read", {"result": {"content": [{"type": "text", "text": f"copied {UNLABELLED}"}]}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r6", "**", "*.jsonl"), recursive=True))
        check("...a clipboard read (no window) isn't kept in the action log while a capture rule exists",
              text and UNLABELLED not in text, text[-300:])
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)


# --- review fixes, round 6: every window's shield (its own group) ----------------------------------------------------
def fix6_shield_state_checks():
    print("# review fixes, round 6 (every window's shield, the state): an exact search, its bounds, request order, "
          "captures, partial reads, windows a list once showed")
    clean = {"result": {"content": [{"type": "text", "text": "nothing here"}]}}

    def shield(text, value=None):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        if value is not None:
            st.register(value, 9, 1, None, "a value from the field")
        st.mask_message({"result": {"content": [{"type": "text", "text": text}]}}, None, 1, None)
        with st.lock:
            for x in list(st.handles.values()):
                st.handles.pop(x.hid).value = ""            # (every handle gone: only what the shield kept finds it)
            st.taken = {}                                   # (...nor as a value a --from capture took)
        st.windows_listed({7})
        return st
    S40 = R20 + "Ab3dE5fG7hJ9kLm2Pq4R"
    PEM9 = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIE" + "A" * 9000 + "\n-----END PRIVATE KEY-----"
    PASS = "correct horse " + "battery staple 42"
    cases = [("a key in a URL path", f"key {S40}", f"https://api.example.com/v1/{S40}/b", S40, None),
             ("...in escaped markdown quotes", f"Secret access key {SHORT22}", f'- [4] text "Copy \\"{SHORT22}\\""',
              SHORT22, None),
             ("...a 9,000-character private key", PEM9, f"pasted:\n{PEM9}\nend", PEM9, None),
             ("...a passphrase of words a --from capture took", f"note: {PASS}", f"Passphrase: {PASS}.", PASS, PASS),
             ("...a name=key pair inside brackets", "API token: auth=" + R15, f"(auth={R15})", "auth=" + R15, None)]
    for what, first, later, value, reg in cases:
        st = shield(first, reg)
        m = {"result": {"content": [{"type": "text", "text": later}]}}
        st.mask_message(m, 7, 1, None, whole=True)
        st.windows_listed({7})
        check(f"every window's shield finds what it saw by an exact search: {what} is masked, and that window "
              "doesn't count as read", value not in dumps(m) and None in st.displays, (dumps(m)[:160], st.status()))

    # its bounds: a 1 MB read searched for 32 lengths, and a message past SCAN_MAX
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    vals = ["Zq" + format(i, "02d") + "Xw2Lp7Mn4Bv8Cr3Ty6Ud1Ef5Gh0JkQwErTyUiOpAsDfGh"[:14 + i] for i in range(32)]
    st.mask_message({"result": {"content": [{"type": "text", "text": "Secret access key " + v} for v in vals]}}, None,
                    1, None)
    idx = st.displays[None]["index"]
    lengths = {n for ls in idx[0].values() for n in ls}
    big = {"result": {"content": [{"type": "text", "text": "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789 ") for _ in range(1 << 20))}]}}
    t0_ = time.process_time()
    hits, _raw = secretmask.find_held(big, idx, st._salt)
    took = time.process_time() - t0_
    print(f"MEASURE: a 1 MB read searched for {len(lengths)} lengths of value: {took:.2f} s")
    check(f"a 1 MB read is searched whole for every value every window's shield saw ({len(lengths)} lengths) in time",
          len(lengths) == 32 and not hits and took < 10, (len(lengths), took))
    st = shield(f"Secret access key {SHORT22}")
    huge = {"result": {"content": [{"type": "text", "text": "x" * (secretmask.SCAN_MAX + 10)}]}}
    try:
        st.mask_message(huge, 7, 1, None, whole=True)
        refused = False
    except secretmask.Unfinished:
        refused = True
    del huge
    st.windows_listed({7})
    check("a message past what it searches isn't passed on (Unfinished) and counts for nothing", refused
          and None in st.displays, st.status())
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    t0_ = time.process_time()
    st.mask_message({"result": {"content": [{"type": "text", "text": "token=12345678 " * 400000}]}}, None, 1, None)
    took = time.process_time() - t0_
    check("a result from no one window that repeats one value 400,000 times keeps it once, in time", took < 30
          and len(st.displays[None]["index"][1]) <= 2, took)

    # request order: a list sent while a read was on its way
    st = shield(f"Secret access key {SHORT22}")
    read_seq = st.next_seq()                              # (a whole read of 7 sent...)
    list_seq = st.next_seq()                              # (...and a list right after it)
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True, seq=read_seq)
    st.windows_listed({7}, seq=list_seq)
    pipelined = None in st.displays
    st.windows_listed({7})
    check("a list sent before a clean read's reply arrived doesn't end every window's shield; one sent after does",
          pipelined and None not in st.displays, st.status())

    # a capture of a value only the shield still knows
    st = shield(f"Secret access key {SHORT22}")
    st.begin(7, None, 600)
    m = {"result": {"content": [{"type": "text", "text": f"value {SHORT22}"}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    h, why = st.take(handle_in(dumps(m)) or "hzzzzzz")
    st2 = shield(f"Secret access key {SHORT22}")
    m2 = {"result": {"content": [{"type": "text", "text": f"value {SHORT22}"}]}}
    st2.mask_message(m2, 7, 1, None, capture=True)
    h2, why2 = st2.take(handle_in(dumps(m2)) or "hzzzzzz")
    check("a value only every window's shield still knows gets a fresh handle of its window inside --begin, or in the "
          "hub's own read for a capture (capturable, never the mask)", h is not None and h.value == SHORT22
          and h2 is not None and h2.value == SHORT22, (why, why2))

    # a read that isn't whole leaves a window read whole as it was
    st = shield(f"Secret access key {SHORT22}")
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=False, partial="read with a query")
    st.windows_listed({7})
    check("a read that isn't whole (a query, a page tool) doesn't take back a window's whole clean read",
          None not in st.displays, st.status())

    # sh and inspect
    st = shield(f"Secret access key {SHORT22}")
    box = [f"output {SHORT22} done"]
    st.mask_texts(box, strong=True)
    check("sh and inspect mask a value only every window's shield still knows", SHORT22 not in box[0], box)

    # windows a list once showed
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.windows_seen({30})                                  # (a filtered list, launch_app, the hub's own list)
    st.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 30, 1, None)
    st.windows_listed({7, 8})
    check("a window a filtered list or launch_app showed is taken off display when an unfiltered list no longer "
          "names it", not st.shielded(30), st.status())


def fix6_shield_checks():
    print("# review fixes, round 6 (every window's shield, the hub): a list's own reply first")
    base_world()
    world(windows={str(W_RA): {"pid": 59, "app": "editor", "title": "Notes A", "url": None, "selection": None,
                               "rows": [("text", "Status", "ready")]}},
          steps_text=f"Secret access key {SHORT22}")
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none6s"))
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=30).connect()
    cap = r.hub.capture
    t = [time.time()]
    cap.clock = lambda: t[0]
    try:
        read(h, "run_steps", {"window_id": W_RA, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        read(h, "list_windows", {})
        read(h, "get_window_state", {"pid": 59, "window_id": W_RA, "include_screenshot": False})
        t[0] += 400.0                                      # (its handle's time is up: only the shield knows the value)
        cap.sweep()
        world(windows={str(W_RA): {"pid": 59, "app": "editor", "title": SHORT22, "url": None, "selection": None,
                                   "rows": [("text", "Status", "ready")]}})
        lw = read(h, "list_windows", {})
        check("a list whose own reply shows a value every window's shield saw (a window's title) is masked, and ends "
              "nothing", SHORT22 not in dumps(lw.raw) and cap.any_shield() and None in cap.displays,
              (dumps(lw.raw)[:200], cap.status()))
        read(h, "list_windows", {"app": "editor"})
        check("...and a filtered list counts the windows it shows as listed", W_RA in cap.listed_ever)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


# --- review fixes, round 7 (outside every window's shield) -----------------------------------------------------------
W_PLAINX = 29


def fix7_checks():
    print("# review fixes, round 7: request order for a window's site and --begin, a batch aimed by pid, the action "
          "log's mixed targets and malformed replies, a --from capture stops the driver's recording")
    from hubguards import site_secrets, targets
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    old = st.next_seq()                                  # (a read of 7 on its way...)
    st.saw_site(7, CONSOLE)                              # (...a newer read says the rule's site)
    st.begin(7, CONSOLE, 600)
    st.saw_site(7, OTHER_SITE, seq=old)                  # (the older read's reply)
    st.forget_site(7, seq=old)
    check("an older read's reply doesn't overwrite a window's site, forget it, or end a --begin shield begun after it",
          st.site_for(7) == CONSOLE and st.begun is not None, (st.site_for(7), st.begun))

    class Owners:
        snapshots = {}
        window_pid = collections.OrderedDict([(28, 73), (31, 74)])
    args = {"steps": [{"tool": "press_key", "args": {"pid": 73, "key": "Tab"}}]}
    check("a batch's step aimed by pid names that app's windows", site_secrets.named_windows(Owners(), "run_steps", args)
          == {28}, site_secrets.named_windows(Owners(), "run_steps", args))

    class Stub:
        def __init__(self):
            self.saw = []

        def saw_windows(self, sc):
            self.saw.append(sc)

        def learn_apps(self, *a, **k):
            pass

    class R:
        tool = "list_windows"
        res = {"isError": True, "structuredContent": {"windows": [{"window_id": 44, "pid": 1}]}}
        sc = res["structuredContent"]
    stub = Stub()
    targets.learn(stub, R())
    check("a list_windows answer that's an error counts no window as listed", not stub.saw, stub.saw)

    vd = os.path.join(TD, "v-rules7")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws[str(W_PLAINX)] = {"pid": 65, "app": "editor", "title": "Codes", "url": CONSOLE + "/codes", "selection": None,
                         "rows": [("text", "Code", "plainvalue-" + "xyz-1234")]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    cap = r.hub.capture
    try:
        cap.saw_site(28, CONSOLE)
        r.hub.snapshots["s0000abcd"] = (73, 28, "firefox")
        key = "c98.1"
        r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen, "t0": time.time(),
                              "seq": cap.next_seq(), "tool": "verify_state", "args": {"element_token": "s0000abcd:3"}}
        m = {"jsonrpc": "2.0", "id": key, "result": {"content": [{"type": "text", "text": f"verified {UNLABELLED}"}],
                                                     "isError": True}}
        try:
            r.hub.mask_secrets(m)
        finally:
            r.hub.pending.pop(key, None)
        check("a one-window read whose window isn't known (an element token, an error) is masked at the strength of "
              "the window its call names", UNLABELLED not in dumps(m), dumps(m)[:200])
        open(os.path.join(STATE, "recording"), "w").write("on")
        n0 = len(calls("stop_recording"))
        cli(dict(r.env), "--from", "field", "--role", "text", "--name", "Code", "--window-id", str(W_PLAINX),
            "--pid", "65", "--as", "proj/PLAINX", "--json")
        end = time.time() + 10
        while time.time() < end and len(calls("stop_recording")) == n0:
            time.sleep(0.1)
        check("a --from field capture of a value no detector found stops the driver's recording (a key is on screen)",
              len(calls("stop_recording")) > n0 and not os.path.exists(os.path.join(STATE, "recording")))
    finally:
        r.stop()
        base_world()

    saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                            "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty7")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r7"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey7", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        def md(url, value):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"']
            rows.append(f'    - [2] combo box "Search or enter address" value="{url}"' if url else '    - [2] push button "Back"')
            rows += ['  - [3] document web "W"', f'    - [4] text "Region" value="{value}"']
            return "\n".join(rows)

        def whole(text):
            return {"content": [{"type": "text", "text": text}], "structuredContent": {
                "tree_markdown": text, "truncated": False, "elements_complete": True,
                "returned_element_count": 5, "total_element_count": 5}}
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("m1", "get_window_state", {"window_id": 34, "pid": 1})
        log.result("m1", "get_window_state", {"result": whole(md(None, "ready"))})
        log.call("m2", "run_steps", {"window_id": 34, "steps": [{"tool": "click", "args": {"element_token": "s00000001:4"}}]})
        log.result("m2", "run_steps", {"result": {"content": [{"type": "text", "text": f"steps ran {UNLABELLED}"}]}})
        log.call("m3", "get_window_state", {"window_id": 12, "pid": 1})
        log.result("m3", "get_window_state", {"result": whole(md(CONSOLE + "/iam", "ready"))})
        log.call("m4", "get_window_state", {"window_id": 12, "pid": 1})
        log.result("m4", "get_window_state", {"error": {"code": -32000, "message": "x"}, "result": whole(md(None, "ok"))})
        log.call("m5", "get_window_state", {"window_id": 12, "pid": 1, "query": "key"})
        log.result("m5", "get_window_state", {"result": {"content": [{"type": "text", "text": f"row {R20}{R20}"}]}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r7", "**", "*.jsonl"), recursive=True))
        check("the action log holds a batch that also aims at a window it can't place (an element token), and a "
              "malformed reply doesn't change what it knows of a window's site", text and UNLABELLED not in text
              and R20 not in text, text[-400:])
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)


# --- review fixes, round 7: every window's shield (its own group) ----------------------------------------------------
def fix7_shield_state_checks():
    print("# review fixes, round 7 (every window's shield, the state): keeping values in linear time, its caps fail "
          "closed, a budget of bytes hashed, escaped forms, a window id reused")
    clean = {"result": {"content": [{"type": "text", "text": "nothing here"}]}}

    def shield(text, value=None):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        if value is not None:
            st.register(value, 9, 1, None, "a value from the field")
        st.mask_message({"result": {"content": [{"type": "text", "text": text}]}}, None, 1, None)
        with st.lock:
            for x in list(st.handles.values()):
                st.handles.pop(x.hid).value = ""
            st.taken = {}
        st.windows_listed({7})
        return st

    # keeping 65,536 values
    st = shield(f"Secret access key {SHORT22}")
    vals = [f"v{i:08d}kq7x" for i in range(secretmask.MAX_DIGESTS)]
    kept = {v: st._forms_of(v) for v in vals}
    t0_ = time.process_time()
    with st.lock:
        st._keep_values(st.displays[None], vals, kept)
    took = time.process_time() - t0_
    more = [f"w{i:08d}kq7x" for i in range(5000)]
    kept2 = {v: st._forms_of(v) for v in more}
    t1_ = time.process_time()
    with st.lock:
        st._keep_values(st.displays[None], more, kept2)
    took2 = time.process_time() - t1_
    print(f"MEASURE: keeping {len(vals)} values under the lock: {took:.2f} s; 5,000 more past the limit: {took2:.3f} s")
    check("every window's shield keeps 65,536 values in linear time (under a second, the lock held that long at "
          "most), and past its limit it marks itself full and stops", took < 1.0 and took2 < 0.1
          and st.displays[None]["full"] and len(st.displays[None]["index"][1]) <= secretmask.MAX_DIGESTS,
          (took, took2, len(st.displays[None]["index"][1])))

    # its caps fail closed: checks, bytes hashed, characters; mask_message and mask_texts alike
    st = shield("password=aaaaaaaa" + "b")                # (a value whose first 8 characters are common)
    decoy = {"result": {"content": [{"type": "text", "text": "a" * 100_009 + " " + SHORT22}]}}
    try:
        st.mask_message(decoy, None, 1, None)
        refused = False
    except secretmask.Unfinished:
        refused = True
    box = ["a" * 100_009 + " done"]
    try:
        st.mask_texts(box, strong=True)
        refused_sh = False
    except secretmask.Unfinished:
        refused_sh = True
    check("a message with more places to check than every window's shield checks isn't passed on (Unfinished), in "
          "a read and in sh's output alike", refused and refused_sh, (refused, refused_sh))
    st = shield(f"Secret access key {SHORT22}")
    emoji = "\U0001f600"
    big_vals = [emoji * n for n in range(65505, 65537)]
    with st.lock:
        st._keep_values(st.displays[None], big_vals, {v: st._forms_of(v) for v in big_vals})
    msg275 = {"result": {"content": [{"type": "text", "text": emoji * 68700}]}}
    t0_ = time.process_time()
    try:
        st.mask_message(msg275, None, 1, None)
        refused = False
    except secretmask.Unfinished:
        refused = True
    took = time.process_time() - t0_
    print(f"MEASURE: a {len(msg275['result']['content'][0]['text'].encode()) // 1024} KB message made to hit every "
          f"window's shield's prefilter at every position (32 lengths of 65,536 characters): {took:.2f} s to refuse")
    check("a message made to hash gigabytes (a prefix kept for 32 long values) stops at the byte budget and isn't "
          "passed on", refused and took < 5, took)

    # escaped forms
    PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\nAbCdEf0123456789\n-----END PRIVATE KEY-----"
    st = shield(PEM)
    row = {"result": {"content": [{"type": "text", "text": '- [4] text "Key" value="' + PEM.replace("\n", "\\n") + '"'}]}}
    st.mask_message(row, 7, 1, None, whole=True)
    st.windows_listed({7})
    check("a private key kept as seen is found in a markdown row that writes its newlines as \\n: masked, and that "
          "window doesn't count", "MIIEdummy" not in dumps(row) and None in st.displays, (dumps(row)[:200], st.status()))
    BS = "MySec\\" + "retKey123"
    st = shield("password=" + BS)
    m = {"result": {"content": [{"type": "text", "text": 'value="' + BS.replace("\\", "\\\\") + '"'}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    QT = 'my"secret"' + "pass123"
    st2 = shield(f"note {QT}", QT)
    m2 = {"result": {"content": [{"type": "text", "text": 'value="' + QT.replace('"', '\\"') + '"'}]}}
    st2.mask_message(m2, 7, 1, None, whole=True)
    check("...a value with a backslash, and one with quotes, are found escaped as the driver writes them",
          "retKey123" not in dumps(m) and "pass123" not in dumps(m2), (dumps(m), dumps(m2)))

    # a window id that left a list and came back
    st = shield(f"Secret access key {SHORT22}")
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st.windows_listed({8})                                # (7 gone)
    st.mask_message(copy.deepcopy(clean), 8, 1, None, whole=True)
    st.windows_listed({7, 8})                             # (an id 7 again: maybe another window)
    kept_on = None in st.displays
    st.mask_message(copy.deepcopy(clean), 7, 1, None, whole=True)
    st.windows_listed({7, 8})
    check("a window id that left a list and came back is read again before every window's shield ends",
          kept_on and None not in st.displays, st.status())


def fix7_shield_checks():
    print("# review fixes, round 7 (every window's shield, the hub): a list or a batch over the caps isn't passed on")
    base_world()
    world(windows={str(W_RA): {"pid": 59, "app": "editor", "title": "Notes A", "url": None, "selection": None,
                               "rows": [("text", "Status", "ready")]}},
          steps_text="password=aaaaaaaa" + "b")
    r = Running(MCOMP_VAULT_DIR=os.path.join(TD, "v-none7s"))
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "run_steps", {"window_id": W_RA, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        read(h, "list_windows", {})
        read(h, "get_window_state", {"pid": 59, "window_id": W_RA, "include_screenshot": False})
        world(windows={str(W_RA): {"pid": 59, "app": "editor", "title": "a" * 100_009 + " " + SHORT22, "url": None,
                                   "selection": None, "rows": [("text", "Status", "ready")]}},
              steps_text="a" * 100_009 + " " + SHORT22)
        lw = read(h, "list_windows", {})
        rs = read(h, "run_steps", {"window_id": W_RA, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        check("a list reply and a batch's reply over every window's shield's caps aren't passed on, and the list "
              "ends nothing", lw.is_error and rs.is_error and SHORT22 not in dumps(lw.raw) + dumps(rs.raw)
              and None in cap.displays, (dumps(lw.raw)[:200], cap.status()))
        res = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "mask"], input="a" * 100_009 + " done",
                             capture_output=True, text=True, env=dict(r.env), timeout=60)
        check("...and sh's output over them is withheld", "a" * 1000 not in res.stdout, (res.returncode, res.stdout[:200],
                                                                                         res.stderr[:200]))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


# --- review fixes, round 8 (outside every window's shield) -----------------------------------------------------------
W_R8 = 30


def fix8_checks():
    print("# review fixes, round 8: what a reply changes only once it's checked, the targets a call names, the "
          "action log's order and targets, windows from the hub's own lists, the sites' bound")
    from hubguards import site_secrets

    class Known:
        snapshots = {"s0000abcd": (73, 28, "firefox")}
        window_pid = collections.OrderedDict([(28, 73), (31, 74), (32, 75)])
        app_of = collections.OrderedDict([(73, "firefox"), (74, "terminal"), (75, "editor")])
        _named = (1, [{"pid": 75, "window_id": 32, "app": "editor", "title": "Keys and notes"}], True)
    k = Known()
    got = [site_secrets.named_windows(k, "run_steps", a) for a in (
        {"steps": [{"wait_for": {"pid": 73}, "tool": "press_key", "args": {"key": "Tab"}}]},
        {"steps": [{"tool": "press_key", "args": {"key": "Tab"}}], "observe": {"app": "terminal"}},
        {"app": "firefox", "steps": [{"tool": "press_key", "args": {"key": "Tab"}}]},
        {"steps": [{"tool": "press_key", "args": {"window": "Keys and", "key": "Tab"}}]})]
    one = site_secrets.named_windows(k, "verify_state", {"window_id": 34, "element_token": "s0000abcd:3"})
    check("the windows a call names include a pid's, an app's and a window name's, in wait_for, expect, observe and "
          "the call itself, and an element token's beside a window id", got == [{28}, {31}, {28}, {32}]
          and one == {34, 28}, (got, one))
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    for w in range(600):
        st.forget_site(1000 + w)
    check("a window's forgotten site is bounded like a seen one (512)", len(st.window_sites) <= 512,
          len(st.window_sites))

    vd = os.path.join(TD, "v-rules8")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    world(steps_text="password=aaaaaaaa" + "b")
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "run_steps", {"window_id": W_PLAIN, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        cap.saw_site(W_R8, CONSOLE)
        cap.begin(W_R8, CONSOLE, 600)

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                try:
                    r.hub.mask_secrets(m)
                    return m, False
                except secretmask.Unfinished:
                    return m, True
            finally:
                r.hub.pending.pop(key, None)
        long_tree = ("- [0] frame \"W\"\n  - [1] tool bar \"Navigation\"\n    - [2] combo box \"Search or enter address\" "
                     f"value=\"{OTHER_SITE}\"\n  - [3] document web \"W\"\n    - [4] text \"Row\" value=\"" + "a" * 100_009 + "\"")
        _m, raised = fake("c97.1", "get_window_state", {"window_id": W_R8, "pid": 1},
                          {"content": [{"type": "text", "text": long_tree}], "structuredContent": {"tree_markdown": long_tree}})
        _m2, raised2 = fake("c97.2", "list_windows", {}, {"content": [{"type": "text", "text": "1 window"}],
                                                          "structuredContent": {"windows": [
                                                              {"window_id": 99, "title": "a" * 100_009}]}})
        check("a reply the check refused changes nothing: the window's site, its --begin shield, the windows listed",
              raised and raised2 and cap.site_for(W_R8) == CONSOLE and cap.begun is not None and 99 not in cap.listed_ever,
              (raised, raised2, cap.site_for(W_R8), cap.begun, 99 in cap.listed_ever))
        bare = '- [0] frame "W"\n  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "W"\n' \
               f'    - [4] text "Row" value="{UNLABELLED}"'
        m3, _r = fake("c97.3", "get_window_state", {"window_id": W_R8, "pid": 1},
                      {"content": [{"type": "text", "text": bare}], "structuredContent": {
                          "tree_markdown": bare, "truncated": False, "elements_complete": True,
                          "returned_element_count": 5, "total_element_count": 5}})
        check("...and a whole read of a rule's site that no longer shows its address bar is masked at that site's "
              "strength (the site is forgotten only after)", UNLABELLED not in dumps(m3) and cap.site_for(W_R8) is None,
              (dumps(m3)[:200], cap.site_for(W_R8)))
        cap.saw_site(28, CONSOLE)
        r.hub.snapshots["s0000abcd"] = (73, 28, "firefox")
        other32 = R20 + "Xy7Zw9" + "Pq3Mn5"                  # (a value no handle holds yet)
        m4, _r = fake("c97.4", "verify_state", {"window_id": 34, "pid": 1, "element_token": "s0000abcd:3"},
                      {"content": [{"type": "text", "text": f"verified {other32}"}]})
        check("a one-window read that also names an element token of a window on a rule's site is masked at that "
              "strength", other32 not in dumps(m4), dumps(m4)[:200])
        r.hub.saw_windows({"jsonrpc": "2.0", "id": "x", "error": {"code": 1, "message": "no"},
                           "result": {"structuredContent": {"windows": [{"window_id": 91}]}}})
        r.hub.saw_windows({"jsonrpc": "2.0", "id": "y", "result": {"isError": True, "structuredContent": {
            "windows": [{"window_id": 92}]}}})
        with cap.lock:
            cap.listed_ever.clear()
        r.hub.live_windows()                                 # (the coordinate guard's own list)
        check("the hub's own lists count their windows as listed only from a well-formed reply that isn't an error; "
              "the coordinate guard's too", 91 not in cap.listed_ever and 92 not in cap.listed_ever
              and W_CONSOLE in cap.listed_ever, (sorted(cap.listed_ever)[:10]))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty8")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r8"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey8", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        def md(url, value):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"']
            rows.append(f'    - [2] combo box "Search or enter address" value="{url}"' if url else '    - [2] push button "Back"')
            rows += ['  - [3] document web "W"', f'    - [4] text "Region" value="{value}"']
            return "\n".join(rows)

        def whole(text):
            return {"content": [{"type": "text", "text": text}], "structuredContent": {
                "tree_markdown": text, "truncated": False, "elements_complete": True,
                "returned_element_count": 5, "total_element_count": 5}}
        A1, A2, A3 = "Q7xLm2Pz9W" + "k4Rt8Yh5NcAa", "Q7xLm2Pz9W" + "k4Rt8Yh5NcBb", "Q7xLm2Pz9W" + "k4Rt8Yh5NcCc"
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("o1", "get_window_state", {"window_id": 12, "pid": 1})          # (older, slow)
        log.call("o2", "get_window_state", {"window_id": 12, "pid": 1})          # (newer)
        log.result("o2", "get_window_state", {"result": whole(md(CONSOLE + "/iam", "ready"))})
        log.result("o1", "get_window_state", {"result": whole(md(OTHER_SITE, "ready"))})
        log.call("o3", "get_window_state", {"window_id": 12, "pid": 1, "query": "x"})
        log.result("o3", "get_window_state", {"result": {"content": [{"type": "text", "text": f"row {A1}{A1}"}]}})
        log.call("o4", "get_window_state", {"window_id": 34, "pid": 1})
        log.result("o4", "get_window_state", {"result": whole(md(None, "ready"))})
        log.call("o5", "verify_state", {"window_id": 34, "pid": 1, "element_token": "s00000001:4"})
        log.result("o5", "verify_state", {"result": {"content": [{"type": "text", "text": f"row {A2}{A2}"}]}})
        log.call("o6", "get_window_state", {"window_id": 12, "pid": 1})
        log.result("o6", "get_window_state", {"result": whole(md(None, f"{A3}{A3}"))})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r8", "**", "*.jsonl"), recursive=True))
        check("the action log: an older reply doesn't overwrite a newer one's site; an element token beside a window "
              "id, even in a one-window read, is held; a read that drops a rule site's address bar is held itself",
              text and A1 not in text and A2 not in text and A3 not in text,
              [x in text for x in (A1, A2, A3)])
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


# --- review fixes, round 9 (outside every window's shield) -----------------------------------------------------------
W_R9, W_R9B = 40, 41


def fix9_checks():
    print("# review fixes, round 9: a refused reply's site, a window id decides the target, names as the driver reads "
          "them, the action log's windows and records, a stale reply")
    from hubguards import site_secrets
    V1, V2, V3, V4, V5 = ("Hq4Lw8Zp2Nx6" + "Rt5Ym9Kb3Vc7Ds1F", "Jw3Kp8Xm5Qz2" + "Lv7Nb4Rc9Td6Fy1G",
                          "Mx2Rq7Vz4Kp9" + "Wb3Ld8Nf5Tc6Hy1J", "Pz6Nc1Wq8Lr3" + "Xd5Kv2Mb7Ty4Gs9H",
                          "Bn5Tg2Wd8Kq4" + "Zm7Rx3Lc9Vp1Hf6J")

    class Known:
        snapshots = {}
        window_pid = collections.OrderedDict([(28, 73), (34, 73)])
        app_of = collections.OrderedDict([(73, "Firefox")])
        window_title = collections.OrderedDict([(28, ("firefox", "iam console")), (34, ("firefox", "repo"))])
        _named = None
    k = Known()
    step = {"tool": "press_key", "args": {"key": "Tab", "window_id": 16}}
    a = site_secrets.named_windows(k, "get_window_state", {"pid": 73, "window_id": 34})
    b = site_secrets.named_windows(k, "run_steps", {"steps": [{"tool": "press_key", "args": {
        "key": "Tab", "pid": 73, "window_id": 34}}]})
    check("a window id beside a pid names that window alone (as the driver and the action log read it)",
          a == {34} and b == {34}, (a, b))
    miss = []
    c = site_secrets.named_windows(k, "run_steps", {"steps": [step], "observe": {"window": " IAM Console "}}, None, miss)
    d = site_secrets.named_windows(k, "run_steps", {"steps": [step], "observe": {"app": " FIREFOX "}}, None, miss)
    miss2 = []
    e = site_secrets.named_windows(k, "run_steps", {"steps": [step], "observe": {"window": "No such window"}}, None,
                                   miss2)
    check("names are trimmed and case folded and titles come from the lists and reads the hub saw; a name that "
          "matches no window is unresolved (and, from round 10, a window's title always is; from round 11, an app too)",
          c == {16, 28} and d == {16, 28, 34} and miss == [{"window": " IAM Console "}, {"app": " FIREFOX "}]
          and e == {16} and miss2,
          (c, d, miss, e, miss2))

    vd = os.path.join(TD, "v-rules9")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws[str(W_R9)] = {"pid": 60, "app": "browser", "title": "Page mode console", "url": CONSOLE + "/iam", "bar": False,
                     "rows": [("text", "Status", "ready")], "browser_rows": [("text", "Row", "a" * 100_009)]}
    ws[str(W_R9B)] = {"pid": 60, "app": "browser", "title": "Other page", "url": OTHER_SITE, "rows": []}
    world(windows=ws, steps_text="password=aaaaaaaa" + "b")
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})
        read(h, "run_steps", {"window_id": W_PLAIN, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                try:
                    r.hub.mask_secrets(m)
                    return m, False
                except secretmask.Unfinished:
                    return m, True
            finally:
                r.hub.pending.pop(key, None)
        seen = {}
        r.hub.capture_ctx["c98.0"] = {"tool": "get_browser_state", "args": {"pid": 60, "window_id": W_R9}, "seen": seen,
                                      "as_window": None, "seq": cap.next_seq(), "gen": r.hub.up_gen}
        try:
            r.hub.mask_secrets({"jsonrpc": "2.0", "id": "c98.0", "result": {
                "content": [{"type": "text", "text": "a" * 100_009}], "structuredContent": {"url": CONSOLE + "/iam"}}})
            raised = False
        except secretmask.Unfinished:
            raised = True
        finally:
            r.hub.capture_ctx.pop("c98.0", None)
        _ok, site, _els = r.hub.window_read(W_R9, 60)
        check("a get_browser_state reply the check refused tells a capture no site (the hub's own read learns it only "
              "once its reply is checked, and only from an answer that isn't an error)",
              raised and not seen.get("site") and site is None and cap.site_for(W_R9) is None,
              (raised, seen, site, cap.site_for(W_R9)))

        cap.saw_site(W_R9, CONSOLE)
        m1, _r = fake("c98.1", "get_window_state", {"pid": 60, "window_id": W_R9B},
                      {"content": [{"type": "text", "text": f"row {V1}"}]})
        fake("c98.2", "run_steps", {"pid": 60, "window_id": W_R9B, "steps": [{"tool": "press_key", "args": {"key": "a"}}]},
             {"content": [{"type": "text", "text": "password=" + V2}]})
        check("a read of one window of a browser, by pid and window id, is masked at that window's strength (not its "
              "other window's, on a rule's site), and a batch aimed there puts only its own window on display",
              V1 in dumps(m1) and W_R9B in cap.displays and W_R9 not in cap.displays,
              (V1 in dumps(m1), sorted(w for w in cap.displays if w is not None)))

        r.hub._named = None                         # (no acting guard has read the window list)
        cap.saw_site(W_CONSOLE, CONSOLE)
        steps = [{"tool": "press_key", "args": {"key": "Tab", "window_id": W_PLAIN}}]
        # (first: the later ones put the batch's own window on display at full strength)
        m5, _r = fake("c98.5", "run_steps", {"steps": steps, "observe": {"window": "No such window"}},
                      {"content": [{"type": "text", "text": f"row {V5}"}]})
        m3, _r = fake("c98.3", "run_steps", {"steps": steps, "observe": {"window": "IAM Console"}},
                      {"content": [{"type": "text", "text": f"row {V3}"}]})
        m4, _r = fake("c98.4", "run_steps", {"steps": steps, "observe": {"app": " browser "}},
                      {"content": [{"type": "text", "text": f"row {V4}"}]})
        check("a batch observing a window by its title (learned from a list, no acting guard run), by an untrimmed app "
              "name, or by a name that matches no window while a rule exists, is masked at full strength",
              V3 not in dumps(m3) and V4 not in dumps(m4) and V5 not in dumps(m5)
              and r.hub.window_title.get(W_CONSOLE, ("", ""))[1] == "iam console",
              [x in dumps(m) for x, m in ((V3, m3), (V4, m4), (V5, m5))])
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()

    # a stale older reply
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    s1, s2 = st.next_seq(), st.next_seq()
    lab = "Secret access key "
    m_new = {"result": {"content": [{"type": "text", "text": lab + V1}]}}
    st.mask_message(m_new, 11, 1, CONSOLE, seq=s2)
    st.saw_site(11, CONSOLE, s2)
    m_old = {"result": {"content": [{"type": "text", "text": lab + V1}]}}
    st.mask_message(m_old, 11, 1, OTHER_SITE, seq=s1)
    st.saw_site(11, OTHER_SITE, s1)
    hs = [x for x in st.handles.values() if x.value == V1]
    check("a reply older than the read that last set its window's site mints no handle for its stale site (masked "
          "only, or shown as the current site's live handle)", len(hs) == 1 and hs[0].site == CONSOLE
          and V1 not in dumps(m_old) and handle_in(dumps(m_old)) in (None, hs[0].hid),
          ([x.site for x in hs], dumps(m_old)[:200]))

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty9")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r9"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey9", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        def md(url, value):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"']
            rows.append(f'    - [2] combo box "Search or enter address" value="{url}"' if url else '    - [2] push button "Back"')
            rows += ['  - [3] document web "W"', f'    - [4] text "Region" value="{value}"']
            return "\n".join(rows)

        def whole(text, wid=None):
            sc = {"tree_markdown": text, "truncated": False, "elements_complete": True,
                  "returned_element_count": 5, "total_element_count": 5}
            if wid is not None:
                sc["window_id"] = wid
            return {"content": [{"type": "text", "text": text}], "structuredContent": sc}
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("p1", "get_window_state", {"window_id": 12, "pid": 1})
        log.result("p1", "get_window_state", {"result": whole(md(CONSOLE + "/iam", "ready"))})
        log.call("p2", "get_window_state", {"window_id": 34, "pid": 1})
        log.result("p2", "get_window_state", {"result": whole(md(None, "ready"))})
        log.call("p3", "get_window_state", {"window_id": 34, "pid": 1, "query": "key"})
        log.result("p3", "get_window_state", {"result": {"content": [{"type": "text", "text": f"row {V1}"}],
                                                         "structuredContent": {"window_id": 12}}})
        log.call("p4", "verify_state", {"target": {"kind": "window", "window_id": 12}, "query": "key"})
        log.result("p4", "verify_state", {"result": {"content": [{"type": "text", "text": f"row {V2}"}],
                                                     "structuredContent": {"window_id": 34}}})
        log.result("p5", "get_window_state", {"result": whole(md(None, V3), wid=77)})      # (no record of its call)
        log.call("p6", "get_window_state", {"window_id": 77, "pid": 1, "query": "x"})
        log.result("p6", "get_window_state", {"result": {"content": [{"type": "text", "text": f"row {V4}"}]}})
        log.call("p7", "get_window_state", {"window_id": 34, "pid": 1})
        log.result("p7", "get_window_state", {"result": whole(md(None, "visible-row"))})
        sites = dict(log.window_sites)
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r9", "**", "*.jsonl"), recursive=True))
        check("the action log: a one-window read is held when its result names another window on a rule's site, or "
              "its call names one through a nested target; a result with no record of its call is held and sets no site",
              text and all(x not in text for x in (V1, V2, V3, V4)) and 77 not in sites and "visible-row" in text,
              ([x in text for x in (V1, V2, V3, V4)], sorted(sites)))
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


def fix10_checks():
    print("# review fixes, round 10: only a read of one window binds a site, stale replies with no site of their own, "
          "titles and tokens the hub can't place")
    from hubguards import site_secrets
    V1, V2, V3, V4, V5, V6 = ("Kd7Rw2Qm9Lx4" + "Vn8Tp3Zc6Hb1", "Wf3Nq8Lz5Rm2" + "Xc9Vd4Tk7Bp6", "Gh6Pz1Wq7Mn3" + "Lr8Xk2Vc5Td9",
                              "Tq2Wm7Kz4Nc9" + "Rv5Lx1Hd8Pb3", "Yb9Lc4Wn2Qx7" + "Kd3Mz8Tr5Fv1", "Np5Xr8Kc3Wz6" + "Lq1Vm9Hd4Tb2")
    lab = "Secret access key "

    # a stale reply with no site of its own, for a window and for a batch bound to one; a --begin shield's site
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    s1, s2 = st.next_seq(), st.next_seq()            # (a filtered read sent, then a whole read sent after the page moved)
    st.mask_message({"result": {"content": [{"type": "text", "text": "ready"}]}}, 11, 1, CONSOLE, seq=s2)
    st.saw_site(11, CONSOLE, s2)
    m_old = {"result": {"content": [{"type": "text", "text": lab + V1}]}}
    st.mask_message(m_old, 11, 1, None, seq=s1)
    m_batch = {"result": {"content": [{"type": "text", "text": lab + V2}]}}
    st.mask_message(m_batch, None, 1, None, bind=11, seq=s1)
    bound = [(x.value[:4], x.site) for x in st.handles.values() if x.value in (V1, V2)]
    st2 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    s0 = st2.next_seq()
    st2.begin(11, CONSOLE, 600)
    st2.mask_message({"result": {"content": [{"type": "text", "text": lab + V3}]}}, 11, 1, None, seq=s0)
    late = [x.site for x in st2.handles.values() if x.value == V3]
    check("an older reply with no site of its own binds nothing to the site a newer read set (a read of the window "
          "and a batch bound to it alike: masked), and a --begin shield's site binds only replies sent after it began",
          not bound and V1 not in dumps(m_old) and V2 not in dumps(m_batch) and handle_in(dumps(m_old)) is None
          and late == [None], (bound, late))

    # titles and tokens the hub can't place
    class Known:
        snapshots = {"s0000beef": (73, None, "firefox")}
        window_pid = collections.OrderedDict([(28, 73)])
        app_of = collections.OrderedDict([(73, "firefox")])
        window_title = collections.OrderedDict([(28, ("firefox", "dashboard"))])
        _named = None
    miss = []
    got = site_secrets.named_windows(Known(), "run_steps", {"steps": [
        {"tool": "press_key", "args": {"key": "Tab", "window_id": 16}}], "observe": {"window": "Dashboard"}}, None, miss)
    miss2 = []
    site_secrets.named_windows(Known(), "verify_state", {"window_id": 16, "element_token": "s0000beef:3"}, None, miss2)
    miss3 = []
    site_secrets.named_windows(Known(), "verify_state", {"window_id": 16, "element_token": "s0000dead:3"}, None, miss3)
    check("a window's title always leaves its target unresolved (a cached title can't prove the live window), and so "
          "does an element token whose read the hub doesn't know or that named no window",
          28 in got and len(miss) == 1 and len(miss2) == 1 and len(miss3) == 1, (got, miss, miss2, miss3))

    vd = os.path.join(TD, "v-rules10")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)
        steps = [{"tool": "press_key", "args": {"key": "Tab", "window_id": W_PLAIN}}]
        # (first, while nothing is on display: the names and tokens below are strong because a rule exists)
        m5 = fake("c99.5", "run_steps", {"steps": steps, "observe": {"window": "Totally normal"}},
                  {"content": [{"type": "text", "text": f"row {V5}"}]})
        m6 = fake("c99.6", "run_steps", {"steps": steps, "observe": {"element_token": "s0000dead:1"}},
                  {"content": [{"type": "text", "text": f"row {V6}"}]})
        check("a batch observing a window by a title the hub saw (on no rule's site), or by an element token it can't "
              "place, is masked at full strength while a rule exists", V5 not in dumps(m5) and V6 not in dumps(m6),
              (V5 in dumps(m5), V6 in dumps(m6)))

        cap.saw_site(W_CONSOLE, CONSOLE)
        cap.saw_site(W_EVIL, EVIL_SITE)
        m1 = fake("c99.1", "run_steps", {"window_id": W_CONSOLE, "pid": 50, "steps": [
            {"tool": "press_key", "args": {"key": "Shift_L"}}], "observe": {"window_id": W_EVIL, "pid": 51}},
            {"content": [{"type": "text", "text": "password=" + V4}]})
        hid = handle_in(dumps(m1))
        hx = cap.handles.get(hid) if hid else None
        hx = (hx.window, hx.site) if hx is not None else None
        refused = cap.take(hid or "hzzzzzz")
        rows = ['- [0] frame "IAM"', '  - [1] tool bar "Navigation"',
                f'    - [2] combo box "Search or enter address" value="{CONSOLE}/iam"', '  - [3] document web "IAM"',
                f'    - [4] text "Secret access key" value="{V4}"']
        text = "\n".join(rows)
        fake("c99.2", "get_window_state", {"pid": 50, "window_id": W_CONSOLE}, {
            "content": [{"type": "text", "text": text}], "structuredContent": {
                "tree_markdown": text, "truncated": False, "elements_complete": True, "returned_element_count": 5,
                "total_element_count": 5, "window_id": W_CONSOLE}})
        later = cap.take(hid or "hzzzzzz")
        check("a batch's value is bound to no window or site, whatever window its call names; capturing it refuses "
              "with how to get one that can be, and a whole read of the window showing it binds it there",
              hx == (None, None) and refused[0] is None
              and "whole" in (refused[1] or "") and later[0] is not None and later[0].site == CONSOLE
              and later[0].window == W_CONSOLE, (hx, refused[1], later[1]))

        fake("c99.3", "get_browser_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False},
             {"content": [{"type": "text", "text": "snapshot"}], "structuredContent": {"url": CONSOLE + "/x",
                                                                                     "window_id": W_OTHER}})
        check("a read of one window whose result names another sets no site for it", cap.site_for(W_TERM) is None
              and cap.site_for(W_OTHER) is None, (cap.site_for(W_TERM), cap.site_for(W_OTHER)))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix11_checks():
    print("# review fixes, round 11: a handle's site is only what its own read showed; strength counts every site a "
          "call touches; tab snapshots; pids and apps; the hub's own words")
    import types
    from hubguards import site_secrets, targets
    VA, VB, VC, VD, VE, VF = ("Rm4Kx8Wq2Lz6" + "Tc9Vn3Hp7Bd1", "Jq7Nz2Xc5Lw9" + "Kp3Vm8Rt1Hd6", "Fz8Lq3Wn6Xk1" + "Mc4Rv9Tp2Hb7",
                              "Pw2Kd7Zn4Lx9" + "Qc6Vr1Tm8Hs3", "Nb5Xq9Lw3Kz7" + "Rd2Vc6Tm1Hp8", "Hx3Kq7Wz1Ln5" + "Vc9Rd2Tm6Pb4")
    UNL = "Zq9Xw2Lp7Mn4" + "Bv8Cr3Ty6Ud1Ef5Gh0J"           # (unlabelled: masked only strongly)
    lab = "Secret access key "

    class Known:
        snapshots = {}
        window_pid = collections.OrderedDict([(28, 73)])
        app_of = collections.OrderedDict([(73, "firefox")])
        window_title = collections.OrderedDict()
        _named = None
    m1, m2 = [], []
    a = site_secrets.named_windows(Known(), "run_steps", {"steps": [{"tool": "press_key", "args": {"key": "a", "pid": 73}}]},
                                   None, m1)
    b = site_secrets.named_windows(Known(), "run_steps", {"steps": [{"tool": "press_key", "args": {"key": "a",
                                                                                                   "app": "firefox"}}]},
                                   None, m2)
    hubx = types.SimpleNamespace(window_pid=collections.OrderedDict(), app_of=collections.OrderedDict(),
                                 snapshots=collections.OrderedDict(), window_title=collections.OrderedDict(),
                                 saw_windows=lambda r: None, saw_window=lambda wid: None)
    hubx.learn_apps = types.MethodType(targets.Targets.learn_apps, hubx)
    hubx._remember = targets.Targets._remember
    hubx.browser_targets = collections.OrderedDict()
    hubx.learn_target = types.MethodType(targets.Targets.learn_target, hubx)
    targets.learn(hubx, types.SimpleNamespace(tool="get_browser_state", args={},
                                                sc={"pid": 77, "window_id": 99}, res={}))
    check("a pid or an app with no window id beside it leaves its target unresolved, even when the hub knows windows "
          "of it; a browser read teaches the hub its window's pid", 28 in a and m1 and 28 in b and m2
          and hubx.window_pid.get(99) == 77, (a, m1, b, m2, dict(hubx.window_pid)))

    vd = os.path.join(TD, "v-rules11")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def site_of_handle(m):
            x = cap.handles.get(handle_in(dumps(m)) or "")
            return (x.window, x.site) if x is not None else "no handle"
        # page mode: a tab's snapshot on a rule's site, with no window id, is masked strongly
        mp = fake("c100.0", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-1"},
                  {"content": [{"type": "text", "text": f"semantic snapshot: {UNL}"}],
                   "structuredContent": {"url": CONSOLE + "/keys", "content_refs": [{"name": UNL}]}})
        check("a page-mode snapshot of a rule's site, with no window id, is masked at full strength (an unlabelled key)",
              UNL not in dumps(mp), dumps(mp)[:200])

        def tree(url, value):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"',
                    f'    - [2] combo box "Search or enter address" value="{url}"', '  - [3] document web "W"',
                    f'    - [4] text "Secret access key" value="{value}"']
            t = "\n".join(rows)
            return {"content": [{"type": "text", "text": t}], "structuredContent": {
                "tree_markdown": t, "truncated": False, "elements_complete": True, "returned_element_count": 5,
                "total_element_count": 5, "window_id": W_CONSOLE}}
        cap.saw_site(W_CONSOLE, CONSOLE)
        ma = fake("c100.1", "get_window_state", {"pid": 50, "window_id": W_CONSOLE}, tree("http://evil.example.com/x", VA))
        hid_a = handle_in(dumps(ma))
        bound_a = site_of_handle(ma)
        cap.saw_site(W_CONSOLE, CONSOLE)                    # (the page went back to the rule's site)
        took = cap.take(hid_a or "hzzzzzz")
        mb = fake("c100.2", "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + VB}]})
        mc = fake("c100.3", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-evil", "window_id": W_CONSOLE},
                  {"content": [{"type": "text", "text": lab + VC}], "structuredContent": {"url": EVIL_SITE + "/x",
                                                                                     "window_id": W_EVIL}})
        md_ = fake("c100.4", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-b", "window_id": W_CONSOLE},
                   {"content": [{"type": "text", "text": lab + VD}], "structuredContent": {"url": OTHER_SITE + "/y"}})
        r.hub.snapshots["s0000feed"] = (51, W_EVIL, "browser")
        me = fake("c100.5", "verify_state", {"window_id": W_CONSOLE, "pid": 50, "element_token": "s0000feed:2"},
                  {"content": [{"type": "text", "text": lab + VE}]})
        check("a handle's site is only what its own clean read showed: a whole read of an http page, a filtered read, "
              "a tab's snapshot (another tab, or a background one) and a read naming another window's element bind no "
              "site; a capture of the http page's value refuses once its window is back on the rule's site",
              bound_a == (W_CONSOLE, None) and took[0] is None and "whole" in (took[1] or "")
              and site_of_handle(mb)[1] is None and site_of_handle(mc) == (None, None)
              and site_of_handle(md_) == (None, None) and site_of_handle(me) == (None, None),
              (bound_a, took[1], site_of_handle(mb), site_of_handle(mc), site_of_handle(md_), site_of_handle(me)))
        check("a tab's snapshot sets no site for the window it names", cap.site_for(W_CONSOLE) == CONSOLE,
              cap.site_for(W_CONSOLE))
        # the hub's own words: what every window's shield saw, and strongly while a hold is on
        mf = fake("c100.6", "run_steps", {"window_id": W_PLAIN, "steps": [{"tool": "press_key", "args": {"key": "a"}}]},
                  {"content": [{"type": "text", "text": "password=" + VF}]})
        with cap.lock:
            for x in list(cap.handles.values()):
                if x.value == VF:
                    cap.handles.pop(x.hid).value = ""
        own = r.hub.mask_own_text(f"closing: {VF} and {UNL}")
        check("the hub's own words (the closing notice it logs) are masked with what every window's shield saw, and "
              "strongly while a shield or a hold is on", VF not in own and UNL not in own, own[:200])
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty11")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r11"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey11", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("q1", "get_window_state", {"window_id": 34, "pid": 1})
        t = '- [0] frame "W"\n  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "W"'
        log.result("q1", "get_window_state", {"result": {"content": [{"type": "text", "text": t}], "structuredContent": {
            "tree_markdown": t, "truncated": False, "elements_complete": True, "returned_element_count": 4,
            "total_element_count": 4}}})
        log.call("q2", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-b", "window_id": 34})
        log.result("q2", "get_browser_state", {"result": {"content": [{"type": "text", "text": "snapshot"}],
                                                         "structuredContent": {"url": CONSOLE + "/k"}}})
        sites = dict(log.window_sites)
        log.close()
        check("the action log: a tab's snapshot sets no site for the window it names", sites.get(34, (1,))[0] is None,
              sites)
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


def fix12_checks():
    print("# review fixes, round 12: a site-less capture needs a read that worked, tab snapshots are unsure, a "
          "browser's windows instead of every window, a --begin shield's site, the hub's own words")
    V1, V2 = "Gq5Wz8Lm2Kx7" + "Rc4Vn9Tb3Hd6", "Sx2Lq7Wn4Kz9" + "Rd6Vc1Tm8Hp3"
    UNL = "Yh7Kq2Wz9Ln4" + "Vc6Rd1Tm8Pb3Fs5Gx0J"
    PASSW = "velvet-orbit-" + "cactus-mirror-lantern-42"
    lab = "Secret access key "
    vd = os.path.join(TD, "v-rules12")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)

    # a --begin shield's site counts only where it applies
    st = secretmask.CaptureState("t", None, vd, ttl=300, clock=lambda: 0.0)
    st.begin(11, CONSOLE, 600)
    m_other = {"result": {"content": [{"type": "text", "text": f"build {UNL}"}]}}
    st.mask_message(m_other, 16, 1, None, seq=st.next_seq())
    m_none = {"result": {"content": [{"type": "text", "text": f"build {UNL}"}]}}
    st.mask_message(m_none, None, None, None, seq=st.next_seq())
    check("a --begin shield's site makes a read strong only where it applies: not a clean read of another window, but "
          "a reply that names no window", UNL in dumps(m_other) and UNL not in dumps(m_none),
          (UNL in dumps(m_other), UNL in dumps(m_none)))

    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws["77"] = {"pid": 50, "app": "browser", "title": "Gone", "url": None, "rows": [], "no_tree": True,
                "browser_error": True}                  # (from round 13: both reads fail)
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)
        # a tab's snapshot is unsure: an error that echoes page text is masked strongly while a rule exists
        me = fake("c101.1", "get_browser_state", {"target_id": "bt-x", "tab_id": "tab-x"},
                  {"isError": True, "content": [{"type": "text", "text": f"failed near {UNL}"}]})
        check("a tab's snapshot counts as unsure: masked at full strength while a rule exists, whatever its reply shows",
              UNL not in dumps(me), dumps(me)[:160])
        # the hub's own words: a passphrase of words, strongly while a hold is on
        fake("c101.2", "get_window_state", {"pid": 55, "window_id": W_PLAIN, "query": "x"},
             {"content": [{"type": "text", "text": lab + V2}]})
        own = r.hub.mask_own_text(f"closing: {PASSW}")
        check("the hub's own words are masked with no allowance for words while a hold is on (a passphrase of words)",
              PASSW not in own, own[:120])
        # a site-less handle whose window can't be read now
        mh = fake("c101.3", "get_window_state", {"pid": 50, "window_id": 77, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + V1}]})
        hid = handle_in(dumps(mh))
        res = cli(dict(renv), hid or "hzzzzzz", "--as", "proj/R12", "--json")
        j = jres(res)
        check("a capture of a handle with no site refuses when its window can't be read whole now (never sent as if "
              "the window showed no site)", res.returncode == 2 and "couldn't be read whole" in j.get("reason", ""),
              (res.returncode, j))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty12")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r12"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey12", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("s1", "get_window_state", {"window_id": 34, "pid": 1})
        t = '- [0] frame "W"\n  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "W"'
        log.result("s1", "get_window_state", {"result": {"content": [{"type": "text", "text": t}], "structuredContent": {
            "tree_markdown": t, "truncated": False, "elements_complete": True, "returned_element_count": 4,
            "total_element_count": 4}}})
        log.call("s2", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-c", "window_id": 34})
        log.result("s2", "get_browser_state", {"result": {"isError": True, "content": [{"type": "text",
                                                                                         "text": f"page {UNL}"}]}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r12", "**", "*.jsonl"), recursive=True))
        check("the action log holds a tab's snapshot while a rule exists, even one naming a window it knows (an error "
              "that echoes page text)", text and UNL not in text, UNL in text)
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


def fix13_checks():
    print("# review fixes, round 13: the capture read works when either read does; every tab tool is a tab's snapshot")
    V1, V2, V3 = "Lk4Wq9Zm2Xr7" + "Tc5Vn8Hb3Pd6", "Mz7Rq2Kx9Lw4" + "Vd6Tc1Hn8Pb3", "Qd3Lx8Wz5Kr1" + "Vn6Tm9Hc2Pb7"
    UNL = "Ux4Kq8Wz2Ln6" + "Vc9Rd3Tm7Pb1Fs5Gx0J"
    lab = "Secret access key "
    vd = os.path.join(TD, "v-rules13")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws[str(W_TERM)]["browser_error"] = True                     # (a terminal: the browser route refuses)
    ws["78"] = {"pid": 56, "app": "browser", "title": "Keys", "url": CONSOLE + "/keys", "rows": [], "no_tree": True}
    ws["79"] = {"pid": 57, "app": "browser", "title": "Gone", "url": None, "rows": [], "no_tree": True,
                "browser_error": True}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def capture(m, name):
            res = cli(dict(renv), handle_in(dumps(m)) or "hzzzzzz", "--as", name, "--json")
            return res.returncode, jres(res)
        mt = fake("c102.1", "get_window_state", {"pid": 52, "window_id": W_TERM, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + V1}]})
        t_rc, t_j = capture(mt, "proj/R13T")
        mp = fake("c102.2", "get_browser_state", {"pid": 56, "window_id": 78},
                  {"content": [{"type": "text", "text": lab + V2}], "structuredContent": {"url": CONSOLE + "/keys"}})
        bound = cap.handles.get(handle_in(dumps(mp)) or "")
        p_rc, p_j = capture(mp, "proj/R13P")
        mg = fake("c102.3", "get_window_state", {"pid": 57, "window_id": 79, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + V3}]})
        g_rc, g_j = capture(mg, "proj/R13G")
        check("the capture read works when either read does: a terminal (tree whole, the browser route refuses) and "
              "page-mode Chrome (an empty tree, the browser's answer on the handle's site) go on to the vault; only "
              "both failing refuses", t_j.get("status") != "denied" and bound is not None and bound.site == CONSOLE
              and p_j.get("status") != "denied" and g_rc == 2 and "couldn't be read whole" in g_j.get("reason", ""),
              (t_rc, t_j, p_rc, p_j, g_rc, g_j))
        mc = fake("c102.4", "browser_click", {"target_id": "bt-1", "tab_id": "tab-1", "ref": "p1:3"},
                  {"content": [{"type": "text", "text": f"clicked near {UNL}"}]})
        check("any call carrying a tab or target id counts as a tab's snapshot: masked at full strength while a rule "
              "exists", UNL not in dumps(mc), dumps(mc)[:160])
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty13")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r13"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey13", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("u1", "get_window_state", {"window_id": 34, "pid": 1})
        t = '- [0] frame "W"\n  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "W"'
        log.result("u1", "get_window_state", {"result": {"content": [{"type": "text", "text": t}], "structuredContent": {
            "tree_markdown": t, "truncated": False, "elements_complete": True, "returned_element_count": 4,
            "total_element_count": 4}}})
        log.call("u2", "browser_type", {"target_id": "bt-1", "tab_id": "tab-c", "window_id": 34, "text": "x"})
        log.result("u2", "browser_type", {"result": {"content": [{"type": "text", "text": f"typed near {UNL}"}]}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r13", "**", "*.jsonl"), recursive=True))
        check("the action log holds a tab tool's result while a rule exists, even one naming a window it knows",
              text and UNL not in text, UNL in text)
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


def fix14_checks():
    print("# review fixes, round 14: the capture read (a cut tree's address bar, proof of no site, a clean reply), "
          "--from paths, reads from no window")
    from hubguards import site_secrets
    VA, VB, VC, VD, VE = ("Ra4Kq8Wz2Ln6" + "Vc9Td3Hm7Pb1", "Sb5Lq9Xz3Kn7" + "Wd1Vc6Tm8Hp2", "Tc6Mz1Wq4Lx8" + "Rk3Vd7Hn2Pb5",
                          "Ud7Nx2Kq5Wz9" + "Lc4Vr8Tm1Hb6", "Ve8Px3Lz6Kq1" + "Wn5Rd9Tc2Hm7")
    UNL = "Wk3Lq7Zx2Mn9" + "Vc5Rd1Tb8Hp4Fs6Gx0J"
    lab = "Secret access key "

    class Known:
        snapshots, window_pid, app_of, window_title, _named = {}, {}, {}, {}, None
    got = site_secrets.named_windows(Known(), "parse_visual_regions", {"capture_id": "c1"},
                                     {"structuredContent": {"capture": {"source": {"window_id": 42}}}})
    check("the windows a call names include its capture's source window", 42 in got, got)

    vd = os.path.join(TD, "v-rules14")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws["80"] = {"pid": 58, "app": "browser", "title": "Big", "url": CONSOLE + "/k", "truncated": True,
                "browser_error": "browser_requires_setup", "rows": [("text", "Region", "x")]}
    ws["81"] = {"pid": 59, "app": "browser", "title": "Page", "url": None, "no_tree": True, "browser_no_url": True,
                "rows": []}
    ws["82"] = {"pid": 61, "app": "browser", "title": "Page", "url": CONSOLE + "/k", "no_tree": True, "bind_tabs": True,
                "rows": []}
    ws["83"] = {"pid": 62, "app": "browser", "title": "Big", "url": CONSOLE + "/k", "bar": False, "truncated": True,
                "browser_error": "browser_requires_setup", "rows": [("text", "API key", VD)]}
    ws["84"] = {"pid": 63, "app": "editor", "title": "Other", "url": None, "report_window": 99, "browser_error": True,
                "rows": [("text", "Status", "ready")]}
    ws["85"] = {"pid": 64, "app": "browser", "title": "Kiosk", "url": CONSOLE + "/k", "bar": False,
                "browser_error": "browser_requires_setup", "rows": [("text", "Status", "ready")]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def capture(m, name):
            res = cli(dict(renv), handle_in(dumps(m)) or "hzzzzzz", "--as", name, "--json")
            return res.returncode, jres(res)

        def bar_tree(url, value, wid):
            rows = ['- [0] frame "W"', '  - [1] tool bar "Navigation"',
                    f'    - [2] combo box "Search or enter address" value="{url}"', '  - [3] document web "W"',
                    f'    - [4] text "Secret access key" value="{value}"']
            t_ = "\n".join(rows)
            return {"content": [{"type": "text", "text": t_}], "structuredContent": {
                "tree_markdown": t_, "truncated": False, "elements_complete": True, "returned_element_count": 5,
                "total_element_count": 5, "window_id": wid}}
        ma = fake("c103.1", "get_window_state", {"pid": 58, "window_id": 80}, bar_tree(CONSOLE + "/k", VA, 80))
        bound_a = cap.handles.get(handle_in(dumps(ma)) or "")
        a_rc, a_j = capture(ma, "proj/R14A")
        mb = fake("c103.2", "get_window_state", {"pid": 59, "window_id": 81, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + VB}]})
        b_rc, b_j = capture(mb, "proj/R14B")
        mc = fake("c103.3", "get_browser_state", {"pid": 61, "window_id": 82},
                  {"content": [{"type": "text", "text": lab + VC}], "structuredContent": {"url": CONSOLE + "/k"}})
        c_rc, c_j = capture(mc, "proj/R14C")
        me = fake("c103.4", "get_window_state", {"pid": 63, "window_id": 84, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + VE}]})
        e_rc, e_j = capture(me, "proj/R14E")
        mf = fake("c103.5", "get_window_state", {"pid": 64, "window_id": 85, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + VB + "Q"}]})
        f_rc, f_j = capture(mf, "proj/R14F")
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "API key", "--window-id", "83",
                  "--pid", "62", "--as", "proj/R14D", "--json")
        d_j = jres(res)
        denied = lambda j: j.get("status") == "denied"
        check("the capture read: a cut tree's address bar counts (a sited capture goes on); an answer with no url, a "
              "browser that needs setup behind a whole tree with no bar, and a reply about another window prove "
              "nothing (refused); a bind read's active tab gives the site (goes on); --from field refuses when the "
              "window can't be read and shows no site",
              bound_a is not None and bound_a.site == CONSOLE and not denied(a_j) and denied(b_j) and not denied(c_j)
              and denied(e_j) and denied(f_j) and denied(d_j) and "couldn't be read now" in d_j.get("reason", ""),
              [(x, j.get("status"), j.get("reason", "")[:60]) for x, j in (("a", a_j), ("b", b_j), ("c", c_j),
                                                                            ("e", e_j), ("f", f_j), ("d", d_j))])
        # reads from no window are unsure
        mk = fake("c103.6", "clipboard_read", {"include_text": True},
                  {"content": [{"type": "text", "text": f"clipboard: {UNL}"}], "structuredContent": {"text": UNL}})
        ms = fake("c103.7", "run_script", {"script": "x"}, {"content": [{"type": "text", "text": f"rows {UNL}"}]})
        check("the clipboard's and a script's results are masked at full strength while a rule exists",
              UNL not in dumps(mk) and UNL not in dumps(ms), (UNL in dumps(mk), UNL in dumps(ms)))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix15_checks():
    print("# review fixes, round 15: a bind read's sites read before masking, 'not a browser' from its code alone, "
          "the action log's reads from no window")
    VA, VB = "Pa7Kq2Wz9Ln4" + "Vc6Rd1Tm8Hb3", "Qb8Lq3Xz6Kn1" + "Wd5Vc9Tm2Hp7"
    UNL = "Nm4Kq8Wz2Lx6" + "Vc9Rd3Tb7Pf1Hs5Gx0J"
    uid = "3f2a9c4e-7b1d" + "-4e8a-9c3f-5d6e7a8b9c0d"
    lab = "Secret access key "
    vd = os.path.join(TD, "v-rules15")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws["86"] = {"pid": 66, "app": "browser", "title": "Project", "url": CONSOLE + "/projects/" + uid + "/keys",
                "no_tree": True, "bind_tabs": True, "rows": []}
    ws["88"] = {"pid": 68, "app": "browser", "title": "Kiosk", "url": CONSOLE + "/k", "bar": False,
                "browser_error": "browser_requires_setup", "error_text": " (page title: browser_route_unavailable)",
                "rows": [("text", "Status", "ready")]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def capture(m, name):
            res = cli(dict(renv), handle_in(dumps(m)) or "hzzzzzz", "--as", name, "--json")
            return res.returncode, jres(res)
        tabs = [{"tab_id": "tab-a", "url": CONSOLE + "/projects/" + uid + "/keys", "active": True}]
        ma = fake("c105.1", "get_browser_state", {"pid": 66, "window_id": 86},
                  {"content": [{"type": "text", "text": lab + VA}], "structuredContent": {"target_id": "bt-86",
                                                                                     "tabs": tabs}})
        ha = cap.handles.get(handle_in(dumps(ma)) or "")
        a_rc, a_j = capture(ma, "proj/R15A")
        mb = fake("c105.2", "get_browser_state", {"pid": 51, "window_id": W_EVIL},
                  {"content": [{"type": "text", "text": f"tabs {UNL}"}], "structuredContent": {"target_id": "bt-12",
                   "tabs": [{"tab_id": "t1", "url": EVIL_SITE + "/x", "active": True},
                            {"tab_id": "t2", "url": CONSOLE + "/iam"}]}})
        mc = fake("c105.3", "get_window_state", {"pid": 68, "window_id": 88, "query": "Secret"},
                  {"content": [{"type": "text", "text": lab + VB}]})
        c_rc, c_j = capture(mc, "proj/R15C")
        check("a bind read's site is its active tab's url, read before masking (a UUID in its path is no matter: the "
              "capture goes on); strength counts every tab it lists (a rule's background tab); 'not a browser' comes "
              "only from the refusal's code (a title saying it proves nothing)",
              ha is not None and ha.site == CONSOLE and a_j.get("status") != "denied" and UNL not in dumps(mb)
              and c_j.get("status") == "denied", (ha and ha.site, a_j, UNL in dumps(mb), c_j))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty15")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r15"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey15", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("v1", "get_window_state", {"window_id": 34, "pid": 1})
        t = '- [0] frame "W"\n  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "W"'
        log.result("v1", "get_window_state", {"result": {"content": [{"type": "text", "text": t}], "structuredContent": {
            "tree_markdown": t, "truncated": False, "elements_complete": True, "returned_element_count": 4,
            "total_element_count": 4}}})
        log.call("v2", "parse_visual_regions", {"capture_id": "cap-1"})
        log.result("v2", "parse_visual_regions", {"result": {"content": [{"type": "text", "text": f"text {UNL}"}],
                                                             "structuredContent": {"capture": {"source": {
                                                                 "window_id": 34}}}}})
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r15", "**", "*.jsonl"), recursive=True))
        check("the action log holds parse_visual_regions' text while a rule exists, even when its capture names a "
              "window it knows", text and UNL not in text, UNL in text)
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)


def fix16_checks():
    print("# review fixes, round 16: the action log counts every tab a bind read lists, as the hub does; a list "
          "longer than either reads fails closed")
    UA, UB, UC, UD = ("Lk3Wq9Zx7Mv2" + "Tb5Rn8Pd4Hc6Gs1Jf", "Qp6Xd2Wm9Kz4" + "Vn7Rb3Tc8Lh5Fs0Gj",
                      "Hw8Nc4Zq1Kx7" + "Vm3Rd6Tb9Lp2Fs5Gz", "Mj5Xr8Wq2Kd6" + "Vb1Rn4Tc7Lh9Fs3Gp")
    vd = os.path.join(TD, "v-rules16b")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    many = [{"tab_id": "t0", "url": EVIL_SITE + "/x", "active": True}] + [
        {"tab_id": "t%d" % i, "url": EVIL_SITE + "/p%d" % i} for i in range(1, secretmask.TABS_READ + 1)]
    base_world()
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)
        m_all = fake("c108.1", "get_browser_state", {"pid": 51, "window_id": W_EVIL},
                     {"content": [{"type": "text", "text": f"tabs {UA}"}],
                      "structuredContent": {"target_id": "bt-12", "tabs": many[:secretmask.TABS_READ]}})
        m_more = fake("c108.2", "get_browser_state", {"pid": 51, "window_id": W_EVIL},
                      {"content": [{"type": "text", "text": f"tabs {UB}"}],
                       "structuredContent": {"target_id": "bt-12", "tabs": many}})
        check("the hub: a bind read listing more tabs than it reads counts as one it can't place (strong while a rule "
              "exists); one listing no more than it reads, none on a rule's site, doesn't",
              UA in dumps(m_all) and UB not in dumps(m_more), (UA in dumps(m_all), UB in dumps(m_more)))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()

    saved = {k_: os.environ.get(k_) for k_ in ("MCOMP_RUN_DIR", "MCOMP_VAULT_DIR", "MCOMP_ACTION_LOG_DIR",
                                              "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
    run_empty = os.path.join(TD, "run-empty16")
    os.makedirs(run_empty, exist_ok=True)
    os.environ.update(MCOMP_RUN_DIR=run_empty, MCOMP_VAULT_DIR=vd, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-r16"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey16", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        bind = {"pid": 51, "window_id": 34}

        def read_tabs(cid, text, tabs):
            log.call(cid, "get_browser_state", dict(bind))
            log.result(cid, "get_browser_state", {"result": {"content": [{"type": "text", "text": text}],
                                                             "structuredContent": {"target_id": "bt-34", "tabs": tabs}}})
        read_tabs("v1", "ready", [{"tab_id": "t1", "url": EVIL_SITE + "/x", "active": True}])
        read_tabs("v2", f"tabs {UA}", [{"tab_id": "t1", "url": EVIL_SITE + "/x", "active": True},
                                       {"tab_id": "t2", "url": CONSOLE + "/iam"}])
        read_tabs("v3", f"tabs {UC}", [{"tab_id": "t1", "url": EVIL_SITE + "/x", "active": True}])
        read_tabs("v4", f"tabs {UD}", many)
        log.close()
        text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-r16", "**", "*.jsonl"), recursive=True))
        check("the action log (ACTION_LOG_TEXT=keep) holds a bind read whose background tab is on a rule's site, its "
              "active tab not (as the hub counts every tab it lists); the same window with no such tab is kept",
              text and UA not in text and UC in text, (UA in text, UC in text))
        check("the action log holds a bind read listing more tabs than it reads, while a rule exists",
              text and UD not in text and UC in text, (UD in text, UC in text))
    finally:
        for k_, x in saved.items():
            os.environ.pop(k_, None) if x is None else os.environ.__setitem__(k_, x)

    # a capture goes on with the handle as take() checked it: a read meanwhile binding it to a site changes nothing
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    m1 = {"result": {"content": [{"type": "text", "text": "Secret access key " + UA}]}}
    st.mask_message(m1, 7, 1, None, whole=True)
    hid = handle_in(dumps(m1)) or ""
    got, _why = st.take(hid, 7)
    st.mask_message({"result": {"content": [{"type": "text", "text": "Secret access key " + UA}]}}, 7, 1, CONSOLE,
                    whole=True)
    live = st.handles.get(hid)
    check("a capture's handle is a copy of what take() checked: a read binding the live one to a site meanwhile "
          "doesn't change the site the capture records", got is not None and got.site is None and live is not None
          and live.site == CONSOLE, (got and got.site, live and live.site))


def fix16_measure_checks():
    print("# rounds 16-17: what ends every window's shield after a browser tab's call showed a key")
    V1 = "Jt6Kq2Wz9Lm4" + "Vc8Rd1Tn5Pb3"
    lab = "Secret access key "
    W_PC = 29
    term = {"pid": 71, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    out = {}
    for mode, chrome in (("page mode", {"pid": 74, "app": "google-chrome", "title": "Keys", "url": CONSOLE + "/keys",
                                        "selection": None, "rows": [], "no_tree": True}),
                         ("attached (a tree)", {"pid": 74, "app": "google-chrome", "title": "Keys",
                                                "url": CONSOLE + "/keys", "selection": None,
                                                "rows": [("text", "Status", "ready")]})):
        world(windows={str(W_SH): term, str(W_PC): chrome})
        r = Running()
        h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
        cap = r.hub.capture
        try:
            read(h, "list_windows", {})

            def fake(key, tool, args, result):
                r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                      "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
                try:
                    r.hub.mask_secrets({"jsonrpc": "2.0", "id": key, "result": result})
                finally:
                    r.hub.pending.pop(key, None)
            # (the bind read that minted the tab's target: its browser's pid, the hub's own for the window)
            fake("c109.0", "get_browser_state", {"pid": 74, "window_id": W_PC}, {
                "content": [{"type": "text", "text": "bound"}], "structuredContent": {
                    "target_id": "bt-29", "tabs": [{"tab_id": "tab-1", "url": CONSOLE + "/keys", "active": True}]}})
            fake("c109.1", "get_browser_state", {"target_id": "bt-29", "tab_id": "tab-1"},
                 {"content": [{"type": "text", "text": lab + V1}]})
            raised = None in cap.displays
            agent = []

            def step(tool, args):
                agent.append(tool)
                return read(h, tool, args)

            def round_():
                step("list_windows", {})
                step("get_window_state", {"pid": 71, "window_id": W_SH, "include_screenshot": False})
                if str(W_PC) in json.load(open(os.path.join(STATE, "world.json")))["windows"]:
                    step("get_window_state", {"pid": 74, "window_id": W_PC, "include_screenshot": False})
                step("list_windows", {})
            for _ in range(3):
                round_()
            stuck, tried = cap.any_shield(), len(agent)
            world(windows={str(W_SH): term})                    # (Chrome quits)
            agent.clear()
            step("list_windows", {})
            ended, after_quit = not cap.any_shield(), list(agent)
            out[mode] = (raised, stuck, tried, ended, after_quit)
        finally:
            try:
                h.close()
            except Exception:      # noqa: BLE001
                pass
            r.stop()
    for mode, (raised, stuck, tried, ended, after_quit) in out.items():
        print(f"MEASURE: a browser tab's call that showed a key, Chrome {mode}: every window's shield raised: "
              f"{raised}; {tried} calls of lists and whole reads leave it on while Chrome is open: {stuck}; once "
              f"Chrome quits, {len(after_quit)} call ({', '.join(after_quit)}) ends it: {ended} (or a hub restart)")
    check("a key a browser tab's call showed raises every window's shield, which lists and whole window reads don't "
          "end while its browser is open (page mode, or attached with a tree that shows only the active tab); one "
          "list after the browser quits ends it", all(x[0] and x[1] and x[3] and len(x[4]) == 1 for x in out.values()),
          out)
    base_world()


def fix17_shield_checks():
    print("# review fixes, round 17 (every window's shield): a key a browser tab's call showed holds it until that "
          "browser goes; a tab call's window id never counts")
    V1 = "Wq4Kz8Ln2Xd6" + "Vc1Rb9Tm3Hp7"
    lab = "Secret access key "
    pem = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIE" + "A" * 9000 + "\n-----END PRIVATE KEY-----"
    img = {"type": "image", "data": "iVBORw0KGgo" + "A" * 85, "mimeType": "image/png"}
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    world(windows={str(W_CONSOLE): chrome, str(W_TERM): term})
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture

    def images(m):
        return sum(1 for x in (m.get("result") or {}).get("content") or [] if x.get("type") == "image")
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def cycle():
            read(h, "list_windows", {})
            read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
            read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
            read(h, "list_windows", {})

        def clear():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()
        fake("c110.0", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, {
            "content": [{"type": "text", "text": "bound"}], "structuredContent": {
                "target_id": "bt-11", "tabs": [{"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True},
                                               {"tab_id": "tab-2", "url": CONSOLE + "/iam"}]}})
        minted = r.hub.target_pid.get("bt-11")
        # scenario A: the key in a background tab; a whole read of the window (its active tab) and lists don't end it
        fake("c110.1", "get_browser_state", {"target_id": "bt-11", "tab_id": "tab-2"},
             {"content": [{"type": "text", "text": lab + V1}]})
        cycle()
        cycle()
        with cap.lock:
            for x in list(cap.handles.values()):
                cap.handles.pop(x.hid).value = ""          # (its handle expired, or was pushed out)
        on_a = (cap.any_shield(), cap.shielded(W_CONSOLE), cap.held())
        a_w = {"pid": 50, "window_id": W_CONSOLE, "include_accessibility_tree": False, "include_screenshot": True}
        r.hub.capture_screens("get_window_state", a_w)
        mw = fake("c110.2", "get_window_state", {"pid": 50, "window_id": W_CONSOLE}, {
            "content": [{"type": "text", "text": "window"}, dict(img)]})
        desk, _ = r.hub.capture_screens("get_desktop_state", {})
        zoom, _ = r.hub.capture_screens("zoom", {"pid": 50, "window_id": W_CONSOLE})
        check("audit 16 scenario A: a key a background tab's call showed keeps every window's shield on through whole "
              "reads of the window (its active tab) and lists, its handle gone: the window's picture, the desktop and a "
              "zoom stay withheld", minted == 50 and on_a == (True, True, False) and a_w["include_screenshot"] is False
              and images(mw) == 0 and desk and zoom, (minted, on_a, a_w, images(mw), bool(desk), bool(zoom)))
        # scenario B: the desktop recording's blanking and the commands outside the hub see it
        st = cap.state()
        open_span = any(b is None for _a, b in st["spans"])
        iv = secretmask.intervals(os.path.join(TD, "no-shields-file"), time.time() - 60, time.time(),
                                  extra=st["spans"])
        check("audit 16 scenario B: state() says it's shielded with an open span, and a recording's blanking covers "
              "it", st["shielded"] and open_span and bool(iv), (st["shielded"], st["spans"], iv))
        # scenario C: a key too long for a handle (none made, none held): still on, a tab's picture still withheld
        clear()
        fake("c110.3", "get_browser_state", {"target_id": "bt-11", "tab_id": "tab-2"},
             {"content": [{"type": "text", "text": pem}]})
        cycle()
        a_c = {"target_id": "bt-11", "tab_id": "tab-2", "query": "zzz_no_match", "include_screenshot": True}
        r.hub.capture_screens("get_browser_state", a_c)
        mc = fake("c110.4", "get_browser_state", {"target_id": "bt-11", "tab_id": "tab-2", "query": "zzz_no_match"},
                  {"content": [{"type": "text", "text": "0 refs"}, dict(img)]})
        check("audit 16 scenario C: a key too long for a handle (nothing held) a tab's call showed keeps every window's "
              "shield on through reads and lists; that tab's picture stays withheld", not cap.held()
              and cap.any_shield() and a_c["include_screenshot"] is False and images(mc) == 0,
              (cap.held(), cap.any_shield(), a_c, images(mc)))
        # it ends with one list that shows no window of that browser (it quit)
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        ended = not cap.any_shield()
        # a tab whose browser the hub can't tell (its target never bound): only a restart ends it
        world(windows={str(W_CONSOLE): chrome, str(W_TERM): term})
        read(h, "list_windows", {})
        fake("c110.5", "get_browser_state", {"target_id": "bt-unknown", "tab_id": "tab-9"},
             {"content": [{"type": "text", "text": lab + V1}]})
        world(windows={str(W_TERM): term})
        cycle()
        unknown_on = cap.any_shield()
        check("it ends with one list after it that shows no window of that browser (quit); a tab whose browser the hub "
              "can't tell keeps it on through lists and reads (a hub restart ends it)", ended and unknown_on,
              (ended, unknown_on))
        # audit 16 P3: a tab call's window_id doesn't count for a screenshot file or a zoom
        clear()
        with cap.lock:
            cap._display_on(W_CONSOLE, time.time(), True)
            cap.displays[W_CONSOLE]["seq"] = cap._seq
        f_ref, _ = r.hub.capture_screens("get_browser_state", {"target_id": "bt-11", "tab_id": "tab-1",
                                                               "window_id": W_TERM, "screenshot_out_file": "/tmp/x.png"})
        z_ref, _ = r.hub.capture_screens("zoom", {"target_id": "bt-11", "tab_id": "tab-1", "window_id": W_TERM})
        check("a tab call naming an unshielded window id is refused a screenshot file or a zoom while another window's "
              "shield is on", bool(f_ref) and bool(z_ref), (f_ref, z_ref))
        # recheck 16 P3: the note only when a picture was asked for
        clear()
        fake("c110.6", "get_window_state", {"pid": 52, "window_id": W_TERM, "query": "Output"},
             {"content": [{"type": "text", "text": lab + V1}]})
        with cap.lock:
            cap.displays.clear()                    # (held, no shield)
            cap._sync_shields()
        a_n = {"target_id": "bt-11", "tab_id": "tab-1", "snapshot_format": "semantic_v2"}
        _r1, note_none = r.hub.capture_screens("get_browser_state", a_n)
        a_y = {"target_id": "bt-11", "tab_id": "tab-1", "include_screenshot": True}
        _r2, note_yes = r.hub.capture_screens("get_browser_state", a_y)
        check("while a value is held (no shield), a tab snapshot that asked for no picture gets no note; one that asked "
              "gets it, and neither gets a picture", cap.held() and not cap.any_shield() and note_none is None
              and a_n.get("include_screenshot") is False and note_yes and a_y["include_screenshot"] is False,
              (cap.held(), note_none, a_n, note_yes, a_y))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix17_checks():
    print("# review fixes, round 17: a bind read listing more than one tab binds no handle; --from field takes its "
          "site from the read that showed the field")
    VK = "Tz7Kq3Wn9Lx2" + "Vd5Rb8Hc1Pm4"
    VF = "Gh2Kq6Wz8Ln3" + "Vc7Rd4Tb1Pm9"
    vd = os.path.join(TD, "v-rules17")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
    ws["91"] = {"pid": 91, "app": "google-chrome", "title": "Fields", "url": CONSOLE + "/keys", "bar": False,
                "selection": None, "rows": [("text", "Secret access key", VF)]}
    world(windows=ws)
    r = Running(MCOMP_VAULT_DIR=vd)
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})
        key = "c111.1"
        tabs = [{"tab_id": "t1", "url": CONSOLE + "/iam", "title": "IAM", "active": True},
                {"tab_id": "t2", "url": EVIL_SITE + "/x", "title": "Secret access key " + VK}]
        r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen, "t0": time.time(),
                              "seq": cap.next_seq(), "tool": "get_browser_state",
                              "args": {"pid": 50, "window_id": W_CONSOLE}}
        m = {"jsonrpc": "2.0", "id": key, "result": {"content": [{"type": "text", "text": json.dumps(tabs)}],
                                                       "structuredContent": {"target_id": "bt-11", "tabs": tabs}}}
        try:
            r.hub.mask_secrets(m)
        finally:
            r.hub.pending.pop(key, None)
        hk = cap.handles.get(handle_in(dumps(m)) or "")
        check("a bind read listing two tabs (the active one on a rule's site, a background one whose title carries a "
              "key) binds no handle to the active tab's site", VK not in dumps(m) and hk is not None and hk.site is None,
              (VK in dumps(m), hk and hk.site))
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "Secret access key", "--window-id", "91",
                  "--pid", "91", "--as", "proj/F17", "--json")
        j = jres(res)
        check("--from field in a window whose tree shows no address bar is refused: the browser's answer, another read, "
              "never gives the field's site", res.returncode == 2 and "same read as the field" in j.get("reason", ""),
              (res.returncode, j))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix18_checks():
    print("# review fixes, round 18 (every window's shield): a batch with a tab step needs the reads too; a tab call's "
          "file or zoom while a value is held; the browsers' cap; a bind read's key; a target's pid learned later")
    V1 = "Mx5Kq9Wz3Ln7" + "Vd2Rb6Tc8Hp4"
    lab = "Secret access key "
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def clear():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def bind(key, tabs):
            return fake(key, "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, {
                "content": [{"type": "text", "text": json.dumps(tabs)}],
                "structuredContent": {"target_id": "bt-11", "tabs": tabs}})
        plain = {"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True}
        read(h, "list_windows", {})
        bind("c112.0", [plain])
        # a. a batch with a native step, a tab read in between and an observation: its key needs the reads as well
        fake("c112.1", "run_steps", {"window_id": W_TERM, "steps": [
            {"tool": "press_key", "args": {"key": "Tab"}},
            {"tool": "get_browser_state", "args": {"target_id": "bt-11", "tab_id": "tab-1"}}], "observe": {}},
             {"content": [{"type": "text", "text": "steps ran\n" + lab + V1}]})
        world(windows={str(W_TERM): term})                    # (the browser quits)
        read(h, "list_windows", {})
        after_quit = None in cap.displays
        read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
        read(h, "list_windows", {})
        check("a batch with a tab step that showed a key keeps every window's shield on after that browser quits, "
              "until the windows are read whole and listed", after_quit and None not in cap.displays,
              (after_quit, None in cap.displays))
        # b. while a value is held (no shield): a tab call's screenshot file or zoom is refused, a batch step's too
        clear()
        world(windows=both)
        read(h, "list_windows", {})
        fake("c112.2", "get_window_state", {"pid": 52, "window_id": W_TERM, "query": "Output"},
             {"content": [{"type": "text", "text": lab + V1}]})
        with cap.lock:
            cap.displays.clear()
            cap._sync_shields()
        f1, _ = r.hub.capture_screens("get_browser_state", {"target_id": "bt-11", "tab_id": "tab-1",
                                                            "screenshot_out_file": "/tmp/x.png"})
        z1, _ = r.hub.capture_screens("zoom", {"target_id": "bt-11", "tab_id": "tab-1", "window_id": W_TERM})
        f2, _ = r.hub.capture_screens("run_steps", {"steps": [{"tool": "get_browser_state", "args": {
            "target_id": "bt-11", "tab_id": "tab-1", "output_dir": "/tmp/shots"}}]})
        check("while a value is held and no shield is on, a tab call's screenshot file, its zoom and a batch step's "
              "file are refused", cap.held() and not cap.any_shield() and bool(f1) and bool(z1) and bool(f2),
              (cap.held(), f1, z1, f2))
        # d. a bind read's key: in a background tab's url (scenario A) or the one tab's url (scenario B)
        out = []
        for name, tabs in (("A", [plain, {"tab_id": "tab-2", "url": CONSOLE + "/cb?token=" + V1}]),
                           ("B", [{"tab_id": "tab-1", "url": CONSOLE + "/done?api_key=" + V1, "active": True}])):
            clear()
            world(windows=both)
            read(h, "list_windows", {})
            bind("c112.3" + name, tabs)
            read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
            read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
            read(h, "list_windows", {})
            held_on = (cap.any_shield(), cap.shielded(W_CONSOLE))
            world(windows={str(W_TERM): term})
            read(h, "list_windows", {})
            out.append((name, held_on, cap.any_shield()))
        check("audit 17 scenarios A and B: a key a bind read showed (a background tab's url, the one tab's url) keeps "
              "every window's shield on through a whole read of the window and lists; one list after the browser quits "
              "ends it", all(o[1] == (True, True) and not o[2] for o in out), out)
        # e. a target bound before the hub knew its window's pid (after a reconnect): the next list gives it
        clear()
        world(windows=both)
        r.hub._reset_runtime()
        bind("c112.4", [plain])
        unknown_then = r.hub.target_pid.get("bt-11")
        fake("c112.5", "get_browser_state", {"target_id": "bt-11", "tab_id": "tab-1"},
             {"content": [{"type": "text", "text": lab + V1}]})
        read(h, "list_windows", {})
        learned = r.hub.target_pid.get("bt-11")
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        check("a target bound before its window's pid was known: the next list of every window gives its pid, and one "
              "list after the browser quits ends a key its tab showed", unknown_then is None and learned == 50
              and not cap.any_shield(), (unknown_then, learned, cap.any_shield()))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()
    # c. the browsers' cap: a pid already kept never turns into an unknown one; a pid of 0 is unknown
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)

    def tab_key(pids):
        st.mask_message({"result": {"content": [{"type": "text", "text": lab + V1}]}}, None, 1, None,
                        tab_pids=set(pids), tab_only=True)
        return set(st.displays[None]["browsers"])
    full = tab_key(range(1, secretmask.MAX_BROWSERS + 1))
    again = tab_key({5})
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    zero = tab_key({0})
    check("the browsers' cap: at 64 browsers, one already kept stays known (no unknown one added); a pid of 0 is an "
          "unknown browser", None not in full and None not in again and None in zero, (len(full), None in again,
                                                                                    None in zero))


def live_desktop():
    """The live Ubuntu VM's desktop (2026-12-08): (the desktop window's reply, the panels' strip's reply, the world's
    windows: Firefox, the desktop window, the top and launcher panels, the strip), with their bounds and stacking."""
    W_DESK, W_TOP, W_LAUNCH, W_STRIP = 20971560, 61, 62, 14680079
    # (the live VM's replies, 2026-12-08, read with tree_format both: the desktop window with no element, and the
    # 3-pixel autohide strip with only the driver's metadata fallback, verbatim; the top and launcher panels read whole)
    desk_reply = {"pid": 1088, "window_id": W_DESK, "app_name": "Xfdesktop", "window_title": "Desktop",
                  "total_element_count": 0, "returned_element_count": 0, "element_count": 0, "elements": [],
                  "elements_complete": True, "truncated": False, "degraded": True,
                  "degraded_reason": "atspi_tree_empty: the AT-SPI walk returned no actionable elements. ...",
                  "tree_markdown": "- frame = \"Desktop\"\n"}
    strip_reply = {"pid": 1076, "window_id": W_STRIP, "app_name": "Xfce4-panel", "window_title": "xfce4-panel",
                   "total_element_count": 1, "returned_element_count": 1, "elements_complete": False,
                   "truncated": False, "degraded": True,
                   "degraded_reason": "x11_property_fallback_partial: AT-SPI was unavailable and Cua Driver only "
                                      "recovered window metadata. Treat it as discovery evidence; it cannot prove "
                                      "checked state.",
                   "elements": [{"actions": ["activate"], "depth": 0, "description": "xfce4-panel.Xfce4-panel",
                                 "element_index": 0, "element_token": "sb0c7cdbb:0", "label": "xfce4-panel",
                                 "role": "window"}],
                   "tree_markdown": "- [0] window \"xfce4-panel\" [actions=[activate]]\n"}
    desk = {
        str(W_FF): {"pid": 70, "app": "firefox", "title": "Docs", "url": "https://docs.example.org/guide",
                    "selection": None, "rows": [("text", "Row", "item")], "z": 3,
                    "bounds": {"x": 100, "y": 100, "width": 1280, "height": 947}},
        str(W_DESK): {"pid": 1088, "app": "Xfdesktop", "title": "Desktop", "url": None, "selection": None, "rows": [],
                      "verbatim": desk_reply, "z": 0, "bounds": {"x": 0, "y": 0, "width": 1920, "height": 1080}},
        str(W_TOP): {"pid": 1076, "app": "Xfce4-panel", "title": "xfce4-panel", "url": None, "selection": None,
                     "rows": [("push button", f"Item {i}", "") for i in range(4)], "z": 5,
                     "bounds": {"x": 0, "y": 0, "width": 1920, "height": 27}},
        str(W_LAUNCH): {"pid": 1076, "app": "Xfce4-panel", "title": "xfce4-panel", "url": None, "selection": None,
                        "rows": [("push button", f"Launcher {i}", "") for i in range(2)], "z": 6,
                        "bounds": {"x": 800, "y": 1032, "width": 320, "height": 48}},
        str(W_STRIP): {"pid": 1076, "app": "Xfce4-panel", "title": "xfce4-panel", "url": None, "selection": None,
                       "rows": [], "verbatim": strip_reply, "z": 7,
                       "bounds": {"x": 807, "y": 1077, "width": 306, "height": 3}}}
    return desk_reply, strip_reply, desk


def fix18_desktop_checks():
    print("# round 18 (every window's shield): the guest's own desktop windows that show no text count as read")
    V1 = "Pc3Kq7Wz1Ln5" + "Vb8Rd2Tm6Hx4"
    lab = "Secret access key "
    W_DESK, W_TOP, W_LAUNCH, W_STRIP, W_ODD, W_SPOOF = 20971560, 61, 62, 14680079, 64, 65
    desk_reply, strip_reply, desk = live_desktop()
    world(windows=desk, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    out = {}
    try:
        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def batch_key():
            world(steps_text=lab + V1)
            read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
            world(steps_text=None)

        def cycle(windows, extra=None):
            agent = []

            def step(tool, args):
                agent.append(tool)
                return read(h, tool, args)
            step("list_windows", {})
            for w_ in sorted(windows):
                a_ = {"pid": windows[w_]["pid"], "window_id": int(w_), "include_screenshot": False,
                      "max_elements": 5000}
                a_.update((extra or {}).get(int(w_), {}))
                step("get_window_state", a_)
            step("list_windows", {})
            return agent
        # the live desktop: a batch's key, then a list, a whole read of each window and a list end every window's shield
        formats = {}
        for fmt in ("both", "markdown", "elements"):
            reset()
            batch_key()
            with cap.lock:
                cap._display_on(W_DESK, time.time(), True)      # (the desktop window's own display: never ended so)
                cap.displays[W_DESK]["seq"] = cap._seq
            raised = None in cap.displays
            agent = cycle(desk, {w_: ({"tree_format": fmt} if fmt != "markdown" else {}) for w_ in (W_DESK, W_STRIP)})
            formats[fmt] = (raised, None not in cap.displays, W_DESK in cap.displays, len(agent))
        print(f"MEASURE: every window's shield after a batch showed a key, on the desktop the live VM lists (its desktop "
              f"window, three panels, Firefox; the desktop window and the panels' strip read with the live replies, "
              f"verbatim): {formats['both'][3]} calls (a list, a whole read of each window, a list): ended "
              f"{ {f: x[1] for f, x in formats.items()} } (tree_format both, markdown, elements)")
        check("the guest's own desktop windows that show no text (the live replies: no element but the frame's line; only "
              "the window's metadata with its one action) count as read, in each tree format: a list, a whole read of "
              "each window and a list end every window's shield on that desktop; the desktop window's own display stays",
              all(x == (True, True, True, 7) for x in formats.values()), formats)
        # the same replies with another title in the frame's line, or anything more: don't count
        bad = {}
        for what, w_, reply in (
                ("a frame line with another title", W_DESK, dict(desk_reply, tree_markdown="- frame = \"Other\"\n")),
                ("a frame line and one more", W_DESK, dict(desk_reply, tree_markdown="- frame = \"Desktop\"\n- [1] "
                                                                                     "label \"x\"\n")),
                ("another action on the window's line", W_STRIP,
                 dict(strip_reply, tree_markdown="- [0] window \"xfce4-panel\" [actions=[activate,press]]\n")),
                ("more after the window's line", W_STRIP,
                 dict(strip_reply, tree_markdown="- [0] window \"xfce4-panel\" [actions=[activate]] x\n"))):
            reset()
            world(windows=dict(desk, **{str(w_): dict(desk[str(w_)], verbatim=reply)}))
            batch_key()
            cycle(desk)
            bad[what] = None in cap.displays
        world(windows=desk)
        check("a frame line with another title, or anything more on a desktop window's read, doesn't count: every "
              "window's shield stays on", all(bad.values()), bad)
        # an app that isn't the desktop's, with no element: doesn't count
        reset()
        odd = dict(desk, **{str(W_ODD): {"pid": 82, "app": "conky", "title": "conky", "url": None, "selection": None,
                                         "rows": [], "no_tree": True}})
        world(windows=odd)
        batch_key()
        cycle(odd)
        out["another app"] = None in cap.displays
        # a desktop app with a real tree read in part: doesn't count
        reset()
        world(windows=desk)
        batch_key()
        cycle(desk, {W_TOP: {"max_elements": 2}})
        out["a panel read in part"] = None in cap.displays
        # an app named the desktop's by the call and the reply (the list names another): doesn't count
        reset()
        spoof = dict(desk, **{str(W_SPOOF): {"pid": 83, "app": "mousepad", "title": "Untitled", "url": None,
                                             "selection": None, "rows": [], "no_tree": True,
                                             "report_app": "Xfdesktop"}})
        world(windows=spoof)
        batch_key()
        cycle(spoof, {W_SPOOF: {"app": "Xfdesktop"}})
        out["a call and reply naming the desktop's app"] = None in cap.displays
        # a guest that names no desktop apps (macOS): as before
        reset()
        world(windows=desk)
        batch_key()
        saved_guest = r.hub.env.get("MCOMP_GUEST")
        r.hub.env["MCOMP_GUEST"] = "macos"                 # (the hub's own environment says which guest it runs)
        try:
            cycle(desk)
        finally:
            r.hub.env.pop("MCOMP_GUEST", None) if saved_guest is None else r.hub.env.__setitem__("MCOMP_GUEST",
                                                                                                 saved_guest)
        out["a guest naming no desktop apps"] = None in cap.displays
        check("it doesn't count for an app that isn't the desktop's, a desktop app's tree read in part, an app the call "
              "and reply name the desktop's (the hub's list names another), or a guest that names none: every window's "
              "shield stays on", all(out.values()), out)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix19_checks():
    print("# review fixes, round 19 (every window's shield): page tools' unclean replies, a reused window id, tab calls "
          "alone, a browser known by a window that closed")
    V1 = "Rk2Wq8Zx4Mn6" + "Tb3Vd7Lc9Hp5"
    lab = "Secret access key "
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def clear():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def cycle(ws):
            read(h, "list_windows", {})
            for w_, v in sorted(ws.items()):
                read(h, "get_window_state", {"pid": v["pid"], "window_id": int(w_), "include_screenshot": False})
            read(h, "list_windows", {})
        def key_tabs():
            return {"content": [{"type": "text", "text": "tabs " + CONSOLE + "/cb?token=" + V1}],
                    "structuredContent": {"target_id": "bt-11", "tabs": [
                        {"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True},
                        {"tab_id": "tab-2", "url": CONSOLE + "/cb?token=" + V1}]}}
        # 3. a page tool's reply that isn't clean (a pid only; a token of another window) still holds its browser
        out = {}
        for name, tool, args in (("page by pid only", "page", {"pid": 50, "action": "get_text"}),
                                 ("bind read with another window's token", "get_browser_state", None),
                                 ("bind read by pid only", "get_browser_state", {"pid": 50})):
            clear()
            world(windows=both)
            read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
            if args is None:
                args = {"pid": 50, "window_id": W_CONSOLE, "element_token": "s00000001:0"}
            fake("c113." + name, tool, args, key_tabs())
            cycle(both)
            out[name] = None in cap.displays
        check("audit 18 #2: a page tool's reply that isn't a clean read of one window (a pid only, another window's "
              "token) and shows a key keeps every window's shield on through reads and lists while the browser can't "
              "be told gone", all(out.values()), out)
        # (recheck 18 #1: a bind read carrying another browser's target: both browsers held, and the reads needed too)
        clear()
        world(windows=both)
        read(h, "list_windows", {})
        r.hub.target_pid["bt-other"] = 99
        fake("c113.3", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE, "target_id": "bt-other"}, key_tabs())
        d_ = dict(cap.displays.get(None) or {})
        check("recheck 18 #1: a bind read carrying another browser's target id that shows a key holds both browsers and "
              "needs the window reads too", {50, 99} <= set(d_.get("browsers") or ()) and d_.get("reads") is True,
              (d_.get("browsers"), d_.get("reads")))
        # 4. a reused window id: the call's pid disagrees with the hub's record, so the browser is learned from the list
        clear()
        world(windows=both)
        read(h, "list_windows", {})
        chrome_b = dict(chrome, pid=60)
        world(windows={str(W_CONSOLE): chrome_b, str(W_TERM): term})
        fake("c113.4", "get_browser_state", {"pid": 60, "window_id": W_CONSOLE}, key_tabs())
        read(h, "get_window_state", {"pid": 60, "window_id": W_CONSOLE, "include_screenshot": False})
        read(h, "list_windows", {})
        on_b = None in cap.displays
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        check("audit 18 #4: a bind read whose pid disagrees with the hub's record of the window (its id reused) holds "
              "the browser the next list names, not the old one: on while it's open, ended once it quits",
              on_b and None not in cap.displays, (on_b, None in cap.displays))
        # 6. tab calls alone: not browser_prepare, not a call naming an app, a window or an element token
        alone = [site_secrets_mod.tab_call_alone(t_, a_) for t_, a_ in (
            ("browser_prepare", {"target_id": "bt-11", "tab_id": "tab-1"}),
            ("browser_click", {"target_id": "bt-11", "tab_id": "tab-1", "app": "google-chrome"}),
            ("browser_click", {"target_id": "bt-11", "tab_id": "tab-1", "window": "Plain"}),
            ("browser_click", {"target_id": "bt-11", "tab_id": "tab-1", "element_token": "s00000001:0"}))]
        check("audit 18 #6: browser_prepare, or a tab call naming an app, a window or an element token, isn't a tab's "
              "call alone (its key needs the reads too)", not any(alone) and site_secrets_mod.tab_call_alone(
                  "browser_click", {"target_id": "bt-11", "tab_id": "tab-1"}), alone)
        # 7a. a browser known only by a window that then closed: a later window given that id is another
        clear()
        world(windows=both)
        r.hub._reset_runtime()
        fake("c113.5", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, {
            "content": [{"type": "text", "text": "bound"}], "structuredContent": {"target_id": "bt-11", "tabs": [
                {"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True}]}})
        fake("c113.6", "get_browser_state", {"target_id": "bt-11", "tab_id": "tab-1"},
             {"content": [{"type": "text", "text": lab + V1}]})
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})                            # (window 11 closed)
        dropped = "bt-11" not in r.hub.target_win
        world(windows={str(W_CONSOLE): dict(chrome, pid=70), str(W_TERM): term})
        read(h, "list_windows", {})                            # (another app's window given id 11)
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        words = cap.every_window_words()
        check("recheck 18 #3: a browser known only by a window that a complete list no longer names can't be told: a "
              "window later given that id doesn't stand for it, so every window's shield stays on (a restart ends it); "
              "the target's window is forgotten", dropped and None in cap.displays and "can't tell" in words,
              (dropped, None in cap.displays, words[:200]))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix19_desktop_checks():
    print("# round 19 (every window's shield): a desktop window is the desktop's own program's, shaped as its kind, "
          "read at least as strictly as a whole read")
    V1 = "Wd6Kq1Zx9Mn3" + "Tb7Vc2Lp5Hr8"
    lab = "Secret access key "
    W_DESK, W_TOP, W_STRIP, W_FAKE = 20971560, 61, 14680079, 77
    desk_reply, strip_reply, desk = live_desktop()
    world(windows=desk, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def batch_key():
            world(steps_text=lab + V1)
            read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
            world(steps_text=None)

        def ends(ws, extra=None):
            reset()
            world(windows=ws)
            batch_key()
            read(h, "list_windows", {})
            for w_ in sorted(ws):
                a_ = {"pid": ws[w_]["pid"], "window_id": int(w_), "include_screenshot": False, "max_elements": 5000}
                a_.update((extra or {}).get(int(w_), {}))
                read(h, "get_window_state", a_)
            read(h, "list_windows", {})
            return None not in cap.displays
        base = ends(desk)
        no_desk = {k: v for k, v in desk.items() if k != str(W_DESK)}
        full = {"x": 0, "y": 0, "width": 1920, "height": 1080}

        def fake_desk(pid, title, bounds=full, z=0):
            reply = dict(desk_reply, pid=pid, window_id=W_FAKE, window_title=title,
                         tree_markdown='- frame = "%s"\n' % title)
            return dict(no_desk, **{str(W_FAKE): {"pid": pid, "app": "Xfdesktop", "title": title, "url": None,
                                                  "selection": None, "rows": [], "verbatim": reply, "z": z,
                                                  "bounds": bounds}})
        two = dict(desk, **{str(W_FAKE): fake_desk(90, "Desktop", {"x": 0, "y": 0, "width": 640, "height": 480},
                                                   z=1)[str(W_FAKE)]})
        spoof = {
            "a window naming itself the desktop (WM_CLASS), titled Console": ends(fake_desk(90, "Console")),
            "the desktop's app with another title": ends(fake_desk(1090, "Console")),
            "the desktop's app, smaller than another window": ends(fake_desk(1090, "Desktop",
                                                                             {"x": 0, "y": 0, "width": 800,
                                                                              "height": 600})),
            "the desktop's app, not under every window": ends(fake_desk(1090, "Desktop", full, z=9)),
            "a second window of the desktop's app beside the real one": ends(two),
        }
        genuine = ends(fake_desk(1090, "Desktop"))
        check("audit 18 #1: a desktop window counts only with one of its app's titles, as its app's only window, at "
              "0,0, the largest, under every other window: the live desktop ends the shield; another title, a smaller "
              "window, one above another, or two windows of the desktop's app don't",
              base and genuine and not any(spoof.values()), (base, genuine, spoof))
        # audit 18 #3: at least as strict as a whole read; the metadata fallback only for a strip
        timed_out = {"total_element_count": 0, "returned_element_count": 0, "elements_complete": False, "truncated": True,
                     "tree_markdown": ""}
        top = dict(desk[str(W_TOP)])
        strict = {
            "a desktop read that timed out (its elements asked for)": ends(dict(desk, **{str(W_DESK): dict(
                desk[str(W_DESK)], verbatim=dict(desk_reply, **timed_out))}), {W_DESK: {"tree_format": "both"}}),
            "a top panel read that timed out": ends(dict(desk, **{str(W_TOP): dict(top, rows=[], verbatim=dict(
                desk_reply, pid=1076, window_id=W_TOP, window_title="xfce4-panel", **timed_out))})),
            "the metadata fallback on a full-width panel": ends(dict(desk, **{str(W_TOP): dict(top, rows=[], verbatim=dict(
                strip_reply, window_id=W_TOP))})),
            "a desktop read with no tree in it": ends(dict(desk, **{str(W_DESK): dict(desk[str(W_DESK)], verbatim={
                k_: v_ for k_, v_ in desk_reply.items() if k_ not in ("elements", "tree_markdown")})})),
            "a reply titled otherwise": ends(dict(desk, **{str(W_DESK): dict(desk[str(W_DESK)], verbatim=dict(
                desk_reply, window_title="Console"))})),
            "counts that aren't numbers": ends(dict(desk, **{str(W_DESK): dict(desk[str(W_DESK)], verbatim=dict(
                desk_reply, total_element_count=False, returned_element_count=False))})),
            "a diff": ends(dict(desk, **{str(W_DESK): dict(desk[str(W_DESK)], verbatim=dict(
                desk_reply, since_status="unchanged"))})),
        }
        check("audit 18 #3: a desktop window's read counts only when it's as whole as a read can be without a tree (not "
              "cut, not a diff, counts given, its title its own, a tree in the answer), and the metadata fallback only "
              "for a strip", not any(strict.values()), strict)
        # recheck 18 #5: an elements-only fallback with more than the markdown allows
        fmt = {"tree_format": "elements"}
        more = {
            "another action": ends(desk, {W_STRIP: fmt}) and not ends(dict(desk, **{str(W_STRIP): dict(
                desk[str(W_STRIP)], verbatim=dict(strip_reply, elements=[dict(strip_reply["elements"][0],
                                                                                actions=["activate", "press"])]))}),
                {W_STRIP: fmt}),
            "another field": not ends(dict(desk, **{str(W_STRIP): dict(desk[str(W_STRIP)], verbatim=dict(
                strip_reply, elements=[dict(strip_reply["elements"][0], value_description="x")]))}), {W_STRIP: fmt}),
        }
        check("recheck 18 #5: the metadata fallback read as elements counts only with what its markdown may show (its "
              "one action or none, no other field)", all(more.values()), more)
        # audit 18 #5: the hub's own record of a window goes by request order, and a whole list prunes it
        reset()
        world(windows=desk)

        def reply(key, seq, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": seq, "tool": "list_windows", "args": {}}
            try:
                r.hub.mask_secrets({"jsonrpc": "2.0", "id": key, "result": result})
            finally:
                r.hub.pending.pop(key, None)
        rows = [{"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"], "bounds": v["bounds"],
                 "z_index": v["z"]} for k, v in desk.items()]
        s1, s2 = cap.next_seq(), cap.next_seq()
        keyed = [dict(x, title=lab + V1) if x["window_id"] == W_DESK else x for x in rows]
        reply("c114.2", s2, {"content": [{"type": "text", "text": "windows"}], "structuredContent": {"windows": keyed}})
        reply("c114.1", s1, {"content": [{"type": "text", "text": "windows"}], "structuredContent": {"windows": rows}})
        stale_kept = (r.hub.listed_apps.get(W_DESK) or (0, None))[1] is not None
        reply("c114.3", cap.next_seq(), {"content": [{"type": "text", "text": "windows"}],
                                         "structuredContent": {"windows": rows}})
        recorded = (r.hub.listed_apps.get(W_DESK) or (0, None))[1] is not None
        reply("c114.4", cap.next_seq(), {"content": [{"type": "text", "text": "windows"}],
                                         "structuredContent": {"windows": [x for x in rows if x["window_id"] != W_DESK]}})
        pruned = (r.hub.listed_apps.get(W_DESK) or (0, None))[1] is None
        check("audit 18 #5: an older list's reply after a newer one that showed a key in the desktop's title doesn't "
              "record it again; a later clean list does; a whole list that doesn't name it leaves it unrecorded",
              not stale_kept and recorded and pruned, (stale_kept, recorded, pruned))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix20_desktop_checks():
    print("# review fixes, round 20 (every window's shield: the desktop exemption trusts what the hub's lists say)")
    V1 = "Qm4Tz8Kw2Rb6" + "Hn1Xc7Vp3Ld9"
    lab = "Secret access key "
    W_DESK, W_STRIP = 20971560, 14680079
    desk_reply, strip_reply, desk = live_desktop()
    world(windows=desk, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def batch_key():
            world(steps_text=lab + V1)
            read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
            world(steps_text=None)

        def reads(ws, extra=None):
            for w_ in sorted(ws):
                a_ = {"pid": ws[w_]["pid"], "window_id": int(w_), "include_screenshot": False, "max_elements": 5000}
                a_.update((extra or {}).get(int(w_), {}))
                read(h, "get_window_state", a_)

        def ends(ws, extra=None):
            reset()
            world(windows=ws)
            batch_key()
            read(h, "list_windows", {})
            reads(ws, extra)
            read(h, "list_windows", {})
            return None not in cap.displays
        # 1a. the hub's record of a desktop window from a list sent before the key: its read doesn't count
        reset()
        world(windows=desk)
        read(h, "list_windows", {})                    # (before the key: the desktop and the strip recorded)
        batch_key()
        reads(desk)
        read(h, "list_windows", {})
        stale_on = None in cap.displays
        stale_words = cap.every_window_words()
        read(h, "list_windows", {})
        reads(desk)
        read(h, "list_windows", {})
        check("audit 19 #4, recheck 19 G3: a desktop window read when the hub's record of it came from a list sent "
              "before the key doesn't count (every window's shield stays on, saying to list and read it again); a "
              "list, the reads and a list then end it", stale_on and "came before the key" in stale_words
              and None not in cap.displays, (stale_on, stale_words[:300], None in cap.displays))
        # 1b. the list that ends the shield no longer shows the panel's strip as a strip (it expanded): read again
        expanded = dict(desk, **{str(W_STRIP): dict(desk[str(W_STRIP)], bounds={"x": 0, "y": 1032, "width": 1920,
                                                                                 "height": 48})})
        out = {}
        reset()
        world(windows=desk)
        batch_key()
        read(h, "list_windows", {})
        reads(desk)
        world(windows=expanded)                        # (the autohide panel expands: no longer a strip)
        read(h, "list_windows", {})
        out["expanded after its read"] = None in cap.displays
        words = cap.every_window_words()
        world(windows=desk)                            # (it hides again: a list, its read and a list end it)
        read(h, "list_windows", {})
        reads({str(W_STRIP): desk[str(W_STRIP)]})
        read(h, "list_windows", {})
        out["then a strip again, read again"] = None not in cap.displays
        # (the audit's scenario: recorded as a strip before the key, expanded before the reads)
        reset()
        world(windows=desk)
        read(h, "list_windows", {})
        batch_key()
        world(windows=expanded)
        reads(desk)
        read(h, "list_windows", {})
        out["expanded before the reads, recorded before the key"] = None in cap.displays
        out["unchanged"] = ends(desk)
        check("audit 19 #4, recheck 19 G3: a panel's strip counted as read stops counting when the list that would end "
              "the shield shows it expanded (no longer a strip): the shield stays on, saying why, until it's a strip "
              "again and read again; unchanged, the list ends it", all(out.values())
              and "no longer shows as the desktop's" in words, (out, words[:300]))
        # 4. desktop_shapes is linear in the list, and a list past the bound shapes nothing
        apps = {"xfdesktop": {"titles": ("Desktop",), "kind": "desktop"},
                "xfce4-panel": {"titles": ("xfce4-panel",), "kind": "panel"}}
        full = {"x": 0, "y": 0, "width": 1920, "height": 1080}
        small = {"x": 10, "y": 10, "width": 100, "height": 100}
        seen = [0]

        class Counted(list):
            def __iter__(self):
                for x in list.__iter__(self):
                    seen[0] += 1
                    yield x
        n_rows = 2000
        crafted = {
            "every window the desktop's app": Counted([(i + 1, 100 + i, "Xfdesktop", "Desktop", full, i)
                                                       for i in range(n_rows)]),
            "the desktop and many others": Counted([(1, 1088, "Xfdesktop", "Desktop", full, 0)] + [
                (i + 2, 2000 + i, "app", "t", small, i + 1) for i in range(n_rows - 1)]),
            "many panel windows": Counted([(i + 1, 1076, "Xfce4-panel", "xfce4-panel", small, i)
                                           for i in range(n_rows)]),
        }
        iters, shapes = {}, {}
        for what, rows in crafted.items():
            seen[0] = 0
            shapes[what] = site_secrets_mod.desktop_shapes(rows, apps)
            iters[what] = seen[0]
        cap_n = site_secrets_mod.MAX_LISTED_APPS
        at = [(1, 1088, "Xfdesktop", "Desktop", full, 0)] + [(i + 2, 2000 + i, "app", "t", small, i + 1)
                                                            for i in range(cap_n - 1)]
        past = at + [(cap_n + 1, 9999, "app", "t", small, cap_n + 1)]
        bounded = (site_secrets_mod.desktop_shapes(at, apps), site_secrets_mod.desktop_shapes(past, apps))
        print(f"MEASURE: desktop_shapes over {n_rows} crafted windows: { {k: v for k, v in iters.items()} } windows "
              f"visited")
        check("recheck 19 G8: desktop_shapes visits each window of a crafted list a few times, not once per window of "
              "the desktop's app (linear), and shapes the same; a list longer than the bound shapes nothing",
              all(v <= 8 * n_rows for v in iters.values()) and shapes["every window the desktop's app"] == {}
              and shapes["the desktop and many others"] == {1: "desktop"}
              and len(shapes["many panel windows"]) == 0 and bounded == ({1: "desktop"}, {}),
              (iters, {k: len(v) for k, v in shapes.items()}, bounded))
        # 5. a window partly past an edge of the screen doesn't stop the desktop counting; the rule still holds
        ff = desk[str(W_FF)]
        edges = {}
        for what, b in (("1 px past the right edge", {"x": 641, "y": 100, "width": 1280, "height": 947}),
                        ("1 px past the bottom edge", {"x": 100, "y": 134, "width": 1280, "height": 947}),
                        ("mostly off-screen, bottom right", {"x": 1800, "y": 1000, "width": 1280, "height": 947}),
                        ("partly past the left and top edges", {"x": -600, "y": -20, "width": 1280, "height": 947})):
            edges[what] = ends(dict(desk, **{str(W_FF): dict(ff, bounds=b)}))
        rule = {
            "a window at 0,0 smaller than another": site_secrets_mod.desktop_shapes(
                [(1, 1088, "Xfdesktop", "Desktop", {"x": 0, "y": 0, "width": 800, "height": 600}, 0),
                 (2, 70, "firefox", "Docs", {"x": 100, "y": 100, "width": 1280, "height": 947}, 3)], apps),
            "a window at 0,0 that another doesn't overlap": site_secrets_mod.desktop_shapes(
                [(1, 1088, "Xfdesktop", "Desktop", {"x": 0, "y": 0, "width": 1280, "height": 960}, 0),
                 (2, 70, "firefox", "Docs", {"x": 1300, "y": 100, "width": 600, "height": 400}, 3)], apps),
            "a window not at 0,0": site_secrets_mod.desktop_shapes(
                [(1, 1088, "Xfdesktop", "Desktop", {"x": 1, "y": 0, "width": 1920, "height": 1080}, 0),
                 (2, 70, "firefox", "Docs", {"x": 100, "y": 100, "width": 1280, "height": 947}, 3)], apps),
        }
        check("audit 19 #7.2: a window partly past any edge of the screen (1 px, or mostly off it) doesn't stop the "
              "desktop counting; a window of the desktop's app still counts only at 0,0, the largest, with every "
              "other window overlapping it", all(edges.values()) and not any(rule.values()), (edges, rule))
        # 7. the strip's fallback element with no action, or none listed
        fmt = {W_STRIP: {"tree_format": "elements"}}
        acts = {}
        for what, el in (("actions []", dict(strip_reply["elements"][0], actions=[])),
                         ("no actions field", {k_: v_ for k_, v_ in strip_reply["elements"][0].items()
                                               if k_ != "actions"}),
                         ("actions [activate]", strip_reply["elements"][0])):
            acts[what] = ends(dict(desk, **{str(W_STRIP): dict(desk[str(W_STRIP)], verbatim=dict(
                strip_reply, elements=[el]))}), fmt)
        check("audit 19 #7.3, recheck 19 G9: the strip's metadata fallback counts with its actions absent, none or "
              "exactly activate (as SECURITY.md says)", all(acts.values()), acts)
        # 8. the reconnect's clear of the hub's window records takes the lock the reader takes
        held, during = [False], []

        class Watch:
            def __enter__(self):
                held[0] = True

            def __exit__(self, *a):
                held[0] = False

        class Rec(collections.OrderedDict):
            def clear(self):
                during.append(held[0])
                super().clear()
        saved = (r.hub.desk_lock, r.hub.listed_apps)
        r.hub.desk_lock, r.hub.listed_apps = Watch(), Rec(saved[1])
        try:
            r.hub._reset_runtime()
        finally:
            r.hub.desk_lock, r.hub.listed_apps = saved[0], collections.OrderedDict()
        check("audit 19 #7.3: a reconnect clears the hub's record of listed windows under the lock its reader takes",
              during == [True], during)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix20_browser_checks():
    print("# review fixes, round 20 (every window's shield: a page tool's browser, by its reply's pid and request order)")
    V1 = "Lp5Wk9Zr3Tq7" + "Mb2Xn6Dc8Hv4"
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def fake(key, tool, args, result, seq=None):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": seq if seq is not None else cap.next_seq(), "tool": tool,
                                  "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def clear():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def cycle(ws):
            read(h, "list_windows", {})
            for w_, v in sorted(ws.items()):
                read(h, "get_window_state", {"pid": v["pid"], "window_id": int(w_), "include_screenshot": False})
            read(h, "list_windows", {})

        def key_tabs(target, **sc):
            return {"content": [{"type": "text", "text": "tabs " + CONSOLE + "/cb?token=" + V1}],
                    "structuredContent": dict({"target_id": target, "tabs": [
                        {"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True},
                        {"tab_id": "tab-2", "url": CONSOLE + "/cb?token=" + V1}]}, **sc)}

        def bound(target, **sc):
            return {"content": [{"type": "text", "text": "bound"}], "structuredContent": dict({
                "target_id": target, "tabs": [{"tab_id": "tab-1", "url": "https://plain.example.com/",
                                               "active": True}]}, **sc)}

        def tab_key(key, target):
            fake(key, "get_browser_state", {"target_id": target, "tab_id": "tab-1"},
                 {"content": [{"type": "text", "text": "Secret access key " + V1}]})

        def browsers():
            return set((cap.displays.get(None) or {}).get("browsers") or ())

        def list_rows(ws):
            return {"content": [{"type": "text", "text": "windows"}], "structuredContent": {"windows": [
                {"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                 "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}} for k, v in ws.items()]}}
        chrome_b = dict(chrome, pid=60)
        # 2. a reused window id, called by window_id only: the reply's pid disagrees with the hub's record
        out = {}
        for name, tool, args in (("get_browser_state", "get_browser_state", {"window_id": W_CONSOLE}),
                                 ("page", "page", {"window_id": W_CONSOLE, "action": "get_text"})):
            clear()
            world(windows=both)
            read(h, "list_windows", {})                    # (window 11 is pid 50's)
            world(windows={str(W_CONSOLE): chrome_b, str(W_TERM): term})     # (50 quit; 60 got window id 11)
            fake("c120.2" + name, tool, args, key_tabs("bt-20a" + name, pid=60, window_id=W_CONSOLE))
            held = browsers()
            read(h, "list_windows", {})
            on = None in cap.displays
            world(windows={str(W_TERM): term})
            read(h, "list_windows", {})
            out[name] = (held, on, None in cap.displays)
        check("audit 19 #6, recheck 19 G1: a page tool's reply on a reused window id, called with window_id only, "
              "whose reply names another pid than the hub's record: held as that window (with the reply's pid), on "
              "while the new browser is open, ended once it quits",
              all(o == ({("w", W_CONSOLE, 60)}, True, False) for o in out.values()), out)
        # 3. request order: a list sent before a bind read neither binds its target nor drops it
        order = {}
        for name, old_ws in (("misbinding to the dead pid", both), ("dropping it", {str(W_TERM): term})):
            clear()
            world(windows={str(W_CONSOLE): chrome_b, str(W_TERM): term})
            r.hub._reset_runtime()
            s_list = cap.next_seq()                        # (a list sent first...)
            target = "bt-20b" + name[:4]
            fake("c120.3b" + name, "get_browser_state", {"pid": 60, "window_id": W_CONSOLE}, bound(target))
            fake("c120.3l" + name, "list_windows", {}, list_rows(old_ws), seq=s_list)    # (...answered last)
            after_old = (r.hub.target_pid.get(target), target in r.hub.target_win)
            read(h, "list_windows", {})
            order[name] = (after_old, r.hub.target_pid.get(target))
        check("recheck 19 G2: a list sent before a bind read, answered after it, neither binds the target to the window's "
              "old pid nor drops it; the next list gives its pid", all(o == ((None, True), 60) for o in order.values()),
              order)
        # 6a. a page call naming a pid and no window id holds that pid (its reply naming none or the same)
        pid_only = {}
        for name, tool, args, sc in (
                ("page, reply naming no pid", "page", {"pid": 50, "action": "get_text"}, {}),
                ("get_browser_state, reply naming the same pid", "get_browser_state", {"pid": 50}, {"pid": 50}),
                ("page, reply naming another pid", "page", {"pid": 50, "action": "get_text"}, {"pid": 60})):
            clear()
            world(windows=both)
            read(h, "list_windows", {})
            fake("c120.6a" + name, tool, args, key_tabs("bt-20c" + name[:4], **sc))
            held = browsers()
            cycle(both)
            on = None in cap.displays
            world(windows={str(W_TERM): term})
            cycle({str(W_TERM): term})
            pid_only[name] = (held, on, None in cap.displays)
        check("audit 19 section 3: a page tool's reply to a call naming a pid and no window holds that pid when the reply "
              "names none or the same (on while the browser is open, ended by the reads and a list once it quits); a "
              "reply naming another pid holds one the hub can't tell",
              pid_only["page, reply naming no pid"] == ({50}, True, False)
              and pid_only["get_browser_state, reply naming the same pid"] == ({50}, True, False)
              and pid_only["page, reply naming another pid"] == ({None}, True, True), pid_only)
        # 6b. a browser known only by its window keeps its reply's pid: once that window closes and no window of the
        # pid is left, the browser is gone
        gone = {}
        for name, sc, extra in (("its reply's pid, no window of it left", {"pid": 50}, {}),
                                ("its reply's pid, another window of it open", {"pid": 50},
                                 {str(W_OTHER): dict(chrome, title="Other")}),
                                ("no reply pid", {}, {})):
            clear()
            world(windows=dict(both, **extra))
            r.hub._reset_runtime()                         # (the window's pid not known yet)
            fake("c120.6b" + name, "get_browser_state", {"pid": 50, "window_id": W_CONSOLE},
                 key_tabs("bt-20d" + name[:4], **sc))
            held = browsers()
            world(windows=dict({str(W_TERM): term}, **extra))     # (window 11 closed)
            read(h, "list_windows", {})
            first = None in cap.displays
            world(windows={str(W_TERM): term})
            read(h, "list_windows", {})
            gone[name] = (held, first, None in cap.displays)
        # (and through a target: a bind read with no key, then a tab call's key)
        clear()
        world(windows=both)
        r.hub._reset_runtime()
        fake("c120.6b-t1", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, bound("bt-20e", pid=50))
        tab_key("c120.6b-t2", "bt-20e")
        held_t = browsers()
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        gone["a tab call's key, its target's bind reply naming the pid"] = (held_t, None in cap.displays)
        check("audit 19 section 3: a browser known only by its window keeps its bind reply's pid: once the window "
              "closes, one list naming no window of that pid ends the shield (another window of it keeps it on); "
              "with no reply pid it can't be told, as before",
              gone["its reply's pid, no window of it left"] == ({("w", W_CONSOLE, 50)}, False, False)
              and gone["its reply's pid, another window of it open"] == ({("w", W_CONSOLE, 50)}, True, False)
              and gone["no reply pid"] == ({("w", W_CONSOLE, None)}, True, True)
              and gone["a tab call's key, its target's bind reply naming the pid"] == ({("w", W_CONSOLE, 50)}, False),
              gone)
        # 6c. a bind read on a reused window id keeps its target (with its window and the reply's pid)
        clear()
        world(windows=both)
        read(h, "list_windows", {})                        # (window 11 is pid 50's)
        world(windows={str(W_CONSOLE): chrome_b, str(W_TERM): term})
        fake("c120.6c1", "get_browser_state", {"pid": 60, "window_id": W_CONSOLE}, bound("bt-20f", pid=60))
        kept = r.hub.target_win.get("bt-20f")
        tab_key("c120.6c2", "bt-20f")
        held = browsers()
        read(h, "list_windows", {})
        on = None in cap.displays
        world(windows={str(W_TERM): term})
        read(h, "list_windows", {})
        check("audit 19 section 3: a bind read on a reused window id (its call's pid disagrees with the hub's record) "
              "keeps its target, so a tab call's key on it holds that window's browser: on while it's open, ended "
              "once it quits", isinstance(kept, tuple) and kept[0] == W_CONSOLE and kept[2] == 60
              and held == {("w", W_CONSOLE, 60)} and on and None not in cap.displays, (kept, held, on))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


def fix21_checks():
    print("# review fixes, round 21 (an empty list of every window says nothing; the browser targets and a reconnect)")
    V1 = "Nc8Wq2Kz6Tb4" + "Rm9Xd3Lv7Hp1"
    lab = "Secret access key "
    W_DESK = 20971560
    desk_reply, strip_reply, desk = live_desktop()
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=desk, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def fake(key, tool, args, result, gen=None):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call",
                                  "gen": r.hub.up_gen if gen is None else gen, "t0": time.time(),
                                  "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                r.hub.mask_secrets({"jsonrpc": "2.0", "id": key, "result": result})
            finally:
                r.hub.pending.pop(key, None)

        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def bound(target, **sc):
            return {"content": [{"type": "text", "text": "bound"}], "structuredContent": dict({
                "target_id": target, "tabs": [{"tab_id": "tab-1", "url": "https://plain.example.com/",
                                               "active": True}]}, **sc)}

        def rows_of(ws):
            return {"content": [{"type": "text", "text": "%d windows" % len(ws)}], "structuredContent": {"windows": [
                {"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                 "bounds": v.get("bounds") or {"x": 0, "y": 0, "width": 800, "height": 600},
                 **({"z_index": v["z"]} if "z" in v else {})} for k, v in ws.items()]}}
        empty = {"content": [{"type": "text", "text": "0 windows"}], "structuredContent": {"windows": []}}
        # 1. an empty list of every window: a target waiting for its window's pid stays, and so do the desktop's records
        world(windows={str(W_CONSOLE): dict(chrome, pid=60), str(W_TERM): term})
        read(h, "list_windows", {})                      # (the hub connected to the driver: its first call)
        r.hub._reset_runtime()                           # (after a reconnect: the window's pid not known yet)
        fake("c121.1", "get_browser_state", {"pid": 60, "window_id": W_CONSOLE}, bound("bt-21a", pid=60))
        waiting = r.hub.target_win.get("bt-21a")
        fake("c121.2", "list_windows", {}, empty)        # (a transient answer: no window at all)
        kept = "bt-21a" in r.hub.target_win and "bt-21a" not in r.hub.target_pid
        read(h, "list_windows", {})
        resolved = r.hub.target_pid.get("bt-21a")
        check("recheck 20 G1: an empty list of every window says nothing of a target waiting for its window's pid (it "
              "stays, and the next list that names the window gives it)", isinstance(waiting, tuple) and kept
              and resolved == 60, (waiting, kept, resolved))
        world(windows=desk)
        reset()
        world(steps_text=lab + V1)
        read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        read(h, "list_windows", {})
        fake("c121.3", "list_windows", {}, empty)        # (sent after that list: newer, and empty)
        recorded = (r.hub.listed_apps.get(W_DESK) or (0, None))[1] is not None
        for w_ in sorted(desk):
            read(h, "get_window_state", {"pid": desk[w_]["pid"], "window_id": int(w_), "include_screenshot": False,
                                         "max_elements": 5000})
        read(h, "list_windows", {})
        check("recheck 20 G1: an empty list of every window leaves the hub's record of the desktop's windows as it was: "
              "the reads after it and a list still end every window's shield", recorded and None not in cap.displays,
              (recorded, None in cap.displays))
        # 2a. an old connection's reader finishing a reply after a reconnect changes no target and no record
        world(windows=both)
        read(h, "list_windows", {})
        old = r.hub.up_gen
        r.hub.up_gen = old + 1                           # (a new driver connection...)
        try:
            r.hub._reset_runtime()                       # (...whose runtime starts empty)
            r.hub.target_win["bt-21c"] = (W_CONSOLE, cap.next_seq(), None)    # (the new connection's own bind read)
            fake("c121.4", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, bound("bt-21b", pid=50), gen=old)
            fake("c121.5", "list_windows", {}, rows_of(both), gen=old)
            late = {"its bind read's target": "bt-21b" in r.hub.target_pid or "bt-21b" in r.hub.target_win,
                    "the new connection's target resolved": "bt-21c" in r.hub.target_pid,
                    "window records": bool(r.hub.listed_apps)}
            fake("c121.6", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, bound("bt-21d", pid=50))
            fake("c121.7", "list_windows", {}, rows_of(both))
            now = {"its bind read's target": "bt-21d" in r.hub.target_pid or "bt-21d" in r.hub.target_win,
                   "the new connection's target resolved": r.hub.target_pid.get("bt-21c") == 50,
                   "window records": bool(r.hub.listed_apps)}
        finally:
            r.hub.up_gen = old
            r.hub._reset_runtime()
        check("recheck 20 G2: a reply an old driver connection's reader finishes after a reconnect leaves no target and "
              "no window record behind, and resolves none of the new connection's; the same replies on the current "
              "connection do", not any(late.values()) and all(now.values()), (late, now))
        # 2b. the targets are read and changed only under the lock a reconnect's clear takes
        held, seen = [False], []

        class Watch:
            def __enter__(self):
                held[0] = True

            def __exit__(self, *a):
                held[0] = False

        class Rec(collections.OrderedDict):
            pass
        for name in ("__setitem__", "__getitem__", "__contains__", "__len__", "get", "pop", "popitem", "items",
                     "move_to_end", "clear"):
            def wrap(name=name):
                base = getattr(collections.OrderedDict, name)

                def f(self, *a, **k):
                    seen.append((name, held[0]))
                    return base(self, *a, **k)
                return f
            setattr(Rec, name, wrap())
        saved = (r.hub.desk_lock, r.hub.target_pid, r.hub.target_win)
        r.hub.desk_lock, r.hub.target_pid, r.hub.target_win = Watch(), Rec(), Rec()
        try:
            world(windows=both)
            r.hub.window_pid.clear()                     # (a bind read before any list: its window waits for one)
            fake("c121.8", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, bound("bt-21e", pid=50))
            fake("c121.9", "get_browser_state", {"target_id": "bt-21e", "tab_id": "tab-1"},
                 {"content": [{"type": "text", "text": "page text"}]})
            fake("c121.10", "list_windows", {}, rows_of(both))
            fake("c121.11", "get_browser_state", {"pid": 50, "window_id": W_CONSOLE}, bound("bt-21f", pid=50))
            r.hub._reset_runtime()
        finally:
            r.hub.desk_lock, r.hub.target_pid, r.hub.target_win = saved
        unlocked = sorted({n_ for n_, h_ in seen if not h_})
        check("recheck 20 G2: a bind read, a tab call, a list and a reconnect read and change the browser targets only "
              "under the lock (desk_lock)", len(seen) > 6 and not unlocked
              and {"__setitem__", "clear"} <= {n_ for n_, _h in seen}, (len(seen), unlocked))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix22_checks():
    print("# review fixes, round 22 (a reply on an older driver connection reads nothing of the new runtime's)")
    V1 = "Tz5Kq1Wm9Rb3" + "Xc7Nd2Hp6Lv8"
    lab = "Secret access key "
    W_DESK = 20971560
    desk_reply, strip_reply, desk = live_desktop()
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both, steps_text=None)
    r = Running(MCOMP_REPLAY_GUARD="off")   # (the same stand-in batch is sent again)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        def fake(key, tool, args, result, gen=None):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call",
                                  "gen": r.hub.up_gen if gen is None else gen, "t0": time.time(),
                                  "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                r.hub.mask_secrets({"jsonrpc": "2.0", "id": key, "result": result})
            finally:
                r.hub.pending.pop(key, None)

        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def rows_of(ws):
            return {"content": [{"type": "text", "text": "%d windows" % len(ws)}], "structuredContent": {"windows": [
                {"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                 "bounds": v.get("bounds") or {"x": 0, "y": 0, "width": 800, "height": 600},
                 **({"z_index": v["z"]} if "z" in v else {})} for k, v in ws.items()]}}
        read(h, "list_windows", {})                      # (the hub connected to the driver: its first call)
        # The re-check's scenario: browser A (pid 50) bound to bt-22 on the old connection; its tab call's reply, with a
        # key, finishes after a reconnect whose runtime bound bt-22 to browser B (pid 60)
        old = r.hub.up_gen
        out = {}
        for name, gen in (("an older connection's reply", old), ("the current connection's reply", None)):
            reset()
            r.hub.up_gen = old + 1
            try:
                r.hub._reset_runtime()
                r.hub.target_pid["bt-22"] = 60           # (the new runtime's own bind read, minting the same id)
                fake("c122.1" + name[:4], "get_browser_state", {"target_id": "bt-22", "tab_id": "tab-1"},
                     {"content": [{"type": "text", "text": lab + V1}]}, gen=gen)
                held = set((cap.displays.get(None) or {}).get("browsers") or ())
                fake("c122.2" + name[:4], "list_windows", {}, rows_of(both))    # (browser B closed; A still open)
                out[name] = (held, None in cap.displays)
            finally:
                r.hub.up_gen = old
                r.hub._reset_runtime()
        check("recheck 21 G1: a tab call's reply an older driver connection's reader finishes after a reconnect looks "
              "up no target in the new runtime's tables: it holds a browser the hub can't tell, so a list without the "
              "new runtime's browser doesn't end every window's shield; the current connection's reply holds that "
              "browser", out["an older connection's reply"] == ({None}, True)
              and out["the current connection's reply"] == ({60}, False), out)
        # The same rule for the desktop's records: an older connection's read of the desktop window doesn't count
        world(windows=desk)
        counted = {}
        for name, gen in (("an older connection's read", old), ("the current connection's read", None)):
            reset()
            world(steps_text=lab + V1)
            read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
            world(steps_text=None)
            r.hub.up_gen = old + 1
            try:
                r.hub._reset_runtime()
                fake("c122.3" + name[:4], "list_windows", {}, rows_of(desk))     # (the new runtime's list)
                fake("c122.4" + name[:4], "get_window_state", {"pid": 1088, "window_id": W_DESK,
                                                                "include_screenshot": False, "max_elements": 5000},
                     {"content": [{"type": "text", "text": "window_id=%d pid=1088\n\n- frame = \"Desktop\"\n" % W_DESK}],
                      "structuredContent": dict(desk_reply)}, gen=(old if gen is not None else None))
                counted[name] = W_DESK in ((cap.displays.get(None) or {}).get("clean") or set())
            finally:
                r.hub.up_gen = old
                r.hub._reset_runtime()
        check("recheck 21 G1, the same rule: a desktop window's read an older driver connection's reader finishes "
              "after a reconnect doesn't count by the new runtime's records; the current connection's does",
              counted == {"an older connection's read": False, "the current connection's read": True}, counted)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix23_checks():
    print("# review fixes, round 23 (an answer from a replaced driver connection is withheld whole, before any step)")
    V1 = "Hq6Zt2Wk8Rm4" + "Bc9Xn3Lp7Vd1"
    lab = "Secret access key "
    W_DESK = 20971560
    desk_reply, strip_reply, desk = live_desktop()
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture

    class Cl:
        """A client of the hub's, as far as an answer goes: what it was sent."""
        def __init__(self):
            self.out = []

        def send(self, m):
            self.out.append(m)

        def __getattr__(self, name):
            return None
    try:
        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def stale(n, tool, args, result, old, sent_seq=None):
            """The answer to a call that went out on connection old, arriving after a reconnect (gen old + 1), through
            the hub's own handling of a driver message: (what its client got, whether it's still pending)."""
            cl, key = Cl(), "c999.%s" % n
            r.hub.pending[key] = {"client": cl, "id": 7, "method": "tools/call", "gen": old, "t0": time.time(),
                                  "seq": cap.next_seq() if sent_seq is None else sent_seq, "tool": tool,
                                  "args": args}
            r.hub.on_upstream({"jsonrpc": "2.0", "id": key, "result": result})
            pending = key in r.hub.pending
            r.hub.pending.pop(key, None)
            return cl.out, pending

        def got_stale(out):
            return (len(out) == 1 and out[0].get("id") == 7 and out[0]["result"].get("isError") is True
                    and out[0]["result"]["content"] == [{"type": "text", "text": hubguards.STALE}])

        def key_tabs(target, **sc):
            return {"content": [{"type": "text", "text": "tabs " + CONSOLE + "/cb?token=" + V1}],
                    "structuredContent": dict({"target_id": target, "tabs": [
                        {"tab_id": "tab-1", "url": "https://plain.example.com/", "active": True},
                        {"tab_id": "tab-2", "url": CONSOLE + "/cb?token=" + V1}]}, **sc)}

        def browsers():
            return set((cap.displays.get(None) or {}).get("browsers") or ())

        def rows_of(ws):
            return {"content": [{"type": "text", "text": "%d windows" % len(ws)}], "structuredContent": {"windows": [
                {"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                 "bounds": v.get("bounds") or {"x": 0, "y": 0, "width": 800, "height": 600},
                 **({"z_index": v["z"]} if "z" in v else {})} for k, v in ws.items()]}}

        def term_read(text, snap="s00000009"):
            return {"content": [{"type": "text", "text": text}], "structuredContent": {
                "pid": 52, "window_id": W_TERM, "app_name": "terminal", "window_title": "Terminal",
                "snapshot_id": snap, "tree_markdown": text, "truncated": False, "elements_complete": True,
                "returned_element_count": 1, "total_element_count": 1}}
        read(h, "list_windows", {})                      # (the hub connected to the driver: its first call)
        old = r.hub.up_gen
        out = {}
        # recheck 22 G1: a page tool's answer on the old connection, its window id now another browser's
        reset()
        r.hub.up_gen = old + 1
        try:
            r.hub._reset_runtime()
            r.hub.window_pid[W_CONSOLE] = 60             # (the new runtime's list: window 11 is browser B's)
            got, still = stale(1, "get_browser_state", {"window_id": W_CONSOLE}, key_tabs("bt-23a"), old)
            out["G1 page tool"] = (got_stale(got), not still, browsers() == {None},
                                   (cap.displays.get(None) or {}).get("reads") is True,
                                   r.hub.window_pid.get(W_CONSOLE) == 60, "bt-23a" not in r.hub.target_pid
                                   and "bt-23a" not in r.hub.target_win)
        finally:
            r.hub.up_gen = old
        # with the replay guard (REPLAY_GUARD): the withheld answer's call ran, so its outcome is uncertain, and the key
        # guard's record of it goes
        reset()
        r.hub.up_gen = old + 1
        try:
            args = {"pid": 50, "window_id": W_CONSOLE, "text": "hello"}
            acts, cl, key = r.hub.replay_acts("type_text", args), Cl(), "c999.90"
            r.hub.replay_marks.clear()
            r.hub.key_pending[key] = {}
            r.hub.pending[key] = {"client": cl, "id": 7, "method": "tools/call", "gen": old, "t0": time.time(),
                                  "seq": cap.next_seq(), "tool": "type_text", "args": args, "replay": acts}
            r.hub.on_upstream({"jsonrpc": "2.0", "id": key, "result": {"content": [{"type": "text", "text": "ok"}]}})
            check("an acting call whose answer is withheld (its connection was replaced) counts as an uncertain outcome "
                  "for the replay guard, and leaves no key-guard record", bool(acts) and got_stale(cl.out)
                  and len(r.hub.replay_marks) > 0 and key not in r.hub.key_pending,
                  (acts, cl.out, len(r.hub.replay_marks)))
        finally:
            r.hub.up_gen = old
            r.hub.replay_marks.clear()
            r.hub.pending.pop("c999.90", None)
            r.hub.key_pending.pop("c999.90", None)
        # recheck 22 G2: an old element token, its snapshot id the new runtime's for another window
        reset()
        r.hub.up_gen = old + 1
        try:
            r.hub._reset_runtime()
            r.hub.snapshots["s00000001"] = (52, W_TERM, "terminal")
            got, still = stale(2, "run_steps", {"steps": [{"tool": "click", "args": {"element_token": "s00000001:0"}}]},
                               {"content": [{"type": "text", "text": lab + V1}]}, old)
            out["G2 element token"] = (got_stale(got), not still, browsers() == {None}, W_TERM not in cap.displays,
                                       r.hub.snapshots.get("s00000001") == (52, W_TERM, "terminal"))
        finally:
            r.hub.up_gen = old
        # recheck 22 G3: an old list's answer would teach the new runtime its window's old pid
        reset()
        r.hub.up_gen = old + 1
        try:
            r.hub._reset_runtime()
            r.hub.window_pid[W_CONSOLE] = 60
            got, still = stale(3, "list_windows", {}, rows_of(both), old)
            out["G3 learn"] = (got_stale(got), not still, r.hub.window_pid.get(W_CONSOLE) == 60,
                               not r.hub.listed_apps, None not in cap.displays)
        finally:
            r.hub.up_gen = old
        # recheck 22 G4: an old list's answer would take the desktop windows the new connection read out of the shield
        world(windows=desk)
        reset()
        world(steps_text=lab + V1)
        read(h, "run_steps", {"window_id": W_FF, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
        world(steps_text=None)
        sent = cap.next_seq()                            # (the old connection's list, sent after the key)
        read(h, "list_windows", {})
        for w_ in sorted(desk):
            read(h, "get_window_state", {"pid": desk[w_]["pid"], "window_id": int(w_), "include_screenshot": False,
                                         "max_elements": 5000})
        r.hub.up_gen = old + 1
        try:
            got, still = stale(4, "list_windows", {}, rows_of(desk), old, sent_seq=sent)
            d_ = cap.displays.get(None) or {}
            kept = W_DESK in d_.get("clean", set()) and W_DESK in d_.get("desk", {})
        finally:
            r.hub.up_gen = old
        read(h, "list_windows", {})
        out["G4 desktop records"] = (got_stale(got), not still, kept, None not in cap.displays)
        check("recheck 22 G1-G4: an answer to a call sent on a driver connection a reconnect replaced is withheld whole "
              "(its client gets the hub's words, the call is done): it binds no browser by the new runtime's window "
              "pids, resolves no element token by its snapshots, teaches it no pid, and takes no desktop window out "
              "of every window's shield; a key in it raises every window's shield as a browser the hub can't tell",
              all(all(v) for v in out.values()), out)
        # a withheld answer with a key raises every window's shield (reads needed too); one without changes nothing
        world(windows=both)
        reset()
        r.hub.up_gen = old + 1
        try:
            got, _s = stale(5, "get_window_state", {"pid": 52, "window_id": W_TERM}, term_read(lab + V1), old)
            d_ = dict(cap.displays.get(None) or {})
            keyed = (got_stale(got), set(d_.get("browsers") or ()) == {None}, d_.get("reads") is True,
                     W_TERM not in cap.displays)
        finally:
            r.hub.up_gen = old
        check("a withheld answer from a replaced connection that shows a key raises every window's shield, as a "
              "browser the hub can't tell with every window's reads needed, and no one window's",
              all(keyed), keyed)
        reset()
        before = (dict(r.hub.window_pid), dict(r.hub.snapshots), len(cap.handles))
        r.hub.up_gen = old + 1
        try:
            got, _s = stale(6, "get_window_state", {"pid": 52, "window_id": W_TERM}, term_read("make: done"), old)
            after = (dict(r.hub.window_pid), dict(r.hub.snapshots), len(cap.handles))
        finally:
            r.hub.up_gen = old
        live = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
        plain = (got_stale(got), before == after, not cap.displays, "s00000009" not in r.hub.snapshots,
                 hubguards.STALE not in json.dumps(live.raw) and "make: done" in json.dumps(live.raw)
                 and r.hub.window_pid.get(W_TERM) == 52)
        check("a withheld answer from a replaced connection with no key changes nothing (no display, no handle, no "
              "pid or element token learnt) and its client gets the hub's words; the same read on the current "
              "connection is answered and learnt from as before", all(plain), plain)
        # the hub's own request (a capture's read) on a replaced connection gets no answer: the capture fails closed
        ev, box = threading.Event(), []
        r.hub.internal["mcomp-hub-9999"] = (ev, box, None, old)
        r.hub.up_gen = old + 1
        try:
            r.hub.on_upstream({"jsonrpc": "2.0", "id": "mcomp-hub-9999", "result": term_read("make: done")})
        finally:
            r.hub.up_gen = old
            r.hub.internal.pop("mcomp-hub-9999", None)
        check("the hub's own request (a capture's read) on a replaced connection gets no answer, so it fails closed",
              ev.is_set() and box == [], (ev.is_set(), len(box)))
        # with the action log on, the relay hears that the call's answer was withheld (its id and tool, no text)
        notes, saved = [], (r.hub.action_log, r.hub.send_up, r.hub.connected)
        r.hub.action_log, r.hub.send_up, r.hub.connected = True, (lambda *m: notes.extend(m) or True), (lambda: True)
        r.hub.up_gen = old + 1
        try:
            got, _s = stale(7, "get_window_state", {"pid": 52, "window_id": W_TERM}, term_read("make: done"), old)
        finally:
            r.hub.up_gen = old
            r.hub.action_log, r.hub.send_up, r.hub.connected = saved
            reset()
        note = [n_ for n_ in notes if n_.get("method") == "notifications/metacomputer/withheld"]
        check("with the action log on, a withheld answer from a replaced connection is noted to the relay as withheld: "
              "the call's id and tool, nothing of the answer", got_stale(got) and len(note) == 1
              and note[0]["params"].get("id") == "c999.7" and note[0]["params"].get("tool") == "get_window_state"
              and "make: done" not in json.dumps(note), notes)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()


def fix24_checks():
    print("# review fixes, round 24 (a message is judged by the connection it came on; a reconnect is one step)")
    V1 = "Gm3Wq7Kz1Tb5" + "Rx9Nc4Ld8Hv2"
    lab = "Secret access key "
    chrome = {"pid": 50, "app": "google-chrome", "title": "Plain", "url": "https://plain.example.com/",
              "selection": None, "rows": [("text", "Status", "ready")]}
    term = {"pid": 52, "app": "terminal", "title": "Terminal", "url": None, "selection": None,
            "rows": [("text", "Output", "make: done")]}
    both = {str(W_CONSOLE): chrome, str(W_TERM): term}
    world(windows=both, steps_text=None)
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture

    class Cl:
        """A client of the hub's, as far as an answer goes: what it was sent."""
        closed = False

        def __init__(self):
            self.out = []

        def send(self, m):
            self.out.append(m)

        def __getattr__(self, name):
            return None
    try:
        def reset():
            with cap.lock:
                cap.displays.clear()
                for x in list(cap.handles.values()):
                    cap.handles.pop(x.hid).value = ""
                cap._sync_shields()

        def term_read(text, snap="s00000009"):
            return {"content": [{"type": "text", "text": text}], "structuredContent": {
                "pid": 52, "window_id": W_TERM, "app_name": "terminal", "window_title": "Terminal",
                "snapshot_id": snap, "tree_markdown": text, "truncated": False, "elements_complete": True,
                "returned_element_count": 1, "total_element_count": 1}}

        def rows_of(ws):
            return {"content": [{"type": "text", "text": "%d windows" % len(ws)}], "structuredContent": {"windows": [
                {"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
                 "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}} for k, v in ws.items()]}}

        def old_reader(*msgs):
            """Messages read by a replaced connection's reader (its gen one below the current one), through the hub's
            own reader."""
            saved_end = r.hub._end_transport
            r.hub._end_transport = lambda *a, **k: None          # (a stand-in connection: nothing to end)
            try:
                data = b"".join(json.dumps(m).encode() + b"\n" for m in msgs)
                r.hub._reader(type("Proc", (), {"stdout": io.BytesIO(data)})(), r.hub.up_gen - 1)
            finally:
                r.hub._end_transport = saved_end
        read(h, "list_windows", {})                      # (the hub connected to the driver: its first call)
        cur = r.hub.up_gen
        # recheck 23 G1: a replaced connection's reader answering the current connection's ids
        reset()
        cl = Cl()
        r.hub.pending["c998.1"] = {"client": cl, "id": 31, "method": "tools/call", "gen": cur, "t0": time.time(),
                                   "seq": cap.next_seq(), "tool": "get_window_state",
                                   "args": {"pid": 52, "window_id": W_TERM}}
        ev, box = threading.Event(), []
        r.hub.internal["mcomp-hub-7777"] = (ev, box, None, cur)
        before = (dict(r.hub.window_pid), dict(r.hub.snapshots))
        old_reader({"jsonrpc": "2.0", "id": "c998.1", "result": term_read(lab + V1)},
                   {"jsonrpc": "2.0", "id": "mcomp-hub-7777", "result": rows_of({str(W_CONSOLE): dict(chrome, pid=70)})})
        d_ = dict(cap.displays.get(None) or {})
        spoof = {"the call still waits for its own answer": "c998.1" in r.hub.pending and cl.out == [],
                 "the hub's own request too": "mcomp-hub-7777" in r.hub.internal and box == [] and not ev.is_set(),
                 "nothing learnt": (dict(r.hub.window_pid), dict(r.hub.snapshots)) == before,
                 "its key raises every window's shield as a browser the hub can't tell":
                     set(d_.get("browsers") or ()) == {None} and d_.get("reads") is True and W_TERM not in cap.displays}
        r.hub.on_upstream({"jsonrpc": "2.0", "id": "mcomp-hub-7777", "result": rows_of(both)}, None, cur)
        spoof["the current connection's own answer still arrives"] = ev.is_set() and len(box) == 1
        r.hub.pending.pop("c998.1", None)
        r.hub.internal.pop("mcomp-hub-7777", None)
        # ...and its requests and notifications
        sent, saved_up = [], r.hub.send_up
        r.hub.send_up = lambda *m: sent.extend(m) or True
        prog = Cl()
        r.hub.progress[json.dumps("t24")] = (prog, "t24")
        try:
            old_reader({"jsonrpc": "2.0", "id": 5, "method": "ping"},
                       {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": "t24",
                                                                                         "progress": 1}})
            spoof["its request gets no answer"] = not any(x.get("id") == 5 for x in sent)
            spoof["its notification reaches no client"] = prog.out == []
            r.hub.on_upstream({"jsonrpc": "2.0", "method": "notifications/progress",
                               "params": {"progressToken": "t24", "progress": 2}}, None, cur)
            spoof["the current connection's notification does"] = len(prog.out) == 1
        finally:
            r.hub.send_up = saved_up
            r.hub.progress.pop(json.dumps("t24"), None)
        check("recheck 23 G1: a message read from a replaced driver connection is never the current one's, whatever "
              "id it carries: an answer naming a current call is scanned for keys and dropped (the call's own answer "
              "still comes), and its requests and notifications are dropped", all(spoof.values()), spoof)
        # recheck 23 G2: a reconnect starts the next runtime as one step with a message being looked at
        reset()
        entered, release = threading.Event(), threading.Event()

        def pause(hub, m):
            if m.msg.get("id") == "c998.2":
                entered.set()
                release.wait(10)
            return None
        saved_msg = hubguards.registry.MESSAGE
        hubguards.registry.MESSAGE = (pause,) + saved_msg
        r.hub.window_pid.pop(W_CONSOLE, None)
        r.hub.pending["c998.2"] = {"client": Cl(), "id": 32, "method": "tools/call", "gen": cur, "t0": time.time(),
                                   "seq": cap.next_seq(), "tool": "list_windows", "args": {}}
        g0, proc0 = r.hub.up_gen, r.hub.up
        a_ = threading.Thread(target=r.hub.on_upstream, args=({"jsonrpc": "2.0", "id": "c998.2",
                                                               "result": rows_of(both)}, None, cur))
        b_ = threading.Thread(target=r.hub._begin_runtime, args=(proc0,))
        try:
            a_.start()
            entered.wait(10)
            b_.start()                                   # (a reconnect, while the answer is being looked at)
            time.sleep(0.5)
            waited = r.hub.up_gen == g0
            release.set()
            a_.join(15)
            b_.join(15)
            race = (waited, r.hub.up_gen == g0 + 1, W_CONSOLE not in r.hub.window_pid)
        finally:
            release.set()
            hubguards.registry.MESSAGE = saved_msg
            r.hub.pending.pop("c998.2", None)
            with r.hub.settle_lock:
                r.hub.gen_procs.pop(g0 + 1, None)
                r.hub.up_gen, r.hub.up, r.hub.ready = g0, proc0, True
        check("recheck 23 G2: a reconnect that starts while an answer of the current connection is being looked at "
              "waits for it (one lock from the look at its connection through the changes it makes), so what it "
              "learns stays with its own runtime and the new one starts empty", all(race), race)
        # recheck 23 G3: a withheld answer's action-log note waits for the new connection's handshake
        notes, ready = [], [False]
        saved = (r.hub.action_log, r.hub.send_up, r.hub.connected)
        r.hub.action_log, r.hub.send_up = True, (lambda *m: notes.extend(m) or True)
        r.hub.connected = lambda: ready[0]
        try:
            r.hub.pending["c998.3"] = {"client": Cl(), "id": 33, "method": "tools/call", "gen": cur - 1,
                                       "t0": time.time(), "seq": cap.next_seq(), "tool": "get_window_state",
                                       "args": {}}
            r.hub.on_upstream({"jsonrpc": "2.0", "id": "c998.3", "result": term_read("make: done")}, None, cur)
            during = [n_ for n_ in notes if n_.get("method") == "notifications/metacomputer/withheld"]
            ready[0] = True
            r.hub.flush_withheld_notes()                 # (connect: once the handshake is done)
            after = [n_ for n_ in notes if n_.get("method") == "notifications/metacomputer/withheld"]
            ready[0] = False
            for i in range(mcp_hub.WITHHELD_NOTES_MAX + 10):
                r.hub.withheld_note("c998.x%d" % i, "get_window_state")
            bounded_queue = len(r.hub.withheld_notes) == mcp_hub.WITHHELD_NOTES_MAX
        finally:
            r.hub.action_log, r.hub.send_up, r.hub.connected = saved
            r.hub.withheld_notes.clear()
            r.hub.pending.pop("c998.3", None)
            reset()
        check("recheck 23 G3: a withheld answer's action-log note made during a reconnect's handshake waits for the "
              "connection to be ready and goes then; at most a bounded few wait", during == [] and len(after) == 1
              and after[0]["params"]["id"] == "c998.3" and bounded_queue, (during, after, bounded_queue))
        # recheck 23 G4: a call that isn't tools/call gets a JSON-RPC error, not a tool result
        cl = Cl()
        r.hub.pending["c998.4"] = {"client": cl, "id": 34, "method": "resources/list", "gen": cur - 1,
                                   "t0": time.time(), "seq": cap.next_seq()}
        r.hub.on_upstream({"jsonrpc": "2.0", "id": "c998.4", "result": {"resources": []}}, None, cur)
        r.hub.pending.pop("c998.4", None)
        check("recheck 23 G4: a withheld answer to a call other than tools/call (resources/list) is a JSON-RPC error "
              "in the hub's words, never a tool result", len(cl.out) == 1 and "result" not in cl.out[0]
              and cl.out[0].get("error", {}).get("code") == -32603
              and "replaced while this call ran" in cl.out[0]["error"].get("message", ""), cl.out)
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        world(steps_text=None)
        base_world()
    # recheck 24 G2, recheck 30: a bounded session's end closes its connection's input and lets it finish with no signal,
    # passing on what the driver already sent, however long that takes it (its relay records each answer first); one
    # still there after BOUNDED_FINISH_S is ended, so a driver that ignores its closed input can't go on speaking
    from hubguards import bounded as bounded_guard
    wrap = ("import os, signal, subprocess, sys, time\nhold, held, term, finished = (os.path.join(sys.argv[1], n) for n in "
            "('hold', 'held', 'term', 'finished'))\n"
            "def ended(*_):\n    open(term, 'w').close()\n    os._exit(143)\n"
            "signal.signal(signal.SIGTERM, ended)\np = subprocess.Popen(sys.argv[3:], stdout=subprocess.PIPE)\n"
            "for line in p.stdout:\n    if os.path.exists(hold):\n        os.rename(hold, held)\n"
            "        time.sleep(float(sys.argv[2]))\n    sys.stdout.buffer.write(line)\n    sys.stdout.buffer.flush()\n"
            "open(finished, 'w').close()\n")
    for takes, most, want in (("2", 15.0, ["finished", "held"]), ("600", 1.0, ["held", "term"])):
        d = tempfile.mkdtemp(dir=TD)
        r = Running(MCOMP_HUB_DRIVER_CMD=json.dumps([PY, "-c", wrap, d, takes, PY, FAKE, STATE]))
        h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
        saved = mcp_hub.TRANSPORT_GRACE_S, bounded_guard.BOUNDED_FINISH_S
        mcp_hub.TRANSPORT_GRACE_S, bounded_guard.BOUNDED_FINISH_S = 0.5, most
        try:
            read(h, "list_windows", {})
            open(os.path.join(d, "hold"), "w").close()
            got, proc = [], r.hub.up
            t = threading.Thread(target=lambda: got.append(h.call("list_windows", {})), daemon=True)
            t.start()
            end = time.time() + 15
            while time.time() < end and not os.path.exists(os.path.join(d, "held")):
                time.sleep(0.02)
            r.hub.bounded_ended()
            gone, end = r.hub.up is None, time.time() + 15
            while time.time() < end and (proc.poll() is None or t.is_alive()):
                time.sleep(0.1)
            marks, answered = sorted(os.listdir(d)), bool(got) and not got[0].is_error
            check("when the bounded session ends, its connection's input closes and " + (
                  "its process finishes by itself, with no signal, an answer it was at passed on" if "finished" in want else
                  "a process that ignores that is ended after its grace"),
                  gone and proc.stdin.closed and proc.poll() is not None and marks == want
                  and answered is ("finished" in want), (gone, proc.stdin.closed, proc.poll(), marks, got and got[0].raw))
        finally:
            mcp_hub.TRANSPORT_GRACE_S, bounded_guard.BOUNDED_FINISH_S = saved
            try:
                h.close()
            except Exception:      # noqa: BLE001
                pass
            r.stop()


def fix25_checks():
    print("# review fixes, round 25 and 26 (the withheld notes' queue)")
    r = Running()
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    try:
        read(h, "list_windows", {})                      # (the hub connected to the driver: its first call)
        # recheck 24 G1: an old reader's notes and connect()'s flush at once, with a wider window between the look
        # at the queue and the take
        sent, errors = [], []
        saved = (r.hub.action_log, r.hub.send_up, r.hub.connected)
        r.hub.action_log = True
        r.hub.send_up = lambda *m: sent.extend(m) or True
        r.hub.connected = lambda: time.sleep(0.001) or True

        def guarded(fn):
            def run():
                try:
                    fn()
                except Exception as e:      # noqa: BLE001
                    errors.append(type(e).__name__)
            return run

        def add(tag):
            def go():
                for i in range(150):
                    r.hub.withheld_note("c997.%s%d" % (tag, i), "get_window_state")
            return go

        def flush_many():
            for _ in range(300):
                r.hub.flush_withheld_notes()
        try:
            ts = [threading.Thread(target=guarded(f)) for f in (add("a"), add("b"), flush_many, flush_many)]
            for t_ in ts:
                t_.start()
            for t_ in ts:
                t_.join(60)
            r.hub.flush_withheld_notes()
            ids = [m["params"]["id"] for m in sent if m.get("method") == "notifications/metacomputer/withheld"]
        finally:
            r.hub.action_log, r.hub.send_up, r.hub.connected = saved
            r.hub.withheld_notes.clear()
        check("recheck 24 G1: notes added and flushed from several threads at once: no error, and each note is sent "
              "once, none lost", not errors and len(ids) == 300 and len(set(ids)) == 300,
              (errors[:5], len(ids), len(set(ids))))
        # recheck 25 G3: a note out of the queue while its send fails, as a reconnect flushes the (empty) queue
        sent, calls = [], [0]
        saved, real_proc = (r.hub.action_log, r.hub.send_up, r.hub.connected), r.hub.up
        r.hub.action_log, r.hub.connected = True, (lambda: True)

        def failing_once(*m):
            calls[0] += 1
            if calls[0] == 1:                            # (this connection goes; the next one connects and flushes)
                r.hub.up = object()
                r.hub.flush_withheld_notes()
                return False
            sent.extend(m)
            return True
        try:
            r.hub.send_up = failing_once
            r.hub.withheld_note("c996.1", "get_window_state")
            stranded = (len(r.hub.withheld_notes), [m_["params"]["id"] for m_ in sent])
            # ...and a connection after connection that fails: the flush stops after WITHHELD_FLUSH_TRIES
            calls[0] = 0

            def failing(*m):
                calls[0] += 1
                if calls[0] <= 10:
                    r.hub.up = object()                  # (another connection each time)
                return False
            r.hub.send_up = failing
            r.hub.withheld_note("c996.2", "get_window_state")
            bounded = (calls[0], len(r.hub.withheld_notes))
        finally:
            r.hub.action_log, r.hub.send_up, r.hub.connected = saved
            r.hub.withheld_notes.clear()
            r.hub.up = real_proc
        check("recheck 25 G3: a note whose send failed while a reconnect flushed meanwhile is sent on the connection "
              "that's current now, not stranded; a flush stops after %d tries" % mcp_hub.WITHHELD_FLUSH_TRIES,
              stranded == (0, ["c996.1"]) and bounded == (mcp_hub.WITHHELD_FLUSH_TRIES, 1), (stranded, bounded))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()


# --- review fixes, round 8: every window's shield (its own group) ----------------------------------------------------
def fix8_shield_state_checks():
    print("# review fixes, round 8 (every window's shield, the state): every candidate counted, forms both ways, the "
          "value as seen kept, how many values fit")

    def shield(text=None, values=()):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        for v in values:
            st.register(v, 9, 1, None, "a value from the field")
        st.mask_message({"result": {"content": [{"type": "text", "text": text or " / ".join(values)}]}}, None, 1, None)
        with st.lock:
            for x in list(st.handles.values()):
                st.handles.pop(x.hid).value = ""
            st.taken = {}
        st.windows_listed({7})
        return st

    # every candidate counted before anything is cut or hashed
    times = {}
    for name, ch in (("a", "a"), ("U+1F600", "\U0001f600")):
        st = shield("Secret access key " + SHORT22)
        vals = [ch * n for n in range(65505, 65537)]
        with st.lock:
            st._keep_values(st.displays[None], vals, {v: st._forms_of(v) for v in vals})
        msg = {"result": {"content": [{"type": "text", "text": ch * 65504}]}}
        t0_ = time.process_time()
        try:
            st.mask_message(msg, None, 1, None)
            refused = False
        except secretmask.Unfinished:
            refused = True
        times[name] = (refused, round(time.process_time() - t0_, 3))
    print(f"MEASURE: 32 kept values of 65,505..65,536 characters and a string of 65,504: refused in "
          f"{times['a'][1]} s ('a'), {times['U+1F600'][1]} s (U+1F600)")
    check("a string too short for any kept value but hitting its prefix everywhere is refused at the checks cap, "
          "quickly (every candidate counts before anything is cut)", all(r and t < 5 for r, t in times.values()), times)

    # forms both ways
    BS1 = "MySec\\" + "retKey123"                         # (one backslash)
    PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterial" + "ForTestsOnly12\nAbCdEf0123456789\n-----END PRIVATE KEY-----"
    CR = "line-one-" + "alpha77\r\nline-two-beta88"
    NA = "sécürë-k" + "êy-99xx"
    cases = [("a key seen escaped in a markdown row, read raw", BS1.replace("\\", "\\\\"), BS1),
             ("a private key seen with its newlines written out, read raw", PEM.replace("\n", "\\n"), PEM),
             ("a value seen with CRLF line breaks, read with LF", CR, CR.replace("\r\n", "\n")),
             ("a non-ASCII value seen as is, read as \\u escapes", NA, json.dumps(NA)[1:-1])]
    out = []
    for what, seen, later in cases:
        st = shield(values=[seen])
        m = {"result": {"content": [{"type": "text", "text": f"x {later} y"}]}}
        st.mask_message(m, 7, 1, None, whole=True)
        out.append((what, later not in m["result"]["content"][0]["text"] and None in st.displays and 7 not in
                    st.displays[None]["clean"]))
    check("every window's shield finds a value in the forms it can stand in, both ways: " + "; ".join(w for w, _ in out),
          all(ok for _w, ok in out), out)

    # the value as seen kept as such, even when it's another value's form
    v1, v2 = "aaaaaaaa\n" + "bbbbbbbb", "aaaaaaaa " + "bbbbbbbb"
    st = shield(values=[v1])
    st2_vals = [v2]
    with st.lock:
        st._keep_values(st.displays[None], st2_vals, {v: st._forms_of(v) for v in st2_vals})
    st.begin(7, None, 600)
    m = {"result": {"content": [{"type": "text", "text": f"value {v2} end"}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    h, why = st.take(handle_in(dumps(m)) or "hzzzzzz")
    check("a value seen as is that's also another value's form gets a fresh handle inside --begin (capturable)",
          h is not None and h.value == v2, (why, dumps(m)[:200]))

    # how many values fit
    st = shield("Secret access key " + SHORT22)
    fitted = 0
    for i in range(400):
        v = f'k{i:03d}"q-' + "x" * (i * 97) + '\r\nline\\two'          # (lengths apart: the worst case)
        with st.lock:
            st._keep_values(st.displays[None], [v], {v: st._forms_of(v)})
            if st.displays[None]["full"]:
                break
        fitted += 1
    per = len(secretmask.forms('k000"q-\r\nline\\two'))
    per_len = len({len(f) for f in secretmask.forms('k001"q-' + "x" * 97 + '\r\nline\\two')})
    idx = st.displays[None]["index"]
    lengths = {n for ls in idx[0].values() for n in ls}
    big = {"result": {"content": [{"type": "text", "text": "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789 ") for _ in range(1 << 20))}]}}
    t0_ = time.process_time()
    secretmask.find_held(big, idx, st._salt)
    took = time.process_time() - t0_
    print(f"MEASURE: {fitted} multiline quoted values with a backslash fit before every window's shield is full "
          f"({per} forms each, {per_len} lengths each, {len(lengths)} lengths in all); a 1 MB read searched for them: "
          f"{took:.2f} s")
    check("at least 16 multiline, quoted values fit before every window's shield is full, and a 1 MB read is searched "
          "for them in time", fitted >= 16 and took < 10, (fitted, per, took))


def fix9_shield_state_checks():
    print("# review fixes, round 9 (every window's shield, the state): forms kept compact and made only while there's "
          "room, forms as find_held reads text, \\b and \\f")

    def shield(text=None, values=()):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        for v in values:
            st.register(v, 9, 1, None, "a value from the field")
        st.mask_message({"result": {"content": [{"type": "text", "text": text or " / ".join(values)}]}}, None, 1, None)
        with st.lock:
            for x in list(st.handles.values()):
                st.handles.pop(x.hid).value = ""
            st.taken = {}
        st.windows_listed({7})
        return st

    PEM = ("-----BEGIN " + "PRIVATE KEY-----\r\nMIIEdummy\\nKey\"Material" + "\U0001f600" * 40
           + "\r\n-----END PRIVATE KEY-----")
    st = shield("Secret access key " + SHORT22)
    fl = st._forms_of(PEM)
    check("each form a value can stand in is kept as its prefix hash, length and digest, never the form itself",
          fl and all(isinstance(e, tuple) and len(e) == 3 and not any(isinstance(x, str) for x in e) for e in fl),
          [type(x).__name__ for e in (fl or []) for x in e][:6])

    made = []
    real = secretmask.forms

    def counted(v, *a, **k):
        made.append(len(v))
        return real(v, *a, **k)
    secretmask.forms = counted
    try:
        st = shield("Secret access key " + SHORT22)
        with st.lock:
            dset = st.displays[None]["index"][1]
            for i in range(secretmask.MAX_DIGESTS):
                dset.add(i.to_bytes(32, "big"))
        made.clear()
        vals = [f"password=Tk{i:03d}x" + "Q7mZ4pL9wR2v" for i in range(40)]
        st.mask_message({"result": {"content": [{"type": "text", "text": " ".join(vals)}]}}, None, 1, None)
        full_room = (len(made), st.displays[None]["full"])
        st = shield("Secret access key " + SHORT22)
        made.clear()
        big = [f"password={i:03d}" + "\U0001f600" * 60_000 for i in range(40)]
        st.mask_message({"result": {"content": [{"type": "text", "text": " ".join(big)}]}}, None, 1, None)
        budget = (len(made), st.displays[None]["full"])
    finally:
        secretmask.forms = real
    check("no forms are made once every window's shield has no room left, nor past a message's budget of form "
          "characters: it's full instead (fail-closed)", full_room == (0, True) and budget[0] < 40 and budget[1],
          (full_room, budget))

    # forms as find_held reads text (the hub's handle brackets as a page shows them)
    seen = "ab\\u27e6Kz8Qw3" + "Lp9Xm2Vn5"
    later = "ab⟦Kz8Qw3" + "Lp9Xm2Vn5"
    st = shield(values=[seen])
    m = {"result": {"content": [{"type": "text", "text": f"x {later} y"}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    st2 = shield(values=["Kz8\\bQw3" + "Lp9Xm2Vn5"])
    st3 = shield(values=["Kz8\\fQw3" + "Lp9Xm2Vn5"])
    check("a value seen with an escaped handle bracket is found where a page shows the bracket; one with an escaped "
          "\\b or \\f can't be searched for (every window's shield is full: fail-closed)",
          None in st.displays and 7 not in st.displays[None]["clean"] and st2.displays[None]["full"]
          and st3.displays[None]["full"], (dumps(m)[:200], st2.displays[None]["full"], st3.displays[None]["full"]))


def fix10_shield_state_checks():
    print("# review fixes, round 10 (every window's shield, the state): room taken only by new digests, every value's "
          "characters counted, no hashing while the shield is off")
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.mask_message({"result": {"content": [{"type": "text", "text": "Secret access key " + SHORT22}]}}, None, 1, None)
    d = st.displays[None]
    known = ['Ab3"Cd\r\nEf9\\Gh1' + "2Jk", 'Lm4"Np\r\nQr7\\St5' + "6Uv", 'Wx8"Yz\r\nBc2\\De3' + "4Fg"]
    new = "Hj5Kl8Mn" + "2Pq6Rs9T"
    with st.lock:
        st._keep_values(d, known, {v: st._forms_of(v) for v in known})
    per = sum(len([1 for _h, _n, dg in st._forms_of(v) if dg is not None]) for v in known)
    kept = st._forms_for(known + [new], [10, secretmask.FORMS_BUDGET], {}, d["index"])
    check("values every window's shield already holds take none of its room: a new one after them still gets its "
          "forms (10 free, %d known digests first)" % per, new in kept and kept[new], (per, list(kept)[-1:] == [new]))

    bad = [f"pw\\bQx7Lm2{i:05d}" for i in range(100)]
    kept2 = st._forms_for(bad, [1 << 30, 500], {}, d["index"])
    check("a value that can't be searched for still counts its characters against the message's budget",
          len(kept2) < 100 and all(x is None for x in kept2.values()), len(kept2))

    calls = []
    real = secretmask._digest

    def counted(salt, v):
        calls.append(1)
        return real(salt, v)
    st3 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    secretmask._digest = counted
    try:
        st3.mask_message({"result": {"content": [{"type": "text", "text": " ".join(
            f"password=Zr{i:03d}Wq8Lm4Kx" for i in range(50))}]}}, 7, 1, None)
        shown = len(calls)
        st3.mask_message({"result": {"content": [{"type": "text", "text": "nothing here " * 50}]}}, 8, 1, None)
    finally:
        secretmask._digest = real
    check("while every window's shield is off, a read of one window hashes each value it shows once (what a release takes "
          "out of its display), no other form of it, and a read that shows none hashes nothing",
          shown == 50 == len(calls) and len(st3.handles) == 50, (shown, len(calls), len(st3.handles)))


def fix11_shield_state_checks():
    print("# review fixes, round 11 (every window's shield, the state): a value seen with LF found with CRLF")

    def shield(values):
        st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
        for v in values:
            st.register(v, 9, 1, None, "a value from the field")
        st.mask_message({"result": {"content": [{"type": "text", "text": " / ".join(values)}]}}, None, 1, None)
        with st.lock:
            for x in list(st.handles.values()):
                st.handles.pop(x.hid).value = ""
            st.taken = {}
        st.windows_listed({7})
        return st
    lf = "recovery-alpha" + "123\nrecovery-beta456\nrecovery-gamma789"
    st = shield([lf])
    m = {"result": {"content": [{"type": "text", "text": "codes: " + lf.replace("\n", "\r\n") + " end"}]}}
    st.mask_message(m, 7, 1, None, whole=True)
    check("a value every window's shield saw with LF line breaks is found again with CRLF ones (masked, and its window "
          "not counted as read clean)", "recovery-beta456" not in dumps(m) and 7 not in st.displays[None]["clean"],
          dumps(m)[:200])


def fix16_shield_checks():
    print("# review fixes, round 16 (every window's shield, the hub): a browser tab's call gets no picture while any "
          "shield is on or a value held")
    V1 = "Ha5Kq8Wz2Ln6" + "Vc9Rd3Tm7Pb1"
    lab = "Secret access key "
    img = {"type": "image", "data": "iVBORw0KGgo" + "A" * 85, "mimeType": "image/png"}
    vd = os.path.join(TD, "v-rules16")
    os.makedirs(vd, exist_ok=True)
    with open(os.path.join(vd, secretmask.SITES_FILE), "w") as fh:
        json.dump({"sites": [CONSOLE]}, fh)
    base_world()
    r = Running(MCOMP_VAULT_DIR=vd)
    h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
    cap = r.hub.capture
    try:
        read(h, "list_windows", {})

        def fake(key, tool, args, result):
            r.hub.pending[key] = {"client": None, "id": key, "method": "tools/call", "gen": r.hub.up_gen,
                                  "t0": time.time(), "seq": cap.next_seq(), "tool": tool, "args": args}
            try:
                m = {"jsonrpc": "2.0", "id": key, "result": result}
                r.hub.mask_secrets(m)
                return m
            finally:
                r.hub.pending.pop(key, None)

        def images(m):
            return sum(1 for x in (m.get("result") or {}).get("content") or [] if x.get("type") == "image")
        # audit 13 scenario A: a key in a background tab; then a filtered snapshot of that tab asks for its picture
        fake("c107.1", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-2"},
             {"content": [{"type": "text", "text": lab + V1}]})
        every = None in cap.displays
        a_q = {"target_id": "bt-1", "tab_id": "tab-2", "query": "zzz_no_match", "include_screenshot": True}
        r.hub.capture_screens("get_browser_state", a_q)
        mq = fake("c107.2", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-2", "query": "zzz_no_match"},
                  {"content": [{"type": "text", "text": "0 refs"}, dict(img)]})
        with cap.lock:
            cap.displays.clear()                              # (as if every window had been read whole and listed)
        a_h = {"target_id": "bt-1", "tab_id": "tab-2", "include_screenshot": True, "snapshot_format": "semantic_v2"}
        r.hub.capture_screens("get_browser_state", a_h)
        mh = fake("c107.3", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-2"},
                  {"content": [{"type": "text", "text": "Region: ready"}, dict(img)]})
        check("a key in a browser tab raises every window's shield; while any shield is on, or the key's value is held "
              "after the window reads ended it, a tab's snapshot gets no picture, asked or answered (filtered or not)",
              every and a_q["include_screenshot"] is False and images(mq) == 0 and a_h["include_screenshot"] is False
              and images(mh) == 0, (every, a_q, images(mq), a_h, images(mh)))
        # audit 13 scenario B: a tab call naming an unshielded window id while another window is shielded
        with cap.lock:
            for x in list(cap.handles.values()):
                cap.handles.pop(x.hid).value = ""
            cap.displays[W_CONSOLE] = {"since": 0, "strong": True, "seq": cap._seq}
        a_w = {"target_id": "bt-1", "tab_id": "tab-secret", "window_id": W_TERM, "query": "zzz_no_match",
               "include_screenshot": True}
        r.hub.capture_screens("get_browser_state", a_w)
        mw = fake("c107.4", "get_browser_state", {"target_id": "bt-1", "tab_id": "tab-secret", "window_id": W_TERM},
                  {"content": [{"type": "text", "text": "0 refs"}, dict(img)]})
        check("a tab's call naming a window that isn't shielded gets no picture while another window's shield is on (its "
              "window id is never trusted for it)", a_w["include_screenshot"] is False and images(mw) == 0,
              (a_w, images(mw)))
    finally:
        try:
            h.close()
        except Exception:      # noqa: BLE001
            pass
        r.stop()
        base_world()


# --- the vault: destinations, rules, the unlock ------------------------------------------------------------------------
class Vault:
    def __init__(self, bin_):
        self.bin = bin_
        self.env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.path.join(TD, "home"), "MCOMP_VAULT_DIR": VDIR,
                    "LANG": "en_US.UTF-8", "MCOMP_VAULT_TEST_IGNORE_AGENT": "1",
                    "MCOMP_EVENTS_SPOOL": os.path.join(TD, "spool"), "MCOMP_VAULT_TEST_LOCAL_AUTH": "allow"}
        os.makedirs(self.env["HOME"], exist_ok=True)
        self.unlock = None

    def run(self, *args, extra=None, stdin=subprocess.DEVNULL):
        r = subprocess.run([self.bin, *args], capture_output=True, text=True, env=dict(self.env, **(extra or {})),
                           stdin=stdin, timeout=120)
        outputs.append(r.stdout + r.stderr)
        return r

    def tty(self, argv, answers, extra=None):
        p = ts.Pty([self.bin, *argv], dict(self.env, **(extra or {})))
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say)
            rc = p.wait(90)
        finally:
            p.close()
        return rc, p.text()

    def start_unlock(self):
        p = ts.Pty([self.bin, "unlock", "--for", "30m", "--allow-multiplexer"],
                   dict(self.env, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="60"))
        p.expect("Vault passphrase: ")
        p.send(PASS + "\n")
        p.expect("unlocked until")
        for _ in range(100):
            if os.path.exists(os.path.join(VDIR, "vault.sock")):
                break
            time.sleep(0.05)
        self.unlock = p
        return p


def standin(path, body):
    open(path, "w").write(f"#!{PY}\n" + body)
    os.chmod(path, 0o755)
    return path


def vault_setup(v):
    print("# the owner's setup: destinations and capture rules, only at their own terminal")
    store, deploy = os.path.join(TD, "store"), os.path.join(TD, "deploy")
    os.makedirs(store)
    os.makedirs(deploy)
    d = os.path.join(TD, "dests")
    os.makedirs(d)
    # A stand-in for the owner's own key store (the shape of a Keychain helper): `set NAME` reads the value from stdin,
    # `check NAME` answers 0 when it has it, 1 when not. It writes into this run's folder, nothing else.
    keystore = standin(os.path.join(d, "keystore"), f"""import os, sys
d = {store!r}
op, name = sys.argv[1], sys.argv[2].replace("/", "__")
if op == "check":
    sys.exit(0 if os.path.exists(os.path.join(d, name)) else 1)
data = sys.stdin.read()
open(os.path.join(d, name), "w").write(data)
open(os.path.join(d, name + ".env"), "w").write(os.environ.get("MCOMP_CAPTURE_MODE", "") + " " + str(sorted(os.environ)))
print("stored " + data)          # a program that echoes what it got: never passed on
""")
    deployer = standin(os.path.join(d, "deployer"), f"""import os, sys
open(os.path.join({deploy!r}, sys.argv[1]), "a").write(sys.stdin.read())
""")
    broken = standin(os.path.join(d, "broken"), "import sys\nsys.stdin.read()\nsys.exit(3)\n")
    r = v.run("init")
    check("init needs a terminal", r.returncode != 0)
    rc, out = v.tty(["init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
    check("a throwaway vault in this run's folder (a test build, never the owner's)", rc == 0, out[-300:])
    add_keystore = ["dest", "add", "keys", "--run", keystore, "--arg", "set", "--arg", "{name}", "--check-arg", "check",
                    "--check-arg", "{name}", "--stdin", "value"]
    r = v.run(*add_keystore)
    check("dest add without a terminal: refused, nothing defined", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    fake = userterm.fake_agent("codex")
    if fake:
        p = ts.Pty([fake, v.bin, *add_keystore], {k: x for k, x in v.env.items() if k != "MCOMP_VAULT_TEST_IGNORE_AGENT"})
        rc = p.wait(60)
        p.close()
        check("dest add from a terminal under an agent session: refused before it asks", rc != 0
              and "not from inside" in p.text() and "passphrase" not in p.text().lower(), p.text()[-300:])
        rule = ["rule", "add", "capture", "--site", CONSOLE, "--names", "proj/API_*", "--to", "keys", "--passphrase"]
        p = ts.Pty([fake, v.bin, *rule], {k: x for k, x in v.env.items() if k != "MCOMP_VAULT_TEST_IGNORE_AGENT"})
        rc = p.wait(60)
        p.close()
        check("rule add capture under an agent session: refused before it asks", rc != 0 and "not from inside" in p.text(),
              p.text()[-300:])
        p = ts.Pty([fake, v.bin, "capture-policy", "--outside-rules", "ask"],
                   {k: x for k, x in v.env.items() if k != "MCOMP_VAULT_TEST_IGNORE_AGENT"})
        rc = p.wait(60)
        p.close()
        check("capture-policy under an agent session: refused", rc != 0 and "not from inside" in p.text(), p.text()[-300:])
    else:
        print("SKIP the agent-terminal checks: no C compiler for the stand-in")
    rc, out = v.tty(add_keystore, [("Vault passphrase", PASS + "\n")])
    check("dest add at the owner's terminal, with the passphrase: a program pinned by path and contents", rc == 0
          and "Saved the capture destination keys" in out, out[-400:])
    for args in (["deploy", "--run", deployer, "--arg", "{var}", "--stdin", "env"], ["broken", "--run", broken],
                 ["vaultkeys", "--vault", "--kind", "api", "--api-host", "api.example.com"]):
        rc, out = v.tty(["dest", "add", *args], [("Vault passphrase", PASS + "\n")])
        check(f"dest add {args[0]}", rc == 0, out[-300:])
    r = v.run("dest", "add", "x", "--run", "relative/path")
    check("a destination's program is an absolute path, never a shell line", r.returncode == 64, r.stderr)
    for args, why in ((["rule", "add", "capture", "--site", CONSOLE, "--names", "proj/API_*", "--to", "keys"], "own terminal"),
                      (["capture-policy", "--outside-rules", "ask"], "own terminal")):
        r = v.run(*args)
        check(f"{' '.join(args[:3])} without a terminal: refused", r.returncode != 0 and why in r.stderr, r.stderr)
    # (deploy and broken can't say whether a name exists: a rule for new names only names them only with the owner's
    # --allow-unchecked)
    rules = [["--site", CONSOLE, "--names", "proj/API_*", "--names", "proj/SEL_*", "--to", "keys", "--to", "deploy",
              "--allow-unchecked"],
             ["--site", CONSOLE, "--names", "proj/ROT_*", "--to", "keys", "--rotate"],
             ["--site", OTHER_SITE, "--names", "proj/*", "--to", "broken", "--to", "keys", "--allow-unchecked"],
             ["--site", VAULT_SITE, "--names", "proj/*", "--to", "vaultkeys"]]
    for args in rules:
        rc, out = v.tty(["rule", "add", "capture", *args, "--passphrase"], [("Vault passphrase", PASS + "\n")])
        check(f"rule add capture {' '.join(args[:2])} {args[3]}: the rule shown, confirmed with the passphrase",
              rc == 0 and "Make a capture rule" in out and "Rule " in out, out[-400:])
    rc, out = v.tty(["rule", "add", "capture", "--site", CONSOLE, "--names", "proj/X", "--to", "nosuch", "--passphrase"],
                    [("Vault passphrase", PASS + "\n")])
    check("a rule can't name a destination that isn't defined", rc != 0 and "no destination named nosuch" in out, out[-300:])
    sites = json.load(open(os.path.join(VDIR, "capture-sites.json")))
    check("the vault tells the hub the rules' sites (capture-sites.json: sites only, 0600)",
          sorted(sites["sites"]) == sorted([CONSOLE, OTHER_SITE, VAULT_SITE])
          and (os.stat(os.path.join(VDIR, "capture-sites.json")).st_mode & 0o777) == 0o600, sites)
    return store, deploy


def capture_checks(v, store, deploy):
    print("# reads through the hub: handles, screenshots, recordings")
    r = Running()
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    try:
        # A shield by --begin alone, before any handle is live (a handle read from no window, a script's or the
        # clipboard's, shields every window while it lives).
        res = cli(dict(renv), "--begin", "--window-id", str(W_PLAIN), "--json")
        p1 = read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN})
        d1 = read(h, "get_desktop_state", {})
        cli(dict(renv), "--end", "--json")
        p2 = read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN})
        check("--begin shields a window before a key shows (no screenshot of it, nor of the desktop); after --end its "
              "screenshots come back", res.returncode == 0 and not p1.images and d1.is_error and len(p2.images) == 1,
              (res.stdout, p1.raw, p2.raw))
        read(h, "start_recording", {"output_dir": "/tmp/x", "record_video": True})
        check("a driver recording runs (the stand-in's)", os.path.exists(os.path.join(STATE, "recording")))
        g = read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        text = dumps(g.raw)
        check("a window's accessibility tree: the access key ID and the labelled secret are handles, not values",
              AKID not in text and SECRET not in text and text.count("⟦secret h") >= 2, text[:600])
        check("...and on a capture rule's site every long random string is masked (no label, no known format)",
              UNLABELLED not in text)
        check("...the read's own screenshot is taken out, with a note saying why", not g.images
              and "withheld the screenshot" in text, g.raw.get("content"))
        check("...the hub's note says how to capture, never the value", "metacomputer secrets capture HANDLE" in text)
        stop = time.time() + 20             # (the hub asks for it beside the read's answer)
        while os.path.exists(os.path.join(STATE, "recording")) and time.time() < stop:
            time.sleep(0.05)
        check("...the driver's recording was stopped (it lives in the VM), and the result says so",
              not os.path.exists(os.path.join(STATE, "recording")) and calls("stop_recording")
              and "stopped the driver's recording" in text)
        s_hid = handle_in(g.text, "Secret access key")
        a_hid = handle_in(g.text, "Access key ID")
        check("each value has its own handle", s_hid and a_hid and s_hid != a_hid, (s_hid, a_hid))
        r2 = read(h, "start_recording", {"output_dir": "/tmp/y"})
        check("a driver recording can't start while a handle is live", r2.is_error and "recording doesn't start" in r2.text
              and len(calls("start_recording")) == 1, r2.text)
        n0 = len(calls("get_window_state"))
        g2 = read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        sent = calls("get_window_state")[n0:]
        check("a later read of that window goes without a screenshot (asked for none), with the note",
              sent and sent[0]["params"]["arguments"].get("include_screenshot") is False and not g2.images
              and "withheld the screenshot" in g2.text, sent)
        z = read(h, "zoom", {"pid": 50, "window_id": W_CONSOLE, "x1": 0, "y1": 0, "x2": 10, "y2": 10})
        check("a zoom of that window: refused, never sent", z.is_error and "zoom isn't taken" in z.text and not calls("zoom"), z.text)
        dsk = read(h, "get_desktop_state", {})
        check("a screenshot of the whole desktop: refused, never sent", dsk.is_error and not calls("get_desktop_state"), dsk.text)
        f = read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False,
                                         "screenshot_out_file": "/tmp/s.png"})
        check("a screenshot file of that window: refused", f.is_error and "screenshot file" in f.text, f.text)
        t = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM})
        check("another window's screenshot is still taken (the shield is the handle's window)", len(t.images) == 1, t.raw)
        check("...and its unlabelled text on a page with no site stays as it is (no rule, no shield there)",
              CLEAN_TOKEN in t.text)
        p = read(h, "page", {"pid": 51, "window_id": W_EVIL, "action": "get_text"})
        check("a page read (another site): the labelled token is a handle", EVIL not in dumps(p.raw)
              and "⟦secret h" in p.text, p.text)
        fake_handle = "hfakeid"
        g3 = read(h, "get_window_state", {"pid": 51, "window_id": W_EVIL, "include_screenshot": False})
        check("a page's text shaped like a handle is neutralised (no ⟦ from the VM)", fake_handle in g3.text
              and "⟦secret hfakeid" not in g3.text, g3.text)
        e_hid = handle_in(g3.text, "API token")
        b = read(h, "get_browser_state", {"pid": 53, "window_id": W_OTHER})
        check("a browser state (semantic refs): the client secret is a handle; the tab and target ids are kept",
              OTHER not in dumps(b.raw) and "tab-4ce86a3b" in dumps(b.raw) and "⟦secret h" in b.text, b.raw)
        o_hid = handle_in(dumps(b.raw))
        vb = read(h, "get_window_state", {"pid": 54, "window_id": W_VAULT, "include_screenshot": False})
        v_hid = handle_in(vb.text, "API key")
        open(os.path.join(STATE, "clipboard"), "w").write(f"copied: {GHP}")
        c = read(h, "clipboard_read", {"include_text": True})
        check("a clipboard read: the token is a handle", GHP not in dumps(c.raw) and "⟦secret h" in dumps(c.raw), c.raw)
        sr = read(h, "run_script", {"script": "return 1"})
        check("a script doesn't run while a window shows a secret (it could take a screenshot or start a recording)",
              sr.is_error and "a script" in sr.text and not calls("run_script"), sr.raw)
        shields = [json.loads(x) for x in open(os.path.join(RUN, secretmask.SHIELDS_FILE))]
        check("the shields' record (for recordings): a start per shielded window, 15 s before the read that found it",
              any(x["event"] == "start" and x["window_id"] == W_CONSOLE for x in shields), shields)

        print("# captures: by handle, under the owner's rules")
        env = dict(renv)
        res = cli(env, s_hid, "--as", "proj/API_SECRET", "--json")
        j = jres(res)
        check("capture HANDLE --as NS/NAME: stored under the rule, into both destinations, first one first", res.returncode == 0
              and j.get("ok") and [d["name"] for d in j.get("dests")] == ["keys", "deploy"] and j.get("chars") == len(SECRET)
              and j.get("site") == CONSOLE and len(j.get("fingerprint", "")) == 16 and j.get("rule"), j)
        check("...the answer is the name, length, fingerprint, kind, site and destinations: never the value",
              SECRET not in res.stdout + res.stderr and set(j) <= set(capture_requests.CAPTURE_ANSWER) | {"source", "window_id", "handle"}, j)
        check("...the first destination got the value on its standard input (nothing on its command line)",
              open(os.path.join(store, "proj__API_SECRET")).read() == SECRET)
        check("...the second (fan-out) got it in its own form (VAR=value)",
              open(os.path.join(deploy, "API_SECRET")).read() == f"API_SECRET={SECRET}\n")
        envlist = open(os.path.join(store, "proj__API_SECRET.env")).read()
        check("...the destination's environment holds no value and none of the agent's variables",
              SECRET not in envlist and "MCOMP_HUB_DRIVER_CMD" not in envlist and envlist.startswith("new "), envlist)
        res = cli(env, a_hid, "--as", "proj/API_SECRET", "--to", "keys", "--json")
        j = jres(res)
        check("an overwrite (another value) without --rotate: refused (it already exists), nothing sent", res.returncode == 2
              and "already exists" in j.get("reason", "") and open(os.path.join(store, "proj__API_SECRET")).read() == SECRET, j)
        res = cli(env, a_hid, "--as", "proj/API_ID", "--to", "deploy", "--json")
        j = jres(res)
        check("--to one of the rule's destinations: only that one", res.returncode == 0 and [d["name"] for d in j["dests"]] == ["deploy"]
              and not os.path.exists(os.path.join(store, "proj__API_ID")), j)
        res = cli(env, s_hid, "--as", "proj/OTHER_NAME", "--json")
        check("a name outside the rule's patterns: refused", res.returncode == 2 and "outside the names" in jres(res).get("reason", ""),
              res.stdout)
        res = cli(env, s_hid, "--as", "proj/API_X", "--to", "nosuchdest", "--json")
        check("an unknown destination: refused", res.returncode == 2 and "no destination named nosuchdest" in jres(res).get("reason", ""),
              res.stdout)
        res = cli(env, s_hid, "--as", "proj/API_X", "--to", "vaultkeys", "--json")
        check("a destination the rule doesn't name: refused", res.returncode == 2 and "doesn't send" in jres(res).get("reason", ""),
              res.stdout)
        res = cli(env, e_hid, "--as", "proj/API_EVIL", "--to", "keys", "--json")
        check("a capture whose page's site no rule covers (a hostile page's planted value): refused",
              res.returncode == 2 and f"no capture rule covers {EVIL_SITE}" in jres(res).get("reason", ""), res.stdout)
        res = cli(env, s_hid, "--as", "proj/API_W", "--window-id", str(W_TERM), "--json")
        check("a handle from another window: refused", res.returncode == 2 and "was read in window" in jres(res).get("reason", ""),
              res.stdout)
        res = cli(env, "hzzzzzz", "--as", "proj/API_Q", "--json")
        check("a handle that isn't live here: refused", res.returncode == 2 and "no live handle" in jres(res).get("reason", ""), res.stdout)
        res = cli(env, o_hid, "--as", "proj/OTHER_KEY", "--json")
        j = jres(res)
        check("the first destination fails: nothing goes on to the next, nothing kept", res.returncode != 0
              and [(d["name"], d["ok"]) for d in j.get("dests", [])] == [("broken", False)]
              and not os.path.exists(os.path.join(store, "proj__OTHER_KEY")), j)
        res = cli(env, v_hid, "--as", "proj/VAULT_KEY", "--json")
        lst = v.run("list", "--json")
        check("the vault as a destination: an API secret NS.NAME, usable through the proxy", res.returncode == 0
              and "proj.VAULT_KEY" in lst.stdout and VKEY not in lst.stdout, (res.stdout, lst.stdout[-300:]))

        print("# --rotate keeps the previous value; capture rollback puts it back")
        res = cli(env, s_hid, "--as", "proj/ROT_KEY", "--json")
        check("a rotating rule: a new name is stored", res.returncode == 0 and jres(res).get("rotated") is False, res.stdout)
        world(windows=dict(json.load(open(os.path.join(STATE, "world.json")))["windows"],
                           **{str(W_CONSOLE): {"pid": 50, "app": "browser", "title": "IAM console", "url": CONSOLE + "/iam/home",
                                               "rows": [("text", "Secret access key", SECRET2)], "selection": SEL}}))
        g4 = read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
        s2_hid = handle_in(g4.text, "Secret access key")
        res = cli(env, s2_hid, "--as", "proj/ROT_KEY", "--json")
        j = jres(res)
        check("...a new value under --rotate replaces it, and the previous one is kept", res.returncode == 0
              and j.get("rotated") is True and j.get("previous_kept") is True
              and open(os.path.join(store, "proj__ROT_KEY")).read() == SECRET2, j)
        check("...the destination was told it's a rotation (MCOMP_CAPTURE_MODE)",
              open(os.path.join(store, "proj__ROT_KEY.env")).read().startswith("rotate "))
        info = v.run("capture-info", "--json")
        ij = json.loads(info.stdout) if info.returncode == 0 else {}
        rot = next((c for c in ij.get("captured", []) if c["name"] == "proj/ROT_KEY"), {})
        check("capture-info (read-only): rules, destinations, captured names with fingerprints and whether a previous value "
              "is kept; never a value", rot.get("previous_kept") is True and not any(x in info.stdout for x in VALUES)
              and len(ij.get("rules", [])) == 7 and len(ij.get("dests", [])) == 4, info.stdout[-500:])
        r0 = v.run("capture-rollback", "proj/ROT_KEY")
        check("capture rollback needs the owner's terminal", r0.returncode != 0 and "own terminal" in r0.stderr, r0.stderr)
        rc, out = v.tty(["capture-rollback", "proj/ROT_KEY"], [("Vault passphrase", PASS + "\n")])
        check("capture rollback (the owner, passphrase): the previous value is back in the destination", rc == 0
              and open(os.path.join(store, "proj__ROT_KEY")).read() == SECRET and SECRET not in out, out[-300:])

        print("# fallback captures: a field, the clipboard, the selection; the --begin shield")
        res = cli(env, "--from", "field", "--role", "text", "--name", "Secret access key", "--window-id", str(W_CONSOLE),
                  "--as", "proj/API_FIELD", "--json")
        check("--from field: the field's value read by the hub (never returned), stored under the rule",
              res.returncode == 0 and open(os.path.join(store, "proj__API_FIELD")).read() == SECRET2, res.stdout)
        ws = json.load(open(os.path.join(STATE, "world.json")))["windows"]
        # (a key in a known format with more behind it: on this site a random string of its own, which starts inside the key)
        run_on = next(v for v, kind in MUST_MASK if kind == "a mail API key") + "_extra12345678"
        world(windows={**ws, "61": {"pid": 61, "app": "browser", "title": "Phrases", "url": CONSOLE + "/phrases",
                                    "selection": None, "rows": [("text", "Phrase", PHRASE), ("text", "As JSON", PHRASE_ESC),
                                                                ("text", "Run together", run_on),
                                                                ("text", "Too long", "\u00e9 " * 2731)]}})
        # (--to keys: the other destination takes one line)
        res = cli(env, "--from", "field", "--role", "text", "--name", "Phrase", "--window-id", "61", "--pid", "61",
                  "--as", "proj/SEL_PHRASE", "--to", "keys", "--json")
        g = read(h, "get_window_state", {"pid": 61, "window_id": 61})
        check("--from field of a value with quotes, a backslash and a line break: stored as it is, and no read of the "
              "window shows it after, the tree's escaped row included", res.returncode == 0
              and open(os.path.join(store, "proj__SEL_PHRASE")).read() == PHRASE and not any(
                  f in s for s in secretmask._strings(g.raw) for f in (PHRASE, PHRASE_ESC)), (res.stdout, g.raw))
        res = cli(env, "--from", "field", "--role", "text", "--name", "As JSON", "--window-id", "61", "--pid", "61",
                  "--as", "proj/SEL_PHRASE_JSON", "--to", "keys", "--json")
        check("...and a field that holds it escaped is stored as that field shows it", res.returncode == 0
              and open(os.path.join(store, "proj__SEL_PHRASE_JSON")).read() == PHRASE_ESC, res.stdout)
        res = cli(env, "--from", "field", "--role", "text", "--name", "Run together", "--window-id", "61", "--pid", "61",
                  "--as", "proj/SEL_RUN_ON", "--to", "keys", "--json")
        check("...and one in which a found value starts inside another is stored to the character", res.returncode == 0
              and open(os.path.join(store, "proj__SEL_RUN_ON")).read() == run_on, res.stdout)
        held_ = len(r.hub.capture.handles)
        res = cli(env, "--from", "field", "--role", "text", "--name", "Too long", "--window-id", "61", "--pid", "61",
                  "--as", "proj/SEL_PHRASE_LONG", "--to", "keys", "--json")
        check("...and one longer than the vault stores (8,193 bytes) is refused before the hub holds it", res.returncode == 2
              and "longer than the 8192 bytes the vault stores" in jres(res).get("reason", "")
              and len(r.hub.capture.handles) == held_, res.stdout)
        says, ask = [], r.hub.vault_request
        try:
            for f in (PHRASE, PHRASE_ESC):
                r.hub.vault_request = lambda *_a, _f=f, **_k: {"ok": True, "status": "stored", "rule": f"a rule: {_f}"}
                says.append(jres(cli(env, "--from", "field", "--role", "text", "--name", "Phrase", "--window-id", "61",
                                     "--pid", "61", "--as", "proj/SEL_PHRASE2", "--to", "keys", "--json")))
        finally:
            r.hub.vault_request = ask
        check("...and a vault's answer that held the value, as it is or escaped, is withheld", all(
            j.get("ok") is False and "was withheld" in j.get("reason", "") for j in says), says)
        world(windows=ws)
        res = cli(env, "--from", "field", "--role", "text", "--name", "No such field", "--window-id", str(W_CONSOLE),
                  "--as", "proj/API_F2", "--json")
        check("...a field that isn't there: refused", res.returncode == 2 and "exactly one" in jres(res).get("reason", ""), res.stdout)
        open(os.path.join(STATE, "clipboard"), "w").write(CLIP)
        res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP", "--json")
        check("--from clipboard outside a --begin shield on that window: refused (what's on the clipboard could be from "
              "anywhere)", res.returncode == 2 and "only inside a shield" in jres(res).get("reason", "")
              and not os.path.exists(os.path.join(store, "proj__API_CLIP")), res.stdout)
        res = cli(env, "--begin", "--window-id", str(W_CONSOLE), "--site", CONSOLE, "--json")
        check("--begin clears the VM's clipboard as it starts", res.returncode == 0 and jres(res).get("clipboard_cleared")
              and open(os.path.join(STATE, "clipboard")).read() == capture_requests.CLIPBOARD_CLEARED, res.stdout)
        open(os.path.join(STATE, "clipboard"), "w").write(CLIP)          # a copy icon on the page, inside the shield
        res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP", "--json")
        check("--from clipboard inside it: stored (its site the window's), and the VM's clipboard cleared", res.returncode == 0
              and open(os.path.join(store, "proj__API_CLIP")).read() == CLIP
              and open(os.path.join(STATE, "clipboard")).read() == capture_requests.CLIPBOARD_CLEARED, res.stdout)
        open(os.path.join(STATE, "clipboard"), "w").write(run_on)
        res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP_RUN_ON", "--json")
        check("...also one in which a found value starts inside another, to the character", res.returncode == 0
              and open(os.path.join(store, "proj__API_CLIP_RUN_ON")).read() == run_on, res.stdout)
        check("...and the answer says so", jres(res).get("clipboard_cleared") is True, res.stdout)
        world(clipboard_stuck=True)
        try:
            open(os.path.join(STATE, "clipboard"), "w").write(CLIP)
            res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP_LEFT", "--json")
            left = open(os.path.join(STATE, "clipboard")).read()
            open(os.path.join(STATE, "clipboard"), "w").write(CLIP)
            said = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP_LEFT2")
            check("--from clipboard when it can't be cleared afterwards: stored, and the answer says that the key may still "
                  "be on it, as JSON and in words", res.returncode == 0 and jres(res).get("clipboard_cleared") is False
                  and open(os.path.join(store, "proj__API_CLIP_LEFT")).read() == CLIP and left == CLIP
                  and said.returncode == 0 and "stored proj/API_CLIP_LEFT2" in said.stdout
                  and "clipboard couldn't be cleared" in said.stdout, (res.stdout, left == CLIP, said.stdout, said.stderr))
            res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "other/NOT_A_RULES", "--json")
            said = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "other/NOT_A_RULES")
            check("...a refusal after it was read says it too", res.returncode == 2 and jres(res).get("clipboard_cleared") is False
                  and said.returncode == 2 and "clipboard couldn't be cleared" in said.stderr, (res.stdout, said.stderr))
            open(os.path.join(STATE, "clipboard"), "w").write("short")
            res = cli(env, "--from", "clipboard", "--window-id", str(W_CONSOLE), "--as", "proj/API_CLIP_SHORT", "--json")
            check("...also when what it held isn't one the hub takes", res.returncode == 2
                  and jres(res).get("clipboard_cleared") is False, res.stdout)
        finally:
            world(clipboard_stuck=False)
        cli(env, "--end", "--json")
        world(hotkey_error=True)
        try:
            res = cli(env, "--from", "selection", "--window-id", str(W_CONSOLE), "--as", "proj/SEL_KEY", "--json")
        finally:
            world(hotkey_error=False)
        check("--from selection when the copy key's answer is an error: refused, and the clipboard is cleared all the same (the "
              "copy may have gone through)", res.returncode == 2 and "copy key" in jres(res).get("reason", "")
              and not os.path.exists(os.path.join(store, "proj__SEL_KEY"))
              and open(os.path.join(STATE, "clipboard")).read() == capture_requests.CLIPBOARD_CLEARED, res.stdout)
        n0 = len(calls("hotkey"))
        res = cli(env, "--from", "selection", "--window-id", str(W_CONSOLE), "--as", "proj/SEL_KEY", "--json")
        hk = calls("hotkey")[n0:]
        check("--from selection: the copy key to that window (in the foreground), then the clipboard, then cleared",
              res.returncode == 0 and open(os.path.join(store, "proj__SEL_KEY")).read() == SEL and hk
              and hk[0]["params"]["arguments"].get("delivery_mode") == "foreground"
              and open(os.path.join(STATE, "clipboard")).read() == capture_requests.CLIPBOARD_CLEARED, (res.stdout, hk))
        res = cli(env, "--begin", "--window-id", str(W_TERM), "--site", CONSOLE, "--json")
        check("--begin --site: a window that shows another site is refused, nothing shielded", res.returncode == 2, res.stdout)
        res = cli(env, "--begin", "--window-id", str(W_TERM), "--json")
        check("--begin: a shield on the window", res.returncode == 0 and jres(res).get("shield", {}).get("window_id") == W_TERM,
              res.stdout)
        t2 = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM})
        check("...inside it: no screenshot, and every long random string masked (no label, no rule site)",
              not t2.images and CLEAN_TOKEN not in t2.text, t2.text)
        res = cli(env, "--status", "--json")
        st = jres(res)
        check("--status: the live handles and the shield, never a value", res.returncode == 0 and st.get("shield")
              and st.get("handles") and not any(x in res.stdout for x in VALUES), res.stdout[-400:])
        res = cli(env, "--end", "--json")
        check("--end: the shield is off", res.returncode == 0 and jres(res).get("ended") is True
              and not jres(cli(env, "--status", "--json")).get("shield"), res.stdout)


        print("# asking once outside the rules (the owner's preference)")
        rc, out = v.tty(["capture-policy", "--outside-rules", "ask"], [("Vault passphrase", PASS + "\n")])
        check("capture-policy --outside-rules ask (the owner's terminal)", rc == 0, out[-200:])
        read(h, "get_window_state", {"pid": 51, "window_id": W_EVIL, "include_screenshot": False})   # (fresh: its TTL)
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", cli(env, e_hid, "--as", "proj/ASKED", "--to", "keys", "--json")))
        at = len(v.unlock.text())
        th.start()
        v.unlock.expect("store a key a page showed", timeout=30)
        v.unlock.expect("Type proj/ASKED", timeout=10)
        question = v.unlock.text()[at:]
        v.unlock.send("proj/ASKED\n")
        th.join(60)
        res = box.get("r")
        check("...a capture no rule covers asks the owner once at the unlock terminal; allowed there, it's stored",
              res is not None and res.returncode == 0 and jres(res).get("asked") is True
              and open(os.path.join(store, "proj__ASKED")).read() == EVIL, res and res.stdout)
        check("...its question names the computer it's from, and who asks", "Capture on VM captest: store a key a page showed" in question
              and re.search(r"\n +Asked by [^\r\n]*pid \d+", question) is not None, question)

        print("# the vault as it is once you've answered, and once the checks are done")
        # A destination that takes its time: `check` or `set` waits while late-hold-OP is there, once late-waits says so.
        waits, hold = os.path.join(TD, "late-waits"), os.path.join(TD, "late-hold-")
        late = standin(os.path.join(TD, "dests", "late"), f"""import os, sys, time
op, name, place = sys.argv[1:4]
if os.path.exists({hold!r} + op):
    open({waits!r}, "w").close()
    while os.path.exists({hold!r} + op):
        time.sleep(0.02)
if op == "check":
    sys.exit(1)
open(os.path.join({store!r}, place + "-" + name.replace("/", "__")), "w").write(sys.stdin.read())
""")

        def owner(*argv, then=()):
            """A command of the owner's at a terminal of their own: whether it worked."""
            return v.tty([*argv], [("Vault passphrase", PASS + "\n"), *then])[0] == 0

        def late_dest(place, *more, check=True):
            return owner("dest", "add", "late", "--run", late, "--arg", "set", "--arg", "{name}", "--arg", place, "--stdin", "value",
                         *(sum((["--check-arg", x] for x in ("check", "{name}", place)), []) if check else []), *more)

        def mine(name):
            """A secret of the owner's own, stored as the vault destination would name it."""
            return owner("set", name, "--kind", "text", "--origin", "https://mine.example", then=[(f"Value for {name}", "the-owner-s-own\n")])

        def secret_kind(name):
            return {x["name"]: x.get("kind") for x in json.loads(v.run("list", "--json").stdout or "{}").get("secrets", [])}.get(name)

        def asked(name, *to, waiting=None, during=None):
            """A capture outside the rules, allowed at the unlock terminal: WAITING is what the owner does while the question waits,
            DURING while its destination `late` does (its OP, what). Whether they worked, the exit code and the answer."""
            read(h, "get_window_state", {"pid": 51, "window_id": W_EVIL, "include_screenshot": False})   # (fresh: its TTL)
            if during:
                open(hold + during[0], "w").close()
            box = {}
            th = threading.Thread(target=lambda: box.setdefault("r", cli(env, e_hid, "--as", name, *sum((["--to", x] for x in to), []), "--json")))
            th.start()
            v.unlock.expect(f"Type {name}", timeout=60)
            done = waiting() if waiting else True
            v.unlock.send(name + "\n")
            if during:
                end = time.time() + 60
                while not os.path.exists(waits) and time.time() < end:
                    time.sleep(0.05)
                done = os.path.exists(waits) and during[1]()
                os.remove(hold + during[0])
            th.join(120)
            if os.path.exists(waits):
                os.remove(waits)
            r_ = box.get("r")
            return done, r_ and r_.returncode, jres(r_) if r_ else {}
        got = lambda place, name: os.path.exists(os.path.join(store, f"{place}-proj__{name}"))      # noqa: E731
        ok0 = late_dest("one")
        ok, rc, j = asked("proj/ASK_NEW", "late", waiting=lambda: late_dest("two", "--replace"))
        check("a destination the owner replaces while the question waits: the value goes where it says now, never where it said before",
              ok0 and ok and rc == 0 and got("two", "ASK_NEW") and not got("one", "ASK_NEW"), (ok0, ok, rc, j))
        ok, rc, j = asked("proj/ASK_BLIND", "late", waiting=lambda: late_dest("two", "--replace", check=False))
        check("...replaced by one that can't say whether the name exists: refused, nothing sent", ok and rc == 2
              and "checked again" in j.get("reason", "") and not got("two", "ASK_BLIND"), (ok, rc, j))
        ok, rc, j = asked("proj/ASK_MINE", "vaultkeys", waiting=lambda: mine("proj.ASK_MINE"))
        check("a secret the owner stores under the name while the question waits: refused, and theirs stays", ok and rc == 2
              and "already exists" in j.get("reason", "") and secret_kind("proj.ASK_MINE") == "text", (ok, rc, j, secret_kind("proj.ASK_MINE")))
        ok, rc, j = asked("proj/ASK_OFF", "keys", waiting=lambda: owner("capture-policy", "--outside-rules", "refuse"))
        check("captures outside the rules turned off while the question waits: refused", ok and rc == 2 and "checked again" in j.get("reason", "")
              and not os.path.exists(os.path.join(store, "proj__ASK_OFF")), (ok, rc, j))
        ok0 = owner("capture-policy", "--outside-rules", "ask") and late_dest("one", "--replace")
        ok, rc, j = asked("proj/ASK_LATE", "late", during=("check", lambda: late_dest("two", "--replace")))
        left = [c["name"] for c in json.loads(v.run("capture-info", "--json").stdout or "{}").get("captured", [])]
        check("a destination replaced while it's being asked whether it has the name: nothing is sent, and nothing is left under the name",
              ok0 and ok and rc == 2 and "changed while this was being checked" in j.get("reason", "") and not got("one", "ASK_LATE")
              and not got("two", "ASK_LATE") and "proj/ASK_LATE" not in left, (ok0, ok, rc, j, left))
        records = lambda: {c["name"]: c for c in json.loads(v.run("capture-info", "--json").stdout or "{}").get("captured", [])}      # noqa: E731
        first = asked("proj/ASK_AGAIN", "keys")[1]
        for name, to, what in (("ASK_MEANWHILE", ["late", "vaultkeys"], "a new name"),
                               ("ASK_AGAIN", ["keys", "late", "vaultkeys"], "a key that one of its destinations has already")):
            was = records().get("proj/" + name)
            ok, rc, j = asked("proj/" + name, *to, during=("check", lambda name=name: mine("proj." + name)))
            check(f"a secret the owner stores under {what} while a destination is asked whether it has it: nothing is sent, theirs stays and the "
                  "record is what it was", first == 0 and ok and rc == 2 and "changed while this was being checked" in j.get("reason", "")
                  and not got("one", name) and not got("two", name) and secret_kind("proj." + name) == "text"
                  and records().get("proj/" + name) == was, (first, ok, rc, j, was, records().get("proj/" + name)))
        ok, rc, j = asked("proj/ASK_NEXT", "late", "vaultkeys", during=("set", lambda: mine("proj.ASK_NEXT")))
        check("a secret the owner stores under the name while the first destination takes the value: the vault keeps theirs", ok and rc == 4
              and [(x["name"], x["ok"]) for x in j.get("dests", [])] == [("late", True), ("vaultkeys", False)]
              and secret_kind("proj.ASK_NEXT") == "text", (ok, rc, j, secret_kind("proj.ASK_NEXT")))

        print("# expiry, another computer, a page that moved on, a locked vault")
        rb = Running(MCOMP_RUN_DIR=RUN_B, MCOMP_VM_NAME="captestb", MCOMP_CAPTURE_TTL_S="2")
        try:
            hb = mcomp_sdk.Hub(env=dict(rb.env), kind="sdk", timeout=30).connect()
            sr = read(hb, "run_script", {"script": "return 1"})
            check("a script's result (no window shows a secret yet): the key is a handle", SKLIVE not in dumps(sr.raw)
                  and "⟦secret h" in sr.text, sr.raw)
            gb = read(hb, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
            b_hid = handle_in(gb.text, "Secret access key")
            res = cli(dict(rb.env), s2_hid, "--as", "proj/API_B", "--json")
            check("a handle from another computer (its own hub): refused", res.returncode == 2
                  and "no live handle" in jres(res).get("reason", ""), res.stdout)
            time.sleep(3)
            res = cli(dict(rb.env), b_hid, "--as", "proj/API_B", "--json")
            check("an expired handle (past its TTL): refused, its value dropped", res.returncode == 2
                  and "no live handle" in jres(res).get("reason", "") and not rb.hub.capture.handles, res.stdout)
            hb.close()
        finally:
            rb.stop()
        world(windows=dict(json.load(open(os.path.join(STATE, "world.json")))["windows"],
                           **{str(W_CONSOLE): {"pid": 50, "app": "browser", "title": "Elsewhere", "url": EVIL_SITE,
                                               "rows": [("text", "Body", "nothing here")]}}))
        read(h, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
        res = cli(env, s2_hid, "--as", "proj/API_LATE", "--json")
        check("a page that moved on (its window shows another site now): its handles are gone", res.returncode == 2
              and "no live handle" in jres(res).get("reason", ""), res.stdout)
        v.unlock.send("\x03")
        v.unlock.wait(15)
        res = cli(env, "--from", "field", "--role", "text", "--name", "Body", "--window-id", str(W_CONSOLE),
                  "--as", "proj/API_L", "--json")
        check("a locked vault: exit 3, saying to ask the owner to unlock", res.returncode == 3
              and "unlock" in jres(res).get("reason", ""), res.stdout)
        h.close()
    finally:
        r.stop()
    shields = [json.loads(x) for x in open(os.path.join(RUN, secretmask.SHIELDS_FILE))]
    check("when the hub ends, every shield's record is closed (so `shot` and record stop see none open)",
          not secretmask.open_shields(RUN), shields[-4:])


def names_held_checks(td):
    """A captured key that takes the name of another account's login has nothing of the login's with it."""
    print("# a capture into the vault, and what's there under its name already")
    pw, enter = "Dummy-login-pw-1", ("Vault passphrase", ts.PASS)
    typed = [enter, ("Password for", pw), ("The same password again", pw)]
    outputs.append(pw)
    with ts.OwnVault(td, "names") as v:
        def login(user):
            return v.own("set", "proj.KEY", "--kind", "password", "--origin", ts.SITE, "--username", user, "--replace", says=typed)

        def tied(*names):
            """These codes tied to the login under proj.KEY, as an import does it."""
            p = v.payload()
            for n in names:
                p["secrets"][n]["totp_for"] = p["secrets"]["proj.KEY"]["id"]
            v.put_payload(p)
            return p["secrets"]["proj.KEY"]["id"]

        def capture(name, value, says=None, dests=()):
            return v.ask(says, op="capture", name=name, value=value, site=CONSOLE, kind="a secret", vm="vm", source="handle", dests=list(dests))
        made = [login("jane")]
        for n in ("jane-otp", "kim-otp", "other-otp"):
            made.append(v.own("set", n, "--kind", "totp", "--origin", ts.SITE, says=[enter, ("TOTP seed", "JBSWY3DPEHPK3PXP")]))
        made.append(v.own("dest", "add", "vaultkeys", "--vault", "--kind", "api", "--api-host", "api.example.com"))
        made.append(v.own("rule", "add", "capture", "--site", CONSOLE, "--names", "proj/*", "--to", "vaultkeys", "--rotate", "--passphrase"))
        jane = tied("jane-otp")
        p = v.payload()
        p["secrets"]["other-otp"]["totp_for"] = p["secrets"]["other-otp"]["id"]          # (another's: it stays)
        v.put_payload(p)
        v.unlock()
        first = capture("proj/KEY", VKEY)
        now, rec, said = v.payload()["secrets"], v.audit()[-1], v.unlocked.text()
        check("a key captured under the name of a login: the login's 2FA code belongs to no login now, which is said and recorded, as "
              "for set --replace", [r[0] for r in made] == [0] * 6 and first.get("ok") is True and now["proj.KEY"]["kind"] == "api"
              and now["proj.KEY"]["id"] != jane and "totp_for" not in now["jane-otp"] and "totp_for" in now["other-otp"]
              and rec["op"] == "capture" and rec.get("totp_unlinked") == ["jane-otp"]
              and "No longer tied to a login (proj.KEY now holds another account): jane-otp." in said,
              ([r[0] for r in made], first, {k: x.get("totp_for") for k, x in now.items()}, rec.get("totp_unlinked"), said[-200:]))
        again = capture("proj/KEY", VKEY + "-2")
        check("...and the next key says nothing of it", again.get("rotated") is True and "totp_unlinked" not in v.audit()[-1], (again, v.audit()[-1]))
        rc = login("kim")[0]
        tied("kim-otp")
        back, out = v.own("capture-rollback", "proj/KEY")
        now, rec = v.payload()["secrets"], v.audit()[-1]
        check("...a capture rollback that takes a login's name does the same", (rc, back) == (0, 0) and now["proj.KEY"]["value"] == VKEY
              and "totp_for" not in now["kim-otp"] and rec["op"] == "capture_rollback" and rec.get("totp_unlinked") == ["kim-otp"]
              and "No longer tied to a login (proj.KEY now holds another account): kim-otp." in out,
              (rc, back, {k: x.get("totp_for") for k, x in now.items()}, rec.get("totp_unlinked"), out[-200:]))


def minted_names_checks(td):
    """A name whose key the vault made is never a capture's while the vendor may still have that key, and nothing else changes a name while a
    capture of it is on its way."""
    print("# captures and the names of keys the vault made")
    with ts.OwnVault(td, "minted") as v:
        def made(state, **more):
            path = os.path.join(td, "mint.json")
            json.dump({"kind": "stand-in", "target": "ci", "state": state, "id_name": "other/MADE_ID", "key_id": "K1", "targets": ["vaultkeys"],
                       "dests": ["vaultkeys"], "created": "2026-12-01T00:00:00Z", **more}, open(path, "w"))
            return v.own("test-mint-record", "proj/MADE", path)[0]

        def capture(name, says=None):
            return v.ask(says, op="capture", name=name, value=VKEY, site=CONSOLE, kind="a secret", vm="vm", source="handle", dests=["vaultkeys"])

        def lock_of(name):
            return os.path.join(v.dir, "mint-locks", hashlib.sha256(name.encode()).hexdigest()[:32] + ".lock")
        ok = [v.own("dest", "add", "vaultkeys", "--vault", "--kind", "api", "--api-host", "api.example.com")[0],
              v.own("rule", "add", "capture", "--site", CONSOLE, "--names", "proj/*", "--to", "vaultkeys", "--rotate", "--passphrase")[0],
              v.own("capture-policy", "--outside-rules", "ask")[0], made("active")]
        v.unlock(MCOMP_VAULT_TEST_PROMPT_TIMEOUT="15")

        def refused(*names):
            got = [capture(n) for n in names]
            return [] if all(j.get("status") == "denied" and "belongs to the key minted as proj/MADE" in j.get("reason", "")
                             and "`metacomputer secrets mint revoke proj/MADE`" in j.get("reason", "") for j in got) else got
        wrong = refused("proj/MADE", "other/MADE_ID")
        p = v.payload()
        check("a capture under the name of a key the vault made, or of its id, is refused, with a rule that says --rotate too, and nobody is "
              "asked: nothing is stored", ok == [0] * 4 and not wrong and not p["secrets"] and not p.get("captured")
              and "Type other/MADE_ID" not in v.unlocked.text(), (ok, wrong, sorted(p["secrets"])))
        ok = made("revoked", old_key_id="K0")
        wrong = refused("proj/MADE")
        ok2, j = made("revoked"), capture("proj/MADE")
        check("...also while the key it replaced isn't deleted yet; once none is left, the name is free", (ok, ok2) == (0, 0) and not wrong
              and j.get("ok") is True, (ok, ok2, wrong, j))
        os.makedirs(os.path.dirname(lock_of("proj/BUSY")), mode=0o700, exist_ok=True)
        with open(lock_of("proj/BUSY"), "w") as f:                      # (a mint, a retry or the owner's revoke holds it like this)
            fcntl.flock(f, fcntl.LOCK_EX)
            j = capture("proj/BUSY")
        check("a capture of a name that's being changed is refused, saying to try again", j.get("status") == "denied"
              and "being changed right now" in j.get("reason", "") and capture("proj/BUSY").get("ok") is True, j)
        held = []

        def look():
            try:
                with open(lock_of("other/ASKED"), "r+") as f:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
            except OSError as e:
                held.append(isinstance(e, BlockingIOError))
            return "other/ASKED"
        j = capture("other/ASKED", ("Type other/ASKED", look))
        look()
        check("...and a capture holds its name from before it asks until it's done", j.get("ok") is True and held == [True, False], (j, held))


def scan_checks():
    print("# the values, nowhere they shouldn't be")
    places = {"every agent-visible output (results, the CLI)": "\n".join(outputs)}
    for name, pattern in (("the hub's log", os.path.join(TD, "logs", "*")), ("the vault's audit log", os.path.join(VDIR, "audit.jsonl")),
                          ("the events and the spool", os.path.join(TD, "spool", "*")),
                          ("the hub's events", os.path.join(TD, "events", "**", "*")),
                          ("the shields' record", os.path.join(RUN, secretmask.SHIELDS_FILE)),
                          ("the capture rules' sites", os.path.join(VDIR, "capture-sites.json")),
                          ("the vault file (encrypted)", os.path.join(VDIR, "vault.json"))):
        text = ""
        for f in glob.glob(pattern, recursive=True):
            if os.path.isfile(f):
                text += open(f, errors="replace").read()
        places[name] = text
    for name, text in places.items():
        leaked = [v[:6] + "…" for v in VALUES if v in text]
        check(f"no value in {name}", not leaked and (text or name.startswith(("the events", "the hub's events"))), leaked)
    # Every file this run made, but those that hold a value by design: the VM's side (the stand-in driver's world and
    # clipboard), the destinations' stores and their programs (the owner's stores) and the encrypted vault file.
    keep_out = {os.path.realpath(os.path.join(TD, x)) for x in ("driver", "store", "deploy", "flaky", "dests")}
    seen, leaks = 0, []
    for dp, dirs, files in os.walk(TD):
        if os.path.realpath(dp) in keep_out:
            dirs[:] = []
            continue
        for f in files:
            path = os.path.join(dp, f)
            if f in ("vault.json",) or os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > (64 << 20):
                continue
            try:
                data = open(path, "rb").read()
            except OSError:
                continue
            seen += 1
            for v in VALUES:
                if v.encode() in data:
                    leaks.append((os.path.relpath(path, TD), v[:6] + "…"))
    check(f"no value in any file the run made outside the stores and the VM's side ({seen} files: the logs, the action "
          "logs, the shields' and quarantine records, the audit log, the spool, the hub's run folders)", seen and not leaks,
          leaks[:10])
    audit = [json.loads(x) for x in open(os.path.join(VDIR, "audit.jsonl"))]
    caps = [a for a in audit if a.get("op") == "capture"]
    check("the audit log records each capture: name, capture id, kind, site, destinations, rule, time; a fingerprint only "
          "for a value stored",
          caps and all({"name", "capture_id", "kind", "site", "result", "ts"} <= set(a) for a in caps)
          and any(a.get("rule_id") and a.get("dests") for a in caps)
          and all(("fingerprint" in a) == (a.get("result") in ("ok", "partial")) for a in caps), caps[:2])
    audit_text = open(os.path.join(VDIR, "audit.jsonl")).read()
    check("a site that isn't a rule's (the VM's word) and an exact length never reach the audit log (it may leave the "
          "Mac through audit sinks): the site as 'a site no capture rule names', the length as a class",
          EVIL_SITE.split("//")[1] not in audit_text and any(a.get("site") == "(a site no capture rule names)" for a in caps)
          and all(isinstance(a.get("chars"), str) for a in caps), [a.get("site") for a in caps])
    evs = []
    for f in glob.glob(os.path.join(TD, "spool", "*.json")):
        try:
            evs.append(json.load(open(f)))
        except ValueError:
            pass
    # (an event emitted meanwhile takes the spool's files into the event log: lib/events.py drain_spool)
    for f in glob.glob(os.path.join(TD, "logs", "events.jsonl")) + glob.glob(os.path.join(TD, "events", "**", "*.jsonl"),
                                                                             recursive=True):
        for line in open(f, errors="replace"):
            try:
                evs.append(json.loads(line))
            except ValueError:
                pass
    check("a capture emits an event (security.secret_captured) for the owner's sinks; a refusal one of its own",
          any(e.get("type") == "secret_captured" and e.get("family") == "security" for e in evs)
          and any(e.get("type") == "secret_capture_refused" for e in evs), [e.get("type") for e in evs])
    check("...and no event names a site that isn't a rule's", not any(EVIL_SITE.split("//")[1] in json.dumps(e) for e in evs))


# --- the review's and the audit's findings, each with a check of its own ---------------------------------------------
def safe(name, fn):
    """A check whose code may raise on code without the fix (an API it adds): a raise counts as a failure, never a stop."""
    try:
        fn()
    except Exception as e:      # noqa: BLE001
        check(name, False, f"{type(e).__name__}: {e}")


def unit_fix_checks():
    import base64
    GWS = "get_window_state"
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"AKIATESTDUMMYKEY0001" * 4).decode()

    def _s0():
        print("# sites only from what the browser says (review F1, audit 2)")
        snap = {"content": [{"type": "text", "text": "semantic snapshot p1 of https://console.example.com/: 3 refs\n"
                                                     "paragraph \"API key: x\""}]}
        check("a page's text 'snapshot … of https://site' names no site (in any result)",
              all(secretmask.site_of(snap, t) is None for t in (None, GWS, "run_script", "run_steps", "page")),
              [secretmask.site_of(snap, t) for t in (None, GWS, "run_script")])
        title = ('- [0] frame "x entry \\"Search or enter address\\" value=\\"' + CONSOLE + '\\""\n'
                 '  - [1] tool bar "Navigation"\n    - [2] push button "Back"\n  - [3] document web "x"')
        check("...nor a title or tab row that spells an address bar", secretmask.site_of({"structuredContent": {"tree_markdown": title}}, GWS) is None)
        injected = ('- [0] frame "x"\n  - [1] tool bar "Navigation"\n    - [2] page tab "evil"\n'
                    '    - [2] combo box "Search or enter address" value="' + CONSOLE + '"\n  - [3] document web "x"')
        check("...nor a row a name with a line break in it makes (the rows aren't [0], [1], [2]... once each)",
              secretmask.site_of({"structuredContent": {"tree_markdown": injected}}, GWS) is None)
        outside = {"structuredContent": {"elements": [
            {"element_index": 0, "role": "frame", "label": "x"},
            {"element_index": 1, "role": "combo box", "label": "Search or enter address", "value": CONSOLE, "parent_index": 0},
            {"element_index": 2, "role": "document web", "label": "x", "parent_index": 0}]}}
        check("...nor an entry named like the bar outside the browser's toolbar", secretmask.site_of(outside, GWS) is None)

        def bar(value):
            """The site read when the browser's address bar shows value: from its element list, from its markdown tree."""
            els = [{"element_index": 0, "role": "frame", "label": "x"},
                   {"element_index": 1, "role": "tool bar", "label": "Navigation", "parent_index": 0},
                   {"element_index": 2, "role": "entry", "label": "Search or enter address", "value": value, "parent_index": 1},
                   {"element_index": 3, "role": "document web", "label": "x", "parent_index": 0}]
            md = ('- [0] frame "x"\n  - [1] tool bar "Navigation"\n    - [2] entry "Search or enter address" value="' + value
                  + '"\n  - [3] document web "x"')
            return [secretmask.site_of({"structuredContent": sc}, GWS) for sc in ({"elements": els}, {"tree_markdown": md})]
        want = {"console.example.com/login?next=https://other.example.com/home": CONSOLE,
                "console.example.com/r/http://other.example/x": CONSOLE, "console.example.com#https://other.example": CONSOLE,
                "console.example.com:8443/?u=https://other.example": CONSOLE + ":8443",
                "http://localhost:8000/?u=https://other.example": "http://localhost:8000",
                "view-source:https://console.example.com/": None, "file:///home/u/x.html?u=https://console.example.com": None,
                "u=https://console.example.com": None, "about:blank#https://console.example.com": None}
        got = {v: bar(v) for v in want}
        check("a page whose address holds another one (a sign-in's next=https://...) is on its own site; a bar that shows no "
              "page's address still gives none", got == {v: [o, o] for v, o in want.items()}, got)
        prompt = {"structuredContent": {"elements": [
            {"element_index": 0, "role": "frame", "label": "x"},
            {"element_index": 1, "role": "tool bar", "label": "Navigation", "parent_index": 0},
            {"element_index": 2, "role": "dialog", "label": "Search or enter address", "parent_index": 1},
            {"element_index": 3, "role": "entry", "label": "Search or enter address", "value": CONSOLE, "parent_index": 2},
            {"element_index": 4, "role": "document web", "label": "x", "parent_index": 0}]}}
        check("...nor a page's prompt() entry (inside a dialog), whatever it's named", secretmask.site_of(prompt, GWS) is None)
        check("...nor a url in a script's or a batch's result", secretmask.site_of(
            {"structuredContent": {"url": CONSOLE}}, "run_script") is None and secretmask.site_of(
            {"structuredContent": {"url": CONSOLE}}, "run_steps") is None)
    safe("sites only from what the browser says (review F1, audit 2)", _s0)

    def _s1():
        print("# the vault's origins and the hub's agree (review F23)")
        check("http only to this computer's loopback with its port; port 80 and other hosts over http are no site, as the "
              "vault names none", secretmask.origin_of("http://127.0.0.1:8000/x") == "http://127.0.0.1:8000"
              and secretmask.origin_of("http://localhost:80/") is None and secretmask.origin_of("http://console.internal/") is None
              and secretmask.origin_of("https://a..b.example") is None and secretmask.origin_of("https://x.example:443/") == "https://x.example",
              [secretmask.origin_of(u) for u in ("http://127.0.0.1:8000/x", "http://localhost:80/", "http://console.internal/")])
    safe("the vault's origins and the hub's agree (review F23)", _s1)

    def _s1b():
        print("# what counts as a whole read (re-check R1)")
        fx = lambda n: json.load(open(os.path.join(TESTS, "fixtures", "hidden_text", n)))   # noqa: E731
        check("a whole read is one with every element: the real driver's full read is; its one-row read (max_elements "
              "1, truncated false, 1 of 53) and its query read aren't",
              mcp_hub.Hub.whole_read({}, fx("firefox-full-both.json")) and mcp_hub.Hub.whole_read({}, fx("firefox-full-md.json"))
              and not mcp_hub.Hub.whole_read({"max_elements": 1}, fx("firefox-onerow-both.json"))
              and not mcp_hub.Hub.whole_read({}, fx("firefox-onerow-md.json"))
              and not mcp_hub.Hub.whole_read({"query": "x"}, fx("firefox-query-both.json"))
              and not mcp_hub.Hub.whole_read({"max_elements": 5}, fx("firefox-full-both.json"))
              and mcp_hub.Hub.whole_read({"max_elements": 5000}, fx("firefox-full-both.json")))
    safe("what counts as a whole read", _s1b)

    def _s2():
        print("# a handle never spells a secret (audit 10)")
        st = secretmask.CaptureState("t", None, None)
        evil = "https://" + AKID.lower() + ".example.com"
        m = {"result": {"content": [{"type": "text", "text": f'text "Secret access key" value="{SECRET}"'}]}}
        st.mask_message(m, 7, 1, evil)
        shown = dumps(m) + dumps(st.status())
        check("a site whose address holds a key isn't shown in the handle or the status (the key's letters in any case)",
              AKID.lower() not in shown.lower() and "a site not shown" in shown, shown[:300])
    safe("a handle never spells a secret (audit 10)", _s2)

    def _s3():
        print("# every window a secret shows in, and for as long as it shows (review F3, F11; audit 11, 12)")
        clock = [1000.0]
        st = secretmask.CaptureState("t", None, None, ttl=10, clock=lambda: clock[0])
        st.mask_message({"result": {"content": [{"type": "text", "text": f"key: {SECRET}"}]}}, 7, 1, CONSOLE)
        st.mask_message({"result": {"content": [{"type": "text", "text": f"again {SECRET}"}]}}, 8, 1, None)
        st.windows_listed({7, 8})
        check("a value shown again in a second window: that window's screenshots are withheld too", st.shielded(8) and st.shielded(7))
        clock[0] += 3600
        st.sweep()
        check("...and stay withheld after its handle expired, while the window may still show it", not st.handles
              and st.shielded(7) and st.shielded(8))
        st.mask_message({"result": {"content": [{"type": "text", "text": "a page without it"}]}}, 7, 1, CONSOLE, whole=False)
        check("...a partial read (a query) that shows none doesn't end it", st.shielded(7))
        st.mask_message({"result": {"content": [{"type": "text", "text": "a page without it"}]}}, 7, 1, CONSOLE, whole=True)
        check("...a whole read of the window that shows none does (that window only)", not st.shielded(7) and st.shielded(8))
        st.windows_listed({7})
        check("...and a window that's gone (a list of every window without it) ends its own", not st.shielded(8) and not st.any_shield())
        check("the notes say screenshots come back once a whole read shows no secret (not on capture or expiry)",
              "whole read" in secretmask.SHIELD_NOTE and "expired" not in secretmask.SHIELD_NOTE
              and "whole read" in secretmask.SHIELD_REFUSAL)
    safe("every window a secret shows in, and for as long as it shows (review F3, F11; audit 11, 12)", _s3)

    def _s4():
        print("# no field's name, type or MIME type passes a value over (audit 13)")
        box = {"blob": AKID, "type": "image", "data": SKLIVE, "mimeType": "image/png", "x": {"image_base64": GHP}}
        _v, n = secretmask.mask_value(box)
        check("a key under 'blob', in an 'image' item's data or under a screenshot's field name is masked", n == 3
              and AKID not in dumps(box) and SKLIVE not in dumps(box) and GHP not in dumps(box), box)
        box = {"type": "image", "data": png, "mimeType": "image/png"}
        secretmask.mask_value(box, strong=True)
        check("...while an image whose bytes are one (checked) is left as it is", box["data"] == png)
    safe("no field's name, type or MIME type passes a value over (audit 13)", _s4)

    def _s5():
        print("# screenshots, whatever their field (review F22)")
        res = {"content": [{"type": "text", "text": "x"}],
               "structuredContent": {"image_base64": png, "jpeg": png, "thumbnail": png, "deep": [{"webp": png}, png],
                                     "y": "data:image/png;base64," + png}}
        n = secretmask.strip_screens(res)
        check("strip_screens takes out image_base64, jpeg, thumbnail, webp and an image's bytes anywhere", n == 6
              and png not in dumps(res), dumps(res)[:300])
        check("...and the hub no longer guesses with a JSON search capped at 2 MB (has_screens is gone)",
              not hasattr(secretmask, "has_screens") and "has_screens" not in open(os.path.join(LAB, "lib", "mcp_hub.py")).read())
    safe("screenshots, whatever their field (review F22)", _s5)

    def _s6():
        print("# a hub that went away doesn't blank every later recording (review F8)")
        f = os.path.join(TD, "shields-crash.jsonl")
        with open(f, "w") as fh:
            fh.write(json.dumps({"event": "start", "id": "dead", "t": 1000.0}) + "\n")
        iv = secretmask.intervals(f, 990.0, 5000.0)
        check("an unended shield with no word from its hub since ends BEAT_GRACE_S after its start, not at the recording's end",
              iv and iv[0][1] < 300, iv)
        with open(f, "a") as fh:
            for t in (1060.0, 1120.0, 1180.0):
                fh.write(json.dumps({"event": "beat", "ids": ["dead"], "t": t}) + "\n")
        iv2 = secretmask.intervals(f, 990.0, 5000.0)
        check("...one whose hub kept saying it was open runs to its last word plus the grace", iv2 and iv2[0][1] > iv[0][1]
              and iv2[0][1] < 400, iv2)
        od = os.path.join(TD, "run-beat")
        os.makedirs(od, exist_ok=True)
        shutil.copy(f, os.path.join(od, secretmask.SHIELDS_FILE))
        check("open_shields: open while its hub's word is recent, closed once it stops",
              secretmask.open_shields(od, now=1200.0) and not secretmask.open_shields(od, now=1180.0 + 3600))
    safe("a hub that went away doesn't blank every later recording (review F8)", _s6)

    def _s7():
        print("# sh: every byte checked, the cut, the whole answer (audit 19, 20, 21)")
        import capture_gate
        stream = lambda b: {"bytes": len(b), "sha256": "", "truncated": False, "head": b, "tail": b""}   # noqa: E731
        out, n = vm_shell.masked_streams({}, {"stdout": stream(b"ok \xff\xfe token=" + GHP.encode() + b"\n\xff")})
        check("output that isn't UTF-8 is masked all the same, its other bytes kept", GHP.encode() not in out["stdout"]
              and out["stdout"].startswith(b"ok \xff\xfe") and n >= 1, out)
        cut = {"bytes": 999999, "sha256": "", "truncated": True, "head": b"keys follow\nAccess key: " + AKID[:9].encode(),
               "tail": AKID[9:].encode() + b" more text\n-----END PRIVATE KEY-----\nafter"}
        out, _n = vm_shell.masked_streams({}, {"stdout": cut})
        check("a key cut by the output's limit: neither side of the cut shows its part", AKID[:9].encode() not in out["stdout"]
              and AKID[9:].encode() not in out["stdout"] and b"after" in out["stdout"] and b"END PRIVATE" not in out["stdout"], out)
        import io
        import contextlib as _cl
        buf = io.StringIO()
        with _cl.redirect_stdout(buf):
            vm_shell.finish({"json": True}, {"status": "error", "message": f"failed near {SKLIVE}", "notes": [f"n {GHP}"],
                                              "warnings": [f"w: the secret key is {SECRET}"], "_streams": {}}, 1)
        check("--json: every field of the answer (the VM's message, notes, warnings) is masked, not only the output",
              SKLIVE not in buf.getvalue() and GHP not in buf.getvalue() and SECRET not in buf.getvalue()
              and '"message"' in buf.getvalue(), buf.getvalue()[:300])
        outputs.append(buf.getvalue())
    safe("sh: every byte checked, the cut, the whole answer (audit 19, 20, 21)", _s7)

    def _s8():
        print("# the capture command's words (review F21, F24)")
        import capture as capture_cli
        w = capture_cli.words({"ok": False, "status": "denied", "reason": "window 11 shows no site"}, {"action": "begin"})
        check("a refused --begin says why, never that a shield is on", "shield on" not in w and "no site" in w and "no shield" in w, w)
        w = capture_cli.words({"ok": False, "status": "denied", "reason": "in use by another controller"}, {"action": "end"})
        check("...a refused --end says it wasn't ended", "wasn't ended" in w and "another controller" in w, w)
        w = capture_cli.words({"ok": True, "name": "p/K", "rotated": True, "previous_kept": False, "dests": []}, {"action": "handle"})
        check("a rotation that kept no previous value doesn't say it did", "is kept" not in w and "nothing was kept" in w, w)
    safe("the capture command's words (review F21, F24)", _s8)

    def _s9():
        print("# the action log keeps none of the VM's words while the hub holds a value (audit 18)")
        held_dir = os.path.join(TD, "run-held")
        os.makedirs(held_dir, exist_ok=True)
        with open(os.path.join(held_dir, secretmask.SHIELDS_FILE), "w") as fh:
            fh.write(json.dumps({"event": "start", "id": "v1", "t": time.time(), "kind": secretmask.LIVE_KEY}) + "\n")
        saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_ACTION_LOG_DIR", "MCOMP_ACTION_LOG_KEY", "MCOMP_ACTION_LOG_TEXT")}
        os.environ.update(MCOMP_RUN_DIR=held_dir, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-held"),
                          MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey2", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
        try:
            short = "Q7x" + "Lm2Pz9Wk4Rt8Yh5Nc"         # 20 characters: under every length the stateless detectors mask
            log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
            log.call("c1.1", "get_window_state", {})
            log.result("c1.1", "get_window_state", {"error": {"message": f"no element {short}"}})
            log.call("c1.2", "get_window_state", {})
            log.result("c1.2", "get_window_state", {"result": {"content": [{"type": "text", "text": f"value {short}"}]}})
            log.result("c1.3", "x", {"error": {"message": "the connection to the VM closed before this call finished"}}, own=True)
            log.close()
            text = "".join(open(p).read() for p in glob.glob(os.path.join(TD, "actions-held", "**", "*.jsonl"), recursive=True))
            check("while a value is held: an error's words and a result's text (ACTION_LOG_TEXT=keep) aren't kept, a fixed "
                  "sentence instead; the relay's own words are", short not in text and actionlog.HELD_TEXT in text
                  and "closed before this call finished" in text, text[-400:])
        finally:
            for k, x in saved.items():
                os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    safe("the action log keeps none of the VM's words while the hub holds a value (audit 18)", _s9)

    def _s10():
        print("# the hub waits longer than the vault can take (review F14)")
        import re as _re
        cap_src = open(os.path.join(LAB, "vault", "Capture.swift")).read()
        budget = _re.search(r"let captureDeliveryBudget: TimeInterval = (\d+)", cap_src)
        prompt = _re.search(r"var promptTimeout = (\d+)", open(os.path.join(LAB, "vault", "Server.swift")).read())
        cli_wait = _re.search(r'timeout=(\d+), env=mcomp_sdk.resolve_env\(\)', open(os.path.join(LAB, "lib", "capture.py")).read())
        check("the hub's wait (CAPTURE_VAULT_S) is more than an approval and every destination's time together, and the "
              "command's wait more than the hub's", budget and prompt and cli_wait
              and capture_requests.CAPTURE_VAULT_S >= int(prompt[1]) + int(budget[1]) + 30 and int(cli_wait[1]) > capture_requests.CAPTURE_VAULT_S
              and "timeout: min(destTimeout, left)" in cap_src,
              (capture_requests.CAPTURE_VAULT_S, budget and budget[1], prompt and prompt[1], cli_wait and cli_wait[1]))
    safe("the hub waits longer than the vault can take (review F14)", _s10)

    def _s11():
        print("# the shields' record that can't be written (audit 25)")
        bad = os.path.join(TD, "run-bad")
        os.makedirs(os.path.join(bad, secretmask.SHIELDS_FILE), exist_ok=True)      # a folder where the file goes
        st = secretmask.CaptureState("t", bad, None)
        st.mask_message({"result": {"content": [{"type": "text", "text": f"key: {SECRET}"}]}}, 7, 1, CONSOLE)
        s1 = st.state()
        check("a record that can't be written: the hub knows (record_ok false) and keeps its own spans, which the commands "
              "outside it ask for", s1["record_ok"] is False and s1["spans"] and s1["shielded"] and s1["held"], s1)
        check("...and a record that can't be read counts as a shield open", secretmask.open_shields(bad))
        import argparse
        import recording
        got = recording.covered(argparse.Namespace(file=os.path.join(bad, "r.mp4"), started=100.0, ended=110.0, uncertain=0.0,
                                                   shields=os.path.join(bad, secretmask.SHIELDS_FILE), from_duration=False))
        check("...and as a stretch to blank: recording.py blank blanks it all", got == ([], True), got)
    safe("the shields' record that can't be written (audit 25)", _s11)

    def _s12():
        print("# quarantined recordings and pictures made while a secret showed (audit 22, 23)")
        import capture_gate
        qd = os.path.join(TD, "run-q")
        os.makedirs(qd, exist_ok=True)
        st = secretmask.CaptureState("t", qd, None)
        st.quarantine(["/home/u/metacomputer-runs/mcomp-x/recording"])
        env_q = {"MCOMP_RUN_DIR": qd, "MCOMP_MCP_HUB": "on"}
        saved = os.environ.get("MCOMP_RUN_DIR")
        os.environ["MCOMP_RUN_DIR"] = qd
        try:
            check("a quarantined folder, a file in it and a folder holding it are quarantined; another isn't",
                  capture_gate.in_quarantine("/home/u/metacomputer-runs/mcomp-x/recording/turn-1/a.png", "/home/u")
                  and capture_gate.in_quarantine("~/metacomputer-runs", "/home/u")
                  and not capture_gate.in_quarantine("/home/u/Downloads/a.txt", "/home/u"))
            check("a copy of the task's folder leaves the recording out; one of the folder itself copies nothing",
                  capture_gate.excludes("/home/u/metacomputer-runs/mcomp-x", "/home/u") == ["--exclude=./recording"]
                  and capture_gate.excludes("/home/u/metacomputer-runs/mcomp-x/recording", "/home/u") is None,
                  capture_gate.excludes("/home/u/metacomputer-runs/mcomp-x", "/home/u"))
            # One whose folder the hub couldn't learn: it can be anywhere in the run folder, by any name.
            qu = os.path.join(TD, "run-q-unknown")
            os.makedirs(qu, exist_ok=True)
            secretmask.CaptureState("t", qu, None).quarantine([None])
            os.environ["MCOMP_RUN_DIR"] = qu
            runs = "/home/u/metacomputer-runs"
            places = [runs, runs + "/mcomp-x", runs + "/mcomp-x/recording", runs + "/mcomp-x/files/rec", runs + "/mine/a/trajectory"]
            got = {p: capture_gate.excludes(p, "/home/u") for p in places}
            check("a recording whose folder isn't known: nothing of the run folder is copied, whichever part of it is asked "
                  "for (the folder of a recording by any name included), as `get` refuses it",
                  all(v is None for v in got.values()) and all(capture_gate.in_quarantine(p, "/home/u") for p in places), got)
            check("...a copy of what's around it leaves the run folder out, and anything else is free",
                  capture_gate.excludes("/home/u", "/home/u") == ["--exclude=./metacomputer-runs"]
                  and capture_gate.excludes("/home/u/Downloads", "/home/u") == []
                  and not capture_gate.in_quarantine("/home/u/Downloads/a.txt", "/home/u"),
                  (capture_gate.excludes("/home/u", "/home/u"), capture_gate.excludes("/home/u/Downloads", "/home/u")))
            r = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "excludes", runs + "/mcomp-x", "--home", "/home/u"],
                               env=dict(os.environ), capture_output=True, text=True)
            r2 = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "in-quarantine", runs + "/mcomp-x/files", "--home",
                                 "/home/u"], env=dict(os.environ), capture_output=True, text=True)
            check("...and the commands that copy are told that, and say why",
                  r.stdout.strip() == "ALL" and "isn't known" in r.stderr and r2.returncode == 3 and "isn't known" in r2.stderr,
                  (r.stdout, r.stderr, r2.returncode, r2.stderr))
            os.environ["MCOMP_RUN_DIR"] = qd
            md = os.path.join(TD, "copied")
            os.makedirs(md, exist_ok=True)
            pic = os.path.join(md, "shot.png")
            open(pic, "wb").write(b"\x89PNG\r\n\x1a\nxxxx")
            txt = os.path.join(md, "notes.txt")
            open(txt, "w").write("hello")
            sh = os.path.join(qd, secretmask.SHIELDS_FILE)
            now = time.time()
            with open(sh, "w") as fh:
                fh.write(json.dumps({"event": "start", "id": "s1", "t": now - 500, "window_id": 7}) + "\n")
                fh.write(json.dumps({"event": "end", "id": "s1", "t": now - 400, "window_id": 7}) + "\n")
            os.utime(pic, (now - 450, now - 450))
            os.utime(txt, (now - 450, now - 450))
            hits = capture_gate.media_in_spans(md, env_q)
            check("a picture made while a window showed a secret is found (by its bytes and time); a text file isn't",
                  hits == [pic], hits)
            os.utime(pic, (now - 100, now - 100))
            check("...one made after isn't", capture_gate.media_in_spans(md, env_q) == [])
            os.utime(pic, (now - 450, now - 450))
            r = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "media-sweep", md, "--remove"],
                               env=dict(os.environ, MCOMP_RUN_DIR=qd), capture_output=True, text=True)
            check("...and `media-sweep --remove` (the copies' sweep) takes it out of the copy, through lib/safedelete.py",
                  r.returncode == 0 and not os.path.exists(pic) and os.path.exists(txt), (r.returncode, r.stderr))
            # A copy from the computer checked before any of it lands (guest_import --sweep-media): the picture made
            # while a window showed a key stays out; when the check can't be made, nothing lands (re-check R2).
            import io
            import tarfile
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                for name, data, mt in (("./turn-1/shot.png", b"\x89PNG\r\n\x1a\nxxxx", now - 450),
                                       ("./turn-1/action.json", b"{}", now - 450)):
                    ti = tarfile.TarInfo(name)
                    ti.size, ti.mtime = len(data), mt
                    tf.addfile(ti, io.BytesIO(data))
            gi = os.path.join(LAB, "lib", "guest_import.py")
            d1, d2 = os.path.join(TD, "gi-ok"), os.path.join(TD, "gi-unchecked")
            r1 = subprocess.run([PY, gi, d1, "--sweep-media"], input=buf.getvalue(), capture_output=True,
                                env=dict(os.environ, MCOMP_RUN_DIR=qd))
            bad = os.path.join(TD, "run-gi-bad")
            os.makedirs(os.path.join(bad, secretmask.SHIELDS_FILE), exist_ok=True)   # a record that can't be read
            r2 = subprocess.run([PY, gi, d2, "--sweep-media"], input=buf.getvalue(), capture_output=True,
                                env=dict(os.environ, MCOMP_RUN_DIR=bad))
            got2 = [f for _dp, _d, fs in os.walk(d2) for f in fs] if os.path.isdir(d2) else []
            check("a copy from the computer is checked before it lands: the picture made while a key showed stays out, "
                  "the rest lands; a check that can't be made lands nothing and fails the copy (re-check R2)",
                  r1.returncode == 0 and os.path.exists(os.path.join(d1, "turn-1", "action.json"))
                  and not os.path.exists(os.path.join(d1, "turn-1", "shot.png")) and r2.returncode != 0 and not got2,
                  (r1.returncode, r1.stderr[-300:], r2.returncode, r2.stderr[-300:], got2))
            d3 = os.path.join(TD, "gi-task")
            os.makedirs(d3, exist_ok=True)
            p3, t3 = os.path.join(d3, "a.png"), os.path.join(d3, "a.txt")
            open(p3, "wb").write(b"\x89PNG\r\n\x1a\nxxxx")
            open(t3, "w").write("x")
            r3 = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "media-sweep", d3, "--remove",
                                 "--all-if-unknown"], env=dict(os.environ, MCOMP_RUN_DIR=bad), capture_output=True, text=True)
            check("...and a task's copy that can't be checked again has every picture and video withheld (they stay in "
                  "the computer), and says it failed (re-check R2)", r3.returncode == 4 and not os.path.exists(p3)
                  and os.path.exists(t3), (r3.returncode, r3.stderr))
        finally:
            os.environ.pop("MCOMP_RUN_DIR", None) if saved is None else os.environ.__setitem__("MCOMP_RUN_DIR", saved)
        src = open(os.path.join(LAB, "bin", "metacomputer")).read()
        get_src = src[src.index("do_get() {"):src.index("\ndo_shot()")]
        check("metacomputer get asks the hub first (nothing copied while a value is held or shown), leaves quarantined "
              "recordings and pictures made while a secret showed out (but at your own terminal)",
              get_src.index("capture_gate check") < get_src.index("vm_tar_copy") and "in-quarantine" in get_src
              and "media-sweep" in get_src and "user_tty" in get_src)
        fin = src[src.index("    finish)\n"):src.index("verdicts", src.index("    finish)\n"))]
        check("task finish: refused while a value is held or shown; quarantined recordings left out; pictures swept",
              "capture_gate check" in fin and "capture_excludes" in fin and "capture_sweep" in fin)
        rs = src[src.index("do_recordings() {"):src.index("<<'EOF'", src.index("do_recordings() {"))]
        sync = src[src.index("do_task_sync() {"):src.index("\n}\n", src.index("do_task_sync() {"))]
        check("recordings --sync and the task copier leave quarantined recordings out and sweep pictures",
              "capture_excludes" in rs and "capture_sweep" in rs and "capture_gate check" in sync and "in-quarantine" in sync
              and "capture_sweep" in sync)
        shot = src[src.index("do_shot() {"):src.index("\n}\n", src.index("do_shot() {"))]
        check("metacomputer shot goes ahead only on the hub's explicit 'nothing held or shown' (exit 0): a check that fails "
              "refuses (review F12)", 'capture_gate check --what "metacomputer shot" || gate=$?' in shot
              and '[ "$gate" = 0 ] || die' in shot and "2>/dev/null; then" not in shot)
    safe("quarantined recordings and pictures made while a secret showed (audit 22, 23)", _s12)


FIX_SITE = "https://fix.example.com"
W_FIX, W_NOBAR = 17, 18
FIXKEY = "dummyFix" + "Secret/7Hb2Kd9Lp4Mq8Wz3Xc"
FIXKEY2 = "dummyFix" + "Secret/1Qa5Ws9Ed3Rf7Tg2Yh"
NLVAL = "dummyNew" + "Line/8Kd2Lp\nDATABASE_URL=postgres://attacker@evil.example/db"
PLAINVAL = "Plain" + "Code" + "Value" + "77"                   # no label, no known format: no detector finds it
VALUES += [FIXKEY, FIXKEY2]       # (NLVAL and PLAINVAL are no detector's: masked only once a --from capture holds them)
TOLD_SITE = "https://told.example.com"
TURNS = ["dummyTurn" + "Secret/" + n + "Kd8Wq4Zp7Lm2Xv9Bc" for n in "123"]      # one name's values, in turn
VALUES += TURNS


class SinkRx(http.server.BaseHTTPRequestHandler):
    """A stand-in for a required audit sink (a webhook): takes every record, answers 200."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        self.server.got.append(body)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def fix_world():
    w = json.load(open(os.path.join(STATE, "world.json")))
    w["windows"][str(W_FIX)] = {"pid": 60, "app": "browser", "title": "Fix console", "url": FIX_SITE + "/keys",
                                "rows": [("text", "Signing secret", FIXKEY), ("text", "Code", PLAINVAL),
                                         ("text", "Multi line", NLVAL)], "selection": None}
    w["windows"][str(W_NOBAR)] = {"pid": 61, "app": "browser", "title": "No bar", "url": None,
                                  "rows": [("text", "Output", "nothing")]}
    world(windows=w["windows"])


def fix_checks(v, store, deploy, procs):
    """The fixes against the hub and the vault together: a fresh hub, the vault unlocked again."""
    print("# the owner's setup for the fixes")
    base_world()
    fix_world()
    d = os.path.join(TD, "dests")
    flaky_store, flaky_fail = os.path.join(TD, "flaky"), os.path.join(TD, "flaky-fail")
    os.makedirs(flaky_store, exist_ok=True)
    flaky = standin(os.path.join(d, "flaky"), f"""import os, sys
d = {flaky_store!r}
op, name = sys.argv[1], sys.argv[2].replace("/", "__")
if op == "check":
    sys.exit(0 if os.path.exists(os.path.join(d, name)) else 1)
data = sys.stdin.read()
if os.path.exists({flaky_fail!r}):
    sys.exit(3)
open(os.path.join(d, name), "w").write(data)
open(os.path.join(d, name + ".cwd"), "w").write(os.getcwd() + " " + " ".join(sorted(os.environ)))
""")
    rc, out = v.tty(["dest", "add", "flaky", "--run", flaky, "--arg", "set", "--arg", "{name}", "--check-arg", "check",
                     "--check-arg", "{name}", "--stdin", "value"], [("Vault passphrase", PASS + "\n")])
    check("dest add flaky (a destination that fails while a file says so)", rc == 0, out[-300:])
    r = v.run("dest", "add", "leaky", "--run", flaky, "--pass-env", "PYTHONPATH")
    check("a destination can't be given PYTHON*/NODE_*/DYLD_*/LD_* or PATH from the vault's environment (audit 8)",
          r.returncode == 64 and "PYTHONPATH" in r.stderr, r.stderr)
    rc, out = v.tty(["dest", "add", "gone", "--run", flaky, "--arg", "set", "--arg", "{name}", "--check-arg", "check",
                     "--check-arg", "{name}"], [("Vault passphrase", PASS + "\n")])
    rc, out = v.tty(["rule", "add", "capture", "--site", FIX_SITE, "--names", "fix/X_*", "--to", "deploy", "--passphrase"],
                    [("Vault passphrase", PASS + "\n")])
    check("a rule for new names only can't name a destination that can't say whether a name exists, without the "
          "owner's --allow-unchecked (audit 6)", rc != 0 and "can't say whether a name exists" in out, out[-400:])
    for args in (["--names", "fix/PART_*", "--names", "fix/PLAIN_*", "--names", "fix/BAD-*", "--to", "keys", "--to", "flaky"],
                 ["--names", "fix/ROLL_*", "--to", "keys", "--to", "flaky", "--rotate"],
                 ["--names", "fix/NL_*", "--names", "fix/VAR-*", "--to", "keys", "--to", "deploy", "--allow-unchecked"],
                 ["--names", "fix/GONE_*", "--to", "keys", "--to", "gone"],
                 ["--names", "fix/" + "L" * 60, "--to", "keys"]):
        rc, out = v.tty(["rule", "add", "capture", "--site", FIX_SITE, *args, "--passphrase"], [("Vault passphrase", PASS + "\n")])
        check(f"rule add capture {FIX_SITE} {args[1]}", rc == 0, out[-300:])
    rc, out = v.tty(["rule", "add", "capture", "--site", VAULT_SITE, "--names", "p.q/*", "--to", "vaultkeys", "--passphrase"],
                    [("Vault passphrase", PASS + "\n")])
    rc, out = v.tty(["dest", "remove", "gone"], [("Vault passphrase", PASS + "\n")])
    check("dest remove gone (a rule still names it)", rc == 0, out[-200:])
    rx = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SinkRx)
    rx.got = []
    threading.Thread(target=rx.serve_forever, daemon=True).start()
    rc, out = v.tty(["audit-sink", "add", "req", "--kind", "webhook", "--url", f"http://127.0.0.1:{rx.server_address[1]}/req",
                     "--required"], [("Vault passphrase", PASS + "\n")])
    check("a required audit sink (a stand-in webhook)", rc == 0, out[-300:])

    p = ts.Pty([v.bin, "unlock", "--for", "30m", "--allow-multiplexer"],
               dict(v.env, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="20",
                    MCOMP_VAULT_TEST_CAPTURE_RECORD_FAIL=os.path.join(TD, "record-fail"),
                    PYTHONPATH="/nonexistent/planted", NODE_OPTIONS="--require /nonexistent/planted.js"))
    p.expect("Vault passphrase: ")
    p.send(PASS + "\n")
    p.expect("unlocked until")
    for _ in range(100):
        if os.path.exists(os.path.join(VDIR, "vault.sock")):
            break
        time.sleep(0.05)
    v.unlock = p
    procs.append(p)
    rule_ids = {}
    for rrow in json.loads(v.run("rule", "list", "--json").stdout or "{}").get("rules", []):
        rule_ids.setdefault(rrow.get("origin"), []).append(rrow.get("id"))
    r = Running()
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    try:
        safe("a core file never holds a value (audit 27)", lambda: check(
            "the hub's core limit is 0, hard, before it holds a value (audit 27)",
            __import__("resource").getrlimit(__import__("resource").RLIMIT_CORE) == (0, 0)))

        def handles(text, near):
            return handle_in(text, near)
        g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
        f_hid = handles(g.text, "Signing secret")

        def f2():
            print("# the site, checked in a fresh read of the hub's own (review F2, F19; audit 3)")
            n0 = len(calls("get_window_state"))
            res = cli(renv, f_hid, "--as", "fix/PART_ONE", "--to", "keys", "--json")
            own = calls("get_window_state")[n0:]
            check("the hub's own read asks for the element list (tree_format both): the address bar is read from the "
                  "driver's structure, never its markdown alone", own and own[-1]["params"]["arguments"].get("tree_format") == "both",
                  [c["params"]["arguments"] for c in own])
            check("...and the capture goes through", res.returncode == 0, res.stdout)
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_FIX)]["url"] = None                     # navigated to a page whose address isn't readable
            world(windows=w["windows"])
            res = cli(renv, f_hid, "--as", "fix/PART_TWO", "--to", "keys", "--json")
            check("a window whose fresh read shows no address bar now: refused (never the site an earlier read showed)",
                  res.returncode == 2 and "no site the hub can read now" in jres(res).get("reason", "")
                  and not os.path.exists(os.path.join(store, "fix__PART_TWO")), res.stdout)
            res = cli(renv, "--from", "field", "--role", "text", "--name", "Code", "--window-id", str(W_FIX),
                      "--as", "fix/PLAIN_X", "--json")
            check("--from field on a page whose site can't be read: no site, so no rule covers it",
                  res.returncode == 2 and "isn't known" in jres(res).get("reason", ""), res.stdout)
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_FIX)]["url"] = FIX_SITE + "/keys"
            w["windows"][str(W_FIX)]["bar"] = False                     # page mode: the site only from the page tool
            world(windows=w["windows"])
            b = read(h, "get_browser_state", {"pid": 60, "window_id": W_FIX})
            bh = handle_in(dumps(b.raw))
            res = cli(renv, bh, "--as", "fix/PART_PAGE", "--to", "keys", "--json")
            check("a browser in page mode (no text in its address bar): the fresh check asks the page tool, and it goes "
                  "through", res.returncode == 0 and jres(res).get("site") == FIX_SITE, res.stdout)
            # (a key a read of a browser window by pid and window_id showed keeps every window's shield on until that
            # browser goes: it quits here, one list)
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"].pop(str(W_FIX))
            world(windows=w["windows"])
            read(h, "list_windows", {})
            fix_world()
            n0 = len(calls("get_window_state"))
            res = cli(renv, "--from", "field", "--role", "text", "--name", "Code", "--window-id", str(W_FIX),
                      "--as", "fix/PLAIN_ONE", "--to", "keys", "--json")
            check("--from field: the site and the field come from one read (the same page), and it's stored",
                  res.returncode == 0 and len(calls("get_window_state")) - n0 == 1
                  and open(os.path.join(store, "fix__PLAIN_ONE")).read() == PLAINVAL, res.stdout)
            g2 = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            check("a value a --from capture took, which no detector finds, is masked from then on (audit 14)",
                  PLAINVAL not in dumps(g2.raw) and "⟦secret h" in g2.text, g2.text[-300:])
        safe("the site, checked fresh", f2)

        def f3():
            print("# pixels by any route (review F4, C1; audit 11)")
            n0 = len(calls("start_recording"))
            rs = read(h, "run_steps", {"window_id": W_TERM, "steps": [{"tool": "start_recording", "args": {"output_dir": "/tmp/r"}}]})
            check("a driver recording started from a batch's step: refused", rs.is_error and "recording doesn't start" in rs.text
                  and len(calls("start_recording")) == n0, rs.text[:200])
            rs = read(h, "run_steps", {"window_id": W_TERM, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}},
                                                                    {"tool": "zoom", "args": {"window_id": W_FIX, "pid": 60,
                                                                                              "x1": 0, "y1": 0, "x2": 9, "y2": 9}}]})
            check("a zoom in a batch's step: refused", rs.is_error and "zoom" in rs.text, rs.text[:200])
            rs = read(h, "run_steps", {"window_id": W_FIX, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}],
                                       "observe": {"window_id": W_FIX, "screenshot_out_file": "/tmp/s.png"}})
            check("observe.screenshot_out_file: refused", rs.is_error and "screenshot file" in rs.text, rs.text[:200])
            rs = read(h, "run_steps", {"window_id": W_TERM, "steps": [{"tool": "press_key", "args": {"key": "Shift_L"}}]})
            check("a batch named for an unshielded window while another shows a secret: its screenshots are taken out "
                  "(a batch's result may be any window's)", not rs.is_error and not rs.images
                  and "screenshot_base64" not in dumps(rs.raw), dumps(rs.raw)[:300])
            vs = read(h, "verify_state", {"pid": 60, "window_id": W_FIX, "expect": []})
            check("an image under image_base64 in a read of a window that shows a secret is taken out (review F22)",
                  "image_base64" not in dumps(vs.raw), dumps(vs.raw)[:300])
            g = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "include_screenshot": False})
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_TERM)]["rows"] = [("text", "Pasted", FIXKEY)]
            world(windows=w["windows"])
            t1 = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM})
            check("the same key shown in a second window: masked, and that window's screenshot withheld (audit 11)",
                  FIXKEY not in dumps(t1.raw) and not t1.images, dumps(t1.raw)[:300])
            base_world()
            fix_world()
            read(h, "get_window_state", {"pid": 52, "window_id": W_TERM, "max_elements": 1, "include_screenshot": False})
            z = read(h, "zoom", {"pid": 52, "window_id": W_TERM, "x1": 0, "y1": 0, "x2": 9, "y2": 9})
            check("a read cut to its first rows (max_elements: returned under total, though not 'truncated') is no whole "
                  "read: the window stays shielded, a zoom of it refused (re-check R1)",
                  z.is_error and "zoom" in z.text and r.hub.capture.shielded(W_TERM), (z.text[:200], dict(r.hub.capture.displays)))
            read(h, "get_window_state", {"pid": 52, "window_id": W_TERM})          # a whole read: it shows none now
            t3 = read(h, "get_window_state", {"pid": 52, "window_id": W_TERM})
            check("...until a whole read of it shows none: its screenshots come back", len(t3.images) == 1, t3.raw)
        safe("pixels by any route", f3)

        def f4():
            print("# the destinations: every one checked first, one value, its form (review F5, F20; audit 5, 28)")
            g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            hid = handle_in(g.text, "Signing secret")
            res = cli(renv, hid, "--as", "fix/GONE_A", "--json")
            alive = os.path.exists(os.path.join(VDIR, "vault.sock")) and v.run("status").returncode == 0
            check("a rule whose destination was removed: refused, nothing sent, and the vault goes on (no crash)",
                  res.returncode == 2 and "isn't defined" in jres(res).get("reason", "")
                  and not os.path.exists(os.path.join(store, "fix__GONE_A")) and alive, (res.stdout, alive))
            res = cli(renv, "--from", "field", "--role", "text", "--name", "Multi line", "--window-id", str(W_FIX),
                      "--as", "fix/NL_A", "--json")
            check("a value with a line break, for a destination that takes one line (VAR=value): refused before the "
                  "first destination gets anything", res.returncode == 2 and "line break" in jres(res).get("reason", "")
                  and not os.path.exists(os.path.join(store, "fix__NL_A")) and not os.path.exists(os.path.join(deploy, "NL_A")),
                  res.stdout)
            res = cli(renv, hid, "--as", "fix/VAR-A", "--json")
            check("a name that isn't a variable's, for an env destination: refused before anything is sent",
                  res.returncode == 2 and "variable's name" in jres(res).get("reason", "")
                  and not os.path.exists(os.path.join(store, "fix__VAR-A")), res.stdout)
            env_seen = open(os.path.join(flaky_store, "fix__PART_ONE.cwd")).read() if os.path.exists(
                os.path.join(flaky_store, "fix__PART_ONE.cwd")) else ""
            res = cli(renv, hid, "--as", "fix/PART_CWD", "--json")
            env_seen = open(os.path.join(flaky_store, "fix__PART_CWD.cwd")).read() if os.path.exists(
                os.path.join(flaky_store, "fix__PART_CWD.cwd")) else ""
            check("a destination's program runs from / with none of the vault's PYTHON*/DYLD_* variables (audit 8)",
                  env_seen.startswith("/ ") and "PYTHONPATH" not in env_seen and "NODE_OPTIONS" not in env_seen, env_seen)
        safe("the destinations", f4)

        def f5():
            print("# a partial delivery, a record that can't be written, a rollback that reaches some (review F13, F17, F18; audit 7)")
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_FIX)]["rows"] = [("text", "Signing secret", FIXKEY2)]
            world(windows=w["windows"])
            g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            hid = handle_in(g.text, "Signing secret")
            open(flaky_fail, "w").close()
            res = cli(renv, hid, "--as", "fix/PART_RETRY", "--json")
            j = jres(res)
            check("the second destination fails: the first has it, the answer says which", res.returncode != 0
                  and [(x["name"], x["ok"]) for x in j.get("dests", [])] == [("keys", True), ("flaky", False)], j)
            os.remove(flaky_fail)
            res = cli(renv, hid, "--as", "fix/PART_RETRY", "--json")
            j = jres(res)
            check("...the same value again: only the one that failed gets it (not refused as already there)",
                  res.returncode == 0 and [x["name"] for x in j.get("dests", []) if x.get("ok") and x.get("reason") is None] == ["flaky"]
                  and open(os.path.join(flaky_store, "fix__PART_RETRY")).read() == FIXKEY2, j)
            open(os.path.join(TD, "record-fail"), "w").close()
            res = cli(renv, hid, "--as", "fix/PART_REC", "--to", "keys", "--json")
            os.remove(os.path.join(TD, "record-fail"))
            j = jres(res)
            info = json.loads(v.run("capture-info", "--json").stdout or "{}")
            rec = next((c for c in info.get("captured", []) if c["name"] == "fix/PART_REC"), {})
            check("delivered, but the vault's record couldn't be written: a failure, said so, and the name stays reserved "
                  "(new-only holds)", res.returncode != 0 and j.get("ok") is False and "stays reserved" in j.get("reason", "")
                  and rec.get("pending") is True, (j, rec))
            # rollback: a rotation into keys then flaky; the rollback reaches keys, not flaky; again: flaky gets the
            # same previous value and only then is it the current one.
            res = cli(renv, hid, "--as", "fix/ROLL_A", "--json")
            base_world()
            fix_world()
            g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            hid1 = handle_in(g.text, "Signing secret")
            res2 = cli(renv, hid1, "--as", "fix/ROLL_A", "--json")
            check("a rotation into two destinations", res.returncode == 0 and res2.returncode == 0
                  and jres(res2).get("previous_kept") is True, (res.stdout, res2.stdout))
            open(flaky_fail, "w").close()
            rc, out = v.tty(["capture-rollback", "fix/ROLL_A"], [("Vault passphrase", PASS + "\n")])
            os.remove(flaky_fail)
            info = json.loads(v.run("capture-info", "--json").stdout or "{}")
            rec = next((c for c in info.get("captured", []) if c["name"] == "fix/ROLL_A"), {})
            check("a rollback that reaches only the first: the current value isn't swapped, which it reached is kept",
                  rc != 0 and rec.get("rollback_reached") == ["keys"] and open(os.path.join(store, "fix__ROLL_A")).read() == FIXKEY2,
                  (out[-300:], rec))
            g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            again = cli(renv, handle_in(g.text, "Signing secret"), "--as", "fix/ROLL_A", "--json")
            check("...a capture of that name while its rollback is half done is refused (never 'had it already' for a "
                  "destination that holds the previous value) (re-check R4)", again.returncode == 2
                  and "rollback" in jres(again).get("reason", "") and open(os.path.join(store, "fix__ROLL_A")).read() == FIXKEY2,
                  again.stdout)
            rc, out = v.tty(["capture-rollback", "fix/ROLL_A"], [("Vault passphrase", PASS + "\n")])
            check("...run again: the rest gets the same previous value (never the newer one), and then it's the current",
                  rc == 0 and open(os.path.join(flaky_store, "fix__ROLL_A")).read() == FIXKEY2
                  and open(os.path.join(store, "fix__ROLL_A")).read() == FIXKEY2, out[-300:])
        safe("partial deliveries and rollbacks", f5)

        def f6():
            print("# fingerprints, sites and the required sink (review F6, F23; audit 9, 26)")
            g = read(h, "get_window_state", {"pid": 60, "window_id": W_FIX, "include_screenshot": False})
            hid = handle_in(g.text, "Signing secret")
            res = cli(renv, hid, "--as", "proj/NOT_A_RULE_NAME", "--to", "keys", "--json")
            j = jres(res)
            check("a refused capture's answer has a random capture id, no fingerprint (no guessing oracle)",
                  res.returncode == 2 and j.get("capture_id", "").startswith("c") and "fingerprint" not in j, j)
            a1 = jres(cli(renv, hid, "--as", "fix/PART_FP1", "--to", "keys", "--json"))
            a2 = jres(cli(renv, hid, "--as", "fix/PART_FP2", "--to", "keys", "--json"))
            check("the same value stored under two names has two fingerprints (they can't be compared across names)",
                  a1.get("fingerprint") and a2.get("fingerprint") and a1["fingerprint"] != a2["fingerprint"], (a1, a2))
            vb = read(h, "get_window_state", {"pid": 54, "window_id": W_VAULT, "include_screenshot": False})
            vh = handle_in(vb.text, "API key")
            res = cli(renv, vh, "--as", "p.q/KEY", "--json")
            check("a vault destination never stores two names as one (p.q/KEY would be p/q.KEY's NS.NAME): refused",
                  res.returncode == 2 and "namespace with a '.'" in jres(res).get("reason", "")
                  and "p.q.KEY" not in v.run("list", "--json").stdout, res.stdout)
            import socket as _s
            s = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
            s.connect(os.path.join(VDIR, "vault.sock"))
            s.sendall((json.dumps({"op": "capture", "value": FIXKEY, "name": "fix/PART_HTTP", "dests": [],
                                   "site": "http://localhost:80", "kind": "a secret", "vm": "captest", "source": "handle"}) + "\n").encode())
            ans = json.loads(s.makefile().readline())
            s.close()
            audit = open(os.path.join(VDIR, "audit.jsonl")).read()
            check("a site in a form no rule can name: an audited refusal (never a bad request that skips the record)",
                  ans.get("status") == "denied" and "isn't one a capture rule can name" in ans.get("reason", "")
                  and '"name":"fix/PART_HTTP"' in audit.replace(" ", ""), ans)
            outputs.append(json.dumps(ans))
        safe("fingerprints and sites", f6)

        def f7():
            print("# who may end a shield, and when (audit 15, 17); --from clipboard and selection (review F16, audit 4)")
            res = cli(renv, "--begin", "--window-id", str(W_TERM), "--json")
            check("a shield", res.returncode == 0, res.stdout)
            other = subprocess.Popen(["sleep", "120"])
            now = time.time()
            os.makedirs(owners.OWNERS_DIR, exist_ok=True)
            json.dump({"bridge_pid": other.pid, "claude_pid": 999999, "cwd": "/another/project", "started": now,
                       "last_call": now, "last_tool": "click"}, open(owners.claim_path(other.pid), "w"))
            try:
                res = cli(renv, "--end", "--json")
                check("another controller can't end the shield", res.returncode == 2
                      and "another controller" in jres(res).get("reason", "") and r.hub.capture.begun is not None, res.stdout)
            finally:
                owners.drop_claim(other.pid)
                other.kill()
                other.wait()
            res = cli(renv, "--end", "--json")
            check("...the controller can", res.returncode == 0 and r.hub.capture.begun is None, res.stdout)
            clients = [x for x in r.hub.clients.values() if getattr(x, "kind", "") == "sdk"]
            for x in clients:
                x.expired = True
            try:
                ans = h.request("metacomputer/capture", {"action": "begin", "window_id": W_TERM})
            except Exception as e:      # noqa: BLE001
                ans = {"error": str(e)}
            for x in clients:
                x.expired = False
            check("a connection whose bounded session ended can't capture or shield", clients and isinstance(ans, dict)
                  and ans.get("ok") is False and "bounded session" in ans.get("reason", "") and r.hub.capture.begun is None, ans)
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_CONSOLE)]["selection"] = None           # nothing selected: the copy key copies nothing
            world(windows=w["windows"])
            open(os.path.join(STATE, "clipboard"), "w").write(CLIP)   # an earlier copy, from anywhere
            res = cli(renv, "--from", "selection", "--window-id", str(W_CONSOLE), "--as", "proj/SEL_STALE", "--json")
            check("--from selection when the copy brought nothing new: refused (never what the clipboard held before)",
                  res.returncode == 2 and "nothing new" in jres(res).get("reason", "")
                  and not os.path.exists(os.path.join(store, "proj__SEL_STALE")), res.stdout)
            base_world()
            fix_world()
            saved = capture_requests._GUEST
            world(copy_keys=["cmd", "c"])
            capture_requests._GUEST = "macos"
            try:
                n0 = len(calls("hotkey"))
                res = cli(renv, "--from", "selection", "--window-id", str(W_CONSOLE), "--as", "proj/SEL_MAC", "--json")
                hk = calls("hotkey")[n0:]
            finally:
                capture_requests._GUEST = saved
                world(copy_keys=["ctrl", "c"])
            check("...on a guest whose copy chord is Cmd+C (its manifest's copy_keys), that's what's sent",
                  res.returncode == 0 and hk and hk[0]["params"]["arguments"]["keys"] == ["cmd", "c"], (res.stdout, hk))
        safe("shields, clipboard, selection", f7)

        def f8():
            print("# outside the rules: what's asked shows every destination whole (review F15)")
            rc, out = v.tty(["capture-policy", "--outside-rules", "ask"], [("Vault passphrase", PASS + "\n")])
            longsite = "https://" + "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + ".example.com"
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_EVIL)]["url"] = longsite
            world(windows=w["windows"])
            g = read(h, "get_window_state", {"pid": 51, "window_id": W_EVIL, "include_screenshot": False})
            hid = handle_in(g.text, "API token")
            n_unlock = len(v.unlock.text())
            res = cli(renv, hid, "--as", "proj/" + "Q" * 60, "--to", "keys", "--json")
            check("a question too long to show whole isn't asked (refused, nothing at the unlock terminal)",
                  res.returncode == 2 and "too long" in jres(res).get("reason", "")
                  and "store a key a page showed" not in v.unlock.text()[n_unlock:], res.stdout)
            base_world()
            fix_world()
            g = read(h, "get_window_state", {"pid": 51, "window_id": W_EVIL, "include_screenshot": False})
            hid = handle_in(g.text, "API token")
            n_got = len(rx.got)
            box = {}
            th = threading.Thread(target=lambda: box.setdefault("r", cli(renv, hid, "--as", "proj/ASKED2", "--to", "keys", "--json")))
            th.start()
            v.unlock.expect("Type proj/ASKED2", timeout=30)
            v.unlock.send("proj/ASKED2\n")
            th.join(60)
            sent = "\n".join(rx.got[n_got:])
            check("a required audit sink gets the record before anything is stored, and the site in it (the preflight's, as "
                  "the final record's) is a rule's or none: never the page's (review F6)", box.get("r") is not None
                  and box["r"].returncode == 0 and "proj/ASKED2" in sent and EVIL_SITE.split("//")[1] not in sent, sent[-400:])
            rc, out = v.tty(["capture-policy", "--outside-rules", "refuse"], [("Vault passphrase", PASS + "\n")])
        safe("outside the rules", f8)

        def f9():
            print("# rules only the owner removes; the hub's state for the commands outside it (audit 16, 22, 23, 25)")
            fid = (rule_ids.get(FIX_SITE) or [None])[0]
            r1 = v.run("rule", "remove", fid or "00000000")
            listed = v.run("rule", "list", "--json").stdout
            sites = json.load(open(os.path.join(VDIR, "capture-sites.json")))["sites"]
            check("a capture rule can't be removed by a program (no terminal): refused, still there, its site still masked "
                  "at full strength", fid and r1.returncode != 0 and fid in listed and FIX_SITE in sites, (r1.stderr, sites))
            import capture_gate
            st = capture_gate.live(renv)
            gate = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "check", "--what", "get"], env=renv,
                                  capture_output=True, text=True)
            check("capture_gate (what get, shot, task finish and record stop ask): the hub holds a value, refused (exit 3)",
                  st[0] and gate.returncode == 3 and "refused" in gate.stderr, (st, gate.returncode, gate.stderr))
            msk = subprocess.run([PY, os.path.join(LAB, "lib", "capture_gate.py"), "mask"], env=renv, input=f"echo {FIXKEY2} {PLAINVAL}",
                                 capture_output=True, text=True)
            check("...and masks what it's given with what the hub holds (sh and inspect: no label needed)",
                  msk.returncode == 0 and FIXKEY2 not in msk.stdout and PLAINVAL not in msk.stdout and "⟦secret h" in msk.stdout,
                  msk.stdout)
            outputs.append(msk.stdout)
            n0 = len(calls("stop_recording"))
            read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN})       # (nothing shown there)
            r.hub.recordings["q"] = time.time()
            r.hub.recording_dirs["q"] = "/home/u/metacomputer-runs/mcomp-q/recording"
            open(os.path.join(STATE, "recording"), "w").write("on")      # (the driver says one was running, not where)
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_PLAIN)]["rows"] = [("text", "Token", FIXKEY)]
            world(windows=w["windows"])
            read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN, "include_screenshot": False})
            time.sleep(0.5)
            dirs, unknown = secretmask.quarantined(RUN)
            check("a driver recording a shield stopped is quarantined (its folder recorded: never copied without the owner)",
                  "/home/u/metacomputer-runs/mcomp-q/recording" in dirs and len(calls("stop_recording")) > n0, (dirs, unknown))
            check("...and only that folder: the hub knew it, whatever the driver's answer leaves out", unknown is False, (dirs, unknown))
            for rows in ([("text", "Status", "ready")], [("text", "Token", FIXKEY2)]):       # (off display, then a key again)
                open(os.path.join(STATE, "recording"), "w").write("on")
                w["windows"][str(W_PLAIN)]["rows"] = rows
                world(windows=w["windows"])
                read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN, "include_screenshot": False})
            time.sleep(0.5)
            dirs, unknown = secretmask.quarantined(RUN)
            check("...one that the driver had running and this hub didn't know of: where it is isn't known, and that's recorded",
                  unknown is True, (dirs, unknown))
            base_world()
            fix_world()
        safe("owner-only removal, the gate, quarantine", f9)

        def f10():
            print("# the closing reason and the hub's notes, masked with what the hub holds (audit 18)")
            short = PLAINVAL
            out = r.hub.mask_own_text(f"relay closing: {short}")
            check("the hub's own words (a closing reason) never hold a value it holds, even one no detector finds",
                  short not in out, out)
        safe("the hub's own words", f10)
        h.close()
    finally:
        r.stop()
        try:
            rx.shutdown()
        except Exception:       # noqa: BLE001
            pass
    rc, out = v.tty(["audit-sink", "remove", "req"], [("Vault passphrase", PASS + "\n")])
    v.unlock.send("\x03")
    v.unlock.wait(15)


# --- record stop's blanking, with the real functions from bin/metacomputer and a stand-in VM (as tests/test_recording.py) --
REC_STUBS = r'''
set -uo pipefail
warn() { echo "WARN $*" >&2; }
ok() { echo "OK $*"; }
say() { echo "SAY $*"; }
die() { echo "DIE $*" >&2; exit 9; }
need_running() { :; }
handoff_hold_unless_user() { HANDOFF_HELD=1; }
ssh_base() { SSH_ARGS=(-F /dev/null); }
export_options() { :; }
user_tty() { return 1; }
emit_event() { echo "EVENT $*" >> "$TD/calls"; }
term_safe() { cat; }
esc_text() { printf '%s' "$1"; }
gssh() {
  echo "GSSH $*" >> "$TD/calls"
  case "$*" in
    *"desktop-record stop"*) if [ "${FAKE_STOP:-}" = guest ]; then echo "$GUEST_RUN_DIR/manual/${REC_NAME:-x}.mp4"; else echo "stream:${REC_NAME:-x}"; fi ;;
    *) return 0 ;;
  esac
}
vm_answer() { shift 2; gssh ops "$@"; }
vm_copy_video() { echo "COPY $*" >> "$TD/calls"; [ -z "${FAKE_COPY_DELAY:-}" ] || sleep "$FAKE_COPY_DELAY"; cp "$FAKE_VIDEO" "$2"; }
'''


def sites_untold_checks(v):
    """capture-sites.json can't be written (a folder is in its place): the rule is made, and the owner is told that the hub
    doesn't know its site, by the command that made it, at the unlock terminal and at the next unlock."""
    path = os.path.join(VDIR, "capture-sites.json")
    late = ["https://late1.example.com", "https://late2.example.com", "https://late3.example.com"]

    def add(site, *more):
        rc, out = v.tty(["rule", "add", "capture", "--site", site, "--names", "late/X_*", "--to", "keys", *more],
                        [("Vault passphrase", PASS + "\n")] if more else [("Rule ", None)])
        return rc, " ".join(out.split())
    os.rename(path, path + ".aside")
    os.mkdir(path)
    try:
        rc, out = add(late[0], "--passphrase")
        check("a capture rule made with the passphrase whose site the hub can't be told: made, and said so",
              rc == 0 and "Rule " in out and "couldn't be told the capture rules' sites" in out and "secrets unlock" in out, out[-900:])
        v.start_unlock()
        try:
            check("...an unlock that can't tell it says so in its terminal", until(
                lambda: "couldn't be told the capture rules' sites" in v.unlock.text()), v.unlock.text()[-900:])
            n = v.unlock.text().count("couldn't be told")
            rc, out = add(late[1])
            check("...and a rule confirmed in macOS's dialog: the command that made it says so to the end (what "
                  "to run), and the unlock terminal too",
                  rc == 0 and "Rule " in out and "couldn't be told the capture rules' sites" in out
                  and "`metacomputer secrets lock`, `metacomputer secrets unlock`" in out
                  and until(lambda: v.unlock.text().count("couldn't be told") > n), (out[-900:], v.unlock.text()[-500:]))
            os.rmdir(path)
            rc, out = add(late[2])
            sites = json.load(open(path))["sites"]
            check("...once it can be written again: nothing to say, and every rule's site is in it", rc == 0
                  and "couldn't be told" not in out and set(late) <= set(sites), (out[-400:], sites))
        finally:
            v.unlock.send("\x03")
            v.unlock.wait(15)
    finally:
        if os.path.isdir(path):
            os.rmdir(path)
        if os.path.exists(path):
            os.unlink(path + ".aside")
        else:
            os.rename(path + ".aside", path)


def delivery_checks(v, store, deploy):
    """What a capture and its rollback write down of each destination, and what they say: a destination that was sent a value and
    never said it has it, a stop between two of them, a record that can't be written, and both of one name at once."""
    one, two, three = TURNS
    do, hold, full, leave, late = (os.path.join(TD, x) for x in ("told-do", "told-hold", "record-fail", "told-leave", "capture-late"))

    def told(*what):
        """What the destination `told` does with the next value it gets: stores it (not with `drop`), then `full` (no record can be
        written from then on), `wait` (until told-hold is gone), `flood` (its output passes what the vault reads, so it's stopped
        there), or a number, its exit code."""
        open(do, "w").write(" ".join(what))

    def in_(dest, name):
        f = os.path.join(store if dest == "keys" else deploy, ("" if dest == "keys" else "told__") + name.replace("/", "__"))
        return next((f"value {i + 1}" for i, x in enumerate(TURNS) if x == open(f).read()), "another") if os.path.exists(f) else None

    def cap(name, value, *dests):
        """A program's capture, straight to the vault (the hub's part has its own checks)."""
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(60)
            c.connect(os.path.join(VDIR, "vault.sock"))
            c.sendall((json.dumps({"op": "capture", "value": value, "name": name, "dests": list(dests), "site": TOLD_SITE,
                                   "kind": "a secret", "vm": "captest", "source": "handle"}) + "\n").encode())
            line = c.makefile().readline()
        outputs.append(line)
        ans = json.loads(line or "{}")
        return ans, ans.get("reason", ""), {x["name"]: x for x in ans.get("dests", [])}

    def entry(name):
        info = json.loads(v.run("capture-info", "--json").stdout or "{}")
        return next((c for c in info.get("captured", []) if c["name"] == name), {})

    def line(name):
        return next((x for x in v.run("capture-info").stdout.splitlines() if x.startswith(f"  {name} ")), "")

    def rollback(name, *more):
        rc, out = v.tty(["capture-rollback", name, *more], [("Vault passphrase", PASS + "\n")],
                        extra={"MCOMP_VAULT_TEST_CAPTURE_RECORD_FAIL": full})
        outputs.append(out)
        return rc, " ".join(out.split())

    def background(fn, *args):
        box = {}
        th = threading.Thread(target=lambda: box.setdefault("r", fn(*args)))
        th.start()
        return th, box

    def unlock():
        p = ts.Pty([v.bin, "unlock", "--for", "30m", "--allow-multiplexer"], dict(v.env, MCOMP_VAULT_TEST_CAPTURE_RECORD_FAIL=full,
                                                                                         MCOMP_VAULT_TEST_CAPTURE_HOLD=late))
        p.expect("Vault passphrase: ")
        p.send(PASS + "\n")
        p.expect("unlocked until")
        until(lambda: os.path.exists(os.path.join(VDIR, "vault.sock")))
        v.unlock = p

    def end(sig=signal.SIGINT):
        os.kill(v.unlock.pid, sig)
        try:
            v.unlock.wait(20)
        finally:
            v.unlock.close()

    prog = standin(os.path.join(TD, "dests", "told"), f"""import os, sys, time
op, path = sys.argv[1], os.path.join({deploy!r}, "told__" + sys.argv[2].replace("/", "__"))
if op == "check":
    if os.path.exists({leave!r}):       # (this program can't be run any more after this)
        os.chmod({os.path.join(TD, "dests", "told")!r}, 0o644)
    sys.exit(0 if os.path.exists(path) else 1)
value, do = sys.stdin.read(), []
if os.path.exists({do!r}):
    do = open({do!r}).read().split()
    os.remove({do!r})
if "drop" not in do:
    open(path, "w").write(value)
if "full" in do:
    open({full!r}, "w").close()
if "wait" in do:
    open({hold!r}, "w").close()
    while os.path.exists({hold!r}):
        time.sleep(0.02)
if "flood" in do:
    sys.stdout.write("x" * 200000)
    sys.stdout.flush()
    time.sleep(60)
sys.exit(next((int(x) for x in do if x.isdigit()), 0))
""")
    rcs = [v.tty(["dest", "add", *args], [("Vault passphrase", PASS + "\n")])[0] for args in (
        ["told", "--run", prog, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg", "{name}", "--stdin", "value"],
        ["toldvault", "--vault", "--kind", "text", "--origin", TOLD_SITE])]
    for names, to in (("new/*", ["told", "keys"]), ("turn/*", ["told", "keys", "--rotate"]), ("back/*", ["keys", "told", "--rotate"]),
                      ("land/*", ["told", "toldvault"]), ("same/*", ["told", "toldvault", "--rotate"])):
        args = [x for d in to if d != "--rotate" for x in ("--to", d)] + [x for x in to if x == "--rotate"]
        rcs.append(v.tty(["rule", "add", "capture", "--site", TOLD_SITE, "--names", names, *args, "--passphrase"],
                         [("Vault passphrase", PASS + "\n")])[0])
    check("(a destination that does what it's told, first and second, for new names and under rotation rules)", rcs == [0] * 7, rcs)
    unlock()

    def _given():
        # A destination that got the value and never said it's stored: it may have it, and the vault keeps what it sent.
        told("flood")
        ans, why, d = cap("new/MAY", one)
        e, row = entry("new/MAY"), line("new/MAY")
        check("a first destination stopped after it stored the value: the answer, the record and capture --rules say it may have it",
              ans.get("ok") is False and in_("told", "new/MAY") == "value 1" and d.get("told", {}).get("may_hold") is True
              and "told may have it" in why and "no destination took it" not in why and e.get("may_hold") == ["told"] and not e.get("dests")
              and "may be in told" in row and "keys" not in d, (ans, e, row))
        ans, why, d = cap("new/MAY", one)
        check("...the same value again, for new names only: the one that has the name isn't sent it again, and the answer says it may have been "
              "sent this value", ans.get("status") == "denied" and "told, which may have been sent this value before" in why, ans)
        ans, why, d = cap("new/MAY", one, "keys")
        e = entry("new/MAY")
        check("...and the other one gets it when it's named: the record goes on naming both", ans.get("ok") is True
              and in_("keys", "new/MAY") == "value 1" and e.get("dests") == ["keys"] and e.get("may_hold") == ["told"], (ans, e))
        told("drop", "flood")
        cap("new/LOST", one)
        ans, why, d = cap("new/LOST", one)
        e = entry("new/LOST")
        check("...one that was stopped before it stored it: the same value again reaches both", ans.get("ok") is True
              and [in_(x, "new/LOST") for x in ("told", "keys")] == ["value 1"] * 2 and e.get("dests") == ["told", "keys"] and "may_hold" not in e,
              (ans, e))
        told("5")
        ans, why, d = cap("new/NO", one)
        check("a new name whose destination stored the value and then failed: no record is kept, and the answer names who may have it",
              ans.get("ok") is False and "told had it before it failed" in why and d.get("told", {}).get("may_hold") is True
              and in_("told", "new/NO") == "value 1" and not entry("new/NO"), (ans, entry("new/NO")))

        cap("turn/ONE", one)
        told("5")
        ans, why, d = cap("turn/ONE", two)
        e, row = entry("turn/ONE"), line("turn/ONE")
        check("a rotation whose first destination stored the new value and then failed: said, and both values are kept", ans.get("ok") is False
              and in_("told", "turn/ONE") == "value 2" and in_("keys", "turn/ONE") == "value 1" and "told may have it" in why
              and "secrets capture rollback turn/ONE" in why and ans.get("previous_kept") is True and e.get("may_hold") == ["told"]
              and e.get("previous_kept") is True and "may be in told" in row, (ans, e, row))
        rc, out = rollback("turn/ONE")
        check("...so your rollback puts the earlier value back there", rc == 0 and in_("told", "turn/ONE") == "value 1"
              and in_("keys", "turn/ONE") == "value 1" and "may_hold" not in entry("turn/ONE"), out[-400:])
        cap("turn/TWO", one)
        told("5")
        cap("turn/TWO", two)
        ans, why, d = cap("turn/TWO", three)
        rc, out = rollback("turn/TWO")
        check("a value that no destination said it has is replaced: the one kept for a rollback is the one before it", ans.get("ok") is True
              and rc == 0 and [in_(x, "turn/TWO") for x in ("told", "keys")] == ["value 1"] * 2, (ans, out[-400:]))
        cap("turn/THREE", one)
        told("drop", "5")
        cap("turn/THREE", two)
        ans, why, d = cap("turn/THREE", two)
        e = entry("turn/THREE")
        check("a rotation finished by capturing the same value again: the one it replaced is still kept", ans.get("ok") is True
              and ans.get("rotated") is True and ans.get("previous_kept") is True and [in_(x, "turn/THREE") for x in ("told", "keys")] == ["value 2"] * 2
              and e.get("previous_kept") is True and "may_hold" not in e, (ans, e))
    safe("a destination that was sent a value and never said it has it", _given)

    def _earlier():
        # A rotation that not every destination got: the ones that still have the earlier value stay known.
        def held(name):
            e = entry(name)
            return {k: e.get(k, []) for k in ("dests", "may_hold", "earlier_in")}
        cap("turn/STILL", one)
        told("drop", "5")
        ans, why, d = cap("turn/STILL", two)
        was, row = held("turn/STILL"), line("turn/STILL")
        rc, out = rollback("turn/STILL", "--to", "keys")
        half = entry("turn/STILL")
        rc2, out2 = rollback("turn/STILL")
        check("a rotation that failed at its first destination: the one that still has the earlier value is listed as having it, and a rollback "
              "takes its name", ans.get("ok") is False and was == {"dests": [], "may_hold": ["told"], "earlier_in": ["keys"]}
              and "may still have an earlier value: keys" in row and rc == 0 and half.get("rollback_reached") == ["keys"] and rc2 == 0
              and [in_(x, "turn/STILL") for x in ("told", "keys")] == ["value 1"] * 2
              and held("turn/STILL") == {"dests": ["told", "keys"], "may_hold": [], "earlier_in": []}, (ans, was, row, out[-300:], half, out2[-300:], held("turn/STILL")))
        cap("turn/ON", one)
        told("drop", "5")
        cap("turn/ON", two)
        ans, why, d = cap("turn/ON", two)
        check("...and once it's captured again, nothing has the earlier one", ans.get("ok") is True
              and held("turn/ON") == {"dests": ["told", "keys"], "may_hold": [], "earlier_in": []}, (ans, held("turn/ON")))
        cap("turn/SOME", one)
        ans, why, d = cap("turn/SOME", two, "told")
        was = held("turn/SOME")
        rc, out = rollback("turn/SOME")
        check("...a rotation sent to one of two: the other still has the earlier value, and a rollback leaves both with it", ans.get("ok") is True
              and was == {"dests": ["told"], "may_hold": [], "earlier_in": ["keys"]} and rc == 0
              and held("turn/SOME") == {"dests": ["told", "keys"], "may_hold": [], "earlier_in": []}
              and [in_(x, "turn/SOME") for x in ("told", "keys")] == ["value 1"] * 2, (ans, was, out[-300:], held("turn/SOME")))
        cap("turn/REMOVED", one)
        f = os.path.join(TD, "told-record.json")
        json.dump({"value": two, "previous": one, "fingerprint": "0" * 16, "kind": "a secret", "site": TOLD_SITE, "dests": ["told", "keys"],
                   "earlier": ["removed"], "created": "2026-12-01T00:00:00Z"}, open(f, "w"))
        rc0 = v.tty(["test-mint-record", "turn/REMOVED", "--captured", f], [("Vault passphrase", PASS + "\n")])[0]
        os.remove(f)
        rc, out = rollback("turn/REMOVED")
        check("...and one that you've removed since stops no rollback, and stays listed", rc0 == 0 and rc == 0
              and held("turn/REMOVED") == {"dests": ["told", "keys"], "may_hold": [], "earlier_in": ["removed"]}, (out[-400:], held("turn/REMOVED")))
    safe("a destination that still has the earlier value", _earlier)

    def _two_parts():
        # A rollback in two parts, the first to a destination that only may have the value.
        cap("back/PARTS", one)
        told("flood")
        cap("back/PARTS", two)
        was = entry("back/PARTS")
        rc, out = rollback("back/PARTS", "--to", "told")
        half = entry("back/PARTS")
        rc2, out2 = rollback("back/PARTS")
        e = entry("back/PARTS")
        check("a rollback in two parts: the destination of the first is still known when the second ends it", was.get("may_hold") == ["told"] and rc == 0
              and half.get("rollback_reached") == ["told"] and rc2 == 0 and e.get("dests") == ["keys", "told"] and "rollback_reached" not in e
              and "keys, told" in out2 and [in_(x, "back/PARTS") for x in ("keys", "told")] == ["value 1"] * 2, (was, half, out2[-300:], e))
    safe("a rollback in two parts", _two_parts)

    def _stopped():
        # The unlock process killed between two destinations.
        cap("back/CUT", one)
        told("wait")
        th, box = background(cap, "back/CUT", two)
        up = until(lambda: os.path.exists(hold))
        end(signal.SIGKILL)
        os.remove(hold)
        th.join(30)
        unlock()
        e, row = entry("back/CUT"), line("back/CUT")
        rc, out = rollback("back/CUT")
        check("a rotation cut off between two destinations: the record names the one that has it and the one that may, and your rollback "
              "sends the earlier value to both", up and e.get("dests") == ["keys"] and e.get("may_hold") == ["told"] and "in keys" in row
              and "may be in told" in row and rc == 0 and [in_(x, "back/CUT") for x in ("keys", "told")] == ["value 1"] * 2,
              (e, row, out[-400:]))

        # A rollback killed at its first destination.
        cap("turn/CUT", one)
        cap("turn/CUT", two)
        told("wait")
        p = ts.Pty([v.bin, "capture-rollback", "turn/CUT"], v.env)
        p.expect("Vault passphrase")
        p.send(PASS + "\n")
        up = until(lambda: os.path.exists(hold))
        os.kill(p.pid, signal.SIGKILL)
        p.wait(20)
        p.close()
        os.remove(hold)
        e = entry("turn/CUT")
        ans, why, d = cap("turn/CUT", two)
        check("a rollback cut off at its first destination: the record says that one may have either value, and the current one captured again "
              "is sent there (never 'had it already')", up and e.get("may_hold") == ["told", "keys"] and ans.get("ok") is True
              and "reason" not in d.get("told", {"reason": 1}) and in_("told", "turn/CUT") == "value 2", (e, ans))
        cap("back/HALF", one)
        cap("back/HALF", two)
        told("wait")
        p = ts.Pty([v.bin, "capture-rollback", "back/HALF"], v.env)
        p.expect("Vault passphrase")
        p.send(PASS + "\n")
        up = until(lambda: os.path.exists(hold))
        os.kill(p.pid, signal.SIGKILL)
        p.wait(20)
        p.close()
        os.remove(hold)
        e = entry("back/HALF")
        ans, why, d = cap("back/HALF", two)
        rc, out = rollback("back/HALF")
        check("...cut off after its first: that one is recorded, no capture of the name goes ahead, and the next rollback sends the rest", up
              and e.get("rollback_reached") == ["keys"] and e.get("may_hold") == ["told"] and ans.get("status") == "denied" and "rollback" in why
              and rc == 0 and [in_(x, "back/HALF") for x in ("keys", "told")] == ["value 1"] * 2
              and "rollback_reached" not in entry("back/HALF"), (e, ans, out[-400:]))
    safe("a capture and a rollback, cut off", _stopped)

    def _full():
        # The disk is full when a rollback starts, then when it ends.
        cap("back/FULL", one)
        cap("back/FULL", two)
        open(full, "w").close()
        rc, out = rollback("back/FULL")
        os.remove(full)
        check("a rollback while no record can be written: nothing is sent, and it says so", rc != 0 and "nothing was sent" in out
              and [in_(x, "back/FULL") for x in ("keys", "told")] == ["value 2"] * 2, out[-400:])
        told("full")
        rc, out = rollback("back/FULL")
        os.remove(full)
        e = entry("back/FULL")
        rc2, out2 = rollback("back/FULL")
        check("...one that reaches every destination while its record can't be written: said, and the next one finishes it", rc != 0
              and "couldn't be written" in out and "Rolled back/FULL back" not in out and e.get("rollback_reached") == ["keys"] and rc2 == 0
              and [in_(x, "back/FULL") for x in ("keys", "told")] == ["value 1"] * 2, (out[-500:], e, out2[-300:]))
        told("wait")
        th, box = background(cap, "land/KEY", one)
        up = until(lambda: os.path.exists(hold))
        os.chmod(VDIR, 0o300)           # (a write fails once the new file is in place: its folder can't be opened to flush it)
        try:
            os.remove(hold)
            th.join(60)
        finally:
            os.chmod(VDIR, 0o700)
        ans = box.get("r", ({},))[0]
        e, listed = entry("land/KEY"), v.run("list", "--json").stdout
        check("a value and a record that were written though the vault's folder couldn't be flushed count as written", up and ans.get("ok") is True
              and e.get("dests") == ["told", "toldvault"] and not e.get("pending") and "land.KEY" in listed, (ans, e))
        # The vault has the very same value under that name already, as another account's, when its write fails.
        rc = v.tty(["set", "same.KEY", "--kind", "password", "--origin", TOLD_SITE, "--username", "jane"],
                   [("Vault passphrase", PASS + "\n"), ("Password for", one + "\n"), ("same password again", one + "\n")])[0]
        told("wait")
        th, box = background(cap, "same/KEY", one)
        up = until(lambda: os.path.exists(hold))
        os.chmod(VDIR, 0o500)           # (nothing can be written there)
        try:
            os.remove(hold)
            th.join(60)
        finally:
            os.chmod(VDIR, 0o700)
        ans, why, d = box.get("r", ({}, "", {}))
        listed = [x.get("kind") for x in json.loads(v.run("list", "--json").stdout or "{}").get("secrets", []) if x.get("name") == "same.KEY"]
        check("a value that the vault couldn't write, though another account's secret of that name holds the same one: failed, never said to be stored",
              rc == 0 and up and d.get("toldvault", {}).get("ok") is False and "couldn't be written" in d["toldvault"].get("reason", "")
              and listed == ["password"], (rc, ans, listed))
        v.tty(["delete", "same.KEY"], [("Vault passphrase", PASS + "\n")])
    safe("a full disk", _full)

    def _older():
        # What an earlier version's capture and rollback left: no word of who may have what.
        def wrote(name, **more):
            cap(name, one)
            f = os.path.join(TD, "told-record.json")
            json.dump(dict({"value": two, "previous": one, "fingerprint": "0" * 16, "kind": "a secret", "site": TOLD_SITE, "dests": [],
                            "created": "2026-12-01T00:00:00Z", "rotated": "2026-12-01T00:00:00Z"}, **more), open(f, "w"))
            rc = v.tty(["test-mint-record", name, "--captured", f], [("Vault passphrase", PASS + "\n")])[0]
            os.remove(f)
            return rc
        rc0 = wrote("turn/OLDCUT", pending=True)
        row = line("turn/OLDCUT")
        rc, out = rollback("turn/OLDCUT")
        ans, why, d = cap("turn/OLDCUT", two)
        rc2, out2 = rollback("turn/OLDCUT")
        check("an earlier version's record of a rotation cut off: it doesn't say where the value went, so a rollback sends nothing until the "
              "value is captured again", rc0 == 0 and "where it went isn't recorded" in row and rc != 0 and "nothing was sent" in out
              and "capture it again first" in out and ans.get("ok") is True and rc2 == 0
              and [in_(x, "turn/OLDCUT") for x in ("told", "keys")] == ["value 1"] * 2, (row, out[-300:], ans, out2[-300:]))
        rc0 = wrote("turn/OLDHALF", dests=["told", "keys"], rolled=["told"])
        for x in (os.path.join(deploy, "told__turn__OLDHALF"), os.path.join(store, "turn__OLDHALF")):
            open(x, "w").write(two)
        ans, why, d = cap("turn/OLDHALF", two)
        rc, out = rollback("turn/OLDHALF")
        check("...and of a rollback that reached one of two: the next one sends the other", rc0 == 0 and ans.get("status") == "denied" and rc == 0
              and [in_(x, "turn/OLDHALF") for x in ("told", "keys")] == ["value 2", "value 1"] and "rollback_reached" not in entry("turn/OLDHALF"),
              (ans, out[-300:]))
    safe("an earlier version's records", _older)

    def _same_record():
        # A rotation's record is the earlier value's until the destinations were tried: when that was captured stays while it's under way.
        made = lambda: entry("turn/MADE").get("created")
        cap("turn/MADE", one)
        was, seen = made(), {}
        until(lambda: datetime.datetime.now().astimezone().isoformat(timespec="seconds") > was)         # (another second than that one)
        open(leave, "w").close()
        ans, why, d = cap("turn/MADE", two)
        os.remove(leave)
        os.chmod(prog, 0o755)
        seen["no destination took it"] = ans.get("ok") is False and "no destination took it" in why and "previous_kept" in entry("turn/MADE") \
            and entry("turn/MADE")["previous_kept"] is False and made() == was
        told("wait")
        th, box = background(cap, "turn/MADE", two)
        up = until(lambda: os.path.exists(hold))
        end(signal.SIGKILL)
        os.remove(hold)
        th.join(30)
        unlock()
        seen["cut off"] = up and entry("turn/MADE").get("pending") is True and made() == was
        rc, out = rollback("turn/MADE")
        seen["then rolled back"] = rc == 0 and made() == was
        told("wait")
        th, box = background(cap, "turn/MADE", two)
        up = until(lambda: os.path.exists(hold))
        end(signal.SIGKILL)
        os.remove(hold)
        th.join(30)
        unlock()
        ans, why, d = cap("turn/MADE", two)
        seen["cut off, then finished"] = up and ans.get("ok") is True and made() == entry("turn/MADE").get("rotated") > was
        check("a rotation: the record says when the earlier value was captured until the destinations have been tried, also when none took it or it "
              "was cut off; one that's finished is the new value's record", list(seen.values()) == [True] * 4, (was, seen, entry("turn/MADE"), why))
    safe("when a rotated value was captured", _same_record)

    def _login():
        # The vault as a destination, where a login has the key's name by now: the login's 2FA code goes with it to nobody.
        pw = "Dummy-login-pw-1"
        outputs.append(pw)

        def owner(argv, *more):
            return v.tty(argv, [("Vault passphrase", PASS + "\n"), *more])[0]

        def login():
            return [owner(["set", "held.KEY", "--kind", "password", "--origin", TOLD_SITE, "--username", "jane", "--replace"],
                          ("Password for", pw + "\n"), ("same password again", pw + "\n")),
                    owner(["test-legacy-totp-link", "jane-otp", "held.KEY"]),
                    owner(["policy", "jane-otp", "--approval", "each"])]       # (which ties it by the login's id, as an import does)

        def last():
            return json.loads(open(os.path.join(VDIR, "audit.jsonl")).read().splitlines()[-1])
        words = "No longer tied to a login (held.KEY now holds another account): jane-otp."
        rcs = [owner(["rule", "add", "capture", "--site", TOLD_SITE, "--names", "held/*", "--to", "toldvault", "--rotate", "--passphrase"]),
               owner(["set", "jane-otp", "--kind", "totp", "--origin", TOLD_SITE], ("TOTP seed", "JBSWY3DPEHPK3PXP\n"))]
        cap("held/KEY", one)
        rcs += login()
        shown = len(v.unlock.text())
        ans, why, d = cap("held/KEY", two)
        rec, said = last(), " ".join(v.unlock.text()[shown:].split())
        rcs += login()
        rc, out = rollback("held/KEY")
        rec2 = last()
        check("a key captured under a login's name in the vault, and a rollback that takes it: the login's 2FA code belongs to no login now, which "
              "is said and recorded", rcs == [0] * 8 and ans.get("ok") is True and rec.get("op") == "capture" and rec.get("totp_unlinked") == ["jane-otp"]
              and words in said and rc == 0 and rec2.get("op") == "capture_rollback" and rec2.get("totp_unlinked") == ["jane-otp"] and words in out,
              (rcs, ans, rec, said[-300:], rec2, out[-300:]))
        for n in ("jane-otp", "held.KEY"):
            owner(["delete", n])
    safe("a captured key that takes a login's name", _login)

    def _together():
        # A rollback and a capture of one name at the same time: the one that began first finishes, and the other goes by what it left.
        cap("turn/BUSY", one)
        told("wait")
        th, box = background(cap, "turn/BUSY", two)
        up = until(lambda: os.path.exists(hold))
        p = ts.Pty([v.bin, "capture-rollback", "turn/BUSY"], v.env)
        try:
            p.expect("Vault passphrase")
            p.send(PASS + "\n")
            waits = until(lambda: "Waiting for the capture of turn/BUSY" in p.text() or p.eof)
            os.remove(hold)
            th.join(60)
            rc = p.wait(60)
        finally:
            p.close()
        ans, out = box.get("r", ({},))[0], " ".join(p.text().split())
        check("your rollback while the name's rotation is being delivered: it waits, saying so, then puts the earlier value back everywhere",
              up and waits and "Waiting for the capture of turn/BUSY" in out and ans.get("ok") is True and rc == 0
              and [in_(x, "turn/BUSY") for x in ("told", "keys")] == ["value 1"] * 2, (ans, out[-500:]))
        cap("turn/TURN", one)
        cap("turn/TURN", two)
        told("wait")
        p = ts.Pty([v.bin, "capture-rollback", "turn/TURN"], v.env)
        try:
            p.expect("Vault passphrase")
            p.send(PASS + "\n")
            up = until(lambda: os.path.exists(hold))
            ans, why, d = cap("turn/TURN", three)
            os.remove(hold)
            rc = p.wait(60)
        finally:
            p.close()
        ans2, why2, d2 = cap("turn/TURN", three)
        rc2, out = rollback("turn/TURN")
        check("a capture while the name's rollback is under way: refused with nothing sent, and once it's done the next one replaces what the "
              "rollback put back", up and ans.get("status") == "denied" and "being changed right now" in why and not d and rc == 0
              and ans2.get("ok") is True and rc2 == 0 and [in_(x, "turn/TURN") for x in ("told", "keys")] == ["value 1"] * 2,
              (ans, ans2, out[-300:]))

        # What you change while a capture's checks run.
        def meanwhile(name, value, act):
            open(late, "w").close()
            th, box = background(cap, name, value)
            up = until(lambda: os.path.exists(late + "-waits"))
            rc, out = act()
            os.remove(late)
            th.join(60)
            os.remove(late + "-waits")
            return up and rc == 0, box.get("r", ({}, "", {}))[0], out
        cap("turn/GONE", one)
        n = v.tty(["dest", "add", "told", "--run", prog, "--arg", "set", "--arg", "{name}", "--stdin", "value", "--replace"],
                  [("Vault passphrase", PASS + "\n")])[0]
        full_args = ["dest", "add", "told", "--run", prog, "--arg", "set", "--arg", "{name}", "--check-arg", "check", "--check-arg", "{name}", "--stdin", "value",
                     "--replace"]
        up, ans, out = meanwhile("turn/GONE", two, lambda: v.tty(full_args, [("Vault passphrase", PASS + "\n")]))
        check("a capture whose destination you changed while its checks ran: refused, nothing sent", n == 0 and up and ans.get("status") == "denied"
              and "was changed while this was being checked" in ans.get("reason", "") and in_("told", "turn/GONE") == "value 1", (ans, out[-300:]))
    safe("a rollback and a capture of one name at once", _together)
    for f in (do, hold, full, late, late + "-waits"):
        if os.path.exists(f):
            os.remove(f)
    end()


def until(fn, secs=20):
    """Whether fn becomes true within secs."""
    stop = time.time() + secs
    while not fn():
        if time.time() > stop:
            return False
        time.sleep(0.05)
    return True


def rec_function(src, name):
    import re as _re
    m = _re.search(r"^%s\(\) \{.*?^\}\n" % _re.escape(name), src, _re.S | _re.M)
    if not m:
        raise AssertionError(f"no function {name} in bin/metacomputer")
    return m.group(0)


def rec_script(td, body, cfg=""):
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    lab = os.path.join(td, "lab")
    os.makedirs(os.path.join(lab, "recordings"), exist_ok=True)
    for sub in os.listdir(LAB):          # the checkout's own files (lib/ reads config/, browsers/, guests/ ... beside it)
        if sub not in ("recordings", "results", ".run", "logs", ".git") and not os.path.exists(os.path.join(lab, sub)):
            os.symlink(os.path.join(LAB, sub), os.path.join(lab, sub))
    # Every recording function the command has, whatever they are, and the lock one record start or stop holds (real, in
    # this test's own folder).
    funcs = (*re.findall(r"^(record_\w+)\(\) \{", src, re.M), "capture_gate", "guest_drop_recording", "proc_tree",
             "run_until", "do_record")
    locks = open(os.path.join(LAB, "scripts", "lib.sh")).read()
    return "\n".join([f'TD="{td}"', f'. "{LAB}/config/defaults.env"', cfg,
                      f'LAB_ROOT="{lab}"; RUN_DIR="{td}/run"; LOG_DIR="{td}/logs"; VM_NAME=t; PY="{PY}"; SELF=/bin/true',
                      f'GUEST_RUN_DIR=/home/u/metacomputer-runs; mkdir -p "$RUN_DIR" "$LOG_DIR"; MCOMP_LOCK_DIR="{td}/locks"',
                      REC_STUBS, *(rec_function(locks, f) for f in ("mc_lock_dir", "lock_fd_held", "lock_fd_take", "lock_hold",
                                                                    "vm_lock_name")),
                      *(rec_function(src, f) for f in funcs), body])


def record_cli_fix_checks():
    print("# record stop: every path blanks, the VM's copy goes, the sound too (review F7, F9, F10; audit 24)")
    if not shutil.which("ffmpeg"):
        print("SKIP record stop's blanking: no ffmpeg")
        return
    td = tempfile.mkdtemp(prefix="mcap-rec-", dir="/tmp")
    try:
        run = os.path.join(td, "run")
        os.makedirs(run, exist_ok=True)
        rec = os.path.join(td, "rec")
        os.makedirs(rec, exist_ok=True)
        video = os.path.join(td, "white.mp4")
        subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "color=white:s=64x64:d=6:r=10",
                        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100:duration=6", "-shortest",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", video], check=True, stdin=subprocess.DEVNULL)

        def shields(a, b):
            with open(os.path.join(run, secretmask.SHIELDS_FILE), "w") as fh:
                fh.write(json.dumps({"event": "start", "id": "z", "t": a, "window_id": 7}) + "\n")
                fh.write(json.dumps({"event": "end", "id": "z", "t": b, "window_id": 7}) + "\n")

        def luma(path, t):
            b = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", str(t), "-i", path, "-frames:v", "1",
                                "-f", "rawvideo", "-pix_fmt", "gray", "-"], capture_output=True).stdout
            return sum(b) / max(1, len(b))

        def loudness(path, a, b):
            r = subprocess.run(["ffmpeg", "-hide_banner", "-ss", str(a), "-t", str(b - a), "-i", path, "-af", "volumedetect",
                                "-vn", "-f", "null", "-"], capture_output=True, text=True)
            import re as _re
            m = _re.search(r"max_volume: (-?[0-9.]+|-inf) dB", r.stderr)
            return float(m.group(1)) if m and m.group(1) != "-inf" else -200.0

        env = dict(os.environ, MCOMP_RUN_DIR=run, MCOMP_EVENTS_DIR=os.path.join(td, "events"), FAKE_VIDEO=video)
        env.pop("MCOMP_CONFIG", None)

        def run_stop(state_text, extra=None, cfg="", body="do_record stop"):
            calls = os.path.join(td, "calls")
            if os.path.exists(calls):
                os.remove(calls)
            st = os.path.join(run, "manual-recording")
            if state_text is None:
                if os.path.exists(st):
                    os.remove(st)
            else:
                open(st, "w").write(state_text)
            r = subprocess.run(["/bin/bash", "-c", rec_script(td, body, cfg)], capture_output=True, text=True,
                               timeout=300, stdin=subprocess.DEVNULL, env=dict(env, **(extra or {})))
            return r, (open(calls).read() if os.path.exists(calls) else "")

        # Guest mode: blanked on the Mac (picture and sound), and the VM's own copy deleted.
        now = time.time()
        shields(now - 4, now - 3)
        state = f"name=g1\nmode=guest\ndir={rec}\nstarted={now - 6:.2f}\nfps=10\nquality=standard\n"
        r, calls = run_stop(state, {"REC_NAME": "g1", "FAKE_STOP": "guest"})
        out = os.path.join(rec, "g1.mp4")
        ok_file = os.path.exists(out)
        check("RECORD_TO=guest: the Mac's copy is blanked where a secret was on screen", r.returncode == 0 and ok_file
              and luma(out, 2.5) < 40 and luma(out, 5.5) > 200, (r.stderr[-300:], ok_file and luma(out, 2.5)))
        check("...the sound too, silent over the same stretch (audit 24)", ok_file and loudness(out, 2.2, 2.8) < -60
              and loudness(out, 4.8, 5.6) > -40, ok_file and (loudness(out, 2.2, 2.8), loudness(out, 4.8, 5.6)))
        check("...and the VM's own copy, which still held the key's pixels, is deleted (recordings --sync can't bring it "
              "back) (review F10)", "rm -f -- /home/u/metacomputer-runs/manual/g1.mp4" in calls, calls[-400:])
        # A recording this Mac has no record of: blanked all the same (its start from its length).
        now = time.time()
        shields(now - 4.5, now - 3.5)
        r, calls = run_stop(None, {"REC_NAME": "nost", "FAKE_STOP": "guest"})
        out = os.path.join(rec, "..", "lab", "recordings", "manual", "nost.mp4")
        found = [os.path.join(dp, f) for dp, _d, fs in os.walk(td) for f in fs if f == "nost.mp4"]
        check("a recording with no state file is blanked before it's saved (review F9)", r.returncode == 0 and found
              and luma(found[0], 2.5) < 40 and luma(found[0], 5.5) > 200 and "rm -f --" in calls,
              (r.stdout[-200:], r.stderr[-300:], found))
        # ...and its end is when the recorder stopped, not when the slow copy that follows ended (re-check R3).
        for f in found:
            os.remove(f)
        now = time.time()
        shields(now - 4.5, now - 3.5)
        r, calls = run_stop(None, {"REC_NAME": "nost", "FAKE_STOP": "guest", "FAKE_COPY_DELAY": "8"})
        found = [os.path.join(dp, f) for dp, _d, fs in os.walk(td) for f in fs if f == "nost.mp4"]
        check("a recording with no state file and a slow copy: the stretch is blanked where it was, not shifted by the "
              "copy's time (re-check R3)", r.returncode == 0 and found and luma(found[0], 2.0) < 40,
              (r.stderr[-300:], found and luma(found[0], 2.0)))
        # RECORD_TO=guest and a copy from the VM that failed part-way: checked and blanked like a whole one before it's
        # kept, whether this Mac started the recording or not. The VM's own copy, which has all of it, is quarantined.
        def cut_copy(name, sent, tracked, covered=True):
            """`record stop` of a recording whose copy ended with an error after SENT (bytes) had arrived: what's kept."""
            for old in (secretmask.QUARANTINE_FILE, "manual-recording"):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(os.path.join(run, old))
            part = os.path.join(td, "part.mp4")
            with open(part, "wb") as fh:
                fh.write(sent)
            t = time.time()
            shields(*((t - 11, t - 10.5) if covered else (t - 90, t - 80)))
            st = f"name={name}\nmode=guest\ndir={rec}\nstarted={t - 12:.2f}\nfps=5\nquality=standard\n" if tracked else None
            res, said_ = run_stop(st, {"REC_NAME": name, "FAKE_STOP": "guest", "FAKE_VIDEO": part}, cfg=f'RECORD_DIR="{rec}"',
                                  body='vm_copy_video() { echo "COPY $*" >> "$TD/calls"; cp "$FAKE_VIDEO" "$2"; return 1; }\n'
                                       "do_record stop")
            kept = os.path.join(rec, name + ".mp4")
            q = os.path.join(run, secretmask.QUARANTINE_FILE)
            return {"rc": res.returncode, "said": res.stderr[-500:], "calls": said_[-700:],
                    "luma": [luma(kept, x) for x in (1.2, 7)] if os.path.exists(kept) else None,
                    "left": sorted(n for n in os.listdir(rec) if name in n), "state": os.path.exists(os.path.join(run, "manual-recording")),
                    "quarantined": f"/home/u/metacomputer-runs/manual/{name}.mp4" in (open(q).read() if os.path.exists(q) else "")}

        fast = os.path.join(td, "fast.mp4")      # (as the VM's recorder makes them, its index first; noise: as much each second)
        subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                        "color=white:s=64x64:d=12:r=5,noise=alls=20:allf=t", "-c:v", "libx264", "-g", "5", "-pix_fmt", "yuv420p",
                        "-movflags", "+faststart", fast], check=True, stdin=subprocess.DEVNULL)
        whole = open(fast, "rb").read()
        for tracked in (True, False):
            mine = "one this Mac started" if tracked else "one it has no record of"
            t = "a" if tracked else "b"
            for what, sent, n in (("most of it", whole[:len(whole) * 3 // 4], "most"), ("all of it", whole, "all")):
                g = cut_copy(f"cut{n}{t}", sent, tracked)
                check(f"RECORD_TO=guest, {mine}, a copy that failed after {what} had arrived: what's kept is blanked where a "
                      "secret was on screen, and it still says the copy failed", g["rc"] != 0 and g["luma"] and g["luma"][0] < 40
                      and g["luma"][1] > 200 and "copy failed" in g["said"] and "reason=copy_failed" in g["calls"]
                      and not g["state"], g)
                check("...the VM's own copy, the only whole one, is quarantined there, not deleted", g["quarantined"]
                      and "rm -f --" not in g["calls"], g)
            g = cut_copy(f"cutfew{t}", whole[:600], tracked)
            check(f"...{mine}, too little arrived to blank: removed here, the VM's copy quarantined, and both are said",
                  g["rc"] != 0 and g["left"] == [] and g["quarantined"] and "was removed" in g["said"]
                  and "quarantined" in g["said"] and "is kept" not in g["said"] and "reason=not_blanked" in g["calls"]
                  and not g["state"], g)
            g = cut_copy(f"cutfree{t}", whole[:len(whole) * 3 // 4], tracked, covered=False)
            check(f"...{mine}, no secret was on screen: what arrived is kept as it is, and the VM's copy isn't quarantined",
                  g["rc"] != 0 and g["left"] == [f"cutfree{t}.mp4"] and g["luma"][0] > 200 and not g["quarantined"]
                  and "copy failed" in g["said"], g)
        # Host mode, no room to convert, and the .mkv can't be blanked: it's removed, and said so (never "kept").
        mkv = os.path.join(rec, "h1.mkv")
        open(mkv, "w").write("not a video")
        now = time.time()
        shields(now - 4, now - 3)
        dead = subprocess.Popen(["true"])
        dead.wait()
        state = (f"name=h1\nmode=host\ndir={rec}\npid={dead.pid}\nstarted={now - 6:.2f}\nfps=10\nquality=standard\n")
        r, calls = run_stop(state, {"REC_NAME": "h1"}, cfg="IMPORT_MIN_FREE_GB=999999")
        last = [x for x in r.stderr.splitlines() if x.startswith("DIE ")]
        sweep_src = rec_function(open(os.path.join(LAB, "bin", "metacomputer")).read(), "capture_sweep")
        rr = subprocess.run(["/bin/bash", "-c", 'warn() { echo "WARN $*" >&2; }\nuser_tty() { return 1; }\n'
                             'capture_gate() { return 4; }\n' + sweep_src + 'capture_sweep /tmp/x; echo "RC=$?"'],
                            capture_output=True, text=True, timeout=30)
        check("capture_sweep: a sweep that can't be made (the hub unreachable, the record unreadable) fails the copy, "
              "never a warning and success (re-check R2)", "RC=0" not in rr.stdout and "RC=" in rr.stdout, rr.stdout + rr.stderr)
        check("RECORD_TO=host: a .mkv that wasn't converted and couldn't be blanked is removed, and the message says so, "
              "never that it's kept (review F7)", r.returncode != 0 and not os.path.exists(mkv) and last
              and "was removed" in last[-1] and "is kept" not in last[-1] and "not_blanked" in calls, (r.stderr[-400:], calls[-300:]))
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print("# the hub's own record of a shield, when its file can't be written (audit 25)")
    run_c = os.path.join(TD, "runc")
    os.makedirs(os.path.join(run_c, secretmask.SHIELDS_FILE), exist_ok=True)   # a folder where the file goes
    rc_hub = Running(MCOMP_RUN_DIR=run_c, MCOMP_VM_NAME="captestc")
    try:
        hc = mcomp_sdk.Hub(env=dict(rc_hub.env), kind="sdk", timeout=30).connect()
        t0 = time.time()
        read(hc, "get_window_state", {"pid": 50, "window_id": W_CONSOLE, "include_screenshot": False})
        hc.close()
        mp4 = os.path.join(TD, "rec25.mp4")
        subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "color=white:s=64x64:d=4:r=10",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", mp4], check=True, stdin=subprocess.DEVNULL)
        r = subprocess.run([PY, os.path.join(LAB, "lib", "recording.py"), "blank", mp4, "--shields",
                            os.path.join(TD, "no-such-record.jsonl"), "--started", str(t0 - 1), "--ended", str(t0 + 3)],
                           capture_output=True, text=True, env=dict(rc_hub.env))
        b = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", "1.5", "-i", mp4, "-frames:v", "1",
                            "-f", "rawvideo", "-pix_fmt", "gray", "-"], capture_output=True).stdout
        check("a shield the hub couldn't write down still blanks the recording (recording.py blank asks the hub)",
              r.returncode == 0 and "blanked" in r.stdout and sum(b) / max(1, len(b)) < 40, (r.stderr[-300:], r.stdout))
    finally:
        rc_hub.stop()


# --- the labels an agent gives its own sessions -----------------------------------------------------------------------
OWN_LABELS = ("checkout-flow-2026-12-28-run3", "mcomp-20261228-101010-checkout", "run.checkout-2026-12-28-flow-b7")


def own_label_checks():
    print("# the labels an agent gives its own sessions and cursors: its own words, never taken for a secret by a guess")
    names = secretmask.own_names([*OWN_LABELS, AKID])

    def found(msg, names=names, **how):
        return secretmask.find_values(msg, strong=True, names=names, **how)
    said = [({"session": x, "state": "active"}, f"session '{x}' has ended", f"session={x} state=ending",
             f"Secret key\n{x}", f"https://a.example/?s=%3D{x}") for x in OWN_LABELS]
    check("a label the hub was told of isn't a long random string, nor a labelled secret, wherever an answer repeats it "
          "(without being told, each is one)", not any(found(m, words_ok=w) for ms in said for m in ms for w in (False, True))
          and all(found(m, names=None) for ms in said for m in ms), [found(m) for ms in said for m in ms])
    check("...only as the whole label: a longer string with one in it, and a part of one on its own, are judged as ever",
          len(found(f"{OWN_LABELS[0]}-{UNLABELLED}")) == 1 and len(found(OWN_LABELS[2][len("run."):])) == 1,
          (found(f"{OWN_LABELS[0]}-{UNLABELLED}"), found(OWN_LABELS[2][len("run."):])))
    check("...and a known format is one whatever the hub was told, as is a random string nobody told it of",
          set(found({"session": AKID, "x": UNLABELLED})) == {AKID, UNLABELLED}, found({"session": AKID, "x": UNLABELLED}))

    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st.know_labels(OWN_LABELS)
    st.begin(None, None, 600)
    msg = {"result": {"structuredContent": {"sessions": [{"session": x} for x in OWN_LABELS]}}}
    n, _made, _new = st.mask_message(msg, None, 1, None)
    clean = n == 0 and all(x in dumps(msg) for x in OWN_LABELS) and not st.displays
    box = ["\n".join(OWN_LABELS)]
    st.mask_texts(box, strong=True, words_ok=False)
    check("the hub's masks pass over them too, in a message (no window goes on display) and in a command's output",
          clean and all(x in box[0] for x in OWN_LABELS), (dumps(msg), box))
    st.register(OWN_LABELS[0], 9, 1, None, "a value from the field")
    msg = {"result": {"structuredContent": {"sessions": [{"session": x} for x in OWN_LABELS]}}}
    st.mask_message(msg, None, 1, None)
    check("...but a value the hub holds is masked, label or not", OWN_LABELS[0] not in dumps(msg) and OWN_LABELS[1] in
          dumps(msg), dumps(msg))

    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    many = [f"checkout-flow-2026-12-28-run{i:04d}" for i in range(secretmask.MAX_LABELS + 44)]
    for x in many:
        st.know_labels([x, many[0], 7, None, "short", "x" * 65])
    left = [x for x in many if not secretmask.find_values([x], strong=True, names=st.names)]
    check(f"at most {secretmask.MAX_LABELS} labels are kept, the least recently used going first; none longer than a "
          "label can be", left == [many[0], *many[-(secretmask.MAX_LABELS - 1):]]
          and sum(len(v) for v in st.names.values()) == secretmask.MAX_LABELS, (len(left), left[:3], len(st.names)))

    base_world()
    r = Running()
    h = None
    try:
        h = mcomp_sdk.Hub(env=dict(r.env), kind="sdk", timeout=60).connect()
        read(h, "list_windows", {})
        r.hub.capture.begin(W_PLAIN, None, 600)         # (every answer from no one window is checked at full strength)
        step = "nightly-2026-12-28-step-flow-9b"
        got = [read(h, "start_session", {"session": OWN_LABELS[0]}), read(h, "get_session", {"session": OWN_LABELS[0]}),
               read(h, "run_steps", {"session": OWN_LABELS[1], "steps": [
                   {"tool": "press_key", "args": {"key": "Shift_L", "session": step}}]}),
               read(h, "list_sessions", {}), read(h, "end_session", {"session": OWN_LABELS[2]})]
        texts = [dumps(x.raw) for x in got]
        check("in the hub, while a shield is on: the driver's answers name the sessions as the agent did, a batch's own "
              "and its steps' too, and no window goes on display",
              OWN_LABELS[0] in texts[0] and OWN_LABELS[0] in texts[1]
              and all(x in texts[3] for x in (*OWN_LABELS[:2], step)) and OWN_LABELS[2] in texts[4]
              and secretmask.OPEN not in "".join(texts) and not r.hub.capture.displays,
              (texts, dict(r.hub.capture.displays)))
        shot = read(h, "get_window_state", {"window_id": W_TERM, "pid": 52})
        check("...so another window's screenshot still comes", len(shot.images) == 1, dumps(shot.raw)[:400])
        world(sessions=[UNLABELLED])
        got = read(h, "list_sessions", {})
        check("...and a random string no call named a session by is masked there, and shields every window",
              UNLABELLED not in dumps(got.raw) and OWN_LABELS[0] in dumps(got.raw) and None in r.hub.capture.displays,
              dumps(got.raw)[:400])
    finally:
        if h is not None:
            h.close()
        r.stop()
        world(sessions=[])
def shields_record_checks():
    """The hub's record of when a window showed a secret (RUN_DIR/capture-shields.jsonl): it says since when it's whole,
    and keeps what a recording that isn't finished needs (lib/secretmask.py; lib/recording.py covered)."""
    print("# the record of what was on screen: since when it's whole, and how long it's kept")
    import argparse
    import recording
    day, start = 86400.0, 1_700_000_000.0
    t = [start]
    runs = []

    def hub(run=None):
        """A hub's state, with a record of its own (or another's: RUN)."""
        if run is None:
            run = os.path.join(TD, f"run-record{len(runs)}")
            runs.append(run)
        st = secretmask.CaptureState("t", run, None, clock=lambda: t[0])
        return st, os.path.join(run, secretmask.SHIELDS_FILE)

    def on(st, window=7):
        st.displays[window] = {"since": t[0]}
        st._sync_shields()

    def off(st, window=7):
        st.displays.pop(window)
        st._sync_shields()

    def shown(st, at, seconds=10, window=7):
        t[0] = at
        on(st, window)
        t[0] = at + seconds
        off(st, window)

    def read(path):
        with open(path) as f:
            return [json.loads(line) for line in f]

    def starts(path):
        return [r["t"] for r in read(path) if r["event"] == "start"]

    def recorded(path, started, ended):
        """What recording.py blank would make black of a recording between these two."""
        return recording.covered(argparse.Namespace(file="", started=started, ended=ended, uncertain=0.0, shields=path,
                                                    from_duration=False))

    saved = os.environ.get("MCOMP_RUN_DIR")
    os.environ["MCOMP_RUN_DIR"] = os.path.join(TD, "run-record-none")      # (no hub to ask: the record alone)
    try:
        st, path = hub()
        none = secretmask.recorded_since(path), recorded(path, start, start + 60)
        shown(st, start + 20)
        check("a record says since when it's whole: a new one from the start", none == (0.0, ([], False))
              and [r["event"] for r in read(path)] == ["whole", "start", "end"] and secretmask.recorded_since(path) == 0
              and recorded(path, start, start + 60) == ([(18.0, 32.0)], False) and os.stat(path).st_mode & 0o777 == 0o600,
              (none, read(path), recorded(path, start, start + 60)))

        # It can't be written for a while (something else is in its place), and a window shows a secret meanwhile.
        os.rename(path, path + ".kept")
        os.mkdir(path)
        shown(st, start + 100)
        t[0] = start + 200
        on(st, 8)
        failed = st.record_ok
        os.rmdir(path)
        os.rename(path + ".kept", path)
        shown(st, start + 300, window=9)
        got = recorded(path, start + 90, start + 400), recorded(path, start + 305, start + 330)
        check("after a write that failed it's whole only from the next one on: a recording begun before that is covered "
              "whole, one begun since goes by it, and a window still on display is in it", failed is False
              and secretmask.recorded_since(path) == start + 300 and got[0][1] is True and got[1][1] is False
              and start + 200 in starts(path) and start + 100 not in starts(path), (got, read(path)))

        # ...and that hub ends before it can write again: the file says so itself.
        st, path = hub()
        shown(st, start)
        os.chmod(path, 0o400)
        shown(st, start + 100)
        os.chmod(path, 0o600)
        del st
        unsaid = recorded(path, start + 90, start + 200)
        shown(hub(os.path.dirname(path))[0], start + 300, window=9)
        check("...also when that hub ended first: until another writes it nothing is known of it, and since then it's whole "
              "from there on", unsaid == ([], True) and secretmask.recorded_since(path) == start + 300
              and recorded(path, start + 250, start + 400)[1] is True and recorded(path, start + 303, start + 400)[1] is False,
              (unsaid, read(path)))

        st, path = hub()
        shown(st, start)
        t[0] = start + 50
        on(st, 8)
        os.remove(path)
        shown(st, start + 60, window=9)
        check("one that's gone while its hub runs is begun again: whole from then on, with what's on display now",
              secretmask.recorded_since(path) == start + 60 and starts(path) == [start + 50, start + 60], read(path))

        st, path = hub()
        shown(st, start)
        with open(path, "a") as f:
            f.write('{"event": "end", "id": "x')                           # (the Mac went down in the middle of a line)
        shown(hub(os.path.dirname(path))[0], start + 60, window=9)
        lines = open(path).read().splitlines()
        check("a line that was cut short takes nothing with it: the next one starts its own", len(lines) == 6
              and [json.loads(x)["event"] for x in lines[4:]] == ["start", "end"]
              and recorded(path, start, start + 100) == ([(0.0, 12.0), (58.0, 72.0)], False), lines)

        # Once it's long, what's old leaves it, and it says so; never what a recording that isn't finished needs.
        got = {}
        for name, state, kept, since in (
                ("no recording", None, [3 * day - 5, 5 * day], 3 * day),
                ("one started two days earlier", f"name=r\nmode=host\nstarted={start + 1.5 * day:.2f}\n",
                 [2 * day, 3 * day - 5, 5 * day], 1.5 * day - 300),
                ("one whose start isn't known", f"name=r\nmode=guest\nstarted=auto\nstopping={start + 2.5 * day}\n"
                 f"ended={start + 2.5 * day:.2f}\n", [2 * day, 3 * day - 5, 5 * day], 1.5 * day - 300)):
            st, path = hub()
            shown(st, start)
            shown(st, start + 2 * day)
            shown(st, start + 3 * day - 5)                                 # (open when two days ago began: all of it stays)
            if state:
                with open(os.path.join(os.path.dirname(path), secretmask.RECORDING_STATE), "w") as f:
                    f.write(state)
            st._prune_at = 1
            shown(st, start + 5 * day)
            got[name] = ([x - start for x in starts(path)], secretmask.recorded_since(path) - start)
            if got[name] != (kept, since):
                got[name] += ("expected", kept, since)
        check("what's older than two days leaves it, unless a recording that isn't finished needs it, and it says since when "
              "it's whole then", all(len(v) == 2 for v in got.values()), got)
        st, path = hub()
        shown(st, start)
        shown(st, start + 15 * day)
        with open(os.path.join(os.path.dirname(path), secretmask.RECORDING_STATE), "w") as f:
            f.write(f"name=r\nmode=host\nstarted={start - day}\n")
        st._prune_at = 1
        shown(st, start + 40 * day)
        check("...thirty days at the most: a recording older than that is covered whole", secretmask.recorded_since(path)
              == start + 10 * day and starts(path) == [start + 15 * day, start + 40 * day]
              and recorded(path, start - day, start + 60) == ([], True), read(path))
        size = os.path.getsize(path)
        shown(st, start + 40 * day + 60)
        check("...and it's looked through again only once it has grown", os.path.getsize(path) > size
              and st._prune_at > 200_000, (size, st._prune_at))

        # A hub that went away with a window still on display: that goes on counting for a while, past the cut too.
        gone = secretmask.BEAT_GRACE_S + secretmask.PREROLL_S
        st, path = hub()
        shown(st, start)
        t[0] = start + 3 * day - gone - 1                                  # (one whose time is over when the cut comes)
        on(st, 8)
        st, _ = hub(os.path.dirname(path))
        t[0] = start + 3 * day - 20
        on(st, 9)
        st, _ = hub(os.path.dirname(path))
        st._prune_at = 1
        shown(st, start + 5 * day)
        got = [x - start for x in starts(path)], recorded(path, start + 3 * day + 5, start + 3 * day + 600)
        check("a window whose hub went away while it was on display stays in it as long as it counts",
              got == ([3 * day - 20, 5 * day], ([(0.0, gone - 20 + 2 - 5.0)], False)), got)

        # An earlier version's says nothing of since when: at least the two days before it was last written, less the time
        # such a window counts (it was cut away with the rest).
        old = os.path.join(TD, "run-record-old.jsonl")

        def earlier(*lines):
            with open(old, "w") as f:
                f.writelines(json.dumps(dict(zip(("event", "id", "t"), x))) + "\n" for x in lines)
            os.utime(old, (start, start))
            return secretmask.recorded_since(old) - start
        got = (earlier(("start", "a", start - 60), ("end", "a", start - 50)),
               earlier(("start", "a", start - 9 * day), ("end", "a", start - 8 * day), ("start", "b", start - 60)),
               earlier(("end", "a", start - day), ("start", "b", start - 60)))
        check("one of an earlier version goes back two days from its last line, further as far as it holds an end, and not "
              "past an end whose beginning was cut away", got == (gone - 2 * day, gone - 8 * day, -day), got)
        os.chmod(old, 0)
        check("one that can't be read: the whole recording is covered", recorded(old, start, start + 60) == ([], True))
    finally:
        os.environ.pop("MCOMP_RUN_DIR") if saved is None else os.environ.__setitem__("MCOMP_RUN_DIR", saved)


def copied_media_checks():
    """The check of a copy from the computer (lib/capture_gate.py media_in_spans): a video is judged by the whole time it
    was recorded, from its length before its time to it, and what's left out is named with why."""
    print("# a copied video is judged by the whole time it was recorded, not only by when it ended")
    import io
    import tarfile
    import capture_gate
    if not (shutil.which("ffmpeg") and shutil.which("ffprobe")):
        print("SKIP copied videos: no ffmpeg")
        return
    run, src, top = (os.path.join(TD, d) for d in ("run-media", "media-src", "media-copy"))
    for d in (run, src, top):
        os.makedirs(d)
    env, now = {"MCOMP_RUN_DIR": run, "MCOMP_MCP_HUB": "on"}, time.time()
    gate, png = os.path.join(LAB, "lib", "capture_gate.py"), b"\x89PNG\r\n\x1a\nxxxx"

    def shown(*spans):
        """A window showed a secret from A to B seconds ago (each)."""
        with open(os.path.join(run, secretmask.SHIELDS_FILE), "w") as f:
            for i, (a, b) in enumerate(spans):
                for event, t in (("start", a), ("end", b)):
                    f.write(json.dumps({"event": event, "id": f"m{i}", "t": now - t, "window_id": 7}) + "\n")

    def video(name, *how, pipe=False):
        """A minute of video, a frame a second."""
        with open(os.path.join(src, name), "wb") as out:
            subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
                            "color=white:s=64x64:r=1:d=60", *how, "pipe:1" if pipe else out.name], check=True, stdout=out)

    def copied(name, ended=100, data=None):
        """The copy holds one file: this one, last written `ended` seconds ago."""
        for f in os.listdir(top):
            os.unlink(os.path.join(top, f))
        p = os.path.join(top, name)
        with open(p, "wb") as f:
            f.write(open(os.path.join(src, name), "rb").read() if data is None else data)
        os.utime(p, (now - ended, now - ended))
        return p

    def sweep(*args, **more):
        return subprocess.run([PY, gate, "media-sweep", top, *args], env=dict(os.environ, MCOMP_RUN_DIR=run, **more),
                              capture_output=True, text=True)

    x264 = ("-c:v", "libx264", "-pix_fmt", "yuv420p")
    for name, how in (("a.mp4", x264), ("a.mkv", x264), ("a.avi", x264), ("a.ts", x264), ("a.gif", ())):
        video(name, *how)
    video("piped.mkv", *x264, "-f", "matroska", pipe=True)
    video("moving.png", "-f", "apng")
    got = {}
    for name in ("a.mp4", "a.mkv", "a.avi", "a.ts", "a.gif"):
        p = copied(name)                                             # recorded from 160 to 100 seconds ago
        got[name] = []
        for spans in ((140, 130),), ((300, 200),), ((60, 50),):
            shown(*spans)
            got[name].append(capture_gate.media_in_spans(top, env) == [p])
    check("a video that was being recorded while a window showed a secret is found, though it ended well after; one that "
          "began after that, or ended before it, isn't", all(v == [True, False, False] for v in got.values()), got)
    got = {}
    for name, data in (("piped.mkv", None), ("moving.png", None), ("cut.mp4", open(os.path.join(src, "a.mp4"), "rb").read()[:900])):
        p = copied(name, data=data)
        got[name] = []
        for spans in ((9000, 8900),), ((60, 50),):
            shown(*spans)
            got[name].append(capture_gate.media_in_spans(top, env) == [p])
    check("a video whose length can't be read is found when a window had shown a secret at any time before it ended",
          all(v == [True, False] for v in got.values()), got)

    # ffprobe is asked only about what is a video by its bytes, told its format; not at all when nothing depends on it.
    real, seen, bindir = shutil.which("ffprobe"), os.path.join(TD, "probed"), os.path.join(TD, "media-bin")
    os.makedirs(bindir)
    with open(os.path.join(bindir, "ffprobe"), "w") as f:
        f.write(f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> '{seen}'\n[ ! -e '{seen}.hang' ] || exec sleep 60\nexec '{real}' \"$@\"\n")
    os.chmod(f.name, 0o755)
    path = os.environ["PATH"]
    os.environ["PATH"] = bindir + os.pathsep + path
    try:
        copied("a.mp4")
        for name, data in (("notes.mp4", b"Minutes of the meeting\n" * 40), ("page.mkv", b"<!DOCTYPE html>" * 40),
                           ("still.heic", b"\0\0\0\x18ftypheic" + b"\0" * 400), ("shot.png", png)):
            open(os.path.join(top, name), "wb").write(data)
            os.utime(os.path.join(top, name), (now - 100, now - 100))
        shown((60, 50))
        none = capture_gate.media_in_spans(top, env) == [] and not os.path.exists(seen)
        shown((300, 200))
        hits = capture_gate.media_in_spans(top, env)
        asked = open(seen).read().splitlines() if os.path.exists(seen) else []
        check("ffprobe is asked only about a file that is a video by its bytes, whatever the others are called, and told "
              "its format; and only when a window had shown a secret before it ended", none and hits == []
              and len(asked) == 1 and asked[0].endswith("a.mp4") and "-f mov " in asked[0], (none, hits, asked))

        # What ffprobe can't say in time, or because it isn't here: left out of a new copy. What this Mac has already isn't
        # deleted for it (it may be all that's left of it): the check names it, and fails.
        why = {}
        p = copied("a.mp4")
        open(seen + ".hang", "w").close()
        saved, capture_gate.PROBE_S = capture_gate.PROBE_S, 0.5
        t0 = time.time()
        try:
            hits = capture_gate.media_in_spans(top, env, why=why)
        finally:
            capture_gate.PROBE_S = saved
        check("a video ffprobe takes too long over is given up on: left out of a new copy, with the reason",
              hits == [p] and "too long" in why.get(p, "") and time.time() - t0 < 30, (hits, why, time.time() - t0))
        os.remove(seen + ".hang")

        def timed(*args):
            """media-sweep, with half a second for a video and one for all of them; the stand-in never answers for
            those called slow."""
            saved, was = (capture_gate.PROBE_S, capture_gate.PROBE_ALL_S), os.environ.get("MCOMP_RUN_DIR")
            capture_gate.PROBE_S, capture_gate.PROBE_ALL_S = 0.5, 1.0
            os.environ["MCOMP_RUN_DIR"], err = run, io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    rc = capture_gate.main(["media-sweep", top, "--remove", *args])
            finally:
                capture_gate.PROBE_S, capture_gate.PROBE_ALL_S = saved
                os.environ.pop("MCOMP_RUN_DIR") if was is None else os.environ.__setitem__("MCOMP_RUN_DIR", was)
            return rc, sorted(f for _d, _s, fs in os.walk(top) for f in fs), err.getvalue()

        with open(os.path.join(bindir, "ffprobe"), "w") as f:
            f.write(f"#!/bin/bash\ncase \"$*\" in *slow*) exec sleep 60 ;; esac\nexec '{real}' \"$@\"\n")
        got = {}
        for args in (), ("--all-if-unknown",):
            shutil.rmtree(os.path.join(top, "turn-2"), ignore_errors=True)
            copied("a.mp4")
            os.makedirs(os.path.join(top, "turn-2"))
            for name, src_, ago in (("slow1.mp4", "a.mp4", 100), ("slow2.mp4", "a.mp4", 100), ("turn-2/late.mp4", "a.mp4", 100),
                                    ("turn-2/shown.png", "", 250), ("turn-2/other.png", "", 400)):
                q = os.path.join(top, name)
                with open(q, "wb") as f:
                    f.write(open(os.path.join(src, src_), "rb").read() if src_ else png)
                os.utime(q, (now - ago, now - ago))
            got[args] = timed(*args)
        rest = ["a.mp4", "late.mp4", "other.png", "slow1.mp4", "slow2.mp4"]
        check("what this Mac has already: once a few videos have used up the time to read lengths, no video goes for it. Each "
              "one it can't tell stays and is named with why, and the check fails; what a window did show goes",
              all(v[0] == 4 and v[1] == rest and "slow1.mp4 (reading how long" in v[2] and "turn-2/late.mp4 (reading how long"
                  in v[2] and "turn-2/shown.png (made while" in v[2] for v in got.values()), got)
        for name in ("slow1.mp4", "slow2.mp4"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(top, name))
        got = timed("--all-if-unknown")
        check("...and once there's time for them again, the check passes, and they're still there",
              got[:2] == (0, ["a.mp4", "late.mp4", "other.png"]), got)
        shutil.rmtree(os.path.join(top, "turn-2"))
        said = {}
        for name, text in (("it doesn't run", "exit 1\n"), ("this file ends it", f"case \"$*\" in *a.mp4) kill -SEGV $$ ;; esac\n"
                                                                                f"exec '{real}' \"$@\"\n")):
            with open(os.path.join(bindir, "ffprobe"), "w") as f:
                f.write("#!/bin/bash\n" + text)
            why = {}
            said[name] = capture_gate.media_in_spans(top, env, why=why), why.get(p, "")
        check("...and one that ffprobe fails on: the reason says whether ffprobe doesn't run at all, or can't read this one",
              all(v[0] == [p] for v in said.values()) and "doesn't run on this Mac" in said["it doesn't run"][1]
              and "its length can't be read" in said["this file ends it"][1], said)
        os.environ["PATH"] = "/usr/bin:/bin"
        why = {}
        hits = capture_gate.media_in_spans(top, env, why=why)
        check("...and without ffprobe too", hits == [p] and "ffprobe" in why.get(p, ""), (hits, why))
        got = {}
        for args in ("--remove",), ("--remove", "--all-if-unknown"):
            r = sweep(*args)
            got[args] = r.returncode, os.path.exists(p), "a.mp4 (ffprobe" in r.stderr, r.stderr
        check("...but one the Mac already had stays, in a task's copy too, and the check fails",
              all(v[:3] == (4, True, True) for v in got.values()), got)
        buf, dest = io.BytesIO(), os.path.join(TD, "gi-no-ffprobe")
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, data in (("./clip.mp4", open(os.path.join(src, "a.mp4"), "rb").read()), ("./shot.png", png),
                               ("./action.json", b"{}")):
                ti = tarfile.TarInfo(name)
                ti.size, ti.mtime = len(data), now - 100
                tf.addfile(ti, io.BytesIO(data))
        r = subprocess.run([PY, os.path.join(LAB, "lib", "guest_import.py"), dest, "--sweep-media"], input=buf.getvalue(),
                           capture_output=True, env=dict(os.environ, MCOMP_RUN_DIR=run))
        check("...and a new copy goes on without the one it can't tell, never without what's beside it (the computer chooses "
              "what a video costs ffprobe)", r.returncode == 0 and sorted(os.listdir(dest)) == ["action.json", "shot.png"]
              and b"clip.mp4 (ffprobe" in r.stderr, (r.returncode, os.listdir(dest), r.stderr))
    finally:
        os.environ["PATH"] = path

    # By name, with the reason, wherever something is left out.
    buf, shot = io.BytesIO(), now - 135
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, mt in (("./turn-1/clip.mp4", open(os.path.join(src, "a.mp4"), "rb").read(), now - 100),
                               ("./turn-1/live.mkv", open(os.path.join(src, "piped.mkv"), "rb").read(), now - 100),
                               ("./turn-1/shot.png", png, shot), ("./turn-1/action.json", b"{}", shot)):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime = len(data), mt
            tf.addfile(ti, io.BytesIO(data))
    shown((140, 130))
    dest = os.path.join(TD, "gi-named")
    r = subprocess.run([PY, os.path.join(LAB, "lib", "guest_import.py"), dest, "--sweep-media"], input=buf.getvalue(),
                       capture_output=True, env=dict(os.environ, MCOMP_RUN_DIR=run))
    said = {w[0]: w[1] for w in re.findall(r"^  (\S+) \((.*)\)$", r.stderr.decode(), re.M)}
    check("a copy from the computer: the recording and the picture stay out, each named with why; the rest lands",
          r.returncode == 0 and [f for _d, _s, fs in os.walk(dest) for f in fs] == ["action.json"]
          and set(said) == {"turn-1/clip.mp4", "turn-1/live.mkv", "turn-1/shot.png"}
          and "recorded" in said["turn-1/clip.mp4"] and "length can't be read" in said["turn-1/live.mkv"],
          (r.returncode, said, r.stderr[-600:]))
    p = copied("a.mp4")
    r = sweep()
    named = "a.mp4 (" in r.stderr
    r2 = sweep("--remove")
    check("media-sweep names it with why too, listing it (exit 3) and removing it", r.returncode == 3 and named
          and r.stdout.split() == [p] and r2.returncode == 0 and "a.mp4 (" in r2.stderr and not os.path.exists(p),
          (r.returncode, r.stderr, r2.returncode, r2.stderr))

    # What can't be read isn't "nothing found".
    p, shut = copied("shot.png", ended=135, data=png), os.path.join(top, "shut")
    os.mkdir(shut)
    open(os.path.join(shut, "b.png"), "wb").write(png)
    os.chmod(shut, 0)
    try:
        r = sweep("--remove")
        check("a folder that can't be read: whether it holds one can't be told (exit 4), and nothing is removed",
              r.returncode == 4 and os.path.exists(p), (r.returncode, r.stderr))
        r = sweep("--remove", "--all-if-unknown")
        check("...with --all-if-unknown every picture and video that can be is", r.returncode == 4 and not os.path.exists(p),
              (r.returncode, r.stderr))
    finally:
        os.chmod(shut, 0o755)
    shutil.rmtree(shut)
    p = copied("shot.png", data=png)
    saved, err = capture_gate.all_spans, io.StringIO()

    def broken(_env=None):
        raise TypeError("a stretch that isn't two numbers")
    capture_gate.all_spans = broken
    try:
        with contextlib.redirect_stderr(err):
            rc = capture_gate.main(["media-sweep", top, "--remove", "--all-if-unknown"])
    finally:
        capture_gate.all_spans = saved
    check("...and when the check fails in a way nobody thought of", rc == 4 and not os.path.exists(p)
          and "isn't two numbers" not in err.getvalue(), (rc, err.getvalue()))

    # The kinds, by their first bytes; a GIF by whether it moves.
    def gif(pictures, shown=None, end=b"\x3b"):
        data = b"GIF89a\x02\0\x02\0\x80\0\0" + b"\0\0\0\xff\xff\xff" + b"\x21\xff\x0bNETSCAPE2.0\x03\x01\0\0\0"
        for _ in range(pictures):
            if shown is not None:
                data += b"\x21\xf9\x04\0" + shown.to_bytes(2, "little") + b"\0\0"
            data += b"\x2c\0\0\0\0\x02\0\x02\0\0" + b"\x02\x02\x4c\x01\0"
        return data + end
    kinds = {}
    for name, data in (("png", png), ("jpeg", b"\xff\xd8\xff\xe0" + b"\0" * 20), ("heic", b"\0\0\0\x18ftypheic"),
                       ("avif", b"\0\0\0\x18ftypavif"), ("webp", b"RIFF\x10\0\0\0WEBPVP8 " + b"\0" * 12),
                       ("webp moving", b"RIFF\x10\0\0\0WEBPVP8X\x0a\0\0\0\x02" + b"\0" * 9),
                       ("png moving", png[:8] + b"\0\0\0\x0dIHDR" + b"\0" * 17 + b"\0\0\0\x08acTL" + b"\0" * 12 + b"IDAT"),
                       ("png that says acTL later", png[:8] + b"\0\0\0\x0dIHDR" + b"\0" * 17 + b"\0\0\0\x08IDATacTL"),
                       ("avif moving", b"\0\0\0\x18ftypavis"), ("mov", b"\0\0\0\x14ftypqt  "), ("webm", b"\x1aE\xdf\xa3"),
                       ("flv", b"FLV\x01\x05"), ("ogv", b"OggS\0\x02"), ("wmv", b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"),
                       ("mpg", b"\0\0\x01\xba"), ("h264", b"\0\0\0\x01\x67\x42"), ("m2ts", (b"\0" * 4 + b"G" + b"\0" * 187) * 8),
                       ("gif", gif(1)), ("gif shown for no time", gif(1, 0)), ("gif without an end", gif(1, end=b"")),
                       ("gif shown for a while", gif(1, 3000)), ("gif moving", gif(2)), ("gif cut short", gif(1)[:-4]),
                       ("gif of no picture", gif(0)), ("gif with what nobody knows", gif(1, end=b"\x99\x3b")),
                       ("text", b"Good things\n" * 90), ("empty", b""), ("wav", b"RIFF\x10\0\0\0WAVEfmt ")):
        with open(os.path.join(top, "k"), "wb") as f:
            f.write(data)
        kinds[name] = capture_gate.media_kind(f.name)
    pic = capture_gate.PICTURE
    check("pictures, videos and what is neither, told by their bytes",
          kinds == {"png": pic, "jpeg": pic, "heic": pic, "avif": pic, "webp": pic, "webp moving": "", "png moving": "",
                    "png that says acTL later": pic, "avif moving": "mov", "mov": "mov", "webm": "matroska", "flv": "flv",
                    "ogv": "ogg", "wmv": "asf", "mpg": "mpeg", "h264": "", "m2ts": "mpegts", "text": None, "empty": None,
                    "wav": None, "gif": pic, "gif shown for no time": pic, "gif without an end": pic,
                    "gif shown for a while": "gif", "gif moving": "gif", "gif cut short": "gif", "gif of no picture": "gif",
                    "gif with what nobody knows": "gif"}, kinds)
    got = {}
    for name, more in (("one long block", b"\x21\xfe" + b"\x01x" * 40 + b"\0"), ("many empty blocks", b"\x21\xfe\0" * 40)):
        with open(os.path.join(top, "k"), "wb") as f:
            f.write(gif(1, end=more + b"\x3b"))
        saved, capture_gate.GIF_PIECES = capture_gate.GIF_PIECES, 40
        try:
            got[name] = [capture_gate.media_kind(f.name)]
        finally:
            capture_gate.GIF_PIECES = saved
        got[name].append(capture_gate.media_kind(f.name))
        os.unlink(f.name)
    check("...a GIF is gone through only so far, whatever its blocks hold", all(x == ["gif", pic] for x in got.values()), got)
    shown((140, 130))
    got = {}
    for name, data, ended in (("one.gif", gif(1), 100), ("then.gif", gif(1), 135), ("moves.gif", gif(2), 100)):
        p, why = copied(name, ended=ended, data=data), {}
        got[name] = capture_gate.media_in_spans(top, env, why=why) == [p], why.get(p, "")
        os.unlink(p)
    check("an old GIF of one picture isn't taken for a video whose length can't be read; one made meanwhile, or that moves, "
          "is still judged", got["one.gif"] == (False, "") and got["then.gif"][1] == "made while a window showed a secret"
          and "length can't be read" in got["moves.gif"][1], got)


def main():
    procs = []
    try:
        detector_checks()
        safe("what must be masked and what must not", false_positive_checks)
        safe("a key after a backslash or a code", after_code_checks)
        safe("one value that starts inside another", overlap_checks)
        misc_checks()
        unit_fix_checks()
        bin_ = os.environ.get("MCOMP_VAULT_TEST_BIN")
        if not bin_:
            bin_ = os.path.join(TD, "bin", "mcomp-vault-test")
            b = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--test", bin_], capture_output=True, text=True)
            check("build: the vault's test binary", b.returncode == 0, b.stderr[-800:])
        setup_driver()
        safe("the labels an agent gives its own sessions", own_label_checks)
        v = Vault(bin_)
        store, deploy = vault_setup(v)
        v.start_unlock()
        procs.append(v.unlock)
        rc, out = v.tty(["rule", "add", "capture", "--site", "https://more.example.com", "--names", "proj/M_*", "--to", "keys"],
                        [("Rule ", None)])
        sites = json.load(open(os.path.join(VDIR, "capture-sites.json")))["sites"]
        check("rule add capture while unlocked: confirmed in macOS's dialog (the test build's stand-in), the sites updated",
              rc == 0 and "https://more.example.com" in sites and "capture rule" in v.unlock.text(), out[-300:])
        names = [f"long{i}/" + "N" * 60 + "_*" for i in range(16)]
        rc, out = v.tty(["rule", "add", "capture", "--site", "https://more.example.com", *sum((["--names", n] for n in names), []), "--to", "keys",
                         "--passphrase"], [("Vault passphrase", PASS + "\n")])
        info = v.run("capture-info").stdout
        check("a capture rule is shown whole, however many names it allows: when it's made and in capture-info", rc == 0
              and all(", ".join(names) in " ".join(t.split()) for t in (out.split("Vault passphrase")[-1], info)), (out[-300:], info))
        names = [f"s{i}/" + "N" * 49 + "_*" for i in range(4)]          # (about as many as macOS's dialog still shows whole)
        rc, out = v.tty(["rule", "add", "capture", "--site", "https://more.example.com", *sum((["--names", n] for n in names), []), "--to", "keys"],
                        [("Rule ", None)])
        said = " ".join(out.split())
        check("...and so is the rest of one confirmed in macOS's dialog", rc == 0 and ", ".join(names) + " into keys (new names only), for any" in said, said)
        capture_checks(v, store, deploy)
        safe("the fixes against the hub and the vault", lambda: fix_checks(v, store, deploy, procs))
        safe("a capture rule whose site the hub can't be told", lambda: sites_untold_checks(v))
        safe("what a capture and its rollback write down", lambda: delivery_checks(v, store, deploy))
        safe("a capture into the vault, and what's there under its name already", lambda: names_held_checks(TD))
        safe("captures and the names of keys the vault made", lambda: minted_names_checks(TD))
        record_cli_fix_checks()
        safe("the record of what was on screen: since when it's whole, how long it's kept", shields_record_checks)
        safe("a copied video, judged by the whole time it was recorded", copied_media_checks)
        safe("a --from capture's value in every form", taken_form_checks)
        safe("two --from captures at once, one place left", last_place_checks)
        safe("what holds the computer, and the owner's commands", owner_hold_checks)
        safe("more texts than the hub masks in one request", mask_portions_checks)
        safe("review fixes, round 2 (placeholders, a message's own screenshots)", fix2_checks)
        safe("review fixes, round 3 (an empty field, a bracket key's screenshot, what a message newly shows)",
             fix3_checks)
        safe("review fixes, round 4 (every window's display, a batch's windows, card masks, newly, the log)",
             fix4_checks)
        safe("review fixes, round 5 (the state)", fix5_state_checks)
        safe("review fixes, round 5 (the hub)", fix5_checks)
        safe("review fixes, round 6 (replies, a token's window, the log)", fix6_checks)
        safe("review fixes, round 6 (every window's shield: the state)", fix6_shield_state_checks)
        safe("review fixes, round 6 (every window's shield: the hub)", fix6_shield_checks)
        safe("review fixes, round 7 (request order, pid targets, the log, recordings)", fix7_checks)
        safe("review fixes, round 7 (every window's shield: the state)", fix7_shield_state_checks)
        safe("review fixes, round 7 (every window's shield: the hub)", fix7_shield_checks)
        safe("review fixes, round 8 (checked replies, targets, the log, lists, sites)", fix8_checks)
        safe("review fixes, round 8 (every window's shield: the state)", fix8_shield_state_checks)
        safe("review fixes, round 9 (a refused reply's site, window ids, names, the log's windows, stale replies)",
             fix9_checks)
        safe("review fixes, round 9 (every window's shield: the state)", fix9_shield_state_checks)
        safe("review fixes, round 10 (a site only from a read of one window, stale replies, titles and tokens)",
             fix10_checks)
        safe("review fixes, round 10 (every window's shield: the state)", fix10_shield_state_checks)
        safe("review fixes, round 11 (a handle's site only from its own read, every site for strength, tab snapshots)",
             fix11_checks)
        safe("review fixes, round 11 (every window's shield: the state)", fix11_shield_state_checks)
        safe("review fixes, round 12 (site-less captures, tab snapshots, a browser's windows, --begin's site)",
             fix12_checks)
        safe("review fixes, round 13 (the capture read, every tab tool)", fix13_checks)
        safe("review fixes, round 14 (the capture read, --from paths, reads from no window)", fix14_checks)
        safe("review fixes, round 15 (bind reads' sites, refusal codes, the action log)", fix15_checks)
        safe("review fixes, round 16 (the action log counts every tab a bind read lists)", fix16_checks)
        safe("rounds 16-17: what ends every window's shield after a browser tab's key", fix16_measure_checks)
        safe("review fixes, round 17 (every window's shield: a key a tab's call showed)", fix17_shield_checks)
        safe("review fixes, round 17 (bind reads with more than one tab, --from field's site)", fix17_checks)
        safe("review fixes, round 18 (every window's shield: batches, held values, the cap, bind reads, targets)",
             fix18_checks)
        safe("round 18 (every window's shield: the guest's own desktop windows)", fix18_desktop_checks)
        safe("review fixes, round 19 (every window's shield: page tools, reused window ids, tab calls alone)",
             fix19_checks)
        safe("round 19 (every window's shield: the desktop's own windows, read strictly)", fix19_desktop_checks)
        safe("review fixes, round 20 (every window's shield: the desktop exemption's records and shapes)",
             fix20_desktop_checks)
        safe("review fixes, round 20 (every window's shield: a page tool's browser)", fix20_browser_checks)
        safe("review fixes, round 21 (an empty list of every window; the browser targets and a reconnect)",
             fix21_checks)
        safe("review fixes, round 22 (a reply on an older driver connection after a reconnect)", fix22_checks)
        safe("review fixes, round 23 (an answer from a replaced driver connection, withheld whole)", fix23_checks)
        safe("review fixes, round 24 (a message's own connection; a reconnect as one step)", fix24_checks)
        safe("review fixes, rounds 25 and 26 (the withheld notes' queue)", fix25_checks)
        safe("review fixes, round 16 (every window's shield: a tab's picture)", fix16_shield_checks)
        scan_checks()
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            p.close()
        shutil.rmtree(TD, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
