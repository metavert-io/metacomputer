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
import glob
import http.server
import json
import os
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
        lines.append('    - [%d] %s "%s" value="%s"' % (i, role, label, value))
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
    W = world()
    w = W["windows"].get(str(a.get("window_id")))
    if name == "list_windows":
        ws = [{"window_id": int(k), "pid": v["pid"], "app_name": v["app"], "title": v["title"],
               "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}, "is_on_screen": True} for k, v in W["windows"].items()]
        ok(mid, "%d windows" % len(ws), {"windows": ws})
    elif name == "get_window_state" and w:
        text, els = tree(w)
        total = len(els)
        q = a.get("query")
        if q:
            els = [e for e in els if q.lower() in str(e.get("label", "")).lower()]
            text = "\n".join(l for l in text.split("\n") if q.lower() in l.lower())
        if isinstance(a.get("max_elements"), int):
            # As the real driver (tests/fixtures/hidden_text/firefox-onerow-both.json): the rows past the cap left out,
            # truncated still false, returned_element_count under total_element_count.
            els = els[:a["max_elements"]]
            text = "\n".join(text.split("\n")[:a["max_elements"]])
        shot = a.get("include_screenshot", True) is not False
        # As the real driver: the element list only when asked for (tree_format elements or both; markdown by default).
        sc = {"pid": w["pid"], "window_id": int(a["window_id"]), "app_name": w["app"], "window_title": w["title"],
              "tree_markdown": text, "snapshot_id": "s00000001", "truncated": False, "elements_complete": True,
              "returned_element_count": len(els), "total_element_count": total}
        if a.get("tree_format") in ("elements", "both") or W.get("always_elements"):
            sc["elements"] = els
        if shot:
            sc.update(screenshot_width=800, screenshot_height=600, screenshot_frame_valid=True)
        ok(mid, "window_id=%s pid=%s\n\n%s" % (a["window_id"], w["pid"], text), sc, images=1 if shot else 0)
    elif name == "page" and w:
        body = " ".join("%s: %s" % (l, v) for _r, l, v in w.get("rows") or [])
        ok(mid, body, {"url": w.get("url"), "text": body, "source": "javascript"})
    elif name == "get_browser_state" and w:
        refs = [{"ref": "p1:%d" % i, "role": r, "name": l, "value": v, "frame": "main"} for i, (r, l, v) in enumerate(w.get("rows") or [])]
        ok(mid, "semantic snapshot p1 of %s: %d content ref(s)" % (w.get("url"), len(refs)),
           {"url": w.get("url"), "content_refs": refs, "tab_id": "tab-4ce86a3b-9f66-4f66-8bfc-78e0bf9796e5",
            "target_id": "bt-88114b95-2fb5-4786-9f56-a08ab5791fa4", "snapshot_id": "p1"},
           images=1 if a.get("include_screenshot") else 0)
    elif name == "run_script":
        ok(mid, json.dumps({"rows": W.get("script_rows")}), {"result": {"rows": W.get("script_rows")}})
    elif name == "clipboard_read":
        t = open(os.path.join(STATE, "clipboard")).read() if os.path.exists(os.path.join(STATE, "clipboard")) else None
        ok(mid, "clipboard: text/plain" + ("\n" + t if t and a.get("include_text") else ""),
           {"supported": True, "types": ["text/plain"], "text": t if a.get("include_text") else None,
            "privacy_sensitive": True, "content_redacted_from_telemetry": True})
    elif name == "clipboard_write":
        open(os.path.join(STATE, "clipboard"), "w").write(a.get("text") or "")
        ok(mid, "written", {"supported": True, "written_type": "text/plain", "types": ["text/plain"],
                            "privacy_sensitive": True, "content_redacted_from_telemetry": True})
    elif name == "hotkey":
        if a.get("keys") == W.get("copy_keys", ["ctrl", "c"]) and w and w.get("selection"):
            open(os.path.join(STATE, "clipboard"), "w").write(w["selection"])
        ok(mid, "hotkey sent", {"effect": "confirmed"})
    elif name == "verify_state" and w:
        # A result that carries an image under a field the old check didn't look for (image_base64).
        ok(mid, "verified", {"window_id": int(a["window_id"]), "ok": True, "image_base64": PNG_LONG})
    elif name == "run_steps":
        ok(mid, "steps ran", {"steps": [{"ok": True}], "window_id": a.get("window_id"),
                              "observation": {"screenshot_base64": PNG_LONG}}, images=1)
    elif name == "zoom":
        ok(mid, "zoomed", {"window_id": a.get("window_id")}, images=1)
    elif name == "get_desktop_state":
        ok(mid, "desktop", {"windows": [], "screenshot_width": 1920, "screenshot_height": 1080}, images=1)
    elif name == "start_recording":
        open(os.path.join(STATE, "recording"), "w").write("on")
        ok(mid, "recording", {"recording": True})
    elif name == "stop_recording":
        if os.path.exists(os.path.join(STATE, "recording")):
            os.remove(os.path.join(STATE, "recording"))
        ok(mid, "stopped", {"recording": False})
    elif name == "get_recording_state":
        r = os.path.exists(os.path.join(STATE, "recording"))
        ok(mid, "state", {"recording": r, "video_active": r})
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
             ("wh" + "sec_" + "DummySigningSecretForTests12345", "a signing secret"),
             ("xo" + "xb-" + "1234567890-dummybottoken", "a chat app token"),
             ("sk-" + "ant-" + "dummyAnthropicStyleKey0123456789abcdefXYZ", "an AI API key"),
             ("-----BEGIN " + "PRIVATE KEY-----\nMIIEdummyKeyMaterialForTestsOnly1234567890\n-----END PRIVATE KEY-----", "a private key (PEM)"),
             ("postgres://app:" + "dummyPassw0rd9@db.example.com:5432/app", "a connection string")]
# ...and what the guesses must still mask (false_positive_checks): (what, the message, the value, the modes it's masked
# in: "normal" (a label nearby), "strong" (the hub's reads on a capture rule's site or in a --begin shield), "output"
# (strong, in a command's output outside the hub: `sh` or `inspect` while a value is held or shown)).
HEX40 = "da39a3ee5e6b4b0d" + "3255bfef95601890afd80709"
MIXED = "QwErTyUiOpAsDfGh" + "JkLzXcVbNmRaStUv"
SHORT22 = "Zq9Xw2Lp7Mn4" + "Bv8Cr3Ty6U"
LOWER = "xkqzvbnmwr" + "tplkjhgfdsq"
R20 = "Q7xLm2Pz9W" + "k4Rt8Yh5Nc"
R15 = "Ab3dE5fG" + "7hJ9kLm"
DIALOG_FOLLOW_UP = ('dialog "File Upload - x" (window_id 44048302, transient of window 44048251, modal) is open over this '
                    'window: call get_window_state(pid=1482, window_id=44048302) to index it')
UUID = "4ce86a3b-9f66-4f66" + "-8bfc-78e0bf9796e5"
B64 = "dGhpcyBpcyBhIHRlc3Qg" + "b2YgYmFzZTY0IGVuY29kaW5n"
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
    ("a known format in the driver's own words (a hint)", {"hint": f"read the key field: {GHP}"}, GHP, ("normal", "strong")),
    ("a labelled value nested in a driver's field (a next call's arguments)",
     {"next_call": {"arguments": {"content": {"label": "Secret access key", "value": SHORT22}}}}, SHORT22, ("normal",)),
    ("...and in a hint, a follow-up", {"hint": f"Secret access key {SHORT22}", "follow_up": f"API key {SHORT22}"},
     SHORT22, ("normal",)),
    ("a known format in an id field", {"window_id": AKID}, AKID, ("normal", "strong")),
    ("an unlabelled random string", f"x {UNLABELLED} y", UNLABELLED, ("strong",)),
    ("a hex id (a hash)", f"commit {HEX40}", HEX40, ("strong",)),
    ("a UUID", f"request {UUID} done", UUID, ("strong",)),
    ("base64", f"blob {B64}", B64, ("strong",)),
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
    ("a date and time", "2026-12-02T14:03:22.123456789+00:00", ("normal", "strong", "output")),
    ("a backup's dated name", "backup-2026-12-02T14-03-22Z.tar.gz", ("normal", "output")),
    ("a sha256 prefix", "sha256:9f86d081884c7d659a2feaa0c55ad015" + "a3bf4f1b2b0b822cd15d6c15b0f00a08", ("normal",)),
    ("a hex id", f"commit {HEX40}", ("normal",)),
    ("a UUID", f"request {UUID} done", ("normal",)),
]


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
    st0 = secretmask.CaptureState("t", None, None)
    box = ["-rw-r--r-- 1 u u 1024 erdos-504-FG-TASK3-claude.zip\n" + UNLABELLED]
    st0.mask_texts(box, strong=True)
    check("a command's output while a value is held (the hub's mask for sh): a file's name stays, a random string doesn't",
          "erdos-504-FG-TASK3-claude.zip" in box[0] and UNLABELLED not in box[0], box)
    box = [f"Client secret\nclient_value={SECRET}"]
    secretmask.mask_value(box)
    check("...a name=value pair's name stays, only its value is masked", "client_value=" + secretmask.MASK in box[0], box)

    print("# a guess's hold: its first TTL, never renewed; found again in its window, it holds nothing")
    t = [1000.0]
    st = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t[0])

    def read(v, window=7, whole=True):
        m = {"result": {"content": [{"type": "text", "text": f'- [0] text "Secret access key" value="{v}"'}],
                        "structuredContent": {}}}
        n, made = st.mask_message(m, window, 1, None, whole=whole)
        return n, made, dumps(m)
    n, made, _s = read(SECRET)
    check("a labelled value makes a handle; its window goes on display", n == 1 and made and st.held() and st.shielded(7))
    t[0] = 1250.0
    n, made, _s = read(SECRET, whole=False)
    t[0] = 1301.0
    check("found again in its window, it isn't renewed: it ends at its first TTL (and the display it caused with it)",
          not st.held() and not st.any_shield() and not st.state()["held"] and not st.state()["shielded"],
          (st.status(), st.state()))
    n, made, s = read(SECRET, whole=False)
    check("...then found again in that window: masked, but no new handle, nothing held, nothing on display",
          n == 0 and not made and SECRET not in s and secretmask.MASK in s and not st.held() and not st.any_shield(), s)
    n, made, s = read(SECRET, window=8)
    check("...found in another window: a handle of its own", n == 1 and made and st.held() and st.shielded(8), s)
    t[0] = 1700.0
    st.sweep()
    st.begin(7, None, 600)
    n, made, s = read(SECRET)
    check("...and inside a --begin shield on its window: a handle again (the owner's capture)", n == 1 and made and st.held(), s)
    st.end()
    t2 = [0.0]
    st2 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t2[0])
    m = {"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}
    st2.mask_message(m, 7, 1, None)
    t2[0] = 250.0
    st2.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    t2[0] = 400.0
    check("a known format keeps today's hold: renewed while seen (300 s after the last read)", st2.held() and st2.shielded(7))
    t2[0] = 551.0
    check("...and ends 300 s after it was last read", not st2.held())

    print("# a guess's hold: what must still hold (the audit's sequences)")
    t3 = [0.0]
    st3 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t3[0])

    def read3(text, window=7, whole=True):
        m = {"result": {"content": [{"type": "text", "text": text}]}}
        n, made = st3.mask_message(m, window, 1, None, whole=whole)
        return n, made, dumps(m)
    read3(f"Secret access key {SHORT22}")
    t3[0] = 299.0
    _n, _m, s1 = read3(f"plain {SHORT22}")
    t3[0] = 301.0
    _n, _m, s2 = read3(f"plain {SHORT22}")
    _n, _m, s3 = read3(f"plain {SHORT22}", window=9)
    _n, _m, s4 = read3(f"x={SHORT22} /{SHORT22} -{SHORT22} {SHORT22}= q{SHORT22}q")
    check("a guess's value stays masked after its hold ended, with no label near, in any window, inside a longer token "
          "(nothing held, nothing on display)", SHORT22 not in s1 + s2 + s3 + s4 and secretmask.MASK in s2
          and secretmask.MASK in s3 and s4.count(secretmask.MASK) == 5 and not st3.held() and not st3.any_shield(),
          (s2, s3, s4))
    box = [f"ls: {SHORT22}"]
    st3.mask_texts(box)
    check("...and in a command's output (sh)", SHORT22 not in box[0], box)
    inner = "prefix" + AKID + "suffix"
    t4 = [0.0]
    st4 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t4[0])
    st4.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {inner}"}]}}, 7, 1, None)
    t4[0] = 400.0
    st4.sweep()
    st4.mask_message({"result": {"content": [{"type": "text", "text": f"key: {AKID}"}]}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": f"Secret access key {inner}"}]}}
    st4.mask_message(m, 7, 1, None, whole=True)
    check("a spent guess around a live known format (masked as one) keeps its window on display",
          st4.held() and st4.shielded(7) and AKID not in dumps(m), (st4.status(), dumps(m)))
    # (each of these two makes a spent guess first, a guess's text with no known format in it, and says so)
    t8 = [0.0]
    st8 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t8[0])
    outer8 = "prefix-tok=" + SHORT22
    for t in (0.0, 250.0):
        t8[0] = t
        st8.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {outer8}"}]}}, 7, 1, None)
    t8[0] = 301.0
    st8.sweep()
    spent8 = outer8 in st8.quiet and len(st8.spent) == 1 and not st8.held()
    t8[0] = 302.0
    st8.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, 7, 1, None)
    t8[0] = 303.0
    m = {"result": {"content": [{"type": "text", "text": f"{outer8} token={SHORT22}"}]}}
    st8.mask_message(m, 7, 1, None, whole=True)
    t8[0] = 590.0
    st8.mask_message({"result": {"content": [{"type": "text", "text": f"token={SHORT22}"}]}}, 7, 1, None, whole=True)
    t8[0] = 700.0
    check("a live guess a known format finds beside a spent guess's text (the spent guess made first): promoted, "
          "renewed, its window on display", spent8 and SHORT22 not in dumps(m) and st8.held() and st8.shielded(7),
          (spent8, st8.status()))
    t9 = [0.0]
    st9 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t9[0])
    outer9 = "prefix" + AKID + "suffix"           # (no known format matches inside it: the key is glued to letters)
    for t in (0.0, 250.0):
        t9[0] = t
        st9.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {outer9}"}]}}, 7, 1, None)
    t9[0] = 290.0
    st9.mask_message({"result": {"content": [{"type": "text", "text": f"key {AKID}"}]}}, 7, 1, None)
    t9[0] = 301.0
    st9.sweep()
    spent9 = outer9 in st9.quiet and len(st9.spent) == 1
    t9[0] = 302.0
    m = {"result": {"content": [{"type": "text", "text": outer9}]}}
    st9.mask_message(m, None, 1, None, bind=None)
    t9[0] = 595.0
    check("a live key inside a spent guess's text (masked with it, as one), read from no window (a script): renewed, "
          "and it shields every window", spent9 and AKID not in dumps(m) and st9.held() and st9.shielded(9)
          and st9.shielded(7), (spent9, st9.status()))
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
    t14 = [0.0]
    st14 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t14[0])
    va, vb = "prefix-" + AKID + "-suffix", "prefix" + AKID + "suffix"
    st14.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {va} {vb}"}]}}, 7, 1, None)
    for t in (1.0, 299.0):
        t14[0] = t
        st14.mask_message({"result": {"content": [{"type": "text", "text": vb}]}}, 8, 1, None)
    t14[0] = 2.0
    st14.mask_message({"result": {"content": [{"type": "text", "text": "clean"}]}}, 7, 1, None, whole=True)
    t14[0] = 301.0
    check("every longer value with a known format inside it holds as one (not only the first that holds it)",
          st14.held() and st14.shielded(8), st14.status())
    t16 = [0.0]
    st16 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t16[0])
    st16.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {vb}"}]}}, 8, 1, None)
    t16[0] = 250.0
    m = {"result": {"content": [{"type": "text", "text": f"key {AKID} and {vb}"}]}}
    st16.mask_message(m, 8, 1, None, whole=True)
    t16[0] = 400.0
    check("a live guess that a key a known format finds later is inside of holds as that key (renewed, its window kept)",
          AKID not in dumps(m) and st16.held() and st16.shielded(8)
          and any(h.kind == "an access key ID" and h.value == vb for h in st16.handles.values()), st16.status())
    vv = "Ab3dE5fG" + "7hJ9kL2m"
    rows = ["token=" + vv] + ["token=Z" + str(i).zfill(3) + "bC5dE7fG9hJ2kL4m" for i in range(64)]
    st15 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    st15.mask_message({"result": {"structuredContent": {"rows": rows}}}, 7, 1, None)
    m = {"result": {"content": [{"type": "text", "text": "x=" + vv}]}}
    st15.mask_message(m, 7, 1, None)
    check("handles are made in the order the values are met (the 64 newest live on, as before)",
          vv not in dumps(m), (dumps(m), len(st15.handles)))
    keys = ["AK" + "IA0123456789AB" + format(i, "04d") for i in range(8000)]
    guesses = ["Secret " + format(i, "08x") + "_" + ("AK" + "IA0123456789AB499x") * 400 for i in range(400)]
    st17 = secretmask.CaptureState("t", None, None, ttl=300)
    t0_ = time.time()
    m = {"result": {"structuredContent": {"rows": keys + guesses}}}
    st17.mask_message(m, 7, 1, None)
    took = time.time() - t0_
    check("thousands of keys and long guesses in one message: the search for a key inside each guess is bounded (past "
          "it, a guess holds as a key's: never less)", took < 20 and not any(k in dumps(m) for k in keys[:50])
          and st17.unchecked > 0, (took, st17.unchecked))
    print("# review fixes, round 1: the hold's display, a shield, control characters, the inner search's cost")
    t18 = [0.0]
    st18 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t18[0])
    st18.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, None)
    t18[0] = 10.0
    many = " ".join("AK" + "IA" + format(i, "016d") for i in range(70))
    st18.mask_message({"result": {"content": [{"type": "text", "text": many}]}}, 8, 1, None)
    t18[0] = 20.0
    evicted = not any(h.value == SECRET for h in st18.handles.values())
    on20 = st18.shielded(7)
    t18[0] = 301.0
    check("a guess's window stays on display until its time, even when its handle was pushed out (MAX_HANDLES); then "
          "it ends", evicted and on20 and not st18.shielded(7), (evicted, on20, st18.status()))
    t19 = [0.0]
    st19 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t19[0])
    st19.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, CONSOLE)
    st19.mask_message({"result": {"content": [{"type": "text", "text": f"again {SECRET}"}]}}, 8, 1, None)
    t19[0] = 5.0
    st19.saw_site(7, OTHER_SITE)
    t19[0] = 20.0
    on20 = st19.shielded(8)
    t19[0] = 301.0
    check("...and when its own window moved on (another window showing it keeps its display until then)",
          on20 and not st19.shielded(8) and not any(h.value == SECRET for h in st19.handles.values()),
          (on20, st19.status()))
    t20 = [0.0]
    st20 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t20[0])
    for t in (0.0, 250.0):
        t20[0] = t
        st20.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, 7, 1, None)
    t20[0] = 301.0
    st20.sweep()
    quiet20 = SHORT22 in st20.quiet and not st20.held()
    st20.begin(7, None, 600)
    m = {"result": {"content": [{"type": "text", "text": f"plain {SHORT22}"}]}}
    st20.mask_message(m, 7, 1, None)
    check("inside a --begin shield on its window, a spent guess's text read with no label gets a handle (the recovery "
          "path)", quiet20 and SHORT22 not in dumps(m) and secretmask.HANDLE_RE.search(dumps(m)) and st20.held(),
          (quiet20, dumps(m)))
    st21 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    m = {"result": {"content": [{"type": "text", "text": "password=content\0type"}]}}
    st21.mask_message(m, 7, 1, None)
    st21.mask_message({"result": {"structuredContent": {"rows": ["content", "type"]}}}, 9, 1, None)
    check("a value with a control character in it is masked but never a handle's (it can't match across fields later)",
          "content\\u0000type" not in dumps(m) and not st21.held() and not st21.shielded(9), (dumps(m), st21.status()))
    st22 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    h22 = secretmask.Handle("hzzzzzz", "content\0type", 7, 1, None, "a key in a connection string", 0.0)
    st22.handles[h22.hid] = h22
    st22.mask_message({"result": {"structuredContent": {"rows": ["content", "type", "content"]}}}, None, 1, None)
    check("...and a live handle's value is looked for in each string on its own, never across two", not h22.nowin
          and not st22.shielded(9), st22.status())
    block = "Q7xLm2Pz9Wk4Rt8Y"
    keys23 = ["password=" + chr(65 + i % 26) + format(i, "02d") + block * 500 for i in range(99)]
    guesses23 = ["Secret key " + format(i, "04x") + block * 490 for i in range(40)]
    st23 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: 0.0)
    t0_ = time.time()
    st23.mask_message({"result": {"structuredContent": {"rows": keys23 + guesses23}}}, 7, 1, None)
    took = time.time() - t0_
    check("the search for a key inside a guess is charged by the keys' length: long keys stop it at once (every guess "
          "holds as a key's, never less)", st23.unchecked >= len(guesses23) and took < 20, (st23.unchecked, took))
    big = {"result": {"content": [{"type": "text", "text": "\n".join(f"token={SHORT22}{i}" for i in range(10000))}]}}
    st10 = secretmask.CaptureState("t", None, None, ttl=300)
    t0_ = time.time()
    st10.mask_message(big, 7, 1, None)
    took = time.time() - t0_
    check("a message of 10,000 values is masked in time (no work per pair of values)", took < 20 and SHORT22 not in
          dumps(big), took)
    t5 = [0.0]
    st5 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t5[0])
    st5.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, None)
    t5[0] = 250.0
    st5.mask_message({"result": {"content": [{"type": "text", "text": f"token={SECRET}"}]}}, 7, 1, None)
    t5[0] = 400.0
    check("a guess a known format later finds holds as one (renewed, its display kept)", st5.held() and st5.shielded(7),
          st5.status())
    found = secretmask.find_values({"a": f"token={SECRET}", "b": f"Secret access key {SECRET}"})
    check("...and a value both find is the known format's, whatever comes first", found.get(SECRET) == "a key in a connection string",
          found)
    t6 = [0.0]
    st6 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t6[0])
    st6.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, None)
    st6.register(SECRET, 7, 1, None, "a value from the field")
    t6[0] = 400.0
    st6.sweep()
    t6[0] = 800.0
    st6.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SECRET}"}]}}, 7, 1, None,
                     whole=True)
    check("a guess a --from capture took is the capture's: its display stays, and a read finds it again as a handle",
          st6.shielded(7) and st6.held(), st6.status())
    t7 = [0.0]
    st7 = secretmask.CaptureState("t", None, None, ttl=300, clock=lambda: t7[0])
    for i in range(300):
        t7[0] = i * 10.0
        v = "dummyGuess" + format(i, "04d") + "Kq7Zp2Lm5Nx8Vb"
        st7.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {v}"}]}}, 7, 1, None)
    st7.sweep()
    check("a window's record of the guesses shown in it keeps only live ones (bounded)",
          len(st7.displays[7]["guess"]) <= secretmask.MAX_HANDLES and len(st7.spent) <= secretmask.MAX_SPENT,
          len(st7.displays[7]["guess"]))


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
    ids = {"tab_id": "tab-4ce86a3b-9f66-4f66-8bfc-78e0bf9796e5", "continuation": "c0ntinuati0nTokenXq9Zp2Wm7Lk4Jh8",
           "element_token": "s00000004:24"}
    check("the driver's own fields (a continuation token, a tab id) aren't masked by guesswork",
          not secretmask.find_values(ids, strong=True))
    box = ["a page says ⟦secret hfakeid: 40 chars⟧"]
    secretmask.replace_values(box, {}, lambda v: v)
    check("a page can't show something that reads as a handle (its brackets are taken out)", "⟦" not in box[0] and "⟧" not in box[0], box)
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
    n, made = st.mask_message(m, 7, 1, CONSOLE)   # (as the hub calls it: a read of window 7 on that site)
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
              and "unless a read shows it again" in g.text and "metacomputer secrets held" in g.text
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
        with mcomp_sdk.Hub(env=renv, kind="status", timeout=30) as hs:
            res = hs.request("metacomputer/capture", {"action": "held"}, timeout=30) or {}
        check("...never over a status connection", res.get("ok") is False, res)
        with mcomp_sdk.Hub(env=renv, kind="call", timeout=30) as hc:
            held = hc.request("metacomputer/capture", {"action": "held"}, timeout=30) or {}
            hs_ = {x.get("handle"): x for x in held.get("handles") or []}
            check("held (the owner's): each handle with its kind, the rule that found it, its window, age and expiry; never "
                  "a value", held.get("ok") and hs_.get(s_hid, {}).get("found_by") == "a label nearby"
                  and hs_.get(a_hid, {}).get("found_by") == "a known format"
                  and hs_[s_hid].get("renewed_by_reads") is False and hs_[a_hid].get("renewed_by_reads") is True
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
        check("...and a read that shows the labelled value again in that window makes no new hold for it (a known format "
              "does)", SECRET not in g.text and not any(x.kind == "a labelled secret" for x in r.hub.capture.handles.values()
                                                        if x.value), [x.kind for x in r.hub.capture.handles.values()])
        hubtext = "".join(open(f, errors="replace").read() for f in glob.glob(os.path.join(TD, "logs", "*")) if os.path.isfile(f))
        check("the hub's log records each release (handle, kind, rule, window), never a value",
              f"released {s_hid} at the owner's terminal: a labelled secret, found by a label nearby" in hubtext
              and not any(v in hubtext for v in VALUES), hubtext[-400:])
    finally:
        capture_requests.owner_terminal_peer = saved_peer
        h.close()
        r.stop()
    saved = {k: os.environ.get(k) for k in ("MCOMP_ACTION_LOG", "MCOMP_ACTION_LOG_DIR", "MCOMP_ACTION_LOG_KEY")}
    os.environ.update(MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-hold"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey2", "action-log"))
    try:
        capture_cli.log_release({"released": [{"handle": "hk7q2mf", "kind": "a labelled secret",
                                               "found_by": "a label nearby", "window_id": 7}]})
        capture_gate.record_refusal("metacomputer get", True, False, "What holds it: hk7q2mf, a labelled secret")
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    logged = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "actions-hold", "**", "*.jsonl"), recursive=True))
    check("the signed action log records a release (handle, kind, rule, window) and a refusal outside the hub (what, why)",
          "secrets_release" in logged and "a label nearby" in logged and '"window_id":7' in logged.replace(': ', ':')
          and "capture_refused" in logged and "metacomputer get" in logged, logged[-600:])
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


# --- review fixes, round 1: the action log and the hub's own capture reads after a guess's hold ended ------------------
def fix1_checks():
    print("# review fixes, round 1: a spent guess in the action log and in a --from field capture")
    runq = os.path.join(TD, "run-quiet")
    base, off = time.time(), [0.0]
    st = secretmask.CaptureState("t", runq, None, ttl=2, clock=lambda: base + off[0])
    st.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, 7, 1, None)
    off[0] = 1.5
    st.mask_message({"result": {"content": [{"type": "text", "text": f"Secret access key {SHORT22}"}]}}, 7, 1, None)
    off[0] = 2.1
    st.sweep()
    quiet = SHORT22 in st.quiet and not st.held()
    saved = {k: os.environ.get(k) for k in ("MCOMP_RUN_DIR", "MCOMP_ACTION_LOG_DIR", "MCOMP_ACTION_LOG_KEY",
                                            "MCOMP_ACTION_LOG_TEXT")}
    os.environ.update(MCOMP_RUN_DIR=runq, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "actions-quiet"),
                      MCOMP_ACTION_LOG_KEY=os.path.join(TD, "actionkey4", "action-log"), MCOMP_ACTION_LOG_TEXT="keep")
    try:
        log = actionlog.ActionLog({"bridge_pid": 1}, cfg=actionlog.settings())
        log.call("q1", "get_window_state", {})
        log.result("q1", "get_window_state", {"result": {"content": [{"type": "text", "text": f"value {SHORT22}"}]}})
        log.close()
        off[0] = 10.0
        st.sweep()
        ended = not secretmask.open_shields(runq)
    finally:
        for k, x in saved.items():
            os.environ.pop(k, None) if x is None else os.environ.__setitem__(k, x)
    text = "".join(open(f).read() for f in glob.glob(os.path.join(TD, "actions-quiet", "**", "*.jsonl"), recursive=True))
    check("while a spent guess's text is still masked, the action log (ACTION_LOG_TEXT=keep) keeps none of the VM's "
          "text; the record closes when it ends", quiet and SHORT22 not in text and actionlog.HELD_TEXT in text and ended,
          (quiet, ended, text[-300:]))

    base_world()
    r = Running(MCOMP_CAPTURE_TTL_S="2", MCOMP_VAULT_DIR=os.path.join(TD, "v-none2"))
    renv = dict(r.env)
    h = mcomp_sdk.Hub(env=renv, kind="sdk", timeout=30).connect()
    try:
        h.call("get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        time.sleep(1.2)
        h.call("get_window_state", {"pid": 50, "window_id": W_CONSOLE})
        time.sleep(1.2)
        r.hub.capture.sweep()
        quiet = SECRET in r.hub.capture.quiet
        res = cli(dict(renv), "--from", "field", "--role", "text", "--name", "Secret access key", "--window-id",
                  str(W_CONSOLE), "--as", "proj/FIELD_KEY", "--json")
        j = jres(res)
        check("a --from field capture of a spent guess (the hub's own read masks it, no handle to put back) is refused, "
              "never stored as the mask's words", quiet and res.returncode == 2 and "metacomputer's mask" in
              j.get("reason", ""), (quiet, res.returncode, j))
    finally:
        h.close()
        r.stop()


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
                   dict(self.env, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="20"))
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
              and len(ij.get("rules", [])) == 5 and len(ij.get("dests", [])) == 4, info.stdout[-500:])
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
        cli(env, "--end", "--json")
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
        th.start()
        v.unlock.expect("Capture: store a key", timeout=30)
        v.unlock.expect("Type proj/ASKED", timeout=10)
        v.unlock.send("proj/ASKED\n")
        th.join(60)
        res = box.get("r")
        check("...a capture no rule covers asks the owner once at the unlock terminal; allowed there, it's stored",
              res is not None and res.returncode == 0 and jres(res).get("asked") is True
              and open(os.path.join(store, "proj__ASKED")).read() == EVIL, res and res.stdout)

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
        # (a known format: a guess's display ends with its hold, false_positive_checks)
        st.mask_message({"result": {"content": [{"type": "text", "text": f"key: {AKID}"}]}}, 7, 1, CONSOLE)
        st.mask_message({"result": {"content": [{"type": "text", "text": f"again {AKID}"}]}}, 8, 1, None)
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
        try:
            secretmask.intervals(os.path.join(bad, secretmask.SHIELDS_FILE), 0, 10)
            unreadable = False
        except OSError:
            unreadable = True
        check("...and as a stretch to blank: recording.py blank blanks it all", unreadable
              and "ranges = secretmask.intervals(os.devnull, a.started, a.ended, extra=whole)" in open(os.path.join(LAB, "lib", "recording.py")).read())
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
              get_src.index("capture_gate check") < get_src.index("gssh ops") and "in-quarantine" in get_src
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
                  and "Capture: store" not in v.unlock.text()[n_unlock:], res.stdout)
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
            w = json.load(open(os.path.join(STATE, "world.json")))
            w["windows"][str(W_PLAIN)]["rows"] = [("text", "Token", FIXKEY)]
            world(windows=w["windows"])
            read(h, "get_window_state", {"pid": 55, "window_id": W_PLAIN, "include_screenshot": False})
            time.sleep(0.5)
            dirs, unknown = secretmask.quarantined(RUN)
            check("a driver recording a shield stopped is quarantined (its folder recorded: never copied without the owner)",
                  "/home/u/metacomputer-runs/mcomp-q/recording" in dirs and len(calls("stop_recording")) > n0, (dirs, unknown))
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
    funcs = ("record_dir", "record_sidecar", "record_blank", "capture_gate", "guest_drop_recording", "proc_tree",
             "run_until", "record_args_ok", "record_stream_start", "do_record")
    return "\n".join([f'TD="{td}"', f'. "{LAB}/config/defaults.env"', cfg,
                      f'LAB_ROOT="{lab}"; RUN_DIR="{td}/run"; LOG_DIR="{td}/logs"; VM_NAME=t; PY="{PY}"; SELF=/bin/true',
                      'GUEST_RUN_DIR=/home/u/metacomputer-runs; mkdir -p "$RUN_DIR" "$LOG_DIR"', REC_STUBS,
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

        def run_stop(state_text, extra=None, cfg=""):
            calls = os.path.join(td, "calls")
            if os.path.exists(calls):
                os.remove(calls)
            st = os.path.join(run, "manual-recording")
            if state_text is None:
                if os.path.exists(st):
                    os.remove(st)
            else:
                open(st, "w").write(state_text)
            r = subprocess.run(["/bin/bash", "-c", rec_script(td, "do_record stop", cfg)], capture_output=True, text=True,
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


def main():
    procs = []
    try:
        detector_checks()
        safe("what must be masked and what must not", false_positive_checks)
        misc_checks()
        unit_fix_checks()
        bin_ = os.environ.get("MCOMP_VAULT_TEST_BIN")
        if not bin_:
            bin_ = os.path.join(TD, "bin", "mcomp-vault-test")
            b = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--test", bin_], capture_output=True, text=True)
            check("build: the vault's test binary", b.returncode == 0, b.stderr[-800:])
        setup_driver()
        v = Vault(bin_)
        store, deploy = vault_setup(v)
        v.start_unlock()
        procs.append(v.unlock)
        rc, out = v.tty(["rule", "add", "capture", "--site", "https://more.example.com", "--names", "proj/M_*", "--to", "keys"],
                        [("Rule ", None)])
        sites = json.load(open(os.path.join(VDIR, "capture-sites.json")))["sites"]
        check("rule add capture while unlocked: confirmed in macOS's dialog (the test build's stand-in), the sites updated",
              rc == 0 and "https://more.example.com" in sites and "capture rule" in v.unlock.text(), out[-300:])
        capture_checks(v, store, deploy)
        safe("the fixes against the hub and the vault", lambda: fix_checks(v, store, deploy, procs))
        record_cli_fix_checks()
        safe("what holds the computer, and the owner's commands", owner_hold_checks)

        safe("review fixes, round 1 (the action log, a field capture)", fix1_checks)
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
