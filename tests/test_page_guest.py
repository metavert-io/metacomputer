#!/usr/bin/env python3
"""The page helper and the commands around it, no VM: lib/page_guest.py's WebSocket client against a stand-in
server (masking, long frames, ping, close, the handshake check), its cutting of page text and query strings, the
Mac's reading of its answer through `metacomputer sh` (lib/browser_tools.py: refusals, a cut-short answer, a
malformed one, screenshots only from the VM's own folder; a VM that prints without end or never answers), and
`metacomputer each` (lib/each.py). What its scripts do in a page (`web read`'s text, `web page`'s numbering, clicks
and fills) is tried in a real headless Chromium when one is found (MCOMP_TEST_CHROME=/path/to/chrome, Google Chrome,
or Playwright's copy), on pages of its own; skipped otherwise. The VM's browsers are tried in tests/test_web_vm.py
(a test VM)."""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(LAB, "lib"))
import page_guest as pg  # noqa: E402
import browser_tools as bt  # noqa: E402

TD = tempfile.mkdtemp(prefix="mcomp-pg-")
GH = "/home/" + re.search(r"^GUEST_USER=(\S+)", open(os.path.join(LAB, "config", "defaults.env")).read(), re.M).group(1)
results = []


def check(label, cond, detail=""):
    results.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + label + ("" if cond else f"   [{str(detail)[:300]}]"))


# --- a stand-in WebSocket server ------------------------------------------------------------------------------
class Server:
    def __init__(self, bad_accept=False):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(1)
        self.port = self.s.getsockname()[1]
        self.got, self.masked, self.bad_accept = [], [], bad_accept
        threading.Thread(target=self.serve, daemon=True).start()

    def frame(self, payload, op=1):
        n = len(payload)
        hdr = bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n) if n < 65536
                                    else bytes([127]) + struct.pack(">Q", n))
        return hdr + payload

    def serve(self):
        c, _ = self.s.accept()
        head = b""
        while b"\r\n\r\n" not in head:
            head += c.recv(4096)
        key = [l.split(b": ", 1)[1] for l in head.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key")][0]
        acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        if self.bad_accept:
            acc = b"bm9wZQ=="
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
        buf = b""
        while True:
            try:
                chunk = c.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while len(buf) >= 2:
                b1 = buf[1]
                n, off = b1 & 0x7F, 2
                if n == 126:
                    n, off = struct.unpack(">H", buf[2:4])[0], 4
                elif n == 127:
                    n, off = struct.unpack(">Q", buf[2:10])[0], 10
                if len(buf) < off + 4 + n:
                    break
                self.masked.append(bool(b1 & 0x80))
                mk = buf[off:off + 4]
                data = bytes(x ^ mk[i % 4] for i, x in enumerate(buf[off + 4:off + 4 + n]))
                buf = buf[off + 4 + n:]
                if buf[:0] == b"" and data[:1] == b"{":
                    msg = json.loads(data)
                    self.got.append(msg)
                    if msg["method"] == "big":
                        c.sendall(self.frame(b"\x89\x00", 9)[:0] + self.frame(b"", 9))      # a ping first
                        reply = json.dumps({"id": msg["id"], "result": {"x": "y" * 70000}}).encode()
                        c.sendall(self.frame(reply))
                    elif msg["method"] == "fail":
                        c.sendall(self.frame(json.dumps({"id": msg["id"], "error": {"message": "nope\x1b[31m"}}).encode()))
                    elif msg["method"] == "evented":
                        c.sendall(self.frame(json.dumps({"method": "Log.entryAdded", "params": {"entry": {"text": "e"}}}).encode()))
                        c.sendall(self.frame(json.dumps({"id": msg["id"] + 99, "result": {}}).encode()))   # someone else's
                        c.sendall(self.frame(json.dumps({"id": msg["id"], "result": {"ok": True}}).encode()))
                    elif msg["method"] == "close":
                        c.sendall(self.frame(b"", 8))
                    else:
                        c.sendall(self.frame(json.dumps({"id": msg["id"], "result": {"echo": msg["params"]}}).encode()))


srv = Server()
ws = pg.WebSocket(f"ws://127.0.0.1:{srv.port}/devtools/browser/x")
sess = pg.Session(ws, "cdp")
r = sess.send("Echo", {"a": "b" * 300})
check("a request and its answer (client frames masked, a 2-byte length)", r == {"echo": {"a": "b" * 300}}
      and all(srv.masked), (r, srv.masked))
r = sess.send("big")
check("a long answer (8-byte length) after a ping", len(r["x"]) == 70000)
try:
    sess.send("fail")
    ok = False
except pg.Fail as e:
    ok = "nope" in str(e) and "\x1b" not in str(e)
check("an error answer is a Fail, its text with control characters taken out", ok)
r = sess.send("evented")
check("events are kept and someone else's answer skipped", r == {"ok": True}
      and sess.events and sess.events[0][0] == "Log.entryAdded")
try:
    sess.send("close")
    ok = False
except pg.Fail as e:
    ok = "closed" in str(e)
check("a close frame ends it with a Fail", ok)
class FakeSock:
    def __init__(self, data):
        self.data = data
    def recv(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out
w2 = pg.WebSocket.__new__(pg.WebSocket)
w2.sock, w2.buf = FakeSock(b""), bytes([0x81, 127]) + struct.pack(">Q", 1 << 40)
try:
    w2.recv()
    ok = False
except pg.Fail as e:
    ok = "too large" in str(e)
check("a frame that says it's 1 TiB is refused before anything is read", ok)
w3 = pg.WebSocket.__new__(pg.WebSocket)
pings = bytes([0x89, 0]) * 1200
w3.sock, w3.buf = FakeSock(b""), pings
class NullSend:
    def sendall(self, b):
        pass
    def recv(self, n):
        return b""
w3.sock = NullSend()
try:
    w3.recv()
    ok = False
except pg.Fail as e:
    ok = "control frames" in str(e)
check("a flood of pings ends with a Fail instead of keeping the read going", ok)
for bad in ("ws://10.0.0.1:9222/x", "ws://example.com:80/x", "wss://127.0.0.1:1/x", "http://127.0.0.1:1/"):
    try:
        pg.WebSocket(bad)
        ok = False
    except pg.Fail:
        ok = True
    check(f"only the VM's loopback: {bad} refused", ok)
srv2 = Server(bad_accept=True)
try:
    pg.WebSocket(f"ws://127.0.0.1:{srv2.port}/")
    ok = False
except pg.Fail as e:
    ok = "didn't match" in str(e)
check("a handshake whose accept key is wrong is refused", ok)

# --- cutting what the page says ------------------------------------------------------------------------------
check("text is cut and control characters replaced", pg.cut("a\x1b[2Jb" + "x" * 900).startswith("a [2Jb")
      and len(pg.cut("x" * 900)) == pg.MAX_TEXT + 1)
check("query strings are cut from URLs by default", pg.strip_query("https://ex.com/a/b?token=SECRET#f") == "https://ex.com/a/b?…"
      and pg.strip_query("https://ex.com/a?x=1", keep=True) == "https://ex.com/a?x=1")
check("devices: sizes, ratios, mobile", pg.DEVICES["iphone-15"][:4] == (393, 852, 3, True)
      and pg.DEVICES["desktop"][3] is False)
check("the Mac's device widths (for the report's notes) match the helper's devices",
      bt.DEVICE_WIDTHS == {k: v[0] for k, v in pg.DEVICES.items()})
out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "page_guest.py"), "gpu", '{"url": "ftp://x"}'],
                     capture_output=True, text=True, timeout=30)
check("the helper refuses a URL that isn't http(s), with one JSON line", json.loads(out.stdout) ==
      {"ok": False, "error": "give an http:// or https:// URL"}, out.stdout)
out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "page_guest.py"), "page-read", '{"name": "../x"}'],
                     capture_output=True, text=True, timeout=30)
check("a kept page's name can't be a path", json.loads(out.stdout)["ok"] is False and "page name" in out.stdout, out.stdout)
src = open(os.path.join(LAB, "lib", "page_guest.py")).read()
check("the helper refuses filling passwords and one-time codes in the page itself",
      "of(el, 'type') === 'password'" in src and "one-time-code" in src and "secrets fill --human" in src)
check("its browsers' remote-control port is the VM's loopback", '"--remote-debugging-address=127.0.0.1"' in src
      and 'r"^ws://(127\\.0\\.0\\.1|localhost):(\\d+)(/.*)?$"' in src)

# --- a kept page's elements: what the record holds, and uploads (a stand-in for the browser) ------------------------
pg.STATE_DIR = os.path.join(TD, "pages")
os.makedirs(pg.STATE_DIR)


def attempt(action, **a):
    """The action's answer, or the words it was refused with."""
    try:
        return pg.run(action, dict({"browser": "chrome", "wait": 0}, **a))
    except pg.Fail as e:
        return str(e)


class FakeKept:
    """Stands in for a kept Firefox: what the page's script answers, which nodes carry the mark, and what was sent."""
    engine, ctx = "firefox", "ctx"
    found, answer, sent, asked = [], {"ok": True}, [], []

    def __init__(self, rec):
        self.sess = self.ws = self

    def evaluate(self, expr, timeout=30):
        FakeKept.asked.append(expr)
        return json.loads(json.dumps(FakeKept.answer))

    def send(self, method, params=None, timeout=30):
        FakeKept.sent.append((method, params))
        return {"nodes": [{"sharedId": n} for n in FakeKept.found]} if method == "browsingContext.locateNodes" else {}

    def pump(self, seconds):
        pass

    def close(self):
        pass


upload = os.path.join(TD, "notes.txt")
open(upload, "w").write("dummy\n")
record = {"name": "up", "engine": "firefox", "port": 1, "pid": 2 ** 30, "profile": "", "ctx": "ctx", "started": 1}
json.dump(record, open(pg.state_path("up"), "w"))
real_kept, pg.Kept = pg.Kept, FakeKept
FakeKept.found = ["node-1"]
said = attempt("page-upload", name="up", ref="e1", path=upload)
check("a page opened by an earlier version (its record names no elements): an action on it says to read it again, and "
      "nothing is sent to the page", isinstance(said, str) and "read the page again" in said
      and not [m for m, _ in FakeKept.sent if m == "input.setFiles"], (said, FakeKept.sent))
FakeKept.answer = {"title": "t", "url": "u", "elements": [{"ref": "e1", "tag": "input", "type": "file", "role": "",
                                                           "name": "Attachment", "value": "", "was": ["input", "file", "", "Attachment", ""]}]}
out = attempt("page-read", name="up")
FakeKept.answer, FakeKept.sent = {"ok": True}, []
sent = lambda: [p for m, p in FakeKept.sent if m == "input.setFiles"]     # noqa: E731
up = attempt("page-upload", name="up", ref="e1", path=upload)
check("...reading it gives its elements their refs, and then an upload goes to the one element that has it",
      isinstance(out, dict) and [e["ref"] for e in out["elements"]] == ["e1"] and isinstance(up, dict) and up["uploaded"] == "notes.txt"
      and [p["element"] for p in sent()] == [{"sharedId": "node-1"}], (out, up, FakeKept.sent))
for why, found, answer in (("two elements carry the ref", ["node-1", "node-2"], {"ok": True}), ("none does", [], {"ok": True}),
                           ("the page's own look at it says it's another one now", ["node-1"], {"ok": False, "why": "e1 has changed (read the page again: web page read)"})):
    FakeKept.found, FakeKept.answer, FakeKept.sent = found, answer, []
    said = attempt("page-upload", name="up", ref="e1", path=upload)
    said = said if isinstance(said, str) else str(said.get("why"))
    check(f"an upload is refused when {why}, and says to read the page again", "read the page again" in said and not sent(),
          (said, FakeKept.sent))
check("a kept page's record stays readable by its user only", os.stat(pg.state_path("up")).st_mode & 0o777 == 0o600
      or "refs" not in json.load(open(pg.state_path("up"))), oct(os.stat(pg.state_path("up")).st_mode))
pg.Kept = real_kept
os.unlink(pg.state_path("up"))

# --- the page's own side, in a real headless browser ------------------------------------------------------------
BANNER = """<!doctype html><meta charset="utf-8"><title>Shop</title>
<div id="banner"><button id="accept">Accept</button> <input id="news" aria-label="Email for news"></div>
<button id="next">Next</button> <button id="delete">Delete account</button> <input id="email" aria-label="Email">
<input id="pw" type="password" aria-label="Password"> <input id="go" type="submit" value="Pay now">
<select id="size" aria-label="Size"><option>Small</option><option>Large</option></select>
<button id="pay" name="action">Pay $5</button> <a id="more" href="#more" title="About it">Read on</a>
<script>window.clicked = []; for (const b of document.querySelectorAll('button, a, #go')) b.onclick = () => { clicked.push(b.id); return false; };</script>"""
AGAIN = "read the page again"
ODD_NAMES = ["tagName", "hidden", "childNodes", "children", "parentNode", "shadowRoot", "innerText", "getAttribute", "setAttribute", "removeAttribute",
             "querySelectorAll", "getBoundingClientRect", "scrollIntoView", "focus", "click", "type", "value", "labels", "autocomplete", "isContentEditable"]


def page_checks(k):
    """Refs: k is a connection of our own to the kept page (what the page itself does between a read and an action)."""
    def refs(out):
        return {e["name"] or e["value"]: e["ref"] for e in out["elements"]}

    def fresh():
        """The page as it opens, read once."""
        k.sess.events.clear()
        k.navigate(k.evaluate("location.href"), 0)
        return refs(attempt("page-read", name="t"))
    first = fresh()
    check("a page's elements are numbered from e1, and its answer holds no more than before", first["Accept"] == "e1"
          and set(attempt("page-read", name="t")["elements"][0]) <= {"ref", "tag", "type", "role", "name", "value", "checked", "disabled", "options"},
          first)
    k.evaluate("void (document.getElementById('banner').style.display = 'none')")
    second = refs(attempt("page-read", name="t"))
    out = attempt("page-click", name="t", ref="e1")
    check("read again once a banner is gone, e1 is the first element shown now, and a click on it reaches that one, not the "
          "hidden button that was e1 before", second.get("Next") == "e1" and "Accept" not in second and isinstance(out, dict)
          and out.get("ok") is True and k.evaluate("clicked") == ["next"], (second, out, k.evaluate("clicked")))
    out = attempt("page-fill", name="t", ref=second["Email"], value="ada@example.com")
    check("...and so does a fill: the hidden field keeps its own value", isinstance(out, dict) and out.get("ok") is True
          and k.evaluate("[document.getElementById('email').value, document.getElementById('news').value]") == ["ada@example.com", ""], out)
    out = attempt("page-fill", name="t", ref=second["Email"], value="ada@example.org")
    check("a field that was filled is still the same field: it can be filled again without a new read",
          isinstance(out, dict) and out.get("ok") is True and k.evaluate("document.getElementById('email').value") == "ada@example.org", out)
    check("...as is one whose value or tick changed (a choice, a password field stays refused)",
          (attempt("page-select", name="t", ref=second["Size"], value="Large") or {}).get("ok") is True
          and (attempt("page-select", name="t", ref=second["Size"], value="Small") or {}).get("ok") is True
          and "password" in str(attempt("page-fill", name="t", ref=second["Password"], value="x")))
    check("every mark in the page is one of the last read's", k.evaluate("document.querySelectorAll('[data-mcomp-ref]').length")
          == len(attempt("page-read", name="t")["elements"]))

    def refused(what, js, ref="Next", action="page-click", **a):
        """The page does js after the read; the action is refused, says to read again, and nothing was clicked or filled."""
        r = fresh()
        k.evaluate("(() => { " + js + " })()")
        out = attempt(action, name="t", ref=r[ref], **a)
        why = out if isinstance(out, str) else str(out.get("why"))
        left = k.evaluate("[clicked, Array.from(document.querySelectorAll('input:not([type=submit])')).map(i => i.value).filter(v => v)]")
        check(f"an action is refused, and says to read the page again, when {what}", AGAIN in why and left == [[], []]
              and not (isinstance(out, dict) and out.get("ok")), (out, left))
    refused("its element was hidden since the read", "document.getElementById('next').style.visibility = 'hidden'")
    refused("its element was taken out of the page", "document.getElementById('next').remove()")
    refused("the page put the same mark on a second element",
            "const n = document.getElementById('next'), d = document.getElementById('delete'); for (const a of n.attributes) if (a.name.startsWith('data-')) d.setAttribute(a.name, a.value)")
    refused("the page moved the mark to another element", "const n = document.getElementById('next'), d = document.getElementById('delete');"
            " for (const a of Array.from(n.attributes)) if (a.name.startsWith('data-')) { d.setAttribute(a.name, a.value); n.removeAttribute(a.name); }")
    refused("the button says something else now", "document.getElementById('next').textContent = 'Buy now'")
    refused("...a submit button too, whose words are its value", "document.getElementById('go').value = 'Pay later'", ref="Pay now")
    refused("a button's words changed, though it keeps the name it's listed by", "document.getElementById('pay').textContent = 'Pay $500'", ref="action")
    refused("...a link's too, though it keeps its title", "document.getElementById('more').textContent = 'Close the account'", ref="About it")
    refused("the field became another kind", "document.getElementById('email').type = 'search'", ref="Email", action="page-fill", value="x")
    refused("the mark moved to the field for something else (a fill)", "const n = document.getElementById('email'), d = document.getElementById('news');"
            " for (const a of Array.from(n.attributes)) if (a.name.startsWith('data-')) { d.setAttribute(a.name, a.value); n.removeAttribute(a.name); }",
            ref="Email", action="page-fill", value="x")
    r = fresh()
    out = [attempt("page-click", name="t", ref=r[x]) for x in ("action", "About it")]
    check("...and one that says what it said is clicked", all(isinstance(o, dict) and o.get("ok") is True for o in out)
          and k.evaluate("clicked") == ["pay", "more"], (out, k.evaluate("clicked")))
    fresh()
    k.evaluate("void document.body.insertAdjacentHTML('beforeend', '<form role=button aria-label=\"The whole card\" onclick=\"clicked.push(1)\">' +"
               " %s.map(n => '<input aria-label=\"' + n + '\" name=\"' + n + '\">').join('') + '</form>')" % json.dumps(ODD_NAMES))
    out = [attempt("page-read", name="t") for _ in range(2)]              # (the second takes the first one's marks away)
    r = refs(out[1]) if isinstance(out[1], dict) else {}
    out = [attempt("page-" + what, name="t", ref=r.get("The whole card", "e1"), value="x") for what in ("click", "fill")]
    check("a form whose fields are named like what the page scripts ask an element for is listed, numbered again and clicked, and isn't "
          "taken for a field", all(n in r for n in ODD_NAMES) and isinstance(out[0], dict) and out[0].get("ok") is True and k.evaluate("clicked") == [1]
          and isinstance(out[1], str) and k.evaluate("document.querySelectorAll('form input').length") == len(ODD_NAMES), (r, out))
    fresh()
    k.evaluate("void (window.left = ['email', 'size'].map(id => document.getElementById(id)), document.body.insertAdjacentHTML('beforeend',"
               " '<form role=button aria-label=\"The whole card\" onclick=\"clicked.push(1)\">Tea</form><form contenteditable=true aria-label=Note>Old</form>'),"
               " left.push(document.forms[1]))")
    k.evaluate(TAKE_NAMES)
    r = refs(attempt("page-read", name="t"))
    out = [attempt("page-" + what, name="t", ref=r.get(x, "e1"), value=v) for what, x, v in (("click", "The whole card", ""), ("fill", "Email", "ada@example.com"),
                                                                                            ("select", "Size", "Large"), ("fill", "Note", "New"))]
    done = k.evaluate("[clicked, left[0].value, left[1].value, left[2].innerText]")
    check("...and with every name a form and the document have taken by a field and a picture, each action still does what it should",
          all(isinstance(o, dict) and o.get("ok") is True for o in out) and [o["value_now"] for o in out[1:]] == ["ada@example.com", "Large", "New"]
          and done == [[1], "ada@example.com", "Large", "New"], (out, done))
    fresh()
    k.evaluate("void (window.kept = document.getElementById('accept'), kept.remove())")
    now = refs(attempt("page-read", name="t"))
    k.evaluate("void document.body.prepend(kept)")
    out = attempt("page-click", name="t", ref="e1")
    check("an element from an earlier read that the page puts back with its old mark isn't taken for the new e1",
          now["Email for news"] == "e1" and isinstance(out, dict) and out.get("ok") is True and k.evaluate("clicked") == []
          and k.evaluate("document.activeElement.id") == "news", (now, out, k.evaluate("[clicked, document.activeElement.id]")))
    out = attempt("page-click", name="t", ref="e9999")
    check("a ref the last read didn't give is refused, and says to read the page again", AGAIN in (out if isinstance(out, str) else str(out)), out)
    fresh()
    k.evaluate("void (document.getElementById('next').textContent = 'Half \\ud83d of an emoji')")
    r = refs(attempt("page-read", name="t"))
    odd = next((v for n, v in r.items() if n.startswith("Half")), "")
    out = attempt("page-click", name="t", ref=odd)
    check("a name that isn't whole text (half an emoji) still names its element", isinstance(out, dict) and out.get("ok") is True
          and k.evaluate("clicked") == ["next"], (r, out))
    fresh()
    k.evaluate("void document.body.insertAdjacentHTML('beforeend', %s)" % json.dumps(
        "<input name=otp value=248163><input aria-label='Security code' value=248163><label>Passcode <input value=248163></label>"
        "<input autocomplete=one-time-code aria-label=Six value=248163><input type=password aria-label=PIN value=248163>"
        "<textarea placeholder='Verification code'>248163</textarea><input aria-label=Order value=A-17><textarea aria-label=Note>Ring twice</textarea>"
        "<input type=submit id=send-otp value='Send it again'><input type=checkbox name=2fa value=sms>"
        "<select aria-label='One-time code by'><option>Text</option><option>Email</option></select>"))
    out = attempt("page-read", name="t")
    fields = {e["name"]: e for e in out["elements"]}
    codes = ["otp", "Security code", "Passcode", "Six", "PIN", "Verification code"]
    no = [str(attempt("page-fill", name="t", ref=fields[n]["ref"], value="1")) for n in codes]
    check("a read leaves out what's in a field that a fill refuses as a password or a code; every other field's value is there, and so are "
          "a button's words and what's chosen, whatever they're called", "248163" not in json.dumps(out)
          and all(fields[n]["value"] == "" for n in codes) and all("one-time-code field" in w for w in no)
          and [fields[n]["value"] for n in ("Order", "Note", "", "2fa", "One-time code by")] == ["A-17", "Ring twice", "Send it again", "sms", "Text"],
          (out["elements"][-11:], no))
    # An editable element that's no input has no value: its text is what's typed in it.
    fresh()
    k.evaluate("void document.body.insertAdjacentHTML('beforeend', %s)" % json.dumps(
        "<main><p>Enter the code we sent.</p><div contenteditable=true id=otp><span>248</span><span>163</span></div>"
        "<div contenteditable=true aria-label='Security code'>248163</div><h2 contenteditable=true aria-label=Passcode>248163</h2>"
        "<table><tr><td>Your code</td><td contenteditable=true id=otp-cell>248163</td></tr></table>"
        "<div contenteditable=true id=memo>Dear Ada</div><button id=resend-otp>Send it again</button></main>"))
    out = attempt("page-read", name="t", text=True)
    said = out if isinstance(out, dict) else {"elements": [], "readable": {}}
    boxes = [e for e in said["elements"] if e["tag"] in ("div", "h2", "td")]
    no = [str(attempt("page-fill", name="t", ref=e["ref"], value="1")) for e in boxes]
    check("...nor is what's typed in an editable element for a code, that's no input, in its name or in the page's text; another "
          "one's text is, and so are the words of a button to send a code",
          [e["name"] for e in boxes] == ["", "Security code", "Passcode", "", "Dear Ada"] and "163" not in json.dumps(out)
          and ["one-time-code field" in w for w in no] == [True] * 4 + [False] and said["elements"][-1]["name"] == "Send it again"
          and said["readable"].get("text", "").endswith("Enter the code we sent.\n\n| Your code |  |\n\nDear Ada"), (boxes, said["readable"], no))
    # ...with words around it, and with elements of its own in it. (Some elements that are no field have a value: their text.)
    fresh()
    k.evaluate("void customElements.define('x-box', class extends HTMLElement { get value() { return this.textContent; } })")
    k.evaluate("void document.body.insertAdjacentHTML('beforeend', %s)" % json.dumps(
        "<main><h2>Your <b>code</b>: <span contenteditable=true id=otp>248163</span><div>Six digits</div><i style='display:none'>unseen</i></h2>"
        "<a href='#' id=send onclick='clicked.push(this.id); return false'>Send <b contenteditable=true id=otp-link>248163</b> again</a>"
        "<label for=box>Box for <i contenteditable=true id=otp-label>248163</i> Ada</label><input id=box>"
        "<div contenteditable=true id=memo>Dear Ada <u id=otp-memo>248163</u></div>"
        "<div contenteditable=true aria-label=Passcode><h2>248163</h2><a href='#'>248163</a><div contenteditable=true>248163</div>"
        "<div contenteditable=false><h3>248163</h3><button>248163</button></div><input value=248163></div><h3>Thank you</h3></main>"
        "<x-box contenteditable=true aria-label=Note>Ring twice</x-box><x-box contenteditable=true id=otp-box>248163</x-box>"
        "<output contenteditable=true id=otp-out>248163</output>"))
    out = attempt("page-read", name="t", text=True)
    said = out if isinstance(out, dict) else {"elements": [], "readable": {}}
    names, kept = [e["name"] for e in said["elements"]], json.dumps(json.load(open(pg.state_path("t"))))
    check("...nor in the words of a heading, a link, a label or an editable element that holds such an element, or of anything inside one; "
          "the words around it stay", "163" not in json.dumps(out) + kept and said["readable"].get("headings") == ["Your code: Six digits", "Thank you"]
          and names[-13:] == ["Send again", "", "", "Box for Ada", "Dear Ada", "Passcode", "", "", "", "", "Note", "", ""]
          and [e["value"] for e in said["elements"][-3:]] == ["Ring twice", "", ""], (names, said["readable"], out))
    ref = {e["name"]: e["ref"] for e in said["elements"]}
    inside = [e["ref"] for e in said["elements"]][-6:-3]
    no = [str(attempt("page-fill", name="t", ref=r, value="1")) for r in (inside[0], inside[2])]
    k.evaluate("void (document.getElementById('otp-link').textContent = '975310')")
    out = attempt("page-click", name="t", ref=ref.get("Send again", "e1"))
    check("...a fill refuses what's inside one as well, and a link is the same link after a code was typed in an element inside it",
          all("one-time-code field" in w for w in no) and isinstance(out, dict) and out.get("ok") is True and k.evaluate("clicked") == ["send"], (no, out))
    fresh()
    rec = json.load(open(pg.state_path("t")))
    old = {x: rec[x] for x in ("name", "engine", "port", "pid", "profile", "ctx", "started")}
    json.dump(old, open(pg.state_path("t"), "w"))
    out = attempt("page-click", name="t", ref="e1")
    r = refs(attempt("page-read", name="t"))
    after = attempt("page-click", name="t", ref=r["Delete account"])
    check("a page kept open by an earlier version goes on working: a click says to read it again, and after that read it clicks",
          AGAIN in (out if isinstance(out, str) else str(out)) and isinstance(after, dict) and after.get("ok") is True
          and k.evaluate("clicked") == ["delete"], (out, after))


SHADOW = """<script>const shadow = (name, html) => customElements.define(name, class extends HTMLElement {
  constructor() { super(); this.attachShadow({mode: 'open'}).innerHTML = html; } });
shadow('x-card', '<style>p{margin:0}</style><h2>Card</h2><slot></slot><div>Its own text</div><slot name="end">No footer</slot>');
shadow('x-price', '<span>$4</span>');</script>"""
LONG = "The article's own words, long enough to be the page's main part. " * 6
WHOLE = ("<header>Logo <a href='#'>Sign in</a></header><div><a href='#'>Home</a> <a href='#'>Shop</a> <a href='#'>Help</a></div><aside>Side ad</aside>"
         f"<div><p>{LONG}</p><ul><li><a href='#'>One</a></li><li><a href='#'>Two</a></li><li><a href='#'>Three</a></li></ul></div><footer>Legal</footer>")
BOX, GAP = "display:inline-block", "display:inline-block;margin-left:8px"
READS = {   # what's tried: (the page's body, the text web read gives)
    "text placed right in a div": ("<main><div>Your order ships Monday.</div></main>", ["Your order ships Monday."]),
    "...in a section, a span, a definition list and a custom element":
        ("<main><section>In a section</section><span>In a span</span><dl><dt>Size</dt><dd>Large</dd></dl><x-note>In an element of its own</x-note></main>",
         ["In a section", "In a span", "Size", "Large", "In an element of its own"]),
    "a page whose content is all in a form, with its table; what's typed or chosen in the fields and the buttons stay out":
        ("<form><h1>Checkout</h1><div>Ship to <b>Ada</b><br>12 High St</div><label>Email <input value='typed@example.com'></label>"
         "<textarea>typed note</textarea><select><option>Red</option></select><table><tr><th>Item</th><th>Price</th></tr>"
         "<tr><td>Tea</td><td>$4</td></tr></table><button>Pay</button><div role='button'>Pay later</div><input type='submit' value='Send'></form>",
         ["# Checkout", "Ship to Ada\n12 High St", "Email", "| Item | Price |", "| Tea | $4 |"]),
    "a page of one giant div: inline tags stay in their line, a <br> ends it":
        ("<div>One <b>two</b> <i><a href='#'>three</a></i>, four.<br>Five<br><br>\n  Six <!-- not this --> and<span> seven</span></div>",
         ["One two three, four.\nFive", "Six and seven"]),
    "text before, between and after blocks, in reading order, each once":
        ("<main>First <p>second</p> third <b>and more</b><div>fourth<div>fifth</div>sixth</div>last</main>",
         ["First", "second", "third and more", "fourth", "fifth", "sixth", "last"]),
    "what's hidden stays out, wherever it is":
        ("<main><div>Shown<span hidden> H1</span><span aria-hidden='true'> H2</span><span style='display:none'> H3</span>"
         "<span style='visibility:hidden'> H4</span></div><div hidden>H5</div>"
         "<p style='display:none'>H6</p><details><summary>More</summary>H7<p>H8</p></details><form hidden>H9</form><template>H10</template></main>",
         ["Shown", "More"]),
    "a menu, a header, a footer, a side column, a button and a script stay out":
        ("<header>Site <p>banner</p></header><nav>Menu</nav><aside>Side</aside><main>Text<button>Buy</button><nav>On this page</nav>"
         "<svg><text>drawn</text></svg><script>var x = 'code'</script><style>p{}</style></main><footer>Legal <p>small print</p></footer>", ["Text"]),
    "...but an article's own header, note and footer are its text":
        ("<article><header><h1>Tea</h1><p>By Ada</p></header><p>Boil it.</p><aside>Careful: hot.</aside><footer>More next week</footer></article>",
         ["# Tea", "By Ada", "Boil it.", "Careful: hot.", "More next week"]),
    "tables in tables: a layout's cells are read in turn, a table of data by rows, its caption too, hidden rows not, nothing twice":
        ("<form><table><tr><td><h2>Order</h2><table><caption>Items</caption><tr><td>Tea</td><td>$4</td></tr>"
         "<tr style='display:none'><td>gone</td></tr><tr><td hidden>x</td><td>Cup</td><td>$9</td></tr></table></td><td>Thanks!</td></tr></table></form>",
         ["## Order", "Items", "| Tea | $4 |", "| Cup | $9 |", "Thanks!"]),
    "several articles, and the text beside them":
        ("<div>Latest news</div><article><p>One</p></article><article><p>Two</p></article><div>That's all.</div>",
         ["Latest news", "One", "Two", "That's all."]),
    "a page all in one div that marks no main part: its header, menu, side column and footer stay out as well (a list of links there is text)":
        (f"<div id='root'>{WHOLE}</div>", [LONG.strip(), "- One", "- Two", "- Three"]),
    "...and one all in a div in a div": (f"<div id='root'><div class='app'>{WHOLE}</div></div>", [LONG.strip(), "- One", "- Two", "- Three"]),
    "text beside the part with the most paragraphs": (f"<div><p>{LONG}</p></div><div>Your order ships Monday.</div>",
                                                       [LONG.strip(), "Your order ships Monday."]),
    "...but a row of links beside it is a menu":
        (f"<div><a href='#'>Home</a> <a href='#'>Shop</a> | <a href='#'>Help</a></div><main><p>{LONG}</p><ul><li><a href='#'>One</a></li>"
         "<li><a href='#'>Two</a></li><li><a href='#'>Three</a></li></ul></main><div>Prices include tax. <a href='#'>How</a></div>",
         [LONG.strip(), "- One", "- Two", "- Three", "Prices include tax. How"]),
    "boxes side by side with a gap between them are read apart, wherever they are; letters in boxes of their own make one word, and so does "
    "a name broken over two lines":
        (f"<main><div><div style='{BOX}'>12</div><div style='{GAP}'>$40</div></div><h2><span style='{BOX}'>T</span><span style='{BOX}'>e</span>"
         f"<span style='{BOX}'>a</span></h2><ul><li><b style='{BOX}'>Cups</b><i style='{GAP}'>2</i></li></ul><div style='display:flex'><span>$</span>\n<span>12</span>"
         "<span>.34</span><span style='margin-left:1em'>each</span></div><div style='width:7em'><code>a_name_that_</code><wbr><code>is_long</code></div>"
         f"<div style='width:50px'><div style='{BOX};width:40px'>Up</div><div style='{BOX};width:40px'>Down</div></div></main>",
         ["12 $40", "## Tea", "- Cups 2", "$12.34 each", "a_name_that_is_long", "Up Down"]),
    "a paragraph, a list and a table's cells leave out what's left out elsewhere":
        ("<form><p>Card ending 4242 <span aria-hidden='true'>decorative</span> <button>Delete</button></p><ul><li>Colour <select><option>Red</option>"
         "<option>Blue</option></select><ul><li>dark</li></ul></li></ul><table><tr><td>Tea<svg><text>drawn</text></svg></td><td><select><option>Small</option>"
         "<option>Large</option></select></td><td>$4</td><td><div role='button'>Buy</div></td></tr></table></form>",
         ["Card ending 4242", "- Colour dark", "| Tea |  | $4 |  |"]),
    "a form whose fields have the names of an element's own properties":
        ("<form><input type='hidden' name='hidden'><h2>Order</h2>Two cups" + "".join(f"<input name='{n}'>" for n in ODD_NAMES[2:]) + "</form>"
         "<form><input name='tagName'><p>To Ada</p></form><img name='body'><img name='title'>", ["## Order", "Two cups", "To Ada"]),
    "a table's hidden sections stay out, however they're hidden, and so does a hidden table in it, which leaves the rows as they are":
        ("<table><thead hidden><tr><th>Item</th></tr></thead><tbody><tr><td>Tea<table style='display:none'><tr><td>x</td></tr></table></td><td>$1</td></tr></tbody>"
         "<tbody style='display:none'><tr><td>Hidden<script>var x = 1</script></td><td>$9</td></tr></tbody><tbody style='visibility:collapse'><tr><td>Off</td></tr></tbody>"
         "<tbody style='content-visibility:hidden'><tr><td>Later</td></tr></tbody><tfoot aria-hidden='true'><tr><td>Sum</td></tr></tfoot></table>", ["| Tea | $1 |"]),
    "text of no size stays out, and so does a see-through dialog or tooltip laid over the page; see-through text in the page's flow is read: it "
    "fades in once it's scrolled to":
        ("<main>Your order<span style='font-size:0'> no size</span><div style='opacity:0'>Ships Monday</div><p>Tea<span style='position:absolute;opacity:0'>tooltip</span></p>"
         "</main><div style='position:fixed;inset:0;opacity:0;pointer-events:none'>Delete your account?</div>", ["Your order", "Ships Monday", "Tea"]),
    "what's typed in an editable element for a code stays out, whatever the element is (a table, a caption, a part or a row of one, a layout, "
    "a closed details); what's beside it is read":
        ("<main><p>Enter the code we sent.</p><table contenteditable id=otp><caption>248163</caption><tr><td>248163</td></tr></table>"
         "<table><caption contenteditable id=otp-name>248163</caption><thead contenteditable id=otp-part><tr><th>248163</th></tr></thead>"
         "<tr contenteditable id=otp-row><td>248163</td></tr><tr><td>Tea</td><td>$4</td></tr></table>"
         "<table contenteditable id=otp-layout><tr><td>248163<table><tr><td>248163</td></tr></table></td></tr></table>"
         "<details contenteditable id=otp-more><summary>248163</summary>248163</details><div>Thank you</div></main>",
         ["Enter the code we sent.", "| Tea | $4 |", "Thank you"]),
    "...and a page that's one itself has no text": ("<html contenteditable id=otp><p>248163</p>248163", []),
    "open shadow roots, with what's put in their slots where it shows":
        ("<main><x-card>Put in it<b slot='end'>The end</b></x-card><p>It costs <x-price></x-price> now</p></main>" + SHADOW,
         ["## Card", "Put in it", "Its own text", "The end", "It costs $4 now"]),
}


def read_checks(k, site_dir, base):
    """web read's text, page by page."""
    pages = []

    def read(body, limit=20000, first=""):
        open(os.path.join(site_dir, "read.html"), "w").write('<!doctype html><meta charset="utf-8"><title>Read</title>\n' + body)
        k.sess.events.clear()
        pages.append(body)
        k.navigate(f"{base}/read.html?{len(pages)}", 0)         # a page of its own, never the browser's copy of the last one
        k.evaluate(first)
        return k.evaluate(f"({pg.READ_JS})({limit})")
    for what, (body, want) in READS.items():
        got = read(body)
        check(f"web read: {what}", got["text"] == "\n\n".join(want) and got["chars"] == len(got["text"]), got["text"])
    names = k.evaluate(f"[document, document.createElement('form')].flatMap({EVERY_NAME})")
    body = ("<form><h2>Order</h2><p>Total cost: <b>$40</b></p><details><summary>More</summary>Folded</details><table><caption>Items</caption><tr><td>Tea</td><td>$4</td></tr></table>"
            "Two cups <a href='#'>and a pot</a></form><form><p>To Ada</p></form>")
    got = [{**read(body, first=first), "url": "", "title": k.evaluate(pg.PERF_JS)["title"]} for first in ("", TAKE_NAMES)]
    check("web read: ...or of anything else a form or the document has, taken by its fields and the page's pictures", got[0] == got[1] and got[1]["text"]
          == "\n\n".join(["## Order", "Total cost: $40", "More", "Items", "| Tea | $4 |", "Two cups and a pot", "To Ada"]) and got[1]["title"] == "Read", got)
    direct = {n: read_directly(js, names) for n, js in vars(pg).items() if isinstance(js, str) and "=>" in js}
    check("the page scripts ask elements and the document for everything by their prototypes, never right off them",
          len(names) > 300 and {"PERF_JS", "READ_JS", "ELEMENTS_JS", "SET_JS"} <= set(direct) and not any(direct.values()), direct)
    got = read("<main>" + "<div>A line of text on its own.</div>" * 3000 + "</main>", 1000)
    one = read("<div>" + "word " * 60000 + "</div>", 1000)
    check("web read stays inside its limit, in many small pieces of text or one long one", len(got["text"]) == 1000 == len(one["text"])
          and got["text"].startswith("A line of text on its own.\n\nA line") and one["text"].startswith("word word"),
          (len(got["text"]), len(one["text"]), got["text"][:60]))
    got = attempt("read", url=base + "/read.html", max_chars=300)
    check("...and the command itself opens the page, reads it and closes its browser", isinstance(got, dict) and len(got.get("text") or "") == 300
          and got.get("title") == "Read" and got.get("engine") == "chrome", str(got)[:200])


from test_secret_fill import EVERY_NAME, TAKE_NAMES, find_chrome, read_directly, serve  # noqa: E402
chrome = find_chrome()
if chrome:
    print(f"(real Chromium: {chrome})")
    site_dir = os.path.join(TD, "site")
    os.makedirs(site_dir)
    open(os.path.join(site_dir, "shop.html"), "w").write(BANNER)
    web = serve(site_dir)
    site = f"http://127.0.0.1:{web.server_address[1]}"
    pg.CHROME = os.path.join(TD, "headless")                # the helper's own flags, and never a window on this Mac
    with open(pg.CHROME, "w") as f:
        f.write(f"#!/bin/sh\nexec '{chrome}' --headless --disable-gpu \"$@\"\n")
    os.chmod(pg.CHROME, 0o755)
    try:
        out = attempt("page-open", url=site + "/shop.html", name="t")
        check("web page open: its elements, and a record of the page", isinstance(out, dict) and out.get("session") == "t"
              and [e["name"] for e in out["elements"]][:2] == ["Accept", "Email for news"], out)
        k = pg.Kept(pg.load_page("t"))
        page_checks(k)
        read_checks(k, site_dir, site)
        pg.end_session(k)
    finally:
        if os.path.exists(pg.state_path("t")):
            pg.page_action("page-close", {"name": "t"})
        web.shutdown()
else:
    print("SKIP  real Chromium checks (set MCOMP_TEST_CHROME=/path/to/chrome to run them)")

# --- the Mac's side: lib/browser_tools.py page_guest() ---------------------------------------------------------
stub = os.path.join(TD, "metacomputer")
with open(stub, "w") as f:
    f.write("#!/bin/sh\ncat > /dev/null\ncat \"$STUB_OUT\"\n")
os.chmod(stub, 0o755)
bt.MCOMP_CLI = stub


def answer(sh):
    p = os.path.join(TD, "out.json")
    with open(p, "w") as f:
        f.write(sh if isinstance(sh, str) else json.dumps(sh))
    os.environ["STUB_OUT"] = p


def guest(action="read"):
    try:
        return bt.page_guest(action, {"url": "https://example.com"}), None
    except bt.Fail as e:
        return None, str(e)


OKLINE = json.dumps({"ok": True, "result": {"title": "T"}}) + "\n"
answer({"status": "exited", "exit": 0, "exit_code": 0, "stdout": OKLINE})
check("an answer: its result", guest() == ({"title": "T"}, None))
answer({"status": "error", "kind": "log", "exit": 255, "exit_code": 0, "stdout": OKLINE,
        "message": "the action log's final signature failed"})
check("a run whose action log couldn't be signed is a Fail, even with the helper's success line",
      "didn't finish cleanly" in (guest()[1] or ""))
answer({"status": "timeout", "exit": 124, "exit_code": 0, "stdout": OKLINE})
check("…and so is a timeout", "didn't finish cleanly" in (guest()[1] or ""))
answer({"status": "refused", "message": "another session is using it"})
check("a refusal from the shell channel is a Fail with its words", "refused: another session" in (guest()[1] or ""))
answer({"status": "exited", "exit": 0, "exit_code": 0, "stdout": "x" * 10, "stdout_truncated": True})
check("an answer cut short at the shell channel's limit is a Fail, never parsed", "larger than" in (guest()[1] or ""))
answer({"status": "exited", "exit": 1, "exit_code": 1, "stdout": "Traceback...\n"})
check("a malformed answer is a Fail", "didn't answer as expected" in (guest()[1] or ""))
answer({"status": "exited", "exit": 1, "exit_code": 1, "stdout": json.dumps({"ok": False, "error": "the page didn't load"})})
check("the helper's own error comes through", guest()[1] == "the page didn't load")
answer("not json at all")
check("output that isn't the shell channel's JSON is a Fail", (guest()[1] or "").startswith("metacomputer sh"))
for p in ("/etc/passwd", GH + "/metacomputer-runs/web-shots/../../.ssh/id.png", GH + "/elsewhere/x.png",
          GH + "/metacomputer-runs/web-shots/x.txt", 12):
    check(f"a screenshot path outside the VM's web-shots folder isn't fetched: {p!r}",
          bt.fetch_shot(p, TD, "x.png") is None)

# --- a command in the VM (guest(), lab()): how much of its answer is read, and for how long ------------------------
vm = os.path.join(TD, "vm-cli")
with open(vm, "w") as f:            # `metacomputer ssh ops CMD`, each CMD one thing a VM can do with it
    f.write('#!/bin/sh\necho $$ >> "$0.pids"\ncase "$3" in\n'
            "  prints) head -c 33554432 /dev/zero; echo all ;;\n"
            "  complains) head -c 33554432 /dev/zero >&2; echo all ;;\n"
            "  names) printf 'caf\\351.pdf\\n' ;;\n"
            "  *) echo first; sleep 20; echo last ;;\nesac\n")
os.chmod(vm, 0o755)
bt.MCOMP_CLI = vm


def in_vm(cmd):
    """What guest() gives for it (its Fail's words), and how long that took."""
    t = time.monotonic()
    try:
        out = bt.guest(cmd)
    except (bt.Fail, UnicodeDecodeError) as e:
        out = f"{type(e).__name__}: {e}"
    return out, time.monotonic() - t


def ended():
    """Whether every program the stand-in ran is gone, its children too (each is a group of its own); waits up to 5 s."""
    end = time.monotonic() + 5
    while True:
        left = []
        for pid in open(vm + ".pids").read().split():
            try:
                os.killpg(int(pid), 0)
                left.append(pid)
            except OSError:
                pass
        if not left or time.monotonic() > end:
            return not left
        time.sleep(0.05)


for cmd in ("prints", "complains"):
    out, _took = in_vm(cmd)
    check(f"a VM that {cmd} 32 MB: the command stops at 1 MB and says so",
          out.startswith("Fail:") and "more than 1 MB" in out, out[:120])
check("a file name in the VM that isn't UTF-8 is read all the same", in_vm("names")[0] == "caf\ufffd.pdf\n", in_vm("names"))
bt.GUEST_S = 1
out, took = in_vm("hangs")
check("a VM that never finishes its answer: a Fail in the time a command there gets, and nothing of it is left running",
      out.startswith("Fail:") and "didn't finish in 1 s" in out and took < 10 and ended(), (out, took))
bt.owners.OWNERS_DIR, bt.CLOSE_S = os.path.join(TD, "owners"), 1
closing, said, t0 = object.__new__(bt.Driver), io.StringIO(), time.monotonic()
closing.windows = lambda **kw: []
with contextlib.redirect_stderr(said):
    left = closing.close_windows({"window_id": 5, "opened": [5, 6, 7]}, "Firefox", "firefox")
took = time.monotonic() - t0
try:
    with bt.owners.dispatch(shared=False, timeout=1):
        free = True
except TimeoutError:
    free = False
check("closing a run's windows takes one short time for them all when the VM hangs, says so, and lets go of the lock a "
      "handoff waits for", left is False and took < 10 and free and "may still be open" in said.getvalue() and ended(),
      (left, took, free, said.getvalue()))
seen = threading.Event()


def interrupt():
    while not os.path.exists(vm + ".pids") or not open(vm + ".pids").read().endswith("\n"):
        time.sleep(0.02)
    seen.set()
    os.kill(os.getpid(), signal.SIGINT)


os.unlink(vm + ".pids")
threading.Thread(target=interrupt, daemon=True).start()
try:
    bt.lab("ssh", "ops", "hangs", check=False)
    out = "went on"
except KeyboardInterrupt:
    out = "stopped"
check("Ctrl-C while a command runs ends that command too", seen.is_set() and out == "stopped" and ended(), out)

# --- --task NAME: a folder in results/ -------------------------------------------------------------------------
def with_task(cmd, name):
    """The --task a `metacomputer web` command starts with, or what it says when it refuses it before it does anything."""
    ran, said, real = [], io.StringIO(), {n: getattr(bt, "cmd_" + n) for n in ("read", "compare")}
    for n in real:
        setattr(bt, "cmd_" + n, lambda a: ran.append(a.task) or {"folder": TD})
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(said):
            bt.main([cmd, "https://example.com", "--json", "--task", name])
    except SystemExit as e:
        return f"exit {e.code}: {said.getvalue()}" if not ran else ran
    finally:
        for n, f in real.items():
            setattr(bt, "cmd_" + n, f)
    return ran


got = {(cmd, name): with_task(cmd, name) for cmd in ("read", "compare")
       for name in ("../elsewhere", "/Users/u/elsewhere", "a/../../elsewhere", "..", ".", "a/..", "a\0b")}
check("a --task that would write outside results/, or into results/ itself, is refused before anything runs",
      all(isinstance(v, str) and v.startswith("exit 2") and "a folder in results/" in v for v in got.values()), got)
names = ("mcomp-20270102-030405-shop", "my check 2", "shop/first", "v1..2", "..notes", "")
got = {(cmd, name): with_task(cmd, name) for cmd in ("read", "compare") for name in names}
check("...and any other name is taken as it is", all(v == [n] for (_c, n), v in got.items()), got)


# --- metacomputer each ------------------------------------------------------------------------------------------
import each  # noqa: E402
estub = os.path.join(TD, "each-cli")
with open(estub, "w") as f:
    f.write('#!/bin/sh\nsleep 1\nif [ "$1" = --vm ]; then echo "vm $2: $3"; printf "\\033[31mred\\n"; exit 3; fi\n'
            'echo "main: $1"\n')
os.chmod(estub, 0o755)
each.CLI = estub
r = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.path.join(LAB, 'lib')!r}); import each; "
                    f"each.CLI = {estub!r}; sys.exit(each.main(['main,a,b', '--', 'status']))"],
                   capture_output=True, text=True, timeout=30)
t0 = time.time()
check("each runs the command on every VM (main without --vm) and the exit status is the highest",
      r.returncode == 3 and "=== main: exit 0" in r.stdout and "=== a: exit 3" in r.stdout and "vm b: status" in r.stdout,
      r.stdout + r.stderr)
r2 = subprocess.run([sys.executable, "-c", f"import sys, time; sys.path.insert(0, {os.path.join(LAB, 'lib')!r}); import each; "
                     f"each.CLI = {estub!r}; t = time.time(); each.main(['a,b,c,d', '--', 'status']); "
                     "print('took', round(time.time() - t, 1))"], capture_output=True, text=True, timeout=30)
took = float(r2.stdout.strip().split("took")[-1])
check("…at the same time (4 VMs of 1 s each in well under 4 s)", took < 2.5, took)
os.environ["MCOMP_VM"], os.environ["MCOMP_CONFIG"] = "other", "/tmp/other.env"
check("each's children don't inherit a VM picked by the caller (MCOMP_VM, MCOMP_CONFIG)",
      "MCOMP_VM" not in each.child_env() and "MCOMP_CONFIG" not in each.child_env())
check("...and main is config/local.env's VM whatever the default computer is (MCOMP_NO_DEFAULT_VM)",
      each.child_env().get("MCOMP_NO_DEFAULT_VM") == "1")
del os.environ["MCOMP_VM"], os.environ["MCOMP_CONFIG"]
kstub = os.path.join(TD, "each-kill")
with open(kstub, "w") as f:
    f.write('#!/bin/sh\n[ "$1" = --vm ] && kill -TERM $$\nexit 0\n')
os.chmod(kstub, 0o755)
each.CLI = kstub
check("a child killed by a signal counts as a failure (128 + the signal)", each.run_one("a", ["status"], 30)[1] == 143)
each.CLI = estub
for args, why in ((["a,,a", "--", "status"], "the same VM twice"), (["../x", "--", "status"], "a path"),
                  (["a", "--", "each", "status"], "each inside each"), (["a", "--", "setup"], "setup"),
                  (["a", "status"], "no --")):
    check(f"each refuses {why}", each.main(args) == 2)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
