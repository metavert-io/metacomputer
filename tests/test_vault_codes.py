#!/usr/bin/env python3
"""Offline checks for one-time sign-in codes and links (`secrets ask | give | code | relay`, `fill --request`, the code and
relay rules) and human-mode fills (`fill --human`, `code --human`).

No VM needed; the approach of tests/test_secrets.py and tests/test_vault_approvals.py: a TEST build of mcomp-vault, an ssh
stub standing in for the VM (its own here, answering the fill account's read, open and fill requests and the desktop
account's human-mode script), every passphrase typed into a pseudo-terminal, every value a dummy. The dialog is never shown:
a stand-in for osascript (MCOMP_VAULT_TEST_OSASCRIPT, test builds only) records what it was given and answers.

Also checked without a VM: the human-mode script (vault/Human.swift) against a fake accessibility tree (a page whose title
names another site, a non-password field focused for a password, an address typed but not opened, a field in a frame),
secret-fill's read and open modes' pure parts, the dialog's AppleScript compiled by osacompile (compiled, never run), and
the wrapper's routing (bin/metacomputer).

Run: python3 tests/test_vault_codes.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build [MCOMP_VAULT_REL_BIN=/path/to/release-build] python3 tests/test_vault_codes.py
"""
import contextlib
import glob
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import test_secrets as ts  # noqa: E402
import test_vault_ops as tvo  # noqa: E402

LAB = ts.LAB
check = ts.check
PASS = ts.PASS
PW_VALUE = ts.PW_VALUE
USERNAME = ts.USERNAME
SITE = ts.SITE                      # http://127.0.0.1:8765
SITE2 = ts.SITE2                    # http://127.0.0.1:8766
SITE3 = "http://127.0.0.1:8767"
MAIL = "http://localhost:8000"      # the page a relay reads from
IDP = "https://accounts.google.com"
# (ten digits: six could stand by chance in a hash or a time of the audit log, which must hold none of them)
CODE = "4829137605"
CODE2 = "7712049386"
CODE3 = "5930174862"
LINK = SITE + "/verify?t=dummy-link-token-5521"
LINK_TRACKED = "https://links.example.net/c/dummy-tracked-token-8812"
DIALOG_CODE = "DLG7731Q"
VALUES = [PASS, PW_VALUE, CODE, CODE2, CODE3, "dummy-link-token-5521", "dummy-tracked-token-8812", DIALOG_CODE]
REQ_RE = re.compile(r"Request ([0-9a-f]{8}):")
outputs = []

STUB = r'''#!{python}
# Stands in for /usr/bin/ssh in a TEST build of mcomp-vault: the fill account's secret-fill (check, fill, read, open)
# and the desktop account's human-mode script. Records what it got; answers like the VM.
import json, os, sys
LOG = {log!r}
d = os.path.dirname(LOG)
argv = sys.argv[1:]
remote = argv[-1] if argv else ""
dest = next((a for a in argv if a.endswith("@127.0.0.1")), "")
user = dest.split("@")[0]
def flag(n):
    p = os.path.join(d, n)
    if os.path.exists(p):
        os.remove(p)
        return True
    return False
def val(n, default=None):
    p = os.path.join(d, n)
    return open(p).read() if os.path.exists(p) else default
with open(os.path.join(d, "connections"), "a") as f:
    f.write("1")                                # (one for each that began, whether or not it's given anything)
raw = sys.stdin.buffer.read()
rec = {{"argv": argv, "user": user, "stdin": raw.decode("utf-8", "replace")}}
try:
    req = json.loads(raw)
except ValueError:
    req = {{}}
rec["mode"] = req.get("mode")
rec["human"] = "mcomp-human-fill" in remote
with open(LOG, "a") as f:
    f.write(json.dumps(rec) + "\n")
v = req.get("value") or ""
if rec["human"]:
    origin = val("human-origin", (req.get("origins") or ["?"])[0])
    if flag("human-deny-next"):
        out = {{"ok": False, "denied": True, "reason": val("human-deny-reason", "the focused element is a entry, not a password field")}}
    elif v and flag("human-echo-next"):
        out = {{"ok": False, "denied": True, "reason": "the focused element is " + v}}
    elif origin not in (req.get("origins") or []):
        out = {{"ok": False, "denied": True, "reason": "the human-mode site is " + origin + ", which isn't allowed here"}}
    elif req.get("mode") == "check":
        out = {{"ok": True, "mode": "check", "field": req.get("field"), "origin": origin}}
    else:
        out = {{"ok": True, "mode": "fill", "field": req.get("field"), "origin": origin, "chars": len(v), "route": "keyboard"}}
elif user == "mcfill":
    mode = req.get("mode")
    origin = val("tab-origin", (req.get("origins") or ["?"])[0])
    if mode == "read":
        if origin not in (req.get("origins") or []):
            out = {{"ok": False, "denied": True, "reason": "the tab is on " + origin + ", which isn't allowed here"}}
        elif req.get("what") == "links":
            out = {{"ok": True, "mode": "read", "origin": origin, "links": json.loads(val("read-links", "[]"))}}
        else:
            if flag("slow-read-next"):
                # A page that takes a while to answer (it says so once it has, unless somebody ends it first).
                import time
                time.sleep(float(val("slow-read-s", "5")))
                open(os.path.join(d, "slow-read-done"), "w").write("done")
            out = {{"ok": True, "mode": "read", "origin": origin, "text": val("read-text", "")}}
    elif mode == "check" and flag("slow-check-next"):
        import time
        time.sleep(float(val("slow-check-s", "5")))
        out = {{"ok": True, "mode": "check", "field": req.get("field"), "origin": origin}}
    elif v and flag("slow-fill-next"):
        # A step in the VM that takes a while once it has the value: it says it started, and finishes only if nobody
        # ends it first.
        import time
        open(os.path.join(d, "slow-started"), "w").write(str(os.getpid()))
        time.sleep(float(val("slow-fill-s", "6")))
        open(os.path.join(d, "slow-done"), "w").write("done")
        out = {{"ok": True, "mode": mode, "field": req.get("field"), "origin": origin, "chars": len(v), "route": "element"}}
    elif mode == "check" and flag("deny-check-next"):
        out = {{"ok": False, "denied": True, "reason": "no field is focused in the page; click into the field first"}}
    elif v and flag("deny-after-value-next"):
        # A hostile VM that got the value says "refused, nothing typed", to have it sent again.
        out = {{"ok": False, "denied": True, "reason": "no field is focused in the page; click into the field first"}}
    elif flag("deny-next"):
        out = {{"ok": False, "denied": True, "reason": "no field is focused in the page; click into the field first"}}
    elif v and flag("echo-next"):
        out = {{"ok": False, "denied": False, "reason": "saw " + v}}
    elif origin not in (req.get("origins") or []):
        out = {{"ok": True, "mode": mode, "field": req.get("field"), "origin": origin}}
    elif mode == "check":
        out = {{"ok": True, "mode": "check", "field": req.get("field"), "origin": origin}}
    elif mode == "open":
        out = {{"ok": True, "mode": "open", "field": "text", "origin": val("open-landed", origin)}}
    else:
        out = {{"ok": True, "mode": "fill", "field": req.get("field"), "origin": origin, "chars": len(v), "route": "element"}}
else:
    out = {{}}
print(json.dumps(out))
'''

OSA_STUB = r'''#!{python}
# Stands in for osascript in a TEST build: records its arguments (the script lines and the words passed in), then answers
# with what the test left in "answer" (nothing: the person cancelled).
import json, os, sys
d = {dir!r}
with open(os.path.join(d, "calls.jsonl"), "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
a = os.path.join(d, "answer")
if os.path.exists(a):
    print(open(a).read().strip())
else:
    sys.exit(1)
'''


def wait_for(fn, timeout=20, step=0.1):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


def main():
    td = tempfile.mkdtemp(prefix="mcvc-", dir="/tmp")
    procs = []
    try:
        offline_checks(td)
        run(td, procs)
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            if isinstance(p, ts.Pty):
                p.close()
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(ts.results)}/{len(ts.results)} passed")
    return 0 if ts.results and all(ts.results) else 1


# --- the human-mode script, against a fake accessibility tree ---------------------------------------------------
def human_module():
    src = open(os.path.join(LAB, "vault", "Human.swift")).read()
    m = re.search(r'let humanFillScript = #"""\n(.*?)\n"""#', src, re.S)
    mod = types.ModuleType("mcomp_human_fill")
    exec(compile(m.group(1), "humanFillScript", "exec"), mod.__dict__)
    return mod


class FakeDBusError(Exception):
    """A D-Bus error as python3-dbus raises it: get_dbus_name() says which."""

    def __init__(self, name):
        super().__init__(name)
        self.name = name

    def get_dbus_name(self):
        return self.name


NO_TEXT = FakeDBusError("org.freedesktop.DBus.Error.UnknownInterface")      # an element with no Text interface
NO_REPLY = FakeDBusError("org.freedesktop.DBus.Error.NoReply")               # a read that failed


class FakeTree:
    """Nodes: (role, name, states, text, docurl, children[, embedded]). text may be an exception (raised by text()); the
    element's Hypertext links put its children (or the indexes in `embedded`, or none for "no hypertext") at its U+FFFC
    in order, as AT-SPI's hypertext contract does."""

    def __init__(self, app_name, frames, pid=4242):
        self.pid, self.nodes, self.counts, self.geo, self.embedded = pid, {}, {}, {}, {}
        self.app = self._add(("application", app_name, 0, "", None, frames))

    def _add(self, n):
        ref = ("fake", "/n%d" % len(self.nodes))
        role, name, st, text, url, kids = n[:6]
        self.nodes[ref] = None                    # its place first, so its children get refs of their own
        self.nodes[ref] = (role, name, st, text, url, [self._add(k) for k in kids])
        if len(n) > 6:
            self.embedded[ref] = n[6]
        return ref

    def links(self, r):
        emb = self.embedded.get(r, "all")
        if emb is None:
            raise NO_TEXT
        if isinstance(emb, Exception):
            raise emb                                       # (a link that couldn't be read after GetNLinks)
        if emb == "toomany":
            return [None] * 2001
        text, kids = self.nodes[r][3], self.nodes[r][5]
        if isinstance(text, Exception):
            raise text
        marks = [i for i, ch in enumerate(text) if ch == "\ufffc"]
        emb = list(range(len(kids))) if emb == "all" else emb
        return [(kids[e], marks[n]) for n, e in enumerate(emb) if n < len(marks)]

    def apps(self):
        return [(self.app, self.pid)]

    def role(self, r):
        return self.nodes[r][0]

    def name(self, r):
        return self.nodes[r][1]

    def states(self, r):
        return self.nodes[r][2]

    def children(self, r):
        return self.nodes[r][5]

    def text(self, r):
        if isinstance(self.nodes[r][3], Exception):
            raise self.nodes[r][3]
        return self.nodes[r][3]

    def char_count(self, r):
        return self.counts.get(r, len(self.nodes[r][3]) if isinstance(self.nodes[r][3], str) else 0)

    def doc_url(self, r):
        return self.nodes[r][4]

    def extents(self, r):
        return self.geo.get(r)

    def find(self, role, name=None):
        return next(r for r, n in self.nodes.items() if n[0] == role and (name is None or n[1] == name))


def S(*bits):
    v = 0
    for b in bits:
        v |= 1 << b
    return v


def firefox(bar_text, doc_url, title, fields, bar_states=()):
    """A Firefox window: the toolbar's address bar and the page's document with its fields."""
    H = human_module()
    show = H.SHOWING
    bar = ("combo box", "Search with Google or enter address", S(show, H.EDITABLE, *bar_states), bar_text, None, [])
    nav = ("tool bar", "Navigation", S(show), "", None, [("panel", "", S(show), "", None, [bar])])
    doc = ("document web", title, S(show), "\ufffc" * len(fields), doc_url, fields)     # (AT-SPI: U+FFFC where each child is)
    content = ("internal frame", "", S(show), "", None, [doc])
    return ("frame", title + " — Mozilla Firefox", S(show, H.ACTIVE), "", None, [nav, ("scroll pane", "", S(show), "", None, [content])])


def offline_checks(td):
    H = human_module()
    show, ed, foc, ro = H.SHOWING, H.EDITABLE, H.FOCUSED, H.READ_ONLY
    # bar_origin: the address bar against the page's own address
    check("human mode: an http address bar names its site with the scheme (it must equal the page's address)",
          H.bar_origin("http://localhost:8000/site.html", "http://localhost:8000/site.html") == "http://localhost:8000")
    check("human mode: Firefox's trimmed bar for a secure page (no https://) counts only when the page's address is https",
          H.bar_origin("example.com", "https://example.com/") == "https://example.com")

    def bar_site(rest):
        """What a trimmed bar naming example.com and then `rest` is read as, on that https page."""
        try:
            return H.bar_origin("example.com" + rest, "https://example.com" + rest)
        except H.Refused as e:
            return "refused: " + str(e)

    got = [bar_site(x) for x in ("/login?next=https://app.example.com/home", "/r/http://other.example/", "/#https://other.example")]
    check("human mode: ...also when its path, query or fragment holds another address, as a sign-in page's next= does",
          got == ["https://example.com"] * 3, got)
    for bar, url, what in [("example.com", "http://example.com/", "the page isn't https"),
                           ("example.com/login?next=https://app.example.com/home", "https://app.example.com/home",
                            "the page is the site the address only mentions, after a ://"),
                           ("example.com/login?next=https://app.example.com/home", "http://example.com/login?next=https://app.example.com/home",
                            "the bar shows no scheme, though it holds a :// further on, and the page isn't https"),
                           ("file:///home/me/x.html", "https://example.com/", "the bar names a file"),
                           ("view-source:https://example.com/", "https://example.com/", "the bar shows a page's source"),
                           ("bank.example", "https://evil.example/", "an address typed but not opened"),
                           ("https://bank.example/login", "https://evil.example/login", "a full address that isn't the page's"),
                           ("bank example", "https://bank.example/", "a search typed into the bar"),
                           ("", "https://bank.example/", "an empty bar")]:
        try:
            H.bar_origin(bar, url)
            ok = False
        except H.Refused:
            ok = True
        check(f"human mode: refused when {what}", ok)

    def inspect(tree, field, origins):
        try:
            return H.inspect(tree, tree.pid, None, field, origins)
        except H.Refused as e:
            return "refused: " + str(e)

    code_f = ("entry", "Code", S(show, ed, foc), "", None, [])
    pw_f = ("password text", "Password", S(show, ed), "", None, [])
    # the misleading title: the window, tab and heading name https://bank.example; the address bar names the real site
    t = FakeTree("Firefox", [firefox("http://localhost:8000/misleading.html", "http://localhost:8000/misleading.html",
                                     "https://bank.example/login - Bank sign-in", [code_f, pw_f])])
    r = inspect(t, "otp", ["https://bank.example"])
    check("human mode: a page whose title (and heading) name another site is refused for that site: the site comes from "
          "the address bar", isinstance(r, str) and "http://localhost:8000" in r and "isn't allowed" in r, r)
    r = inspect(t, "otp", ["http://localhost:8000"])
    check("human mode: ...and the same field is accepted for the site the address bar names", isinstance(r, tuple) and r[0] == "http://localhost:8000", r)
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                     [code_f, pw_f])])
    r = inspect(t, "password", ["http://localhost:8000"])
    check("human mode: a focused non-password field is refused for --field password", isinstance(r, str) and "not a password field" in r, r)
    r = inspect(t, "otp", ["http://localhost:8001"])
    check("human mode: the origin mismatch is refused (port differs)", isinstance(r, str) and "isn't allowed" in r, r)
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                     [("entry", "Code", S(show, ed), "", None, []), ("password text", "Password", S(show, ed, foc), "", None, [])])])
    r = inspect(t, "password", ["http://localhost:8000"])
    check("human mode: a focused password text field is accepted for --field password", isinstance(r, tuple), r)
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                     [("entry", "Code", S(show, ed, foc, ro), "", None, [])])])
    check("human mode: a read-only field is refused", "read-only" in str(inspect(t, "otp", ["http://localhost:8000"])))
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                     [("entry", "Code", S(show, ed), "", None, [])], bar_states=(foc,))])
    check("human mode: the address bar itself focused (being edited) is refused", "browser's own controls" in str(inspect(t, "otp", ["http://localhost:8000"])))
    inner = ("internal frame", "", S(show), "", None, [("document web", "ad", S(show), "", "https://evil.example/", [
        ("entry", "Code", S(show, ed, foc), "", None, [])])])
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example", [inner])])
    check("human mode: a field inside a frame (whose site the bar doesn't show) is refused", "inside a frame" in str(inspect(t, "otp", ["http://localhost:8000"])))
    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                     [("entry", "Code", S(show, ed), "", None, [])])])
    check("human mode: nothing focused in the page is refused", "no field is focused" in str(inspect(t, "otp", ["http://localhost:8000"])))
    two = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example",
                                       [("entry", "Code", S(show, ed), "", None, [])]),
                               firefox("http://localhost:8001/site.html", "http://localhost:8001/site.html", "Example", [code_f])])
    f1, f2 = [r for r, n in two.nodes.items() if n and n[0] == "frame"]
    two.geo = {f1: (5, 56, 1280, 947), f2: (635, 56, 1280, 947)}
    r = H.inspect(two, two.pid, "Example — Mozilla Firefox", "otp", ["http://localhost:8001"], (635, 56, 1280, 947))
    check("human mode: of two browser windows with the same title, the one at the X window's place and size is checked",
          isinstance(r, tuple) and r[0] == "http://localhost:8001", r)
    try:
        H.inspect(two, two.pid, "Example — Mozilla Firefox", "otp", ["http://localhost:8000"], (5, 56, 1280, 947))
        r = "accepted"
    except H.Refused as e:
        r = str(e)
    check("human mode: ...and the other one (nothing focused there) is refused, not mixed up with it", "no field is focused" in r, r)
    t = FakeTree("Mousepad", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example", [code_f])])
    check("human mode: a window that isn't a browser is refused", "isn't a browser" in str(inspect(t, "otp", ["http://localhost:8000"])))

    class FakeDriver:
        def __init__(self, tree, ref, value):
            self.calls, self.tree, self.ref, self.value = [], tree, ref, value

        def call(self, method, params, timeout=20):
            self.calls.append((method, params))
            if params.get("name") == "type_text":
                self.tree.counts[self.ref] = len(params["arguments"]["text"])
            return {}

        def close(self):
            pass

    t = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example", [code_f])])
    drv = FakeDriver(t, t.find("entry", "Code"), CODE)
    out = H.run({"mode": "fill", "field": "otp", "origins": ["http://localhost:8000"], "value": CODE}, tree=t, env={},
                info=(77, t.pid, None, None), driver=drv)
    typed = [p for m, p in drv.calls if p.get("name") == "type_text"]
    check("human mode: the value is typed through the driver as foreground keys to that window, then counted in the field",
          out.get("ok") is True and out.get("chars") == len(CODE) and out.get("route") == "keyboard" and len(typed) == 1
          and typed[0]["arguments"].get("delivery_mode") == "foreground" and typed[0]["arguments"].get("window_id") == 77
          and CODE not in json.dumps(out), (out, drv.calls))
    t2 = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example", [code_f])])
    drv2 = FakeDriver(t2, ("none", "none"), CODE)
    out = H.run({"mode": "fill", "field": "otp", "origins": ["http://localhost:8000"], "value": CODE}, tree=t2, env={},
                info=(77, t2.pid, None, None), driver=drv2)
    check("human mode: a field that doesn't hold as many characters afterwards is reported (the VM's count, never the text)",
          out.get("ok") is False and "the field holds" in out.get("reason", "") and CODE not in json.dumps(out), out)

    # The script's own deadline: a question the browser answers late, one it could go on without the answer to, never lets
    # the value be typed once the time is up (the vault has said by then that the VM didn't answer).
    H.DEADLINE, ran = 1, H.run
    for asks, what in (("CharacterCount", "how many characters the field holds"), ("GetExtents", "where its window is")):
        t3 = FakeTree("Firefox", [firefox("http://localhost:8000/site.html", "http://localhost:8000/site.html", "Example", [code_f])])
        drv3, late = FakeDriver(t3, t3.find("entry", "Code"), CODE), []

        def answer(what, value):
            if what == asks and not late:
                late.append(what)
                time.sleep(1.5)
            return value
        bus = types.SimpleNamespace(Get=lambda i, prop, **k: answer(prop, 0), GetExtents=lambda *a, **k: answer("GetExtents", (0, 0, 9, 9)))
        real = types.SimpleNamespace(_o=lambda ref: bus, dbus=types.SimpleNamespace(UInt32=int))
        t3.char_count, t3.extents = types.MethodType(H.Tree.char_count, real), types.MethodType(H.Tree.extents, real)
        H.run = lambda req: ran(req, tree=t3, env={}, info=(77, t3.pid, None, (0, 0, 9, 9)), driver=drv3)
        said, stdin = io.StringIO(), sys.stdin
        sys.stdin = types.SimpleNamespace(buffer=io.BytesIO(json.dumps(
            {"mode": "fill", "field": "otp", "origins": ["http://localhost:8000"], "value": CODE}).encode()))
        try:
            with contextlib.redirect_stdout(said):
                H.main()
        finally:
            sys.stdin, H.run = stdin, ran
        out = json.loads(said.getvalue())
        check(f"human mode: its time runs out while the browser is asked {what}: that ends it, and nothing is typed",
              late and out == {"ok": False, "denied": False, "reason": "ran out of time"} and not drv3.calls, (late, out, drv3.calls))

    # secret-fill's read: the script it runs in the isolated world, and the link check
    sf = ts.__dict__.get("load_secret_fill")
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("secret_fill_mod", os.path.join(LAB, "guests/ubuntu/provision/rootfs/opt/metacomputer/bin/secret-fill"))
    spec = importlib.util.spec_from_loader("secret_fill_mod", loader)
    sfm = importlib.util.module_from_spec(spec)
    was, sys.dont_write_bytecode = sys.dont_write_bytecode, True        # nothing of the tests' in the guest's files
    loader.exec_module(sfm)
    sys.dont_write_bytecode = was
    js = sfm.read_js('#code"); alert(1); ("', "text")
    check("secret-fill read: the selector goes into its script as a JSON string (no way out of it), the text is bounded",
          json.dumps('#code"); alert(1); ("') in js and str(sfm.READ_MAX) in js and "querySelectorAll(document, sel)" in js)
    for req, want in [({"mode": "open", "field": "text", "origins": [SITE], "value": "https://evil.example/x", "link_origin": SITE}, "the link isn't one"),
                      ({"mode": "open", "field": "text", "origins": [SITE], "value": "javascript:alert(1)", "link_origin": SITE}, "the link isn't one"),
                      ({"mode": "read", "field": "text", "origins": [SITE], "what": "html", "selector": "#x"}, "bad request")]:
        try:
            sfm.run(req, {"uid": 1000, "proc_net": [], "proc_root": "/proc"})
            got = "ran"
        except (sfm.Denied, sfm.Failed) as e:
            got = str(e)
        check(f"secret-fill {req['mode']}: refused before any tab is looked at ({want})", want in got, got)

    # the dialog's AppleScript compiles (osacompile: compiled, never run, so no dialog appears)
    src = open(os.path.join(LAB, "vault", "Codes.swift")).read()
    body = re.search(r"let codeDialogScript: \[String\] = \[\n(.*?)\n\]", src, re.S).group(1)
    lines = [json.loads(l.strip().rstrip(",")) for l in body.splitlines() if l.strip()]
    args = ["/usr/bin/osacompile", "-o", os.path.join(td, "dialog.scpt")]
    for l in lines:
        args += ["-e", l]
    r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    check("the dialog's AppleScript compiles (osacompile only; nothing is shown)", r.returncode == 0, r.stderr[-300:])
    check("the dialog's script names no request words: they come in as `on run argv` items",
          lines[0] == "on run argv" and all("argv" in l or "theText" in l or l.startswith(("set r", "if gave", "return", "end run", "on run")) or "item" in l
                                            for l in lines) and not any(c in "".join(lines) for c in ("%s", "\\(")))

    # the wrapper: INTERACTIVE_PROMPTS reaches the unlock, the new commands go through the handoff check
    w = open(os.path.join(LAB, "bin", "metacomputer")).read()
    check("bin/metacomputer passes INTERACTIVE_PROMPTS to the vault (read at unlock), off when unset",
          'export MCOMP_INTERACTIVE_PROMPTS="${INTERACTIVE_PROMPTS:-off}"' in w)
    check("bin/metacomputer: give and fill --request name this VM to the vault (the VM whose handoff they checked)",
          '[ "$has_vm" = 1 ] || set -- "$@" --vm "$VM_NAME"' in w and '[ "$sub" = give ] || set --' not in w)
    check("bin/metacomputer: code, relay and give wait for an open handoff like fills (handoff_hold)",
          re.search(r'\[ "\$sub" = code \] \|\| \[ "\$sub" = relay \] \|\| \[ "\$sub" = give \]', w) is not None
          and "fill|login|session|token|code|relay|give)" in w)
    check("bin/metacomputer: approving a waiting code request (which then fills) waits for this VM's open handoff, names this "
          "VM to the vault, and runs like a fill: an in-flight marker, and `settle` when it ends unconfirmed",
          re.search(r'approve\)\n.*?secrets_vm_is_this "\$@" \|\| die [^\n]*\n\s+handoff_hold\n\s+\[ "\$has_vm" = 1 \] \|\| set -- "\$@" --vm "\$VM_NAME"\n'
                    r'\s+secrets_run_acting secrets_approve_code "\$RUN_DIR/owners/vault-inflight\.\$\$" approve "\$@"', w, re.S)
          is not None and re.search(r'secrets_run_acting\(\) \{.*?0\|1\|2\|3\|4\|6\|7\|64\) rm -f "\$inflight" ;;\n\s+\*\) "\$VAULT_BIN" settle', w, re.S)
          is not None)
    d = open(os.path.join(LAB, "config", "defaults.env")).read()
    check("config/defaults.env: INTERACTIVE_PROMPTS=off and CODES_VIA=vault by default",
          re.search(r"^INTERACTIVE_PROMPTS=off\b", d, re.M) and re.search(r"^CODES_VIA=vault\b", d, re.M))


# --- records written without the vault's key: refusals while it's locked ----------------------------------------------
def call_args(src, i):
    """The arguments, as text, of the call whose "(" is src[i]: up to its own ")", whatever brackets its strings hold."""
    depth, strings = 0, []      # strings: the depth each open string began at (a \(...) inside one goes deeper)
    j = i
    while j < len(src):
        c = src[j]
        if strings and strings[-1] == depth:
            if c == "\\":
                depth += src[j + 1:j + 2] == "("
                j += 1
            elif c == '"':
                strings.pop()
        elif c == '"':
            strings.append(depth)
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return src[i + 1:j]
        j += 1
    return ""


# An op the source puts together: what it can be there (each only while the line that limits it is in the file).
BUILT_OPS = {"session_\\(sub)": (("session_save", "session_load"), 'guard sub == "save" || sub == "load" else')}


def unsigned_records(sources):
    """[(FILE:LINE, op or None, a refusal while locked?)] for every place in `sources` ({file: Swift}) that writes an
    audit record without the vault's key: `audit(...)` with no macKey, and `lockedUse(...)`, whose own `audit` call
    stands for its callers'. None: what it writes there can't be told."""
    out = []
    for name, src in sources.items():
        for m in re.finditer(r"(?<![\w.])(audit|lockedUse)\(", src):
            line = src[src.rfind("\n", 0, m.start()) + 1:m.start()]
            if "//" in line or line.rstrip().endswith("func"):
                continue
            args, where = call_args(src, m.end() - 1), f"{name}:{src.count(chr(10), 0, m.start()) + 1}"
            inside = re.findall(r"\bfunc (\w+)\(", src[:m.start()])[-1:]
            if m[1] == "audit" and ("macKey:" in args or inside == ["lockedUse"]):
                continue
            op = re.search(r'"op": "((?:[^"\\]|\\.)*)"' if m[1] == "audit" else r'^\w+, "((?:[^"\\]|\\.)*)"', args)
            ops, limit = BUILT_OPS.get(op[1], ((op[1],), "")) if op else ((None,), "")
            for o in ops:
                out.append((where, o if o and re.fullmatch(r"[a-z_0-9]+", o) and limit in src else None,
                            m[1] == "lockedUse" or '"result": "locked"' in args))
    return out


def vault_sources():
    files = sorted(glob.glob(os.path.join(LAB, "vault", "*.swift")) + glob.glob(os.path.join(LAB, "payments", "*", "vault", "*.swift")))
    return {os.path.relpath(f, LAB): open(f).read() for f in files}


def locked_record_checks(binary):
    """The one list of what may lack a creation MAC (vault/Sinks.swift lockedUses, as a test build evaluates it) against
    every place that writes a record without the key."""
    made_up = {"New.swift": 'func cmdNew() {\n    // audit(paths, ["op": "a_comment"])\n    audit(paths, ["op": "new_use", "why": "a \\(clean(")"))",\n'
                            '                  "result": "locked"])\n    audit(paths, ["op": "signed"],\n          macKey: k)\n'
                            '    audit(paths, rec)\n    return lockedUse(paths, "other_use", ["name": "x"])\n}\n'}
    got = unsigned_records(made_up)
    check("the scan finds a new command's record on its own: over several lines, by lockedUse, and one whose op it can't tell "
          "(not one written with the key, nor a comment)",
          got == [("New.swift:3", "new_use", True), ("New.swift:7", None, False), ("New.swift:8", "other_use", True)], got)
    sources = vault_sources()
    found = unsigned_records(sources)
    bad = [x for x in found if x[1] is None or not x[2]]
    check("every record the vault's Swift (the payment rails' too) writes without the vault's key is a refusal while locked, "
          "its op written there", len(found) > 10 and not bad, bad)
    check("only audit() writes the log", sum(s.count("open(paths.audit") for s in sources.values()) == 1
          and "open(paths.audit" in sources["vault/Util.swift"])
    r = subprocess.run([binary, "_payment_rails"], capture_output=True, text=True, env=dict(os.environ, MCOMP_VAULT_DIR="/nonexistent"))
    listed = json.loads(r.stdout or "{}").get("locked") or []
    ops = {o for _, o, _ in found if o}
    check("...and each is on the one list of what may lack the key's MAC (Sinks.swift lockedUses), which holds nothing else",
          sorted(ops) == listed, {"not listed": [x for x in found if x[1] not in listed], "written nowhere": sorted(set(listed) - ops)})
    return ops


# --- the vault, end to end, against the stub ----------------------------------------------------------------------
def run(td, procs):
    BIN = os.environ.get("MCOMP_VAULT_TEST_BIN")
    if not BIN:
        BIN = os.path.join(td, "bin", "mcomp-vault-test")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--test", BIN], capture_output=True, text=True)
        check("build: test binary", r.returncode == 0, r.stderr[-800:])
    REL = os.environ.get("MCOMP_VAULT_REL_BIN")
    if not REL and not os.environ.get("MCOMP_VAULT_SKIP_RELEASE"):
        REL = os.path.join(td, "bin", "mcomp-vault")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--out", REL], capture_output=True, text=True)
        check("build: release binary", r.returncode == 0, r.stderr[-800:])
    if REL:
        blob = open(REL, "rb").read()
        check("the release build has no dialog stand-in or short-TTL switch (MCOMP_VAULT_TEST_OSASCRIPT, _CODE_MIN_TTL) and shows "
              "dialogs only through /usr/bin/osascript", b"MCOMP_VAULT_TEST_OSASCRIPT" not in blob and b"MCOMP_VAULT_TEST_CODE_MIN_TTL" not in blob
              and b"/usr/bin/osascript" in blob)
        r = subprocess.run([REL, "code", "--vm", "x", "--site", SITE, "--into", SITE + "/#otp"], capture_output=True, text=True,
                           input=CODE + "\n", env={"PATH": "/usr/bin:/bin", "HOME": td, "MCOMP_VAULT_DIR": os.path.join(td, "nov")})
        check("the release build's `code` with no unlock: locked (exit 3), and no value in its output",
              r.returncode == 3 and CODE not in r.stdout + r.stderr, (r.returncode, r.stdout[-200:], r.stderr[-200:]))
    allow = ["--allow-multiplexer"] if ts.in_multiplexer() else []

    home, vdir, sshdir = os.path.join(td, "home"), os.path.join(td, "v"), os.path.join(td, "ssh")
    os.makedirs(home)
    os.makedirs(sshdir, mode=0o700)
    for k in ("ops", "fill", "hostkey"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dummy", "-f", os.path.join(sshdir, k)], check=True)
    hostkey = " ".join(open(os.path.join(sshdir, "hostkey.pub")).read().split()[:2])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    lsof = subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fc"], capture_output=True, text=True).stdout
    my_name = next((l[1:] for l in lsof.splitlines() if l.startswith("c")), "")
    my_exe = subprocess.run(["ps", "-o", "comm=", "-p", str(os.getpid())], capture_output=True, text=True).stdout.strip()
    stubdir = os.path.join(td, "stub")
    os.makedirs(stubdir)
    stub_log = os.path.join(stubdir, "calls.jsonl")
    stub = os.path.join(stubdir, "ssh")
    open(stub, "w").write(STUB.format(python=sys.executable, log=stub_log))
    os.chmod(stub, 0o755)
    osadir = os.path.join(td, "osa")
    os.makedirs(osadir)
    osa = os.path.join(osadir, "osascript")
    open(osa, "w").write(OSA_STUB.format(python=sys.executable, dir=osadir))
    os.chmod(osa, 0o755)
    spool = os.path.join(td, "spool")
    os.makedirs(spool, mode=0o700)
    fake = os.path.join(td, "fake", "claude")
    os.makedirs(os.path.dirname(fake))
    open(fake + ".c", "w").write(tvo.FAKE_CLAUDE_C)
    r = subprocess.run(["cc", "-o", fake, fake + ".c"], capture_output=True, text=True)
    check("a stand-in process named claude builds", r.returncode == 0, r.stderr)
    proj = os.path.realpath(os.path.join(td, "proj"))
    os.makedirs(proj)

    def sflag(name, content=""):
        open(os.path.join(stubdir, name), "w").write(content)

    def sunflag(name):
        p = os.path.join(stubdir, name)
        if os.path.exists(p):
            os.remove(p)

    def calls():
        return [json.loads(l) for l in open(stub_log)] if os.path.exists(stub_log) else []

    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "MCOMP_VAULT_DIR": vdir, "LANG": "en_US.UTF-8",
           "MCOMP_VAULT_TEST_IGNORE_AGENT": "1",
           "MCOMP_VAULT_TEST_SSH": stub, "MCOMP_EVENTS_SPOOL": spool, "MCOMP_VAULT_TEST_CODE_MIN_TTL": "2",
           "MCOMP_VAULT_TEST_LISTENERS": f"{my_name},cua-netgw", "MCOMP_VAULT_TEST_PROMPT_TIMEOUT": "20"}
    alog = os.path.join(vdir, "audit.jsonl")

    def client(*args, extra=None, timeout=120, stdin=None):
        r = subprocess.run([BIN, *args], capture_output=True, text=True, env=dict(env, **(extra or {})),
                           input=stdin if stdin is not None else "", timeout=timeout)
        outputs.append(r.stdout + r.stderr)
        return r

    def js(text):
        try:
            return json.loads(text.strip().splitlines()[-1])
        except (ValueError, IndexError, AttributeError):
            return {}

    def tty(argv, answers, extra=None, timeout=90):
        p = ts.Pty(argv, dict(env, **(extra or {})))
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say)
            rc = p.wait(timeout)
        finally:
            p.close()
        outputs.append(p.text())
        return rc, p.text()

    def start_unlock(extra=None, life="30m"):
        p = ts.Pty([BIN, "unlock", "--for", life, *allow], dict(env, **(extra or {})))
        procs.append(p)
        p.expect("Vault passphrase: ")
        p.send(PASS + "\n")
        p.expect("unlocked until")
        wait_for(lambda: os.path.exists(os.path.join(vdir, "vault.sock")), 5, 0.05)
        return p

    def soft(p, text, timeout=2):
        """Wait for text on a terminal without stopping the run when it doesn't come."""
        try:
            p.expect(text, timeout)
            return True
        except AssertionError:
            return False

    def lock(p):
        p.send("\x03")
        try:
            return p.wait(15)
        finally:
            outputs.append(p.text())

    def audit_recs():
        return [json.loads(l) for l in open(alog)] if os.path.exists(alog) else []

    def events():
        out = []
        for f in sorted(glob.glob(os.path.join(spool, "*.json"))):
            try:
                out.append(json.load(open(f)))
            except ValueError:
                pass
        return out

    def state(rid):
        r = client("requests", "--json")
        return next((q for q in json.loads(r.stdout or "{}").get("requests", []) if q.get("id") == rid), None)

    # --- the vault ------------------------------------------------------------------------------------------------
    rc, out = tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
    check("init", rc == 0, out)
    rc, out = tty([BIN, "set", "web", "--kind", "password", "--origin", SITE, "--username", USERNAME],
                  [("Vault passphrase", PASS + "\n"), ("Password for web", PW_VALUE + "\n"), ("same password again", PW_VALUE + "\n")])
    check("set a login (session approval) for the stand-in site", rc == 0, out)
    rc, out = tty([BIN, "set", "web-each", "--kind", "password", "--origin", SITE2, "--username", USERNAME, "--approval", "each"],
                  [("Vault passphrase", PASS + "\n"), ("Password for web-each", PW_VALUE + "\n"), ("same password again", PW_VALUE + "\n")])
    check("set a login that asks at every use (each)", rc == 0, out)
    rc, out = tty([BIN, "bind", "cvm", "--port", str(port), "--host-key-line", hostkey, "--fill-key", sshdir + "/fill",
                   "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua", "--gateway", my_exe],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind the stand-in VM", rc == 0, out)
    rc, out = tty([BIN, "bind", "cvm2", "--port", str(port), "--host-key-line", hostkey, "--fill-key", sshdir + "/fill",
                   "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua", "--gateway", my_exe],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind a second VM to the same vault (as MCOMP_CONFIG VMs may share one)", rc == 0, out)

    # --- 1. stdin only, never argv or the environment ----------------------------------------------------------
    r = client("give", "0badc0de", CODE)
    check("give: a value on the command line is refused (usage, exit 64) and never echoed", r.returncode == 64 and CODE not in r.stdout + r.stderr, (r.returncode, r.stderr[-200:]))
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", CODE)
    check("code: a value on the command line is refused (exit 64), never echoed", r.returncode == 64 and CODE not in r.stdout + r.stderr, r.stderr[-200:])
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", stdin=CODE + "\n")
    check("code while the vault is locked: exit 3 (locked), the value not in the output", r.returncode == 3 and CODE not in r.stdout + r.stderr, (r.returncode, r.stdout[-200:]))
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE2 + "/#otp", stdin=CODE + "\n")
    check("code: --into naming another site than --site is refused before anything is sent", r.returncode == 64 and "own site" in r.stderr, r.stderr[-300:])

    # --- 1b. refusals while the vault is locked: written without its key, and never taken for a changed log ------------
    rx = tvo.http_server(tvo.Receiver)
    rc, out = tty([BIN, "audit-sink", "add", "hook", "--kind", "webhook", "--url", f"http://127.0.0.1:{rx.server_address[1]}/hook"],
                  [("Vault passphrase", PASS + "\n")])
    check("an audit sink (webhook) is added", rc == 0, out)
    jwt, instrument = os.path.join(td, "checkout.jwt"), os.path.join(td, "instrument.json")
    open(jwt, "w").write("ZHVtbXk.ZHVtbXk.ZHVtbXk\n")
    open(instrument, "w").write('{"id": "dummy"}\n')
    shop = "https://shop.example.com"
    # Every command that records a refusal while locked, by the op it records.
    locked_commands = [
        ("fill", ["fill", "web", "--vm", "cvm", "--field", "password"]),
        ("login", ["login", "web", "--vm", "cvm", "--password-selector", "#pw"]),
        ("token", ["token", "web", "--vm", "cvm"]),
        ("renew", ["token", "renew", "--all", "--vm", "cvm"]),
        ("session_save", ["session", "save", "s1", "--vm", "cvm", "--profile", "p1"]),
        ("session_load", ["session", "load", "s1", "--vm", "cvm"]),
        ("code_request", ["ask", "--vm", "cvm", "--site", SITE, "--kind", "code", "--why", "X code"]),
        ("code_request", ["code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp"]),
        ("code_relay", ["relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE]),
        ("pay", ["pay", "card", "--vm", "cvm", "--origin", shop, "--human"]),
        ("pay_fill", ["pay", "--purchase", "0" * 32, "--vm", "cvm", "--field", "number"]),
        ("ap2_sign", ["ap2", "sign", "card", "--vm", "cvm", "--origin", shop, "--checkout-jwt", jwt]),
        ("shop_complete", ["shop-complete", "c1", "--vm", "cvm", "--shop", "shop.example.com", "--instrument", instrument]),
        ("shop_card", ["shop-card", "card", "--spend-request", "dummy-request-1"]),
    ]
    ops = locked_record_checks(BIN)
    check("...and each of them is recorded by a command run here", {o for o, _ in locked_commands} == ops,
          sorted({o for o, _ in locked_commands} ^ ops))
    first = len(audit_recs())
    for op, argv in locked_commands:
        r = client(*argv, stdin=CODE + "\n")
        rec = audit_recs()[-1]
        check(f"{' '.join(argv[:2] if argv[0] in ('session', 'ap2') or argv[1] == 'renew' else argv[:1])} while locked: exit 3, "
              f"recorded ({op}) without the vault's key", r.returncode == 3 and rec.get("op") == op and rec.get("result") == "locked"
              and "mac" not in rec, (r.returncode, r.stderr[-200:], rec))

    def unsigned_line(op, result):
        """The log's next line as a client without the vault's key writes it: chained and hashed, no MAC."""
        last = audit_recs()[-1]
        e = {"op": op, "result": result, "vm": "cvm", "seq": last["seq"] + 1, "prev": last["hash"], "ts": "2026-11-01T00:00:00.000000Z",
             "id": "00000000-0000-4000-8000-%012d" % (last["seq"] + 1)}
        e["hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"

    for op in sorted(ops):      # a log from an earlier version holds the same records
        line = unsigned_line(op, "locked")
        with open(alog, "a") as f:
            f.write(line)
    locked_seqs = [x["seq"] for x in audit_recs()[first:]]
    unsigned = sum("mac" not in x for x in audit_recs())      # (the locked `code` above is one more)

    u = start_unlock()
    r = client("audit", "--verify", "--json")
    v = json.loads(r.stdout or "{}")
    check("after the next unlock, `audit --verify` takes every one of them (counted as unverified) and finds nothing changed",
          r.returncode == 0 and v.get("ok") is True and v.get("unverified") == unsigned > len(locked_seqs) and not v.get("problems"), (r.returncode, v))

    def at_sink():
        return {b["data"]["seq"]: b for b in (json.loads(g["body"]) for g in list(rx.got))}

    wait_for(lambda: audit_recs()[-1]["seq"] in at_sink(), 30)
    got, written = at_sink(), {x["seq"]: x for x in audit_recs()}
    wrong = [(written[q]["op"], got.get(q)) for q in locked_seqs
             if got.get(q, {}).get("data") != written[q] or got[q].get("mcompverified") is not False]
    check("...and the sink gets each as it was written, marked as not verified, with no notice of a changed log",
          len(locked_seqs) == len(locked_commands) + len(ops) and not wrong and not [q for q, b in got.items() if b["data"].get("op") == "audit_tamper"],
          wrong)
    check("...and the unlock terminal reports no changed log", "AUDIT LOG CHANGED" not in u.text(), u.text()[-400:])
    rc, out = tty([BIN, "audit-sink", "remove", "hook"], [("Vault passphrase", PASS + "\n")])
    check("the sink is removed again", rc == 0, out)
    whole = open(alog).read()
    for op in sorted(ops):
        line = unsigned_line(op, "ok")
        with open(alog, "a") as f:
            f.write(line)
        r = client("audit", "--verify")
        open(alog, "w").write(whole)
        check(f"a record without the vault's key that says a {op} went ahead is still a problem", r.returncode == 4 and "no creation MAC" in r.stdout, r.stdout)
    n0 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin="x" * 5000 + "\n")
    check("code: a value longer than 4096 bytes on stdin is refused, nothing sent to the VM", r.returncode == 2 and len(calls()) == n0, (r.returncode, r.stderr[-200:]))
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin="12\n")
    check("code: a value that doesn't look like a code (2 digits) is refused, nothing sent to the VM",
          r.returncode == 2 and js(r.stdout).get("status") == "denied" and len(calls()) == n0, r.stdout[-300:])

    # --- 2. by hand: ask, the event, requests, give from a pipe (no terminal) without a rule ------------------------
    r = client("ask", "--vm", "cvm", "--site", SITE, "--kind", "code", "--why", "X sign-in: the code sent by email", "--into", SITE + "/#otp", "--json")
    a = js(r.stdout)
    rid = a.get("request_id")
    check("ask returns the request id at once (exit 0, state pending), and how to give it",
          r.returncode == 0 and rid and a.get("state") == "pending" and a.get("give") == f"metacomputer secrets give {rid}", r.stdout[-300:])
    q = state(rid) or {}
    check("requests lists it: site, kind, why, pending", q.get("site") == SITE and q.get("kind") == "code" and q.get("state") == "pending"
          and "X sign-in" in q.get("why", ""), q)
    ev = [e for e in events() if e.get("type") == "code_requested"]
    check("an event (needs_you.code_requested) through the spool: site, kind, request id, why; never a value",
          len(ev) == 1 and ev[0].get("family") == "needs_you" and ev[0]["data"].get("request_id") == rid and ev[0]["data"].get("site") == SITE
          and ev[0]["data"].get("kind") == "code" and "X sign-in" in ev[0]["data"].get("why", ""), ev)
    check("without INTERACTIVE_PROMPTS=on no dialog is shown (the osascript stand-in wasn't run)", not os.path.exists(os.path.join(osadir, "calls.jsonl")))
    r = client("give", rid, "--vm", "cvm", "--json", stdin="482 913\n")
    g = js(r.stdout)
    check("give from a pipe (no terminal) with no rule: exit 7 (needs approval) at once, naming the one command",
          r.returncode == 7 and g.get("status") == "needs_approval" and g.get("approve") == f"metacomputer secrets approve {rid}"
          and CODE not in r.stdout + r.stderr, (r.returncode, r.stdout[-300:]))
    check("...nothing was filled yet", not [c for c in calls()[n0:] if c.get("mode") == "fill"])
    q = state(rid) or {}
    check("...requests shows it waiting for approval", q.get("needs_approval") is True and q.get("state") == "given", q)
    r = client("approve", rid, "--vm", "cvm", extra={})
    check("approve ID with no Touch ID stand-in in the unlock: not approved (a test build never shows the dialog)", r.returncode != 0, r.stdout[-200:] + r.stderr[-200:])
    lock(u)

    u = start_unlock(extra={"MCOMP_VAULT_TEST_LOCAL_AUTH": "allow"})
    check("locking drops every request: none is listed after the next unlock", state(rid) is None)
    n1 = len(calls())
    r = client("ask", "--vm", "cvm", "--site", SITE, "--kind", "code", "--why", "X code", "--into", SITE + "/#otp", "--json")
    rid = js(r.stdout).get("request_id")
    r = client("give", rid, "--vm", "cvm", "--json", stdin=CODE + "\n")
    check("give from a pipe again: needs approval", r.returncode == 7, r.stdout[-200:])
    r = client("approve", rid, "--vm", "cvm", "--json")
    ap = js(r.stdout)
    fills = [c for c in calls()[n1:] if c.get("mode") == "fill"]
    check("approve ID (Touch ID stand-in) fills it: the fill account got exactly the request's site and field, the value only on stdin",
          r.returncode == 0 and ap.get("ok") is True and len(fills) == 1 and json.loads(fills[0]["stdin"]).get("origins") == [SITE]
          and json.loads(fills[0]["stdin"]).get("value") == CODE and json.loads(fills[0]["stdin"]).get("selector") == "#otp"
          and not any(CODE in x for x in fills[0]["argv"]) and CODE not in r.stdout + r.stderr,
          (r.stdout[-300:], [(json.loads(f["stdin"]).get("origins"), json.loads(f["stdin"]).get("selector"), json.loads(f["stdin"]).get("value") == CODE,
                              [x for x in f["argv"] if CODE in x]) for f in fills]))
    r = client("give", rid, "--vm", "cvm", "--json", stdin=CODE2 + "\n")
    check("single use: a second give for a filled request is refused", r.returncode in (2, 6) and len([c for c in calls()[n1:] if c.get("mode") == "fill"]) == 1, r.stdout[-200:])
    recs = audit_recs()
    ops = [x.get("op") for x in recs if x.get("request_id") == rid]
    check("the audit log records the request, the give, the approval and the fill (no value)",
          {"code_request", "code_give", "request", "authorize", "code_fill"} <= set(ops), ops)

    # --- 3. expiry -------------------------------------------------------------------------------------------------
    r = client("ask", "--vm", "cvm", "--site", SITE, "--kind", "code", "--why", "short", "--ttl", "2s", "--json")
    rid2 = js(r.stdout).get("request_id")
    time.sleep(3.2)
    r = client("give", rid2, "--vm", "cvm", "--json", stdin=CODE + "\n")
    check("a request expires on its own: give after its time gives exit 6 (expired)", r.returncode == 6, (r.returncode, r.stdout[-200:]))
    check("...recorded as code_expire", any(x.get("op") == "code_expire" and x.get("request_id") == rid2 for x in audit_recs()))
    r = client("ask", "--vm", "cvm", "--site", SITE, "--kind", "code", "--why", "wait", "--ttl", "2s", "--wait", "10s", "--json")
    check("ask --wait returns when the request ends (expired: exit 6)", r.returncode == 6 and js(r.stdout).get("status") == "expired", r.stdout[-200:])

    # --- 4. rules: code --from stdin, expiry, identity providers ------------------------------------------------
    r = client("rule", "add", "code", "--site", IDP, "--from", "stdin")
    check("rule add code for an identity provider's site is refused: identity providers always ask", r.returncode != 0 and "identity provider" in r.stderr, r.stderr[-300:])
    r = client("rule", "add", "code", "--site", SITE, "--from", "stdin", "--expires", "40d")
    check("rule add code: --expires is at most 30 days", r.returncode == 64, r.stderr[-200:])
    r = client("rule", "add", "code", "--site", SITE, "--from", "pipe")
    check("rule add code: --from stdin is the only source", r.returncode == 64, r.stderr[-200:])
    r = client("rule", "add", "code", "--site", SITE, "--from", "stdin", "--expires", "4s")
    check("rule add code --site S --from stdin (Touch ID stand-in) is made, with its expiry", r.returncode == 0 and "Rule " in r.stdout, r.stdout + r.stderr)
    n2 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE2 + "\n")
    c = js(r.stdout)
    fills = [x for x in calls()[n2:] if x.get("mode") == "fill"]
    check("code from a pipe under the rule: filled at once, the script gets {status: filled} and never the value",
          r.returncode == 0 and c.get("status") == "filled" and c.get("ok") is True and CODE2 not in r.stdout + r.stderr
          and len(fills) == 1 and json.loads(fills[0]["stdin"]).get("value") == CODE2, (r.stdout[-300:], r.stderr[-200:]))
    check("...the audit record says the rule covered it", any(x.get("op") == "code_fill" and str(x.get("approval", "")).startswith("rule:") for x in audit_recs()))
    time.sleep(4.5)
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE3 + "\n")
    check("after the rule expires, the same command needs approval again (exit 7)", r.returncode == 7, r.stdout[-200:])
    rlist = client("rule", "list", "--json")
    check("rule list shows no expired rule", '"code"' not in rlist.stdout, rlist.stdout[-300:])
    r = client("rule", "add", "code", "--site", SITE2, "--from", "stdin", "--project", proj)
    check("rule add code --project limits it to Claude Code sessions in that folder", r.returncode == 0, r.stderr[-200:])
    p_ = subprocess.Popen([fake, proj, "/bin/sh", "-c", f"echo {CODE} | {shlex.quote(BIN)} code --vm cvm --site {SITE2} --into {SITE2}/#otp --json"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    o, e = p_.communicate(timeout=60)
    outputs.append(o + e)
    check("...a Claude Code session there is covered (filled)", p_.returncode == 0 and js(o).get("status") == "filled", o[-200:] + e[-200:])
    r = client("code", "--vm", "cvm", "--site", SITE2, "--into", SITE2 + "/#otp", "--json", stdin=CODE + "\n")
    check("...a program outside Claude Code isn't (needs approval)", r.returncode == 7, r.stdout[-200:])
    r = client("code", "--vm", "cvm", "--site", IDP, "--into", IDP + "/#otp", "--json", stdin=CODE + "\n")
    check("a code for an identity provider's site from a pipe always needs approval (no rule can cover it)", r.returncode == 7, r.stdout[-200:])

    # --- 5. site and host binding -----------------------------------------------------------------------------------
    r = client("rule", "add", "code", "--site", SITE, "--from", "stdin", "--expires", "1h")
    check("a fresh code rule for the site", r.returncode == 0, r.stderr[-200:])
    sflag("tab-origin", SITE2)
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE + "\n")
    sunflag("tab-origin")
    check("site binding: a VM that reports a tab on another site gets nothing kept as filled (refused)",
          r.returncode != 0 and js(r.stdout).get("status") != "filled", r.stdout[-300:])
    sflag("deny-next")
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE + "\n")
    d1 = js(r.stdout)
    check("a fill refused by a check (nothing typed) is refused (exit 2) and the request stays given for `fill --request`",
          r.returncode == 2 and d1.get("state") == "given", r.stdout[-300:])
    r = client("fill", "--request", d1.get("request_id", "00000000"), "--vm", "cvm")
    check("...fill --request ID then fills it", r.returncode == 0 and js(r.stdout).get("status") == "filled", r.stdout[-300:])
    sflag("echo-next")
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE3 + "\n")
    check("a VM answer that holds the value is withheld (the code never reaches the output)",
          CODE3 not in r.stdout + r.stderr and r.returncode != 0, r.stdout[-300:])
    # links
    n3 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--kind", "link", "--into", SITE, "--json", stdin=LINK + "\n")
    opens = [x for x in calls()[n3:] if x.get("mode") == "open"]
    check("a sign-in link to the site's own host is opened in the tab on the site (the rule covers it), the link only on stdin",
          r.returncode == 0 and js(r.stdout).get("status") == "filled" and len(opens) == 1
          and json.loads(opens[0]["stdin"]).get("link_origin") == SITE and json.loads(opens[0]["stdin"]).get("origins") == [SITE]
          and "dummy-link-token-5521" not in r.stdout + r.stderr, (r.stdout[-300:], opens))
    n3 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--kind", "link", "--into", SITE, "--json", stdin=LINK_TRACKED + "\n")
    check("a link to another host (a tracking redirect) that the rule doesn't list is refused without a prompt, in fixed words "
          "(the host isn't named), nothing opened",
          r.returncode == 2 and "isn't shown" in r.stdout and "links.example.net" not in r.stdout + r.stderr
          and not [x for x in calls()[n3:] if x.get("mode") == "open"], r.stdout[-300:])
    r = client("code", "--vm", "cvm", "--site", SITE, "--kind", "link", "--into", SITE, "--json", stdin="http://evil.example/x\n")
    check("a link that isn't https (or local) is refused", r.returncode == 2, r.stdout[-200:])
    r = client("rule", "add", "code", "--site", SITE, "--from", "stdin", "--link-host", "links.example.net", "--expires", "1h")
    check("rule add code --link-host H", r.returncode == 0, r.stderr[-200:])
    n3 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--kind", "link", "--into", SITE, "--json", stdin=LINK_TRACKED + "\n")
    opens = [x for x in calls()[n3:] if x.get("mode") == "open"]
    check("...then the tracked link is opened (its own origin named to the VM)", r.returncode == 0 and len(opens) == 1
          and json.loads(opens[0]["stdin"]).get("link_origin") == "https://links.example.net", (r.stdout[-300:], opens))
    r = client("rule", "add", "code", "--site", SITE, "--from", "stdin", "--link-host", "accounts.google.com")
    check("a rule can't send links to an identity provider's host", r.returncode != 0 and "identity provider" in r.stderr, r.stderr[-200:])

    # --- 6. relay -------------------------------------------------------------------------------------------------------
    sflag("read-text", f"Your sign-in code is {CODE}. It expires in 10 minutes. Codes: none else.")
    n4 = len(calls())
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--json")
    check("relay with no rule: exit 7 at once (needs approval), nothing filled",
          r.returncode == 7 and not [x for x in calls()[n4:] if x.get("mode") == "fill"] and CODE not in r.stdout + r.stderr, r.stdout[-300:])
    reads = [x for x in calls()[n4:] if x.get("mode") == "read"]
    check("...the source was read through the fill account, bound to the --from site and selector",
          len(reads) == 1 and json.loads(reads[0]["stdin"]).get("origins") == [MAIL] and json.loads(reads[0]["stdin"]).get("selector") == "#body", reads)
    r = client("rule", "add", "relay", "--from-host", "localhost", "--to", IDP)
    check("rule add relay into an identity provider is refused", r.returncode != 0 and "identity provider" in r.stderr, r.stderr[-200:])
    r = client("rule", "add", "relay", "--from-host", "localhost", "--to", SITE, "--expires", "1h")
    check("rule add relay --from-host H --to S", r.returncode == 0, r.stderr[-200:])
    n4 = len(calls())
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE)
    fills = [x for x in calls()[n4:] if x.get("mode") == "fill"]
    check("relay under the rule: Claude learns only 'relayed: filled'; the code went from the page to the field",
          r.returncode == 0 and r.stdout.strip().startswith("relayed: filled") and CODE not in r.stdout + r.stderr
          and len(fills) == 1 and json.loads(fills[0]["stdin"]).get("value") == CODE and json.loads(fills[0]["stdin"]).get("origins") == [SITE],
          (r.stdout[-200:], r.stderr[-200:]))
    sflag("read-text", f"Codes: {CODE} and {CODE2}")
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--json")
    check("relay: an element with two code-like values is refused (failed, reason), nothing filled",
          r.returncode == 2 and "more than one thing that looks like a code" in r.stdout and CODE not in r.stdout + r.stderr, r.stdout[-300:])
    sflag("read-text", "Hello there, nothing here")
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--json")
    check("relay: an element with no code is refused", r.returncode == 2 and "nothing that looks like a code" in r.stdout, r.stdout[-300:])
    sflag("tab-origin", "http://localhost:9999")
    sflag("read-text", f"code {CODE}")
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--json")
    sunflag("tab-origin")
    check("relay: a source tab on another site than --from is refused", r.returncode == 2, r.stdout[-300:])
    sflag("read-links", json.dumps([LINK]))
    n4 = len(calls())
    r = client("relay", "--vm", "cvm", "--kind", "link", "--from", MAIL + "/#signin-link", "--to", SITE, "--site", SITE, "--json")
    opens = [x for x in calls()[n4:] if x.get("mode") == "open"]
    check("relay --kind link: the site's link is opened in the tab on the site", r.returncode == 0 and len(opens) == 1
          and "dummy-link-token-5521" not in r.stdout + r.stderr, r.stdout[-300:])
    sflag("read-links", json.dumps(["https://tracker.example.org/r/1"]))
    r = client("relay", "--vm", "cvm", "--kind", "link", "--from", MAIL + "/#tracked-link", "--to", SITE, "--site", SITE, "--json")
    check("relay --kind link: a link to another host isn't opened without the person (refused under the rule)", r.returncode == 2, r.stdout[-300:])
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--human", "--json")
    check("relay into a human-mode browser isn't supported yet (refused, said)", r.returncode == 64 and "human-mode" in r.stderr, r.stderr[-200:])

    # --- 7. human mode -----------------------------------------------------------------------------------------------
    n5 = len(calls())
    r = client("fill", "web", "--vm", "cvm", "--field", "password", "--human")
    hs = [x for x in calls()[n5:] if x.get("human")]
    check("fill --human: checked first, then filled through the desktop account's human-mode script; the value only on stdin",
          r.returncode == 0 and js(r.stdout).get("mode") == "human" and [x["mode"] for x in hs] == ["check", "fill"]
          and hs[0]["user"] == "cua" and json.loads(hs[1]["stdin"]).get("value") == PW_VALUE
          and not any(PW_VALUE in a for a in hs[1]["argv"]) and PW_VALUE not in r.stdout + r.stderr, (r.stdout[-300:], [x.get("mode") for x in hs]))
    sflag("human-origin", SITE2)
    n5 = len(calls())
    r = client("fill", "web", "--vm", "cvm", "--field", "password", "--human")
    sunflag("human-origin")
    check("fill --human: an address bar naming another site is refused before the value goes", r.returncode == 2
          and not [x for x in calls()[n5:] if x.get("mode") == "fill"], r.stdout[-300:])
    sflag("human-deny-next")
    r = client("fill", "web", "--vm", "cvm", "--field", "password", "--human")
    check("fill --human: a focused non-password field is refused (the vault's own words)", r.returncode == 2
          and "isn't the kind of field this fills" in js(r.stdout).get("reason", ""), r.stdout[-300:])
    r = client("fill", "web", "--vm", "cvm", "--field", "password", "--human", "--selector", "#pw")
    check("fill --human takes no selector (the focused field is the target)", r.returncode == 64, r.stderr[-200:])
    n5 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--human", "--json", stdin=CODE + "\n")
    hs = [x for x in calls()[n5:] if x.get("human")]
    check("code --human under the rule: filled into the human-mode browser's focused field (otp), the value only on stdin",
          r.returncode == 0 and js(r.stdout).get("status") == "filled" and hs and json.loads(hs[-1]["stdin"]).get("field") == "otp"
          and json.loads(hs[-1]["stdin"]).get("value") == CODE, (r.stdout[-300:], hs))
    sflag("human-echo-next")
    r = client("code", "--vm", "cvm", "--site", SITE, "--human", "--json", stdin=CODE2 + "\n")
    check("human mode: a VM answer that spells the value is withheld", CODE2 not in r.stdout + r.stderr and r.returncode != 0, r.stdout[-300:])

    # --- 7b. a hostile VM, and things that change while a request waits (round-2 audit) ----------------------------
    def value_calls(since, value):
        return [x for x in calls()[since:] if json.loads(x["stdin"] or "{}").get("value") == value]

    def clear_flags():
        """One-shot stub flags a step didn't use (an older vault makes other calls) never carry over to the next."""
        for f in ("deny-next", "deny-check-next", "deny-after-value-next", "slow-check-next", "slow-fill-next", "slow-read-next", "echo-next",
                  "human-echo-next", "human-deny-next", "slow-started", "slow-done"):
            sunflag(f)

    # A host the VM chose is never echoed: it could spell a value it was given in its labels.
    sflag("read-links", json.dumps([f"https://{CODE}.example.com/x"]))
    n7 = len(calls())
    r = client("relay", "--vm", "cvm", "--kind", "link", "--from", MAIL + "/#l", "--to", SITE, "--site", SITE, "--json")
    q = client("requests", "--json").stdout
    check("relay: a link to a host the VM chose (one that spells a code) is refused in fixed words: the host is in no output, "
          "listing or audit record, and nothing is opened",
          r.returncode == 2 and CODE not in r.stdout + r.stderr + q and "example.com" not in r.stdout + r.stderr
          and CODE not in (open(alog).read() if os.path.exists(alog) else "") and not [x for x in calls()[n7:] if x.get("mode") == "open"],
          (r.stdout[-300:], r.stderr[-200:]))
    sflag("read-text", "codes 111222 333444 555666 777888 999000")
    r = client("relay", "--vm", "cvm", "--from", MAIL + "/#body", "--to", SITE + "/#otp", "--site", SITE, "--json")
    check("relay: how many code-like values the element held isn't said (the VM's choice): fixed words",
          r.returncode == 2 and "more than one" in r.stdout and "5 things" not in r.stdout, r.stdout[-300:])
    r = client("code", "--vm", "cvm", "--site", SITE2, "--kind", "link", "--into", SITE2, "--json", stdin=f"https://{CODE2}.tracker.example/x\n")
    q = client("requests", "--json").stdout
    check("a given link to an unlisted host that waits for approval: its host isn't in the output, `requests` or the audit log",
          r.returncode == 7 and CODE2 not in r.stdout + r.stderr + q and "tracker.example" not in r.stdout + q
          and CODE2 not in (open(alog).read() if os.path.exists(alog) else ""), (r.stdout[-300:], q[-300:]))
    client("deny", js(r.stdout).get("request_id", "00000000"))
    far = ".".join(x * 60 for x in "abc") + ".example"
    r = client("code", "--vm", "cvm", "--site", SITE2, "--kind", "link", "--into", SITE2, "--json", stdin=f"https://{far}/x\n")
    rid = js(r.stdout).get("request_id", "00000000")
    q = client("requests", "--json").stdout
    check("a given link whose host is so long that macOS's dialog would cut off the site and the computer: refused, and it doesn't wait",
          r.returncode == 2 and js(r.stdout).get("state") == "refused" and "too long to be shown whole" in js(r.stdout).get("reason", "")
          and far not in r.stdout + r.stderr + q and rid not in q and '"requests"' in q, (r.returncode, r.stdout[-300:], q[-300:]))
    client("deny", rid)
    # Extra hosts are matched by origin: a listed host on another port (or over http) isn't the listed origin.
    n7 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--kind", "link", "--into", SITE, "--json", stdin="https://links.example.net:8443/c/x\n")
    check("a rule's --link-host covers that https origin only: the same host on another port is refused, nothing opened",
          r.returncode == 2 and not [x for x in calls()[n7:] if x.get("mode") == "open"] and "8443" not in r.stdout, r.stdout[-300:])
    # Once the value is sent, the request is used, whatever the VM answers.
    sflag("deny-after-value-next")
    n7 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    r2 = client("fill", "--request", rid, "--vm", "cvm")
    check("a VM that answers 'refused' after getting the value can't have it sent again: the request is used (refused), "
          "and fill --request sends nothing", js(r.stdout).get("state") == "refused" and r2.returncode in (2, 6)
          and len(value_calls(n7, CODE)) == 1, (r.stdout[-300:], r2.stdout[-200:], len(value_calls(n7, CODE))))
    # A refusal before the value is sent (the value-free check) keeps it, and the value never went to the VM.
    sflag("deny-check-next")
    n7 = len(calls())
    r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE2 + "\n")
    check("a code is checked without the value first: a refusal there keeps the request (given) and sends no value",
          r.returncode == 2 and js(r.stdout).get("state") == "given" and not value_calls(n7, CODE2)
          and [x.get("mode") for x in calls()[n7:]] == ["check"], (r.stdout[-300:], [x.get("mode") for x in calls()[n7:]]))
    client("deny", js(r.stdout).get("request_id", "00000000"))
    # A rule that lets a request go ahead is checked again before each dispatch.
    r = client("rule", "add", "code", "--site", SITE3, "--from", "stdin", "--expires", "3s")
    sflag("deny-check-next")
    r = client("code", "--vm", "cvm", "--site", SITE3, "--into", SITE3 + "/#otp", "--json", stdin=CODE3 + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    time.sleep(3.5)
    n7 = len(calls())
    r2 = client("fill", "--request", rid, "--vm", "cvm")        # (its answer is JSON; --json was never read, and is refused)
    check("a rule that expired while the request waited no longer covers its retry: needs approval (exit 7), nothing sent",
          js(r.stdout).get("state") == "given" and r2.returncode == 7 and not value_calls(n7, CODE3), (r.stdout[-200:], r2.stdout[-200:]))
    client("deny", rid)
    far = ".".join(x * 40 for x in "abc") + ".example"          # (a rule for it fits the dialog; the link's question names it twice)
    made = client("rule", "add", "code", "--site", SITE3, "--from", "stdin", "--link-host", far, "--expires", "1h")
    rid = js(client("ask", "--vm", "cvm", "--site", SITE3, "--kind", "link", "--why", "later", "--json").stdout).get("request_id", "00000000")
    r = client("give", rid, "--vm", "cvm", "--json", stdin=f"https://{far}/x\n")
    client("rule", "remove", (re.findall(r"Rule ([0-9a-f]{8})", made.stdout) or ["00000000"])[0])
    n7 = len(calls())
    r2 = client("fill", "--request", rid, "--vm", "cvm", "--selector", "#link")
    check("...and one whose question couldn't be shown whole is refused then: it doesn't wait for an answer", js(r.stdout).get("status") == "given"
          and r2.returncode == 2 and "too long to be shown whole" in r2.stdout + r2.stderr and state(rid) is None and len(calls()) == n7,
          (made.stdout[-200:], made.stderr[-200:], r.stdout[-200:], r2.returncode, r2.stdout[-300:]))
    client("deny", rid)
    # Behind its provider's tunnel, a computer's provider is asked before every connection, the one that carries the value too,
    # and may take a while to answer. (This stand-in is asked before the check, for the check and for the value: it waits with the
    # answer whose number far-hold holds, while it does, and gives what far-says-N holds as its answer number N, if that's there.)
    asked, hold, says, far = (os.path.join(td, x) for x in ("far-asked", "far-hold", "far-says", "far-standin"))
    open(far, "w").write(f"#!/bin/sh\n[ \"$1\" = check ] || exit 0\necho asked >> {asked}\nn=$(($(wc -l < {asked})))\n"
                         f"while [ \"$(cat {hold} 2>/dev/null)\" = $n ]; do sleep 0.1; done\n"
                         f"if [ -e {says}-$n ]; then cat {says}-$n; exit; fi\n"
                         "echo '{\"id\": \"far-0001\"}'\n")
    os.chmod(far, 0o755)
    open(os.path.join(sshdir, "computer-id"), "w").write("a" * 64 + "\n")
    rc, out = tty([BIN, "bind", "farvm", "--port", "22", "--host", "127.0.0.1", "--host-key-alias", "mcomp-farvm", "--tunnel", far,
                   "--tunnel-arg=proxy", "--tunnel-id", "far-0001", "--tunnel-check-arg=check", "--host-key-line", hostkey, "--fill-key",
                   sshdir + "/fill", "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua"],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind a computer behind its provider's tunnel", rc == 0, out)

    def ends_meanwhile(start):
        """The code START(SECONDS) sends to farvm while something it needs lasts SECONDS: that ends while the provider is asked,
        right before the value would go. Its exit code and answer, and the times the value went (None: not brought about; it
        gets longer when a busy Mac let it end before then)."""
        for life in (4, 10, 24):
            if os.path.exists(asked):
                os.remove(asked)
            open(hold, "w").write("3")
            n = len(calls())
            p = start(life)
            wait_for(lambda: p.poll() is not None or os.path.exists(asked) and len(open(asked).readlines()) == 3, 60)
            there = p.poll() is None and [x.get("mode") for x in calls()[n:]] == ["check"]
            if there:
                time.sleep(life + 0.5)
            os.remove(hold)
            o, e = p.communicate(timeout=90)
            outputs.append(o + e)
            if there:
                return p.returncode, js(o), len(value_calls(n, CODE))
            client("deny", js(o).get("request_id", "00000000"))
        return None, {}, None

    def send(*argv):
        p = subprocess.Popen([BIN, "code", "--vm", "farvm", *argv, "--json"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        p.stdin.write(CODE + "\n")
        p.stdin.close()
        p.stdin = None
        return p

    def under_a_rule(life):
        client("rule", "add", "code", "--site", SITE3, "--from", "stdin", "--expires", f"{life}s")
        return send("--site", SITE3, "--human")
    rc, j, went = ends_meanwhile(lambda life: send("--site", SITE, "--into", SITE + "/#otp", "--ttl", f"{life}s"))
    check("a code whose request expires while the provider is asked, right before the value would go: nothing is sent, and it's expired",
          went == 0 and rc == 6 and j.get("state") == "expired", (rc, j, went))
    rc, j, went = ends_meanwhile(under_a_rule)
    check("...nor when the rule that let it go ahead ends then: the request waits for you", went == 0 and rc == 7
          and (state(j.get("request_id")) or {}).get("needs_approval") is True, (rc, j, went))
    client("deny", j.get("request_id", "00000000"))
    # Every step ends with the request, however long the provider took before it: here one that never answers, and then the read of a
    # relay that nothing covers, whose page would answer once the request has expired.
    def cut_at_its_end(ask, before, *argv, given=""):
        """A command to farvm with a request that lasts some seconds, the provider's answer number ASK held back until BEFORE seconds
        before its end (None: until the command is done): its exit code, its answer and how long after that end it came. (The
        request lasts longer when a busy Mac hadn't got that far by then.)"""
        for life in (6, 14, 40):
            clear_flags()
            sflag("slow-read-next")
            if os.path.exists(asked):
                os.remove(asked)
            open(hold, "w").write(str(ask))
            t0 = time.time()
            p = subprocess.Popen([BIN, *argv, "--vm", "farvm", "--ttl", f"{life}s", "--json"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
            p.stdin.write(given)
            p.stdin.close()
            p.stdin = None
            there = wait_for(lambda: p.poll() is not None or os.path.exists(asked) and len(open(asked).readlines()) == ask, 60) and p.poll() is None
            if before is not None:
                time.sleep(max(0, t0 + life - before - time.time()))
                there = there and time.time() < t0 + life - before + 0.5
                os.remove(hold)
            o, e = p.communicate(timeout=120)
            late = time.time() - t0 - life
            outputs.append(o + e)
            if os.path.exists(hold):
                os.remove(hold)
            if there:
                return p.returncode, js(o), late
        return None, {}, None
    n = len(calls())
    ends = [cut_at_its_end(k, None, "code", "--site", SITE, "--into", SITE + "/#otp", given=CODE + "\n") for k in (1, 3)]
    ends.append(cut_at_its_end(1, None, "relay", "--from", MAIL + "/#body", "--to", SITE3 + "/#otp", "--site", SITE3))
    check("a request whose provider doesn't answer, before its first step or right before the value would go: the question to it ends "
          "with the request, which is expired",
          all(rc == 6 and j.get("state") == "expired" and late < 10 for rc, j, late in ends) and not value_calls(n, CODE), ends)
    sunflag("slow-read-done")
    sflag("slow-read-s", "4")
    sflag("read-text", "Your code is 482913")
    rc, j, late = cut_at_its_end(2, 2, "relay", "--from", MAIL + "/#body", "--to", SITE3 + "/#otp", "--site", SITE3)
    told = [x for x in events() if "approval_waiting" in x.get("type", "") and (x.get("data") or {}).get("request_id") == j.get("request_id")]
    check("a relay whose page answers after the request's end: the read ends with the request, which is expired, and nobody is asked to approve it",
          rc == 6 and j.get("state") == "expired" and not os.path.exists(os.path.join(stubdir, "slow-read-done")) and not told
          and not (state(j.get("request_id")) or {}).get("needs_approval"), (rc, j, late, told))
    clear_flags()
    # A request is used once its value was sent, not when it never got that far.
    tried = {}
    for ask, said, why in [(k, *x) for k in (1, 2, 3) for x in (('{"id": "far-9999"}', "isn't the one bound"), ("", "couldn't be asked"))]:
        if os.path.exists(asked):
            os.remove(asked)
        open(f"{says}-{ask}", "w").write(said)
        n = len(calls())
        p = send("--site", SITE, "--into", SITE + "/#otp")
        o, e = p.communicate(timeout=90)
        outputs.append(o + e)
        os.remove(f"{says}-{ask}")
        j, went = js(o), len(value_calls(n, CODE))
        told = [(x["result"], x.get("step")) for x in audit_recs() if x.get("op") == "code_fill" and x.get("request_id") == j.get("request_id")]
        r = client("fill", "--request", j.get("request_id", "00000000"), "--vm", "farvm")
        tried[ask, why] = (p.returncode, j.get("state"), why in j.get("reason", ""), went, told), (r.returncode, js(r.stdout).get("state"),
                                                                                                  len(value_calls(n, CODE)))
    check("a code whose provider names another computer, or can't be asked, before the check, for it or right before the value would go: "
          "nothing is sent, it's recorded (as a refusal, or an error), and `fill --request` can still fill it",
          tried == {(k, why): ((2, "given", True, 0, [(result, "value" if k == 3 else "check")]), (0, "filled", 1)) for k in (1, 2, 3)
                    for why, result in (("isn't the one bound", "denied"), ("couldn't be asked", "error"))}, tried)
    # Whoever approves one is told what came of it, also when it's approved and yet nothing was filled.
    LATER = "https://later.example"             # (no rule covers it)

    def waiting(kind, value, *where):
        """A request that waits for approval: asked for, then given from a pipe."""
        r = client("ask", "--vm", "farvm", "--site", LATER, "--kind", kind, "--why", "later", *where, "--json")
        rid = js(r.stdout).get("request_id", "00000000")
        client("give", rid, "--vm", "farvm", "--json", stdin=value + "\n")
        return rid

    def approved(rid, computer="far-0001"):
        """What `approve` says of a request while the provider names COMPUTER."""
        if os.path.exists(asked):
            os.remove(asked)
        open(f"{says}-1", "w").write(json.dumps({"id": computer}))
        r = client("approve", rid, "--vm", "farvm")
        os.remove(f"{says}-1")
        return r.returncode, r.stdout.replace(rid, "ID"), r.stderr.replace(rid, "ID")
    told = [approved(waiting("code", CODE, "--into", LATER + "/#otp"), "far-9999"), approved(waiting("link", LATER + "/verify", "--human")),
            approved(waiting("code", CODE))]
    words = "mcomp-vault: request ID is approved, but the {} (`fill --request ID` can try again until it expires): {}"
    check("approve, when nothing was filled (its computer is refused, or its link has no browser that opens it): says that the request is "
          "approved, why nothing was filled and what can try again",
          [x[:2] for x in told[:2]] == [(2, "")] * 2
          and told[0][2].startswith(words.format("code wasn't filled", "the provider's computer of that name isn't the one bound"))
          and told[1][2].startswith(words.format("sign-in link wasn't opened", "a sign-in link opens only in")), told[:2])
    check("...and of a request with no place to go yet, that it waits for one",
          told[2] == (0, "Approved request ID for this one use: it waits for `fill --request ID`.\n", ""), told[2])
    # Stopped just after macOS said yes, before the vault has seen either: while its dialog waits the vault serves another client, whose
    # half request keeps it busy until both have happened. (One more keeps it busy until those two wait behind it, in that order.)
    def raw(line):
        s = socket.socket(socket.AF_UNIX)
        s.connect(os.path.join(vdir, "vault.sock"))
        s.sendall(line)
        return s
    rid = waiting("code", CODE, "--into", LATER + "/#otp")
    for pause in (1, 4, 8):                     # (the yes comes after 0.3 s, or later on a busy Mac: the request still waits then)
        shown = u.text().count(f"request {rid}: asking macOS")
        first = raw(b'{"op": "sta')
        stopped = raw(json.dumps({"op": "approve", "id": rid, "method": "local-auth", "vm": "farvm"}).encode() + b"\n")
        half = raw(b'{"op": "sta')
        first.close()
        there = wait_for(lambda: u.text().count(f"request {rid}: asking macOS") > shown, 30)
        stopped.shutdown(socket.SHUT_WR)
        time.sleep(pause)
        half.close()
        stopped.settimeout(60)
        j = js(stopped.makefile().readline())
        stopped.close()
        if not (state(rid) or {}).get("needs_approval"):
            break
    r = client("fill", "--request", rid, "--vm", "farvm")
    check("...and of one whose `approve` is stopped just after macOS said yes, that it's approved: `fill --request` fills it",
          there and (j.get("ok"), j.get("status"), j.get("state")) == (False, "cancelled", "given") and r.returncode == 0,
          (there, j, r.returncode, r.stdout[-200:]))
    # Stopped (Ctrl-C) while the provider is asked, whichever of its questions that is: the request ends there, and its value goes.
    def held_at(ask, *argv, given=""):
        """A command to farvm, started, and whether it waits for the provider's answer number ASK (held back until hold is removed)."""
        if os.path.exists(asked):
            os.remove(asked)
        open(hold, "w").write(str(ask))
        p = subprocess.Popen([BIN, *argv, "--vm", "farvm", "--json"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        p.stdin.write(given)
        p.stdin.close()
        p.stdin = None
        return p, wait_for(lambda: p.poll() is not None or os.path.exists(asked) and len(open(asked).readlines()) == ask, 60) and p.poll() is None

    def stopped_at(ask, *argv, given=""):
        """That command, stopped there: its answer, what the log has on its request, and what `fill --request` does with it afterwards."""
        n = len(calls())
        p, there = held_at(ask, *argv, given=given)
        p.send_signal(signal.SIGINT)
        o, e = p.communicate(timeout=90)
        os.remove(hold)
        outputs.append(o + e)
        rid = [x["request_id"] for x in audit_recs() if x.get("op") == "code_request" and "request_id" in x][-1]
        ops = [x["op"] for x in audit_recs() if x.get("request_id") == rid]
        r = client("fill", "--request", rid, "--vm", "farvm", *([] if argv[0] == "code" else ["--selector", "#otp"]))
        return (there, p.returncode, js(o).get("state"), "went away" in js(o).get("reason", ""), ops), (r.returncode, js(r.stdout).get("state"),
                                                                                                        len(value_calls(n, CODE)))
    stops = [stopped_at(k, "code", "--site", SITE, "--into", SITE + "/#otp", given=CODE + "\n") for k in (1, 2, 3)]
    stops += [stopped_at(k, "relay", "--from", MAIL + "/#body", "--to", SITE3 + "/#otp", "--site", SITE3) for k in (1, 2)]
    check("a request whose command is stopped (Ctrl-C) while the provider is asked, at any of its questions: it ends there and says so, and "
          "`fill --request` can't fill it afterwards",
          stops == [((True, 2, "refused", True, ops), (2, "refused", 0))
                    for ops in [["code_request", "code_give", "code_refuse"]] * 3 + [["code_request", "code_refuse"]] * 2], stops)
    if os.path.exists(asked):
        os.remove(asked)
    open(hold, "w").write("3")
    n = len(calls())
    p = send("--site", SITE, "--into", SITE + "/#otp")
    there = wait_for(lambda: p.poll() is not None or os.path.exists(asked) and len(open(asked).readlines()) == 3, 60) and p.poll() is None
    r = client("lock")
    o, e = p.communicate(timeout=90)
    os.remove(hold)
    u.wait(15)
    outputs.extend([o + e, u.text()])
    check("...and when the vault locks then: it says so (exit 3), and nothing is sent", there and r.returncode == 0 and p.returncode == 3
          and js(o).get("status") == "locked" and not value_calls(n, CODE), (there, r.returncode, p.returncode, o[-300:], e[-200:]))

    def in_its_last_second(*argv, given=""):
        """A command to farvm whose provider first answers in the unlock's last second: its exit code and status, and what the log has on
        its request. (The unlock lasts longer when a busy Mac hadn't asked the provider by then.)"""
        for life in (5, 15, 40):
            u = start_unlock(life=f"{life}s")
            end = time.time() + life                                # (or a little before)
            p, there = held_at(1, *argv, given=given)
            time.sleep(max(0, end - 0.9 - time.time()))
            there = there and p.poll() is None and time.time() < end - 0.5
            os.remove(hold)
            o, e = p.communicate(timeout=90)
            u.wait(20)
            outputs.extend([o + e, u.text()])
            if there:
                rid = [x["request_id"] for x in audit_recs() if x.get("op") == "code_request" and "request_id" in x][-1]
                return p.returncode, js(o).get("status"), [x["op"] for x in audit_recs() if x.get("request_id") == rid]
        return None, None, None
    ends = [in_its_last_second("code", "--site", SITE, "--into", SITE + "/#otp", given=CODE + "\n"),
            in_its_last_second("relay", "--from", MAIL + "/#body", "--to", SITE3 + "/#otp", "--site", SITE3)]
    check("...and in the unlock's last second: it says that the vault locked, not that the request expired",
          ends == [(3, "locked", ["code_request", "code_give"]), (3, "locked", ["code_request"])], ends)
    slow_hook = os.path.join(td, "slow-hook")
    u = start_unlock(extra={"MCOMP_VAULT_TEST_LOCAL_AUTH": "allow", "MCOMP_VAULT_TEST_SLOW_HOOK": slow_hook})
    connections = os.path.join(stubdir, "connections")
    for ttl in (4, 12, 40):                     # (longer when a busy Mac hadn't begun that connection by then)
        open(slow_hook, "w").write(str(ttl + 1))
        open(connections, "w").close()
        n = len(calls())
        r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--ttl", f"{ttl}s", "--json", stdin=CODE + "\n")
        begun = os.path.getsize(connections) == 2                   # (the check's, then the value's)
        os.remove(slow_hook)
        if begun:
            break
    check("a code whose request expires once the value's connection has begun, before any of it is written: it's expired, not refused",
          begun and r.returncode == 6 and js(r.stdout).get("state") == "expired" and [x.get("mode") for x in calls()[n:]] == ["check"],
          (begun, r.returncode, r.stdout[-300:], [x.get("mode") for x in calls()[n:]]))
    # Expiry holds during a step: a step can't outlast the request's time. (This one would take a minute; the request gets
    # longer when a busy Mac let it expire before the step began.)
    begun, step = os.path.join(stubdir, "slow-started"), None
    sflag("slow-fill-s", "60")
    for ttl in (3, 12, 40):
        clear_flags()
        sflag("slow-fill-next")
        t0 = time.time()
        r = client("code", "--vm", "cvm", "--site", SITE, "--into", SITE + "/#otp", "--ttl", f"{ttl}s", "--json", stdin=CODE + "\n")
        took = time.time() - t0
        if os.path.exists(begun):
            step = int(open(begun).read())
            break
    sunflag("slow-fill-s")

    def step_gone():
        try:
            os.kill(step, 0)
        except ProcessLookupError:
            return True
    check("a step in the VM is cut at the request's expiry (not filled after it; the slow step was ended)",
          js(r.stdout).get("status") != "filled" and took < min(ttl + 25, 55) and step and wait_for(step_gone)
          and not os.path.exists(os.path.join(stubdir, "slow-done")), (r.stdout[-200:], ttl, round(took, 1), step))
    # ...and expiries happen while the unlock process waits on a question.
    clear_flags()
    r = client("ask", "--vm", "cvm", "--site", SITE2, "--kind", "code", "--why", "expires during a question", "--ttl", "2s", "--json")
    rid = js(r.stdout).get("request_id", "00000000")
    q_ = subprocess.Popen([BIN, "fill", "web-each", "--vm", "cvm", "--field", "password"], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
    asked = soft(u, "Type web-each", 20)
    time.sleep(3.5)
    expired_meanwhile = asked and any(x.get("op") == "code_expire" and x.get("request_id") == rid for x in audit_recs())
    if asked:
        u.send("no\n")
    q_.communicate(timeout=90)
    check("a request expires on time while a question waits at the unlock terminal (recorded before the question ended)",
          expired_meanwhile)
    # ...and while an unrelated step in the VM runs: a waiting request's value is wiped at its expiry, not when the step ends.
    clear_flags()
    r = client("code", "--vm", "cvm", "--site", SITE2, "--into", SITE2 + "/#otp", "--ttl", "2s", "--json", stdin=CODE3 + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    sflag("slow-fill-next")
    slow = subprocess.Popen([BIN, "fill", "web", "--vm", "cvm", "--field", "password"], env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
    wait_for(lambda: os.path.exists(os.path.join(stubdir, "slow-started")), 10)
    time.sleep(3.0)
    during = slow.poll() is None
    expired_during = any(x.get("op") == "code_expire" and x.get("request_id") == rid for x in audit_recs())
    slow.communicate(timeout=60)
    check("a waiting request expires (its value wiped) on time while an unrelated step in the VM runs, not when it ends",
          r.returncode == 7 and during and expired_during, (r.returncode, during, expired_during))
    # A command run for one VM (whose handoff its wrapper checked) can't act on another VM's request.
    clear_flags()
    sflag("deny-check-next")
    r = client("code", "--vm", "cvm2", "--site", SITE, "--into", SITE + "/#otp", "--json", stdin=CODE + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    n8 = len(calls())
    r1 = client("fill", "--request", rid, "--vm", "cvm")
    r1b = client("fill", "--request", rid)
    check("fill --request for another VM's request is refused (it names that VM), and with no VM named too; nothing is sent",
          js(r.stdout).get("state") == "given" and r1.returncode == 2 and "is for VM cvm2, not cvm" in r1.stdout
          and r1b.returncode == 2 and "named no VM" in r1b.stdout and not value_calls(n8, CODE), (r.stdout[-200:], r1.stdout[-300:], r1b.stdout[-200:]))
    r2 = client("fill", "--request", rid, "--vm", "cvm2")
    check("...run for the request's own VM, it fills", r2.returncode == 0 and len(value_calls(n8, CODE)) == 1, r2.stdout[-300:])
    r = client("ask", "--vm", "cvm2", "--site", SITE2, "--kind", "code", "--why", "the other VM", "--json")
    rid = js(r.stdout).get("request_id", "00000000")
    r1 = client("give", rid, "--vm", "cvm", stdin=CODE2 + "\n")
    check("give for another VM's request is refused, and the request still waits for its value",
          r1.returncode == 2 and "is for VM cvm2, not cvm" in r1.stdout + r1.stderr and (state(rid) or {}).get("state") == "pending",
          (r1.returncode, r1.stdout[-200:], r1.stderr[-200:]))
    client("deny", rid)
    r = client("code", "--vm", "cvm2", "--site", SITE2, "--into", SITE2 + "/#otp", "--json", stdin=CODE2 + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    n8 = len(calls())
    r1 = client("approve", rid, "--vm", "cvm")
    check("approve of another VM's waiting code request is refused before any dialog, and it still waits; nothing is sent",
          r.returncode == 7 and r1.returncode == 2 and "is for VM cvm2" in r1.stdout + r1.stderr and not value_calls(n8, CODE2)
          and (state(rid) or {}).get("needs_approval") is True, (r1.returncode, r1.stdout[-200:], r1.stderr[-200:]))
    r2 = client("approve", rid, "--vm", "cvm2")
    check("...approved for its own VM, it fills", r2.returncode == 0 and len(value_calls(n8, CODE2)) == 1, (r2.stdout[-200:], r2.stderr[-200:]))
    # A client that sends half a request and stalls (or trickles it) holds the unlock process at most 10 s, and requests
    # expire on time meanwhile.
    r = client("code", "--vm", "cvm", "--site", SITE2, "--into", SITE2 + "/#otp", "--ttl", "2s", "--json", stdin=CODE3 + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    trick = socket.socket(socket.AF_UNIX)
    trick.connect(os.path.join(vdir, "vault.sock"))
    trick.sendall(b'{"op": "sta')
    stop = [False]

    def trickle():
        # A byte every 100 ms: every wait of the read sees data, so expiry must run on its own clock, not on idle waits.
        for _ in range(250):
            time.sleep(0.1)
            if stop[0]:
                return
            try:
                trick.sendall(b" ")
            except OSError:
                return
    th = threading.Thread(target=trickle, daemon=True)
    th.start()
    t0 = time.time()
    st_ = subprocess.Popen([BIN, "status", "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                           stdin=subprocess.DEVNULL)
    # The request had 2 s to live when it was made, just before the stall: it must be expired (its value wiped) within
    # about a second of that, long before the stalled read ends at 10 s.
    time.sleep(3.5)
    expired_while_stalled = any(x.get("op") == "code_expire" and x.get("request_id") == rid for x in audit_recs())
    o, e = st_.communicate(timeout=60)
    answered_after = time.time() - t0
    stop[0] = True
    trick.close()
    check("a client trickling half a request (a byte every 100 ms) holds the unlock process at most about 10 s (another "
          "client is answered then), and a waiting request's value is wiped within about a second of its expiry meanwhile", r.returncode == 7 and expired_while_stalled and answered_after < 13
          and '"unlocked":true' in o, (r.returncode, expired_while_stalled, round(answered_after, 1), o[-150:]))

    # Approving a waiting request fills it, and is withdrawn like a fill: stopping `approve` stops the fill.
    clear_flags()
    r = client("code", "--vm", "cvm", "--site", SITE2, "--into", SITE2 + "/#otp", "--json", stdin=CODE2 + "\n")
    rid = js(r.stdout).get("request_id", "00000000")
    sunflag("slow-started")
    sunflag("slow-done")
    sflag("slow-fill-next")
    ap_ = subprocess.Popen([BIN, "approve", rid, "--vm", "cvm"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                           stdin=subprocess.DEVNULL)
    started = wait_for(lambda: os.path.exists(os.path.join(stubdir, "slow-started")), 20)
    ap_.send_signal(signal.SIGTERM)
    o, e = ap_.communicate(timeout=60)
    outputs.append(o + e)
    time.sleep(7)
    check("stopping `approve` while it fills withdraws it: the unlock process ends the step in the VM (it never finishes), "
          "and the client gets the confirmation (its answer: stopped)", started and ap_.returncode in (2, 4)
          and "stopped" in e and not os.path.exists(os.path.join(stubdir, "slow-done")),
          (started, ap_.returncode, o[-200:], e[-200:]))
    q = state(rid)
    check("...and the request is used up (the value had gone to the VM)", q is None or q.get("state") in ("refused", "expired"), q)
    lock(u)

    # --- 8. a person at a terminal: give follows the approval path (typed at the unlock terminal here) -------------
    u = start_unlock()
    r = client("ask", "--vm", "cvm", "--site", SITE2, "--kind", "code", "--why", "terminal give", "--into", SITE2 + "/#otp", "--json")
    rid = js(r.stdout).get("request_id")
    g = ts.Pty([BIN, "give", rid, "--vm", "cvm"], env)
    procs.append(g)
    g.expect("One-time code (hidden): ")
    g.send(CODE + "\n")
    u.expect(f"Request {rid}", 30)
    u.expect("Type ", 10)
    u.send(rid + "\n")
    rc = g.wait(60)
    gt = g.text()
    outputs.append(gt)
    g.close()
    check("give at a terminal reads the value hidden, then the unlock terminal asks (typed approvals here); typing the id fills it",
          rc == 0 and "filled" in gt and CODE not in gt, gt[-400:])
    check("...the unlock terminal showed the question and never the value", CODE not in u.text())
    r = client("ask", "--vm", "cvm", "--site", SITE2, "--kind", "code", "--why", "deny", "--json")
    rid = js(r.stdout).get("request_id")
    r = client("deny", rid)
    r2 = client("give", rid, "--vm", "cvm", stdin=CODE + "\n")
    check("deny ID refuses a waiting request; a give afterwards is refused", r.returncode == 0 and r2.returncode == 2, (r.stdout, r2.stdout[-200:]))
    lock(u)

    # --- 9. the dialog (INTERACTIVE_PROMPTS=on), with the osascript stand-in --------------------------------------------
    u = start_unlock(extra={"MCOMP_INTERACTIVE_PROMPTS": "on", "MCOMP_VAULT_TEST_OSASCRIPT": osa, "MCOMP_VAULT_TEST_LOCAL_AUTH": "allow"})
    marker = os.path.join(td, "pwned")
    nasty = f'Sign in "now" \\ ‮" & (do shell script "touch {marker}") & "'
    open(os.path.join(osadir, "answer"), "w").write(DIALOG_CODE + " ")
    n6 = len(calls())
    r = client("ask", "--vm", "cvm", "--site", SITE2, "--kind", "code", "--why", nasty, "--into", SITE2 + "/#otp", "--pattern", "alnum",
               "--length", "4-16", "--json")
    rid = js(r.stdout).get("request_id")
    check("ask with INTERACTIVE_PROMPTS=on says a dialog asks", js(r.stdout).get("dialog") is True, r.stdout[-200:])
    given = wait_for(lambda: (state(rid) or {}).get("state") == "given", 15)
    time.sleep(1)
    early = [x for x in calls()[n6:] if x.get("mode") in ("check", "fill")]
    check("an answer in the dialog gives and approves the value but fills nothing by itself (no dispatch lock or handoff "
          "check holds there): it waits for `fill --request`", given and not early, (given, early, state(rid)))
    r2 = client("fill", "--request", rid or "00000000", "--vm", "cvm")
    got = [x for x in calls()[n6:] if x.get("mode") == "fill"]
    oc = [json.loads(l) for l in open(os.path.join(osadir, "calls.jsonl"))] if os.path.exists(os.path.join(osadir, "calls.jsonl")) else []
    script_lines = [oc[0][i + 1] for i, x in enumerate(oc[0]) if x == "-e"] if oc else []
    words = [x for i, x in enumerate(oc[0]) if x != "-e" and (i == 0 or oc[0][i - 1] != "-e")] if oc else []
    check("the dialog gets the request's words as arguments, never in its script: the script is fixed, `why` arrives as one item",
          len(oc) == 1 and words[:2] == ["code", "127.0.0.1"] and words[3] == rid and "touch" in words[2] and "do shell script" in words[2]
          and not any(nasty[:10] in l or "touch" in l for l in script_lines), (words, script_lines[:3]))
    check("...nothing in `why` ran (no file made)", not os.path.exists(marker))
    check("the value from the dialog went straight to the vault and, approved (Touch ID stand-in), was filled by `fill --request` "
          "(bin/metacomputer runs it like any fill); never in the dialog's arguments",
          r2.returncode == 0 and len(got) == 1 and json.loads(got[0]["stdin"]).get("value") == DIALOG_CODE
          and not any(DIALOG_CODE in x for x in (oc[0] if oc else [])), got)
    os.remove(os.path.join(osadir, "answer"))
    r = client("ask", "--vm", "cvm", "--site", SITE2, "--kind", "code", "--why", "cancelled", "--json")
    rid = js(r.stdout).get("request_id")
    time.sleep(1.5)
    q = state(rid) or {}
    check("a cancelled dialog leaves the request pending (give it another way, or it expires)", q.get("state") == "pending", q)
    lock(u)
    check("the unlock terminals and every output show no value", not [v for v in VALUES if any(v in o for o in outputs)],
          [v for v in VALUES if any(v in o for o in outputs)])
    alltext = open(alog).read() if os.path.exists(alog) else ""
    check("the audit log holds no value", not [v for v in VALUES if v in alltext], [v for v in VALUES if v in alltext])
    evtext = json.dumps(events())
    check("the events hold no value", not [v for v in VALUES if v in evtext], [v for v in VALUES if v in evtext])


if __name__ == "__main__":
    sys.exit(main())
