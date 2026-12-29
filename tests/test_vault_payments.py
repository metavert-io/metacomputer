#!/usr/bin/env python3
"""Offline checks for paying for things: cards in the vault (`secrets set --kind card`, `policy --pay`), purchases (`secrets
pay`), caps and the spending record, the audit trail, merchants' agent rules (/agents.md, the UCP profile), the hub's card
masks (lib/cardmask.py, mcp_hub's on_upstream), Shop spend-request cards (`shop-card`) and Shop checkouts (`shop-complete`,
payments/shop/shop.py) through the Shop CLI the user pins (`shop-cli set`), AP2 mandates (`ap2`) and Web Bot Auth (`wba`).

No VM needed; the approach of tests/test_vault_codes.py: a TEST build of mcomp-vault, an ssh stub standing in for the VM
(the fill account's read, check and fill, held to top_origins as the VM's helper is, and the desktop account's human-mode
script), every passphrase and card part typed into a pseudo-terminal, approvals typed at the unlock terminal (never a
Touch ID dialog: a test build has none). Card numbers are test numbers only (4242 4242 4242 4242, 4000 0566 5566 5556,
5555 5555 5555 4444); the merchants are a server on this Mac's loopback (MCOMP_VAULT_TEST_FETCH_LOOPBACK, test builds
only) and a stand-in for Shopify's `shop` CLI. The checks named "F1" to "F16" are the fixes for the audit's findings
(and P1-P4, P8, P9, in section 15, those of the payment rails' audit).

Optional: MCOMP_AP2_SDK_PYTHON (a Python with AP2's SDK dependencies) and MCOMP_AP2_SDK_PATH (a checkout of
google-agentic-commerce/AP2's code/sdk/python) also verify the AP2 mandates with AP2's own verifier.

Run: python3 tests/test_vault_payments.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build python3 tests/test_vault_payments.py
"""
import base64
import fcntl
import glob
import hashlib
import http.server
import json
import os
import random
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import test_secrets as ts  # noqa: E402
import test_vault_codes as tvc  # noqa: E402
import test_vault_ops as tvo  # noqa: E402

LAB = ts.LAB
check = ts.check
PASS = ts.PASS
NUMBER = "4242424242424242"         # a test card number (it passes the card check; no real card has it)
NUMBER2 = "4000056655665556"
HOLDER = "Ada Testbuyer Qz"
ZIP = "QZ9 7X1"
SHOP_NUMBER = "5555555555554444"
SHOP_HOLDER = "Shop Holder Vq"
VALUES = [PASS, NUMBER, NUMBER2, "4242 4242 4242 4242", HOLDER, ZIP, SHOP_NUMBER, SHOP_HOLDER, "11/30", "11/2030"]
outputs = []

STUB = r'''#!{python}
# Stands in for /usr/bin/ssh in a TEST build of mcomp-vault: the fill account's secret-fill (read, check, fill) and the
# desktop account's human-mode script (total, check, fill). Records what it got; answers like the VM's helpers, which hold
# the tab itself to top_origins (a payment frame's site is never the tab) and say so (top_checked).
import json, os, sys, time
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
    return open(p, newline="").read() if os.path.exists(p) else default     # as written: a CRLF stays two characters
raw = sys.stdin.buffer.read()
try:
    req = json.loads(raw)
except ValueError:
    req = {{}}
rec = {{"user": user, "mode": req.get("mode"), "what": req.get("what"), "field": req.get("field"), "origins": req.get("origins"),
       "top_origins": req.get("top_origins"), "selector": req.get("selector"), "human": "mcomp-human-fill" in remote,
       "has_value": bool(req.get("value")), "value": req.get("value")}}
with open(LOG, "a") as f:
    f.write(json.dumps(rec) + "\n")
v = req.get("value") or ""
origins = req.get("origins") or ["?"]
tops = req.get("top_origins") if "top_origins" in req else origins
ack = "top_origins" in req and not os.path.exists(os.path.join(d, "no-ack"))
if rec["human"]:
    origin = val("human-origin", origins[0])
    if req.get("mode") == "total":
        texts = json.loads(val("human-totals", '["Total $9.99"]'))
        out = {{"ok": True, "mode": "total", "origin": origin, "texts": texts, "befores": json.loads(val("human-befores", json.dumps([""] * len(texts)))),
               "cuts": json.loads(val("human-cuts", json.dumps([False] * len(texts)))), "cut": val("human-cut", "0") == "1"}}
    elif origin not in origins:
        out = {{"ok": False, "denied": True, "reason": "the human-mode site is " + origin + ", which isn't allowed here"}}
    elif req.get("mode") == "check":
        out = {{"ok": True, "mode": "check", "field": req.get("field"), "origin": origin}}
    else:
        out = {{"ok": True, "mode": "fill", "field": req.get("field"), "origin": origin, "chars": len(v), "route": "keyboard"}}
elif user == "mcfill":
    mode = req.get("mode")
    origin = val("tab-origin", tops[0])
    if mode == "fill" and os.path.exists(os.path.join(d, "move-on-fill")):
        origin = val("move-on-fill")           # the tab moved between the check and the fill
    if origin not in tops:
        # As the helper does: no tab on the sites the tab may be on (a frame's site isn't one of them).
        out = {{"ok": False, "denied": True, "reason": "no open tab on " + ", ".join(tops) + " in the driver's Chrome; open the site first"}}
    elif mode == "read":
        out = {{"ok": True, "mode": "read", "origin": origin, "text": val("read-text", "Total $12.34")}}
        if os.path.exists(os.path.join(d, "read-cut")):
            out["cut"] = val("read-cut") == "1"     # what the helper says (an older helper says nothing)
        if req.get("what") == "total":
            out["visible"] = val("total-visible", "1") == "1"
    elif flag("swap-next"):
        out = {{"ok": True, "mode": mode, "field": req.get("field"), "origin": "https://evil.example"}}
    elif v and flag("fail-after-value-next"):
        # A page that took the value and then changed the field: the fill reports a failure, but the value went.
        out = {{"ok": False, "denied": False, "origin": origin, "reason": "the page changed during the fill; the value may have gone elsewhere"}}
    elif mode == "check":
        if os.path.exists(os.path.join(d, "hold-check")):
            # The check waits (a slow page) until the test releases it: the policy can change meanwhile.
            open(os.path.join(d, "holding"), "w").close()
            for _ in range(300):
                if os.path.exists(os.path.join(d, "release")):
                    break
                time.sleep(0.1)
            for n in ("hold-check", "holding", "release"):
                if os.path.exists(os.path.join(d, n)):
                    os.remove(os.path.join(d, n))
        out = {{"ok": True, "mode": "check", "field": req.get("field"), "origin": origin}}
    else:
        if os.path.exists(os.path.join(d, "hold-fill")):
            # The fill itself takes a while (the test checks the hub's masks meanwhile) until the test releases it.
            open(os.path.join(d, "holding-fill"), "w").close()
            for _ in range(500):
                if os.path.exists(os.path.join(d, "release-fill")):
                    break
                time.sleep(0.1)
            for n in ("hold-fill", "holding-fill", "release-fill"):
                if os.path.exists(os.path.join(d, n)):
                    os.remove(os.path.join(d, n))
        out = {{"ok": True, "mode": "fill", "field": req.get("field"), "origin": origin, "chars": len(v), "route": "element"}}
    if ack and out.get("ok") is True:
        out["top_checked"] = True
else:
    out = {{}}
print(json.dumps(out))
'''

# Stands in for Shopify's `shop` CLI (@shopify/shop), run by the vault with the Node the user pinned: spend-request get
# --output-file, checkout get|complete, account. Its data lives in another folder (the pinned package must not change). It
# records its arguments, environment, working folder and Node's own arguments; with try-planted it loads a module that
# isn't part of its package (one an agent put in a node_modules folder above it), which a confined run never lets load.
# Long on purpose (over 256 bytes before the code): `shop-cli set` reads the runtime from its first line.
SHOP_STUB = r'''#!/usr/bin/env node
// A stand-in for Shopify's shop CLI, for metacomputer's vault tests: it answers like the real one, from files the test
// writes, and never talks to Shopify. Every call is recorded (arguments, environment, working folder, Node's own flags).
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { Worker } from "node:worker_threads";
import { spawnSync } from "node:child_process";
const d = __DIR__;
const a = process.argv.slice(2);
const has = (n) => fs.existsSync(path.join(d, n));
const val = (n, def) => (has(n) ? fs.readFileSync(path.join(d, n), "utf8").trim() : def);
const stdin = a.includes("-") ? fs.readFileSync(0, "utf8") : "";
fs.appendFileSync(path.join(d, "calls.jsonl"), JSON.stringify({ argv: a, stdin, env: process.env, cwd: process.cwd(), execArgv: process.execArgv }) + "\n");
if (has("try-planted")) {
  createRequire(import.meta.url)("planted-helper");
}
if (has("try-escapes")) {
  // What the re-check showed the module hooks alone don't stop: an eval worker importing a file outside the package, a
  // child process, a read of a file outside it. Each is recorded as it went.
  const out = {};
  const outside = val("try-escapes");
  out.evalWorker = await new Promise((res) => {
    const w = new Worker("import(" + JSON.stringify(outside + "/escape.mjs") + ").then(m => require('worker_threads').parentPort.postMessage(String(m.default)), e => require('worker_threads').parentPort.postMessage('DENIED ' + (e.code || e.message)))", { eval: true });
    w.on("message", res); w.on("error", (e) => res("DENIED " + (e.code || e.message)));
  });
  const sp = spawnSync("/bin/sh", ["-c", "echo spawned > " + JSON.stringify(outside + "/spawn-ran")]);
  out.spawn = sp.error ? "DENIED " + (sp.error.code || sp.error.message) : "RAN status " + sp.status;
  try { out.readPlanted = "READ " + fs.readFileSync(outside + "/planted.txt", "utf8").trim(); } catch (e) { out.readPlanted = "DENIED " + e.code; }
  fs.appendFileSync(path.join(d, "calls.jsonl"), JSON.stringify({ escapes: out }) + "\n");
}
if (has("try-network")) {
  // Network from inside the sandbox: a local service directly, a Unix socket, and through the run's proxy a local
  // address, a private one, and the one stand-in merchant the test build allows.
  const cfg = JSON.parse(val("try-network"));
  const net = await import("node:net");
  const direct = (opts) => new Promise((res) => {
    const s = net.connect(opts);
    const t = setTimeout(() => { s.destroy(); res("TIMEOUT"); }, 3000);
    s.on("connect", () => { clearTimeout(t); s.destroy(); res("CONNECTED"); });
    s.on("error", (e) => { clearTimeout(t); res("DENIED " + e.code); });
  });
  const proxy = new URL(process.env.HTTPS_PROXY || "http://127.0.0.1:9");
  // The run's secret, as Node sends the proxy URL's userinfo (Proxy-Authorization: Basic).
  const goodAuth = "Basic " + Buffer.from(decodeURIComponent(proxy.username) + ":" + decodeURIComponent(proxy.password)).toString("base64");
  const tunnel = (target, auth = goodAuth) => new Promise((res) => {
    const s = net.connect({ host: proxy.hostname, port: Number(proxy.port) });
    let buf = "", done = false;
    const fin = (v) => { if (!done) { done = true; s.destroy(); res(v); } };
    setTimeout(() => fin("TIMEOUT"), 8000);
    s.on("connect", () => s.write("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + (auth ? "Proxy-Authorization: " + auth + "\r\n" : "") + "\r\n"));
    s.on("data", (d) => {
      buf += d;
      if (!buf.includes("\r\n\r\n")) return;
      const status = buf.split(" ")[1];
      if (status !== "200") return fin(status);
      s.removeAllListeners("data");
      let body = "";
      s.on("data", (x) => { body += x; });
      s.on("end", () => fin("200 " + body.split("\r\n")[0]));
      s.write("GET /agents.md HTTP/1.0\r\nHost: stand-in\r\n\r\n");
    });
    s.on("error", (e) => fin("DENIED " + e.code));
  });
  const out = {};
  out.directLocal = await direct({ host: "127.0.0.1", port: cfg.local_port });
  out.unixSocket = await direct({ path: cfg.unix_socket });
  out.proxyLocal = await tunnel("127.0.0.1:" + cfg.other_port);
  out.proxyPrivate = await tunnel("10.0.0.1:443");
  out.proxyAllowed = await tunnel(cfg.allowed);
  out.proxyNoAuth = await tunnel(cfg.allowed, "");
  out.proxyBadAuth = await tunnel(cfg.allowed, "Basic " + Buffer.from("mc:not-the-secret").toString("base64"));
  // Its connection cap: 8 connections that send nothing, then a ninth.
  const idle = [];
  for (let i = 0; i < 8; i++) { const s = net.connect({ host: proxy.hostname, port: Number(proxy.port) }); s.on("error", () => {}); idle.push(s); }
  await new Promise((r) => setTimeout(r, 500));
  out.proxyOverCap = await tunnel(cfg.allowed);
  for (const s of idle) s.destroy();
  out.proxyEnv = process.env.HTTPS_PROXY ? "set" : "";
  fs.appendFileSync(path.join(d, "calls.jsonl"), JSON.stringify({ network: out }) + "\n");
}
if (has("try-public")) {
  // Optional (MCOMP_TEST_PUBLIC_NET=1): a real HTTPS request through the proxy, the way Shop's CLI makes them.
  const https = await import("node:https");
  const tls = await import("node:tls");
  // As Shop's CLI does (lib/transport.mjs, installTlsProfile): Node's bundled roots, plus the OS store when it can be read.
  let system = [];
  try { system = tls.getCACertificates("system"); } catch {}
  tls.setDefaultCACertificates([...tls.getCACertificates("bundled"), ...system]);
  const r = await new Promise((res) => {
    const req = https.get(val("try-public"), { agent: new https.Agent({ proxyEnv: { HTTPS_PROXY: process.env.HTTPS_PROXY } }) }, (x) => { x.resume(); res("HTTP " + x.statusCode); });
    req.on("error", (e) => res("ERROR " + (e.code || e.message)));
    req.setTimeout(15000, () => { req.destroy(); res("TIMEOUT"); });
  });
  fs.appendFileSync(path.join(d, "calls.jsonl"), JSON.stringify({ publicNet: r }) + "\n");
}
const say = (o) => { process.stdout.write(JSON.stringify(o) + "\n"); process.exit(o.ok ? 0 : 1); };
if (a[0] === "spend-request" && a[1] === "get") {
  const out = a[a.indexOf("--output-file") + 1];
  if (has("not-approved")) say({ ok: false, v: 1, error: { code: "not_approved", message: "dummy", retryable: true } });
  if (fs.existsSync(out)) say({ ok: false, v: 1, error: { code: "file_exists" } });
  const fd = fs.openSync(out, "wx", 0o600);
  const sid = has("wrong-id") ? "another-request-0000" : a[2];
  fs.writeSync(fd, JSON.stringify({ spend_request_id: sid, card: { id: "c1", type: "card", display: { last_digits: "4444" },
    credential: { type: "pan", number: __NUMBER__, expiry_month: "11", expiry_year: "2030", cvv: "731", name: __HOLDER__ },
    billing_address: { postal_code: __ZIP__ } } }));
  fs.closeSync(fd);
  // (the file by the folder's physical path, or whatever file "names-file" says)
  const named = has("names-physical") ? path.join(process.cwd(), "card.json") : has("names-file") ? val("names-file") : out;
  const data = { status: "consumed", credential_output_file: named, business_name: "Stand-in Store", currency: "USD", approval_limit: 2500 };
  if (!has("no-business-url")) data.business_url = val("business-url");
  say({ ok: true, v: 1, data });
}
if (a[0] === "account") say({ ok: true, v: 1, data: { signed_in: true, buyer: { email: "never-print@example.com" } } });
if (a[0] === "checkout" && a[1] === "get") {
  const n = Number(val("gets", "0")) + 1;
  fs.writeFileSync(path.join(d, "gets"), String(n));
  // A read that closes its outputs and runs on for SECONDS ("close-and-sleep"): only a deadline that watches the
  // process, not its outputs, ends it before then.
  if (has("close-and-sleep")) {
    fs.closeSync(1); fs.closeSync(2);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(val("close-and-sleep")) * 1000);
    fs.writeFileSync(path.join(d, "slept-through"), "1");
    process.exit(0);
  }
  // A slow read: "N:SECONDS" makes read number N take that long (the unlock may run out meanwhile).
  if (has("slow-get") && Number(val("slow-get").split(":")[0]) === n) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(val("slow-get").split(":")[1]) * 1000);
  let total = Number(val("checkout-total", "1579"));
  if (n >= 2 && has("reprice-after-first")) total += 500;          // the merchant repriced it while the user was being asked
  const quantity = has("requantity-after-first") ? (n >= 2 ? 1.9 : 1.1) : (has("requantity-big") ? "__BIG__" : 1);
  const co = { id: a[2], status: val("checkout-status", "ready_for_complete"), currency: "USD",
    buyer: { email: "never-print@example.com" }, line_items: [{ id: "line-a", quantity }],
    totals: [{ type: "subtotal", amount: total - 129 }, { type: "total", amount: total }],
    payment: { instruments: [has("instrument-big") ? { id: "instrument-a", handler_id: "shop_pay", type: "shop_pay", n: "__IBIG__" } : { id: "instrument-a", handler_id: "shop_pay", type: "shop_pay" }] },
    continue_url: "https://stand-in-store.example/checkouts/x" };
  // Currencies as the test sets them (JSON values): the checkout's own ("absent": none), its total's, its subtotal's.
  if (has("co-currency")) { const c = JSON.parse(val("co-currency")); if (c === "absent") delete co.currency; else co.currency = c; }
  if (has("total-currency")) co.totals[1].currency = JSON.parse(val("total-currency"));
  if (has("subtotal-currency")) co.totals[0].currency = JSON.parse(val("subtotal-currency"));
  // ...and the payable total's, at the second read only (after the approval): "total-currency-2".
  if (has("total-currency-2") && n >= 2) co.totals[1].currency = JSON.parse(val("total-currency-2"));
  const body = JSON.stringify({ ok: true, v: 1, data: co });
  // Two integers past what a 64-bit number holds, written as JSON numbers (JavaScript can't hold them, so as text).
  process.stdout.write(body.replace('"__BIG__"', n >= 2 ? "18446744073709551617" : "18446744073709551616").replace('"__IBIG__"', "18446744073709551616") + "\n");
  process.exit(0);
}
if (a[0] === "checkout" && a[1] === "complete") {
  if (has("complete-garbage")) { process.stdout.write("this is not an answer\n"); process.exit(0); }
  if (has("complete-envelope")) { process.stdout.write(val("complete-envelope") + "\n"); process.exit(1); }
  if (has("hold-complete")) {
    // The completion takes a while (the test changes something meanwhile): wait for its word.
    fs.writeFileSync(path.join(d, "holding-complete"), "1");
    for (let i = 0; i < 300 && !has("release-complete"); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    for (const f of ["hold-complete", "holding-complete", "release-complete"]) { try { fs.unlinkSync(path.join(d, f)); } catch {} }
  }
  const data = { status: "completed", order: { id: "gid://shopify/Order/1", label: "#1042" } };
  if (!has("complete-no-total")) {
    data.totals = [{ type: "total", amount: Number(val("complete-total", val("checkout-total", "1579"))) }];
    data.currency = val("complete-currency", "USD");
    if (has("complete-total-currency")) data.totals[0].currency = val("complete-total-currency");
    // Another total in the answer (a subtotal) and its currency, as JSON (a code, a number, null).
    if (has("complete-subtotal-currency")) data.totals.push({ type: "subtotal", amount: data.totals[0].amount - 129, currency: JSON.parse(val("complete-subtotal-currency")) });
  }
  say({ ok: true, v: 1, data });
}
say({ ok: false, v: 1, error: { code: "unknown" } });
'''


class Merchant(http.server.BaseHTTPRequestHandler):
    """A stand-in merchant: /agents.md and /.well-known/ucp as the test sets them; records each request's headers."""

    def do_GET(self):
        self.server.got.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        body, status, ctype = None, 404, "text/plain"
        if self.path == "/agents.md" and self.server.agents is not None:
            body, status, ctype = (self.server.agents if isinstance(self.server.agents, bytes) else self.server.agents.encode()), 200, "text/markdown"
            ctype = getattr(self.server, "agents_ctype", None) or ctype
        elif self.path == "/.well-known/ucp" and self.server.ucp is not None:
            body, status, ctype = json.dumps(self.server.ucp).encode(), 200, "application/json"
        body = body or b"not here"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


SHOPIFY_AGENTS = """# Agents
This store is powered by Shopify. Use the checkout tools.
Do not work around the tools by scripting checkout forms or page controls.
If checkout tools are unavailable, ask the buyer to continue on the checkout page. Do not fall back to scripted form fills.
"""
OPEN_AGENTS = "# Agents\nYou may browse, compare and buy for a buyer who asked you to.\n"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def es256_verify(jwk, signing_input, sig):
    """ES256 with openssl (a P-256 key from a JWK; the JWS signature r||s turned into DER)."""
    x, y = b64u_dec(jwk["x"]), b64u_dec(jwk["y"])
    spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + b"\x04" + x + y

    def der_int(b):
        b = b.lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    seq = der_int(sig[:32]) + der_int(sig[32:])
    der = b"\x30" + bytes([len(seq)]) + seq
    with tempfile.TemporaryDirectory() as td:
        pem = os.path.join(td, "k.pem")
        open(pem, "w").write("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki).decode() + "\n-----END PUBLIC KEY-----\n")
        open(os.path.join(td, "s"), "wb").write(der)
        open(os.path.join(td, "m"), "wb").write(signing_input)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pem, "-signature", os.path.join(td, "s"), os.path.join(td, "m")],
                           capture_output=True, text=True)
        return r.returncode == 0 and "Verified OK" in r.stdout


def sd_parts(token):
    """(header, payload, disclosures decoded, signing input, signature) of a compact SD-JWT."""
    parts = token.split("~")
    jws = parts[0].split(".")
    discs = [p for p in parts[1:] if p]
    return (json.loads(b64u_dec(jws[0])), json.loads(b64u_dec(jws[1])),
            {b64u(hashlib.sha256(d.encode()).digest()): json.loads(b64u_dec(d)) for d in discs},
            (jws[0] + "." + jws[1]).encode(), b64u_dec(jws[2]))


def find_node():
    """A Node of 22.15 or newer (module.registerHooks) for the stand-in Shop CLI: MCOMP_TEST_NODE, node on PATH, or
    Homebrew's; None when there's none (the Shop checks are then skipped, and say so)."""
    for c in [os.environ.get("MCOMP_TEST_NODE"), shutil.which("node")] + sorted(glob.glob("/opt/homebrew/opt/node*/bin/node"), reverse=True):
        if c and os.path.exists(c):
            r = subprocess.run([c, "-e", "process.exit(typeof require('node:module').registerHooks === 'function' ? 0 : 3)"],
                               capture_output=True, timeout=30)
            if r.returncode == 0:
                return c
    return None


def display_id(key):
    return hashlib.sha256((key or "").encode()).hexdigest()[:8]


SESSION_MARK = "MCOMP_TEST_PAY_SESSION"


def in_agent_session():
    """Runs this test again under a stand-in agent session (a process named claude), so every command it starts belongs
    to one session whatever runs it: Claude Code, Codex or a plain terminal. A purchase is bound to the session that
    started it, and one started outside any can't be resumed. None when already inside (or when it can't be built)."""
    if os.environ.get(SESSION_MARK):
        return None
    d = tempfile.mkdtemp(prefix="mcvs-", dir="/tmp")
    try:
        fake = os.path.join(d, "claude")
        open(fake + ".c", "w").write(tvo.FAKE_CLAUDE_C)
        if subprocess.run(["cc", "-o", fake, fake + ".c"], capture_output=True).returncode != 0:
            return None
        return subprocess.run([fake, os.getcwd(), sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]],
                              env=dict(os.environ, **{SESSION_MARK: "1"})).returncode
    finally:
        shutil.rmtree(d, ignore_errors=True)


ORPHAN_PY = r"""
import os, subprocess, sys, time
if os.fork():
    os._exit(0)
t = time.time() + 10
while os.getppid() != 1 and time.time() < t:
    time.sleep(0.01)
r = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL)
print("__rc=%d" % r.returncode, flush=True)
"""


def orphan(argv, env, timeout=120):
    """A command with no agent session above it: launchd adopted the process that runs it. (exit status, its output)."""
    p = subprocess.Popen([sys.executable, "-I", "-c", ORPHAN_PY, *argv], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    out = p.communicate(timeout=timeout)[0].decode(errors="replace")
    m = re.search(r"__rc=(\d+)\s*$", out)
    return (int(m[1]) if m else -1), out[:m.start()] if m else out


def main():
    td = tempfile.mkdtemp(prefix="mcvp-", dir="/tmp")
    os.environ["MCOMP_EVENTS_DIR"] = os.path.join(td, "events-cfg")     # never the user's own event sinks
    procs = []
    try:
        offline_checks(td)
        run(td, procs)
    finally:
        for p in procs:
            try:
                if isinstance(p, http.server.HTTPServer):
                    p.shutdown()
                    continue
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            if isinstance(p, ts.Pty):
                p.close()
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(ts.results)}/{len(ts.results)} passed")
    return 0 if ts.results and all(ts.results) else 1


def offline_checks(td):
    """The hub's card masks (lib/cardmask.py and mcp_hub's on_upstream), and the human-mode script's total (vault/Human.swift)
    against a fake accessibility tree."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import cardmask
    M = cardmask.CARD_MASK
    check("the hub hides a card number a page shows (plain, spaced or dashed), and only numbers that pass the card check",
          cardmask.mask("entry \"4242424242424242\" focused")[0] == f"entry \"{M}\" focused"
          and cardmask.mask("Card 4242 4242 4242 4242.")[0] == f"Card {M}." and cardmask.mask("5555-5555-5555-4444")[0] == M
          and cardmask.mask("4242424242424241")[0] == "4242424242424241" and cardmask.mask("order 1234567890123452")[0] == "order 1234567890123452"
          and cardmask.mask("t=1732320000000 id 42")[0] == "t=1732320000000 id 42")
    # F6: separators, a number padded inside a longer run, split JSON strings, numbers, the 2-series, any depth.
    nbsp, zw = " ", "​"
    variants = ["4242  4242  4242  4242", f"4242{nbsp}4242{nbsp}4242{nbsp}4242", "4242.4242.4242.4242", "4242/4242/4242/4242",
                f"4242{zw}4242{zw}4242{zw}4242", "\"4242\",\"4242\",\"4242\",\"4242\"", "2223 0031 2200 3222"]
    check("F6: the mask covers double and non-breaking spaces, dots, slashes, zero-width spaces, a number split across a JSON "
          "list's strings, and Mastercard's 2-series",
          all(M in cardmask.mask(v)[0] and "4242" not in cardmask.mask(v)[0].replace(M, "") for v in variants[:-1])
          and M in cardmask.mask(variants[-1])[0], [cardmask.mask(v)[0] for v in variants])
    for part, fn in (("the hub's masks", offline_masks), ("the hub's order", offline_hub), ("the hub's acks", offline_acks)):
        try:
            fn(td, cardmask, M)
        except Exception as e:      # noqa: BLE001 - an older lib/: the checks after it in that part fail, the run goes on
            check(f"[{part}] ran to its end", False, repr(e)[:300])
    try:
        offline_rows(td, cardmask, M)
    except Exception as e:          # noqa: BLE001 - an older lib/
        check("[the masks' rows and numbers] ran to its end", False, repr(e)[:300])
    try:
        offline_human()
    except Exception as e:          # noqa: BLE001 - an older helper: its checks fail, the run goes on
        check("[human mode's helper] ran to its end", False, repr(e)[:300])


def offline_rows(td, cardmask, M):
    """What the masks read as a row, a label, a number's parts and JSON, and what they keep in memory meanwhile."""
    def mask(v, active):
        return cardmask.mask_value(json.loads(json.dumps(v)), active)
    act = [{"exp": True, "cvc_len": 3, "zip_shape": "99999"}]
    where = tempfile.mkdtemp(prefix="open-", dir=td)
    for until in (True, False):
        with open(os.path.join(where, "purchases-active.json"), "w") as f:
            json.dump({"purchases": [{"exp": True, "cvc_len": 3, "until": until}]}, f)
        check(f"an open purchase whose time is {json.dumps(until)} counts as one that can't be read", len(cardmask.active_purchases(where)) == 2)
    # A message can be 64 MB: what's kept while a text is looked through doesn't grow with its digits.
    import tracemalloc
    rnd, held = random.Random(8), {}
    singles = " ".join(rnd.choice("0123456789") for _ in range(400_000))
    for what, text, a in (("one long number", "9" * 250_000 + " 123", ()), ("single digits", singles, ()), ("single digits, a purchase open", singles, act)):
        tracemalloc.start()
        cardmask.mask(text, a)
        held[what] = round(tracemalloc.get_traced_memory()[1] / len(text), 1)
        tracemalloc.stop()
    check("a long text of digits takes no more than 40 bytes of memory for each of its characters while it's looked through", max(held.values()) < 40, held)
    texts = [" ".join("%0*d" % (n, rnd.randrange(10 ** n)) + rnd.choice(("", "", " x", ",")) for n in rnd.choices((1, 2, 3, 4, 4, 4, 16, 25), k=900)) for _ in range(12)]
    whole = [cardmask.mask(t, a) for t in texts for a in ((), act)]
    old = cardmask.GROUPS_AT_ONCE, cardmask.GROUPS_AGAIN
    try:
        cardmask.GROUPS_AT_ONCE, cardmask.GROUPS_AGAIN = 400, 300
        parted = [cardmask.mask(t, a) for t in texts for a in ((), act)]
    finally:
        cardmask.GROUPS_AT_ONCE, cardmask.GROUPS_AGAIN = old
    check("...and finds the same in it, a part of the text at a time", parted == whole and all(n for _t, n in whole))
    # One label can name several parts, in the rows after it: a mask in one of them is no label for the next.
    E, C = cardmask.EXP_MASK, cardmask.CVC_MASK

    def rows(*said):
        return "\n".join(f'- [{i}] {row}' for i, row in enumerate(said, 1))

    def listed(*said):
        return [{"element_index": i, "role": role, "label": name, "value": value} for i, (role, name, value) in enumerate(said, 1)]
    left = []
    for label in ("Expiry and security code", "Card number, expiry and CVC"):
        for given, hidden in ((("11", "123"), (E, C)), (("123", "11"), (C, E)), (("11", "30", "123"), (E, E, C)), (("4242424242424242", "11", "123"), (M, E, C)),
                              (("4242424242424242", "11/30", "123"), (M, E, C))):
            for seen, want in ((rows(f'label "{label}"', *(f'entry "" value="{v}"' for v in given)), rows(f'label "{label}"', *(f'entry "" value="{v}"' for v in hidden))),
                               ("\n".join((label, *given)), "\n".join((label, *hidden))), ([label, *given], [label, *hidden]),
                               (listed(("label", label, ""), *(("entry", "", v) for v in given)), listed(("label", label, ""), *(("entry", "", v) for v in hidden)))):
                got = mask(seen, act)[0]
                left += [got] if got != want else []
                left += [got] if mask(got, act) != (got, 0) else []
    check("while a purchase is open, a label that names several parts counts for each of the rows after it", not left, left[:4])
    # A row in each form the driver writes one: its value after " = " or " value=", no name, a role of several words or AX...
    labels = ('- [1] label "CVC"', '- [1] AXStaticText "CVC"', '- [1] AXStaticText = "CVC"', '- [1] label value="CVC"', "- static = \"CVC\"", "CVC")
    fields = ('- [8] entry value="%s"', '- [8] AXTextArea = "%s"', '- [8] AXTextField "" value="%s"', '- static = "%s"', '- heading 2 "%s"', '- [8] entry = "%s" [id=cvc]',
              '- [8] password text value="%s" [actions=[]]', "%s")
    between = ((), ("- [3] AXGroup",), ("- table cell",), ('- static = "*"',), ("- [3] table cell [actions=[]]", '- [4] AXImage ""'), ("- [3] AXGroup (2 items)", "", "- paragraph"))
    left = [(got, n) for a in labels for b in between for c in fields for t in ["\n".join(("  " + a, *("    " + x for x in b), "      " + c % "123"))]
            for got, n in [mask(t, act)] if (got, n) != (t.replace("123", C), 1)]
    named = ['- [8] AXTextField = "123" (description "Security code")', '- [8] entry "123" [id=x] (description "CVC")', '- [8] AXTextField "Security code" = "123"',
             '- [8] AXPopUpButton "Expiry month" = "7"', '- [8] entry "On the back" = "123" [actions=[]] (description "Security code")']
    left += [t for t in named if mask(t, act) != (t.replace('"123"', f'"{C}"').replace('"7"', f'"{E}"'), 1)]
    check("while a purchase is open, a row is read in every form the driver writes one: its value after = or value=, with no name, and one that says "
          "nothing is no label", not left, (len(left), left[:3]))
    kept = ["\n".join(t) for t in (('- [1] label "CVC"', '- [2] AXStaticText = "Quantity"', '- [3] AXTextArea = "123"'), ('- [1] label "CVC"', '- [2] entry "Quantity" = "123"'),
                                   ('- [1] AXStaticText "CVC"', '- [2] link value="Next"', '- [3] entry value="123"'), ("CVC", "- Quantity", "- [3] entry value=\"123\""),
                                   ('- [1] AXGroup "CVC"', '- [123] AXGroup (123 items)', '- [2] AXTextArea = "$123"', '- [3] heading 123'))]
    kept += ['- [8] AXTextField = "123" (description "Quantity")', '- [8] entry "Total" = "123"']
    changed = [t for t in kept if mask(t, act) != (t, 0)]
    check("...but not after a row with another name, in whichever form, nor a row's index or its role's number", not changed, changed)
    # A month of one digit is an expiry where the row, or the node around it, is called Month.
    month, year = ("combo box", "Month", "2"), ("combo box", "Year (YYYY)", "2030")
    texts = [rows('label "Expiration date"', 'combo box "Month" value="2"', 'combo box "Year" value="2030"'), rows('label "Expiry"', 'AXPopUpButton "MM" = "2"'),
             rows('label "Expiry"', 'combo box "Month"', 'text "2"'), rows('label "Expiry"', 'combo box "Month"', 'panel ""', 'text value="2"')]
    trees = [listed(("label", "Expiration date", ""), month, year), listed(("label", "Expiry", ""), ("combo box", "Month", ""), ("text", "", "2")),
             {"name": "Expiry", "children": [{"name": "Month", "value": "2"}]}, {"name": "Expiry", "children": [{"name": "Month", "children": [{"value": "2"}]}]},
             {"name": "Expiry", "children": [{"name": "Month", "children": [{"role": "list", "children": [{"name": "2"}]}]}]},
             [{"text": "Expiry"}, {"name": "Month", "children": [{"value": "2"}]}]]
    left = [got for v in texts + trees for got in [json.dumps(mask(v, act)[0])] if re.search(r'"(2|2030)\W*"', got)]
    check("while a purchase is open, a month of one digit is masked under its label where the row or the node is called Month, in a text, a list and a tree",
          not left, left)
    kept = [rows('label "Expiry"', 'text "2"'), rows('label "Arrival"', 'combo box "Month" value="2"'), rows('label "Expiry"', 'combo box "Nights"', 'text "2"'),
            listed(("label", "Expiry", ""), ("text", "", "2")), {"name": "Stay", "children": [{"name": "Month", "children": [{"value": "2"}]}]},
            {"name": "Expiry", "children": [{"name": "Month", "children": [{"name": "Nights", "value": "2"}]}]}]
    changed = [v for v in kept if mask(v, act) != (v, 0)]
    check("...but not where neither is, or with no expiry named before it", not changed, changed)
    # Parts right beside each other are one number however it's divided; each can show twice (a value and its text, a field and its row).
    beside = [[4242, "4242", 4242, "4242"], ["4242", "42 42", "4242", "4242"], {"card": ["424242", "424242", "4242"]}, {"a": "42424", "b": 242424, "c": "24242"},
              [1, ["4000", "05665", "566", "5556"], "x"], [True, 55555, 55555, 554444], "424242 and 424242 and 4242", "Card:   424242      424242      4242", "42424 to 242424 - 24242"]
    left = [got for v in beside for x in (v, {"t": json.dumps(v)} if isinstance(v, list) else v) for got in [json.dumps(mask(x, act)[0])] if re.search(r"\d{3}", got)]
    check("while a purchase is open, the parts of a card number right beside each other are masked however it's divided, as numbers and strings, "
          "with a space in a part or a short word between them", not left, left)
    kept = [{"frame": {"h": 424, "w": 242, "x": 424, "y": 242, "n": 1}}, {"h": 4242, "w": 424, "x": 4242, "y": 4242}, ["42424", None, "242424", "24242"],
            [{"id": 424242}, {"id": 424242}, {"id": 4242}], "$4242, Order 424242, 424 left, 242 sold, 424 seen", ["42424", "242424", "24243"]]
    changed = [v for v in kept if mask(v, act) != (v, 0)]
    twice, five = ("4000", "0566", "5566", "5556"), ("5555", "5555", "5555", "4444")
    shown = [f(parts) for parts in (twice, five) for f in (
        lambda ps: {"e": [{"value": p, "text": p} for p in ps]}, lambda ps: {"e": [{"name": p, "value": p, "text": p} for p in ps]},
        lambda ps: {"e": [{"value": p, "children": [{"role": "text", "name": p}]} for p in ps]}, lambda ps: {"e": [{"value": p} for p in ps]},
        lambda ps: rows(*(row for p in ps for row in (f'entry "" value="{p}"', f'static = "{p}"'))), lambda ps: "\n".join(f"- [{i}] entry value=\"{p}\"\n  - text \"{p}\"\n  - text \"{p}\"" for i, p in enumerate(ps)))]
    shown += [{"e": [{"value": "4000", "text": "4000"}, {"value": "0566"}, {"value": "5566", "text": "5566"}, {"value": "5556"}]}]
    left = [got for v in shown for got in [json.dumps(mask(v, act)[0])] if re.search(r"4000|0566|5566|5556|5555|4444", got)]
    check("...and parts that each show twice or three times, every copy of them, also where two parts are the same", not left, left[:4])
    # JSON text that can't be looked into: with a purchase open it isn't passed on, with none it's a text like any other.
    deep, old, got = "[" * 200_000 + NUMBER + "]" * 200_000, cardmask.MAX_NODES, []
    many = '{"card": %s, "inner": "[%s1]"}' % (NUMBER, "1, " * 200)
    try:
        cardmask.MAX_NODES = 10 ** 7
        for text, a, nodes in ((deep, (), 10 ** 7), (deep, act, 10 ** 7), (many, (), 100), (many, act, 100)):
            cardmask.MAX_NODES = nodes
            try:
                got.append(NUMBER not in mask(text, a)[0])
            except Exception as e:                                      # noqa: BLE001
                got.append(type(e).__name__)
    finally:
        cardmask.MAX_NODES = old
    check("JSON text nested too deeply, or with JSON text of too many values in it, is masked as text with no purchase open, and not passed on with one",
          got == [True, "Unfinished", True, "Unfinished"], got)
    # What's hidden in JSON text is changed in it, and nothing else.
    odd = '{"note":"first",  "note":"\\u00e9 \\/ \u00e9","x":1.10,"a":1e999, "b":[1.0E+2,-0],"cvc":%s,"c":"a\\/b %s",\n "n":%s, "in":"{\\"x\\": 1.50, \\"y\\":[%s, 7]}"}'
    q = json.dumps(M)
    left = [got for a, code, kept_ in (((), "321", "321"), (act, "321", json.dumps(C))) for n in ("17.4242424242424242", "4242424242424242e2", "4.242424242424242e15", NUMBER)
            for got in [mask(odd % (code, "4242 4242 4242 4242", n, n), a)]
            if (got[0].replace("a\\/b", "a/b"), got[1]) != ((odd % (kept_, M, q, q.replace('"', '\\"'))).replace("a\\/b", "a/b"), 3 + bool(a))]
    check("what's hidden in JSON text is changed in place, with a purchase open or not: fields written twice, other numbers and the layout stay", not left, left[:2])
    left = [(v, got) for a in ((), act) for v in ('{"n": 4.242424242424242e15}', '{"n": 4242424242424.242e3}', '[-4.242424242424242E+15]', '{"n": 4242424242424242e0}')
            for got in [mask(v, a)] if got != (re.sub(r"-?[0-9][0-9.]*[eE][+]?[0-9]+", q, v), 1)]
    check("...a number written with a power among what's hidden, with none open too", not left, left)
    over = '{"n": [4242,"4242",4242,"4242 ok"], "m": ["4242","4242","4242","4242"], "o": [5, 500080, 63608377, "2"]}'
    left = [got for a in ((), act) for got in [mask(over, a)[0]] if re.search("4242|500080", got) or len(json.loads(got)["m"]) != 4 or len(json.loads(got)["n"]) != 4]
    check("...and one over several numbers and strings of a list, each of them on its own, so it's still JSON with as many values", not left, left)
    quiet_ = [odd % ("321", "4242", "17.41", "7"), '{"a": 1.10, "a": 2e400}', "[1, 2", '{"at": 1735401234567, "x": 0.1234567890123456, "p": 1.7354e12}']
    left = [(t, mask(t, act)) for part in ("41", "4242") for t in ['{"n": 1, "m": ["%s"], "after": "Total 12"}' % '","'.join((part,) * 12)] if mask(t, act) != (t.replace(part, M), 12)]
    check("...each of a long run of strings too, and what's after it stays", not left, left)
    left = [got for t in ('{"n": [424242,"424242","4242"]}', '{"n": [4242,"4242",4242,"4242 ok"]}') for got in [mask(t, act)[0]] if re.search("42", got)]
    check("...and all of a number of which the first parts make one too", not left, left)
    check("...while text with nothing to hide stays as it came", all(mask(v, ()) == (v, 0) for v in quiet_), [mask(v, ()) for v in quiet_])
    same = '{"cvc": "321", "cvc": "654", "4242 4242 4242 4242": 1, "4000 0566 5566 5556": 2}'
    check("...and of fields written twice, or hidden alike, each keeps its place", mask(same, act) == (f'{{"cvc": "{C}", "cvc": "{C}", "{M}": 1, "{M}": 2}}', 4), mask(same, act))
    between = rows('entry "Digits 1 to 4" value="4000"', 'entry = "0566" (description "Order 48213")', 'link "Item 5512"', 'entry value="5566"', 'entry "" value="5556"')
    want = re.sub('"(4000|0566|5566|5556)"', f'"{M}"', between)
    check("...and parts in rows with other numbers in their words", mask(between, act) == (want, 4), mask(between, act))
    line = "ZIP and expiry: %s is what the card has, %s"
    got = mask(line % ("11/2030", "94107"), act)
    check("a mask on a line doesn't put a name out of reach of the part after it", got == (line % (E, cardmask.ZIP_MASK), 2), got)
    check("...but not an object's position and size, numbers with something else between them, or ones that make no card number", not changed, changed)


def offline_masks(td, cardmask, M):
    msg = {"jsonrpc": "2.0", "id": 3, "error": {"code": -1, "message": "bad value 4242 4242 4242 4242", "data": {"n": 4000056655665556}}}
    note = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 1, "message": "typed 4242424242424242"}}
    res = {"content": [{"type": "text", "text": "[3] entry \"Card number\" value=4000056655665556"}, {"type": "image", "data": "abc"},
                       {"type": "resource", "resource": {"text": "card 5555 5555 5555 4444"}}],
           "structuredContent": {"tree": [{"name": "Card number", "value": "4000 0566 5566 5556"}], "4242424242424242": 1,
                                 "deep": [[[[[[[[[[{"v": 4242424242424242}]]]]]]]]]]}}
    n1, n2, n3 = cardmask.mask_message(msg), cardmask.mask_message(note), cardmask.mask_result(res)
    check("F6: every message the driver sends is masked whole: an error's message, a numeric value, a progress note, embedded "
          "resource text, keys, any depth", n1 == 2 and M in msg["error"]["message"] and msg["error"]["data"]["n"] == M and n2 == 1
          and M in note["params"]["message"] and n3 == 5 and res["structuredContent"]["deep"][0][0][0][0][0][0][0][0][0][0]["v"] == M
          and M in res["content"][2]["resource"]["text"] and M in res["structuredContent"], (msg, note, res))
    try:
        old = cardmask.MAX_NODES
        cardmask.MAX_NODES = 50
        cardmask.mask_value(list(range(100)))
        unfinished = False
    except cardmask.Unfinished:
        unfinished = True
    finally:
        cardmask.MAX_NODES = old
    check("F6: a message with more values than the check takes raises Unfinished (the hub then withholds it), never passes unchecked", unfinished)
    left = [n for n in ("501800000009", "4000000000006", "4242424242424242", "5018000000000000007") if cardmask.mask(n) != (M, 1)]
    check("a card number that is all of a text is masked, from the shortest there is (12 digits) to the longest (19)", not left, left)
    salt = "a1b2"
    hint = {"exp": True, "cvc_len": 3, "zip_shape": "AA9 9A9",
            "name": {"salt": salt, "sha256": hashlib.sha256((salt + HOLDER.lower()).encode()).hexdigest(), "words": 3}}
    page = f"entry \"Expiry\" 11/30 entry \"CVC\" 123 entry \"Name\" {HOLDER} entry \"ZIP\" {ZIP} price $12.34 qty 2"
    masked, n = cardmask.mask(page, [hint])
    check("F6: while a purchase is open, its expiry, security code, postal code (by shape) and name (by fingerprint) are masked "
          "too; prices and small numbers aren't", n == 4 and "11/30" not in masked and " 123 " not in masked and HOLDER not in masked
          and ZIP not in masked and "$12.34" in masked and "qty 2" in masked, masked)
    rows = "[10] entry \"Card 1\" 4242\n[11] entry \"Card 2\" 4242\n[12] entry \"Card 3\" 4242\n[13] entry \"Card 4\" 4242"
    check("F6: while a purchase is open, a number split across four fields in four rows is masked", "4242" not in cardmask.mask(rows, [{}])[0],
          cardmask.mask(rows, [{}])[0])
    # F6 (the re-check's cases): structured forms of a card's parts.
    jx = "J. Example"
    act = [{"exp": True, "cvc_len": 3, "zip_shape": "99999",
            "name": {"salt": salt, "sha256": hashlib.sha256((salt + "j example").encode()).hexdigest(), "words": 2}}]
    forms = {"float": {"n": 4242424242424242.0}, "split": {"n": ["4242", "4242", "4242", "4242"]}, "split-ints": {"n": [4242, 4242, 4242, 4242]},
             "numeric cvc and zip": {"cvc": 123, "zip": 94107}, "expiry fields": {"expiry_month": "11", "expiry_year": "2030"},
             "name with an initial": {"holder": jx}, "an accessibility node": {"role": "entry", "name": "Security code", "value": "123"},
             "a node's text": {"t": '[12] entry "Security code" value "123"'}}
    left = {}
    for what, v in forms.items():
        out, _ = cardmask.mask_value(json.loads(json.dumps(v)), act)
        s_ = json.dumps(out)
        if any(x in s_ for x in ("4242", "123", "94107", '"11"', "2030", jx)):
            left[what] = s_
    msg2 = {"jsonrpc": "2.0", "id": 9, "4242 4242 4242 4242": "x", "result": {}}
    cardmask.mask_message(msg2, act)
    check("F6: structured forms are masked too: a float, a number split across a list's strings or numbers, a numeric security code "
          "and postal code, separate expiry month and year, a name with an initial, an accessibility node's value, and a top-level key",
          not left and "4242 4242 4242 4242" not in msg2, (left, msg2))
    msg3, msg4 = {"jsonrpc": "2.0", "id": "c1.2", "result": {}}, {"jsonrpc": "4242 4242 4242 4242", "id": "c1.2", "result": {}}
    check("...and a message's own version field when it holds one, while an ordinary envelope stays as it is",
          cardmask.mask_message(msg3, act) == 0 and msg3 == {"jsonrpc": "2.0", "id": "c1.2", "result": {}}
          and cardmask.mask_message(msg4, act) == 1 and "4242" not in json.dumps(msg4), (msg3, msg4))
    # A field counts however its name is written, and an object that names two parts is tried as both.
    fields = [({"label": "Security code", "current_value": "123"}, "123"), ({"label": "Security code", "currentValue": "123"}, "123"),
              ({"role_description": "Security code", "value": "123"}, "123"), ({"roleDescription": "ZIP", "valueText": 94107}, "94107"),
              ({"aria-label": "Security code", "value_text": "123"}, "123"), ({"id": "card_cvc", "value": "123"}, "123"),
              ({"id": "cardCvc", "value": "123"}, "123"), ({"name": "billing_zip", "value": "94107"}, "94107"),
              ({"id": "card_expiry", "value": "11"}, "11"), ({"t": "security_code: 123"}, "123"), ({"t": "billing_zip=94107"}, "94107")]
    left = [v for v, part in fields if part in json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0])]
    check("while a purchase is open, a part is masked whichever way its field, or the name in it, is written (current_value, "
          "currentValue, role_description, card_cvc)", not left, left)
    both = [({"name": "Security code", "description": "3 digits, next to the expiry date", "value": "123"}, "123"),
            ({"name": "Card number, expiry, CVC", "value": "123"}, "123"), ({"label": "Expiry or ZIP", "value": "94107"}, "94107"),
            ({"label": "Expiry or ZIP", "value": 11}, "11"), ({"cvc_or_zip": "94107"}, "94107")]
    left = [v for v, part in both if part in json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0])]
    check("...and in an object, or a field, that names two of them", not left, left)
    # An expiry in its other forms: the year first (a month picker's value), its digits run together, a dot or a space.
    wrote = ("11/30", "11 / 2030", "11-30", "1130", "2030-11", "2030/11", "2030.11", "2030 11", "203011", "112030", "11.30", "11 30", "11.2030", "11 2030")
    held = [v for x in wrote for v in ({"exp": x}, {"cardExpiry": f" {x} "}, {"name": "Expiry date", "value": x}, {"t": f'[12] entry "Expiry (MM/YY)" value="{x}" [actions=[]]'})]
    held += [{"expiry": 112030}, {"expiration_date": 203011}, {"t": '- combobox "Expiration month" value="11"'}, {"t": 'spin button "Exp. year" value="2030"'}]
    held += [{"t": f"{name}{x}"} for name in ("Expires ", "card_expiry=", "Expiry date:\t") for x in ("11/30", "2030-11", "2030/11", "203011", "112030")]
    left = [v for v in held if re.search("11|30", json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0]).replace("[12]", ""))]
    check("while a purchase is open, an expiry is masked in the forms a field holds one in (2030-11, 112030, 11 30), in a field or after a "
          "name that says so", not left, left)
    dates = [{"expiry": "2030-11-30"}, {"expiration": "2030-11-30T10:00:00Z"}, {"expiry": 1798524838}, {"expiry": "in 30 days"}, {"expiry": "Nov 30, 2030"},
             {"expiry": 1130.5}, {"expiry_seconds": 122000}, {"order": "112030"}, {"month": "2030-11"}, {"name": "Order", "value": "203011"},
             {"t": "Offer expires 2030-11-30"}, {"t": "The coupon expires 30.11.2030, not 2030-11-30."}, {"t": "Expires in 112030 s"}, {"t": "expires 1798524838"},
             {"t": "Order 112030 placed 2030-11"}, {"t": 'entry "Quantity" value="11"'}, {"t": "Your cart expires in 30 minutes"}, {"t": "exp-112030-a"}]
    changed = [v for v in dates if cardmask.mask_value(json.loads(json.dumps(v)), act) != (v, 0)]
    check("...while a whole date, a time in seconds, and such digits with another name or none stay", not changed, changed)
    under = [{"cvc": {"value": "123"}}, {"security_code": [{"text": 123}]}, {"name": "Security code", "value": {"text": "123"}}]
    left = [v for v in under if "123" in json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0])]
    check("...and one level below the field that names it", not left, left)
    below = [{"securityCode": {"raw": "123"}}, {"securityCode": {"input": {"value": "123"}}}, {"cvc": {"digits": 123}},
             {"cvc": [{"digits": "123"}]}, {"cvc": "{\"raw\": \"123\"}"}, {"expiry": {"month": "11", "year": "2030"}},
             {"expiry_date": {"parts": [{"n": 11}, {"n": 2030}]}}, {"postal": {"code": "94107"}},
             {"zip": {"plus": {"value": "94107"}}}, {"billingZip": [[{"v": 94107}]]},
             {"name": "Security code", "value": {"raw": "123"}}, {"label": "ZIP", "value": [{"v": "94107"}]},
             {"title": "Expiry", "text": "{\"month\": 11}"}, {"cvc": json.dumps("123")}]
    top = {"jsonrpc": "2.0", "id": 9, "cvc": {"raw": "123"}}
    cardmask.mask_message(top, act)
    left = [v for v in below if re.search("123|11|2030|94107", json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0]))]
    check("...and however deep below it, whatever the fields on the way are called (in JSON text too)",
          not left and "123" not in json.dumps(top), (left, top))
    nested, tried, fit = {"text": ["123", "word"]}, [], cardmask._field_mask
    for _ in range(80):
        nested = {"name": "CVC, ZIP and expiry", "value": nested}
    cardmask._field_mask = lambda kinds, v, active: tried.append(kinds) or fit(kinds, v, active)
    try:
        n = cardmask.mask_value(nested, act)[1]
    finally:
        cardmask._field_mask = fit
    check("...and however many objects deep, a value is tried as each part once (as is each object's name on the way)",
          n == 1 and len(tried) == 2 + 79 and all(sorted(k) == ["cvc", "exp", "zip"] for k in tried),
          (n, len(tried), {len(k) for k in tried}))
    others = [{"name": "Security code", "value": "", "element_index": 123, "x": 123}, {"name": "Quantity", "value": "123"},
              {"description": "3 digits, next to the expiry date", "ref": "123"},
              {"name": "Security code", "value": {"raw": "none"}, "bounds": {"x": 123}, "children": [{"element_index": 123}]}]
    check("...and the other fields of such an object, or an object that names none, keep their numbers",
          cardmask.mask_value(json.loads(json.dumps(others)), act) == (others, 0), cardmask.mask_value(json.loads(json.dumps(others)), act))
    # An accessibility tree can hold what a field shows in the nodes below it.
    held = [{"name": "CVC", "children": [{"role": "text", "value": "123"}]}, {"name": "CVC", "value": "", "children": [{"role": "text", "name": "123"}]},
            {"label": "Security code", "nodes": [{"role": "group", "children": [{"role": "text", "label": "123", "value": 123}]}]},
            {"placeholder": "CVC", "input": {"value": "123"}}, {"id": "card_cvc", "children": ["123"]}, {"name": "ZIP code", "children": [{"value": "94107"}]},
            {"name": "Expiry", "children": [{"value": "11"}, {"value": "30"}]},
            {"name": "Expiration date", "children": [{"name": "Month", "value": "2"}, {"name": "Year (YYYY)", "children": [{"value": 2030}]}]},
            {"name": "Card details: expiry, CVC", "children": [{"name": "Security code", "children": [{"value": "123"}]}]}]
    left = [v for v in held for t in (v, {"t": json.dumps(v)}) for got in [cardmask.mask_value(json.loads(json.dumps(t)), act)[0]]
            if re.search(r"123|94107|11|30|\b2\b", json.dumps(got))]
    check("while a purchase is open, what's below an object that names a part is masked as its value is: a node's value or its text, "
          "\"Month\" and \"Year\" under an expiry", not left, left)
    kept = [{"name": "CVC", "element_index": 123, "bounds": [123, 123, 123, 123], "children": [{"element_index": 123, "x": 123, "bounds": {"x": 123}, "ref": "p1:123"}]},
            {"name": "Card number, expiry and CVC", "children": [{"name": "Quantity", "value": "123"}, {"label": "Order", "children": [{"value": "123"}]}]},
            {"name": "CVC", "children": [{"value": "$123"}, {"value": "123 left"}, {"name": "12345"}]},
            {"title": "Your security code and ZIP", "elements": [{"role": "text", "value": "123"}, {"role": "text", "label": "94107"}]},
            {"name": "Expiry", "children": [{"value": "2"}, {"value": "100"}, {"value": "1.30"}, {"name": "Nights", "value": "11"}, {"name": "Month 11 of 12"}]},
            {"name": "Your cart expires in 30 minutes", "children": [{"value": "11"}, {"name": "30"}]}]
    changed = [v for v in kept if cardmask.mask_value(json.loads(json.dumps(v)), act) != (v, 0)]
    check("...but not an object with another name there, a position, an index or an amount, nor the rows of a window titled so",
          not changed, [(v, cardmask.mask_value(json.loads(json.dumps(v)), act)) for v in changed])
    # A field with no name of its own shows under its label, a row before it: in the driver's text and in its flat list.

    def read(rows, box=None, first=20):
        rows = [(i, *row, "")[:5] for i, row in enumerate(rows, first)]
        lines = [f'{" " * 8}- [{i}] {role} "{name}"' + (f' value="{value}"' if value else "") + (f' (description "{more}")' if more else "") + " [actions=[]]"
                 for i, role, name, value, more in rows]
        listed = [dict({"actions": [], "element_index": i, "element_token": f"s0000000b:{i}", "frame": box or {"h": 24, "w": 60, "x": 45, "y": 51}, "role": role},
                       **{k: x for k, x in (("label", name), ("value", value), ("description", more)) if x}) for i, role, name, value, more in rows]
        return {"content": [{"type": "text", "text": "window_id=7 elements=%d\n%s\n" % (len(rows), "\n".join(lines))}], "structuredContent": {"elements": listed}}
    code, wrap = ("label", "Security code", "Security code"), ("panel", "", "")
    under = [[code, ("entry", "", "123")], [("text", "CVC \ufffc", ""), wrap, ("password text", "\ufffc", "123")], [code, ("text", "123", "123")],
             [("label", "Expiration date", ""), ("combo box", "Month", "11"), ("combo box", "Year", "2030")],
             [("label", "Card expires", ""), ("entry", "", "11"), ("text", "/", "/"), ("entry", "", "30")],
             [("label", "ZIP code", ""), wrap, wrap, wrap, ("entry", "", "94107")], [("entry", "On the back", "123", "Security code")],
             [code, ("entry", "", "123", "off-screen: scroll it into view before a pixel action; element actions still reach it")]]
    under = [read(rows) for rows in under] + [{"t": t} for t in ("Security code\n123", "ZIP code\r\n\n  94107\nCountry", "CVC\n- paragraph\n  - textbox \"\" value=\"123\"",
                                                               "+ [7] label \"CVC\" [actions=[]]\n+ [8] entry \"\" value=\"123\" [actions=[]]")]
    under += [{"rows": ["Security code", "123"]}, {"rows": [{"text": "Security code"}, {"name": "", "children": [{"value": "123"}]}]}]
    left = [v for v in under if re.search(r"\D(123|94107|11|30|2030)\D", json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0]))]
    check("while a purchase is open, a part in a row with no name of its own is masked by the label in a row before it, in a window's "
          "text and in its list", not left, left)
    spot = {"h": 123, "w": 123, "x": 123, "y": 123}
    apart_ = [[code, ("spin button", "Quantity", "123")], [code, ("push button", "Pay", ""), ("text", "", "123")], [code, wrap, wrap, wrap, wrap, ("text", "", "123")],
              [("label", "Expiry", ""), ("text", "", "2"), ("text", "", "1.30"), ("text", "", "100")], [("text", "Your cart expires in 30 minutes", ""), ("text", "", "11")],
              [("text", "Your ZIP code tells us which shops near you have it today, so please check that it is right.", ""), ("text", "", "94107")]]
    apart_ = [read(rows, spot) for rows in apart_] + [{"t": t} for t in ("Security code\n123 Main Street", "ZIP code\nOrder 94107", "Quantity\n123", "Expiry\n$11\n2 of 30")]
    apart_ += [{"rows": ["Security code", 123, "123 left"]}, {"rows": ["Security code", "Quantity", "123"]}]
    changed = [v for v in apart_ if cardmask.mask_value(json.loads(json.dumps(v)), act) != (v, 0)]
    check("...but not one with another name, one further down, a place on the screen, an amount, or a row that says more",
          not changed, [(v, cardmask.mask_value(json.loads(json.dumps(v)), act)) for v in changed])
    # A card number typed into fields of their own: its parts are in as many rows, and the rows' indexes are none of them.
    four, three = ("4000", "0566", "5566", "5556"), ("3782", "822463", "10005")
    typed = [read([("entry", name, part) for name, part in zip(names, parts)], first=first) for first in (20, 97, 998)
             for names, parts in ((("Card number, digits 1 to 4", "", "", ""), four), (("Card number", "", ""), three), (four, four))]
    typed += [{"a": "4000", "meta": {"id": 1}, "b": "0566", "c": ["5566", {"d": "5556"}]}, {"exp": "12/30", "a": "4242", "meta": {}, "b": "4242", "c": "4242", "d": "4242"},
              {"fields": [{"id": f"n{i}", "value": part} for i, part in enumerate(four)], "ok": True}, [{"type": "text", "text": part} for part in four]]
    left = [v for v in typed for x in (v, {"t": json.dumps(v)}) if re.search("4000|0566|5566|5556|4242|3782|822463|10005", json.dumps(cardmask.mask_value(json.loads(json.dumps(x)), act)[0]))]
    check("while a purchase is open, a card number whose parts are in fields of their own is masked, whatever stands between them: in a "
          "window's text (rows from [97] up too), in its list and in nested values", not left, left)
    far = "The order comes in one box, and the shop sends a mail once it left. " * 3
    other = [{"tree": "\n".join(f'- [{i}] link "Next" [actions=[jump]]' for i in range(1, 1200))},
             {"elements": [{"element_index": i, "frame": {"h": 424, "w": 242, "x": 424, "y": 242}, "role": "link"} for i in range(4242, 4246)]},
             {"rows": [{"id": 4242, "name": "One"}, {"id": 4242}, {"id": 4242}, {"id": 4242}]}, {"h": 4242, "w": 424, "x": 4242, "y": 4242},
             {"t": "3 for $412.50, Order 48213, Item 5512, 351 reviews, Ref 4021, Item 990, $4242, Order 424242, 424 left, 242 sold, 424 seen"},
             {"rows": [{"text": p} for p in ("4000", "0566", "5566", "5557")]}, {"years": [{"name": str(y)} for y in range(2024, 2036)]},
             {"rows": [{"name": far, "value": p} for p in four]}, {"rows": [{"text": p} for p in ("4242", "42", "4242", "424242")]},
             {"lines": [{"item": "Order", "value": "4000-0566"}, {"item": "Total", "value": "$55.66"}, {"item": "Phone", "value": "555-0100"}]}]
    changed = [v for v in other if cardmask.mask_value(json.loads(json.dumps(v)), act) != (v, 0)]
    check("...but no row's index, no place or size on the screen, no years, prices or order numbers, and no parts far from each other",
          not changed, [json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act))[:300] for v in changed])
    import base64 as b64
    # Whether a field holds an image is told by its bytes: never by its name, or by a type beside it (the VM writes both).
    CARD = "4242 4242 4242 4242"
    media = [{"screenshot": CARD}, {"png": NUMBER}, {"thumbnail": f"card {CARD}"}, {"blob": CARD}, {"uri": "x", "blob": NUMBER},
             {"type": "image", "data": CARD}, {"mimeType": "image/png", "data": CARD}, {"mimeType": "audio/wav", "bytes": NUMBER},
             {"type": "image", "data": {"card_number": NUMBER}}, {"screenshot": {"deep": [CARD]}},
             {"shot": f"data:image/svg+xml;utf8,<text>{CARD}</text>"}]
    left = [v for v in media for a in ((), act) if "4242" in json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), a)[0])]
    check("a card number in a field named like a picture's, or beside a type or a MIME type that says so, is masked, with a purchase "
          "open or not", not left, left)
    coded = [{"type": "image", "data": {"cvc": "123"}}, {"screenshot": {"name": "Security code", "value": "123"}}]
    left = [v for v in coded if "123" in json.dumps(cardmask.mask_value(json.loads(json.dumps(v)), act)[0])]
    check("...and a security code inside one while a purchase is open", not left, left)
    texts = [{"blob": b64.b64encode(f"card {CARD}".encode()).decode(), **more}
             for more in ({}, {"mimeType": "application/octet-stream"}, {"mimeType": "image/png"}, {"type": "resource"})]
    texts.append({"mimeType": "application/json", "blob": b64.b64encode(json.dumps(
        {"a": "4000", "between": {}, "b": "0566", "c": "5566", "d": "5556"}).encode()).decode()})
    left = [v for v in texts if re.search("4242|5566", b64.b64decode(cardmask.mask_value(
        json.loads(json.dumps(v)), act)[0]["blob"]).decode())]
    check("...and a blob that decodes to text is masked as that text, whatever type is beside it (a number split across JSON "
          "values too)", not left, left)
    # Data that isn't a picture or a sound the masks know: its characters say nothing by their shape alone.
    rnd = random.Random(20261228)
    uk, ca = [dict(act[0], zip_shape="AA9A 9AA")], [dict(act[0], zip_shape="A9A 9A9")]
    pdf = b64.b64encode(b"%PDF-1.7\n" + rnd.randbytes(60000)).decode()
    frames = b64.b64encode(b"".join(b"\xff\xfb\x90\x64" + rnd.randbytes(413) for _ in range(700))).decode()
    words = b64.b64encode("cpu,n?\u754cim,12;".encode() * 40).decode()          # (Y3B1LG4/55WMaW0sMTI7, again and again)
    quiet = "///4///5///2///5///5///2///7///6///5///1///4///3///3///5///" * 4      # (a quiet sound's samples...)
    louder = ("AAB/424/" + "AABB/242/" + "AAB/424/" + "AABB/242/AA") * 4              # (...and a less quiet one's)
    data = {"a file": {"mimeType": "application/pdf", "blob": pdf}, "a sound's frames": {"type": "image", "data": frames},
            "a text with nothing to mask": {"mimeType": "text/plain", "blob": words}, "a data: URL": {
                "href": "data:application/pdf;base64," + pdf}, "one colour's pixels": {"pixels": "0000" * 40},
            "a quiet sound": {"samples": quiet}, "a less quiet one": {"samples": louder}, "in JSON text": {"text": json.dumps({"file": {"name": "a.pdf", "data": pdf}})},
            "in a program's output": {"text": "a.pdf\n" + "\n".join(re.findall(".{1,76}", pdf[:76 * 600]))},
            "in a list": {"files": [pdf, frames]}}
    changed = [(what, len(a)) for what, v in data.items() for a in ([], act, uk, ca)
               if cardmask.mask_value(json.loads(json.dumps(v)), a) != (v, 0)]
    check("encoded data stays as it is, with a purchase open or not, wherever it stands (a field of its own, a data: URL, JSON "
          "text, a program's output)", not changed and "4/55" in words and quiet in json.dumps(data["a quiet sound"]), changed)
    long_ = "Zm9vYmFy" * 9
    kept = [(long_ + "+" + NUMBER + "+" + long_, []), (long_ + "-4242-4242-4242-4242-" + long_, []),
            (long_ + NUMBER + long_, act), (long_ + "_expiry_11/30_" + long_, act), (long_ + "_postcode_SW1A1AA_" + long_, uk),
            (long_ + "_zip_94107_" + long_, act), (long_ + "_cvc_123_" + long_, act), (long_ + " 11/30", act),
            ("11/30 " + long_, act), (long_ + " SW1A 1AA " + long_, uk)]
    left = [v for v, a in kept if re.search("4242|11/30|SW1A|94107|_123_", cardmask.mask_value({"x": v}, a)[0]["x"])]
    check("...but a card number in it, and a part after a word that names it, are masked, as is one beside it", not left, left)
    inside = [("CVC: 123, expires 11/30, ZIP 94107", ()), (json.dumps({"cvc": "123", "n": NUMBER}), ()), ("123", ("cvc",)),
              (b64.b64encode(json.dumps({"exp_month": "11"}).encode()).decode(), ())]
    left = []
    for text, field in inside:
        v = {(field or ("note",))[0]: b64.b64encode(text.encode()).decode()}
        for form in (v, {"text": json.dumps(v)}):
            out = cardmask.mask_value(json.loads(json.dumps(form)), act)[0]
            out = next(iter((json.loads(out["text"]) if "text" in out else out).values()))
            got = b64.b64decode(out).decode()
            got = b64.b64decode(got).decode() if text is inside[-1][0] else got
            if re.search("123|11|94107|4242", got) or "hidden by metacomputer" not in got:
                left.append((form, got))
    check("...and text sent as base64 is masked as that text whatever its field is called, and encoded again", not left, left)
    both = b64.b64encode(b"exp 11/30 12/31, CVC: 123>>").decode() + "2400040404040402"       # (its end: a card number, and text)
    out, n = cardmask.mask_value({"note": both}, act)
    check("...with a card number its characters spell masked too", len(both) % 4 == 0 and "=" not in both and n == 4
          and "2400040404040402" not in out["note"] and M in out["note"], (out, n))
    shot = "iVBORw0KGgoAAAANSUhEUgAA/" + NUMBER + "/" + "A" * 42      # a PNG's first bytes, then digits that would read as a card number
    kept = [{"type": "image", "data": shot, "mimeType": "image/png"}, {"note": shot}, {"blob": shot}, {"u": "data:image/png;base64," + shot}]
    check("...while an image's bytes stay as they are under any name", len(shot) % 4 == 0
          and cardmask.mask_value(json.loads(json.dumps(kept)), act) == (kept, 0), cardmask.mask_value(json.loads(json.dumps(kept)), act))
    # JSON sent as text: what the names of its fields don't say, its words can (a code in the value after its name, a number
    # in parts that stand apart).
    said = [{"expiry": {"month": "11"}, "rows": ["Security code", "123"]}, {"card_expiry": "11/30", "cvc": "Code 123"},
            {"rows": ["Security code", "123"]},
            {"exp": "11/30", "a": "4242", "m": {"id": 1}, "b": "4242", "n": {"id": 2}, "c": "4242", "o": {"id": 3}, "d": "4242"}]
    left = [t for t in (cardmask.mask_value({"text": json.dumps(v)}, act)[0]["text"] for v in said) if re.search('123|"11|4242', t)]
    check("JSON sent as text is masked by its fields' names and as text too, not as one or the other", not left, left)
    seen = {"a": {"name": "CVC", "element_index": 123, "value": "123"}, "b": {"name": "CVC", "ref": "s0000001a:123"}, "c": shot}
    got = cardmask.mask_value({"text": json.dumps(seen)}, act)[0]["text"]
    check("...its numbers, the driver's own ids and an image's bytes in it stay, and it's still JSON",
          json.loads(got) == dict(seen, a=dict(seen["a"], value=cardmask.CVC_MASK)), got[:400])
    # (an index right after the name of an empty field)
    quiet = {"a": {"name": "CVC", "element_index": 123, "value": ""}, "b": seen["b"], "c": shot}
    texts = [json.dumps(quiet), json.dumps(quiet, indent=1), json.dumps({"page": json.dumps(quiet)})]
    changed = [t for t in texts if cardmask.mask_value({"text": t}, act) != ({"text": t}, 0)]
    both = json.loads(cardmask.mask_value({"text": json.dumps({"page": texts[0], "expiry": "11/30"})}, act)[0]["text"])
    check("...JSON text with nothing to hide in it comes back as it was, and so does such a text inside another",
          not changed and both == {"page": texts[0], "expiry": cardmask.EXP_MASK}, (changed, both))
    left = [t for t in (cardmask.mask_value({"text": t}, act)[0]["text"] for t in (
        '{"note": "4242 4242 4242 4242", "note": "x"}', '{"cvc": 123, "cvc": 0}', '{"n": 17.4242424242424242}')) if re.search("4242|123", t)]
    check("...but not one that JSON reads as less than it says (a field written twice, a number with more digits than it keeps)",
          not left, left)
    long_n = '{"x": 0.1234567890123456, "n": [%s], "e": 1.5e-7, "s": "17.41"%s}'
    left = []
    for n in ("17.4111111111111111", "-4242424242424242.5", "4242424242424242e0", "4242424242424242", "4.2424242424242425e15",
              "424242424242424.25E1"):
        for more in ("", ', "expiry": "11/30"'):
            t = cardmask.mask_value({"text": long_n % (n, more)}, act)[0]["text"]
            want = dict(json.loads(long_n % ("0", more)), n=[M], **({"expiry": cardmask.EXP_MASK} if more else {}))
            try:
                same = json.loads(t) == want
            except ValueError:
                same = False
            if not same:
                left.append(t)
    check("...and a number with a card number among its digits goes whole, so the text is still JSON, its other numbers as they were",
          not left, left)
    counted = [cardmask.mask_value(v, act)[1] for v in ('{"a": 17.4242424242424242, "b": 17.4111111111111111}', "[4.2424242424242425e15]",
                                                        {"n": 4242424242424242.5, "m": 0.4242424242424242, "o": 1735401234567.5})]
    check("...each counted; one that isn't in a text, by what's before its point", counted == [2, 1, 1], counted)
    # (a number's digits say it exactly, a float only the first 16 or so of them)
    spelled = '{"x": 0.1234567890123456, "n": %s, "at": 1735401234567, "s": "17.41"}'
    whole, listed = [], [["5", 500080, 63608377, "2"], [626, 8, 344978690, 7366, 0]]
    for n in ("4242424242424242", "5555555555554444", "378282246310005", "4000000000000000006"):
        for i in range(1, len(n)):
            whole += [f"{n[:i]}.{n[i:]}"] + [f"{n[:i]}.{n[i:]}{f}e{len(n) - i}" for f in ("", "5", "9")]
            listed += [[int(n[:i]), int(n[i:])]] if n[i] != "0" else []
    left = [n for n in whole if cardmask.mask_value(spelled % n, act) != (json.dumps(dict(json.loads(spelled % 0), n=M)), 1)]
    left += [n for n in listed for a in ((), act) for sep in (",", ", ") for t in [spelled % json.dumps(n, separators=(sep, ":"))]
             if all(str(x) in cardmask.mask_value(t, a)[0] for x in n)]
    # (a power of any size is a number too, and the fields' names beside it count)
    for power in ("0" * 5000, "0" * 5000 + "2", "9" * 5000, "-" + "9" * 5000, "-1" + "0" * 19, "1" + "0" * 19, "999999", "-999999"):
        t = '{"cvc":\n123, "x": 1.0e%s, "expiry": {"month": "11"}, "n": 4.242424242424242e%s, "s": "17.41"}' % (power, power)
        out, n = cardmask.mask_value(t, act)
        left += [power[:24]] if "123" in out or '"11"' in out or '"17.41"' not in out or n != 3 else []
    out, n = cardmask.mask_value('{"cvc":\n123, "x": %s, "expiry": {"month": "11"}, "s": "17.41"}' % ("9" * 5000), act)
    left += ["5000 digits"] if "123" in out or '"11"' in out or json.loads(out, parse_int=str)["x"] != "9" * 5000 or n != 2 else []
    for inner in ('{"a": {"name": "CVC", "element_index": 123, "value": ""}, "at": 1735401234567, "x": %s}',
                  '{"said": "Security code", "then": "123", "at": 1735401234567, "x": %s}'):    # (JSON in JSON)
        got = json.loads(cardmask.mask_value(json.dumps({"page": inner % ("9" * 5000)}), act)[0])["page"].replace("9" * 5000, "0")
        want = dict(json.loads(inner % 0), **({"then": cardmask.CVC_MASK} if "then" in inner else {}))
        try:
            left += [got] if json.loads(got) != want else []
        except ValueError:
            left.append(got)
    for a, b in (("0.", "4000000000000000006e1000019"), ("0.", "55555555555544449e1000016"), ("55555555555544449", "e-1000001")):
        left += [a + b] if cardmask.mask_value('{"n": %s}' % (a + "0" * 1000000 + b), act)[1] != 1 else []
    for a, zeros, b in (("0.", 1000000, "4242424242424242e1000001"), ("5555555555554444", 1000000, "e-1000015"), ("0.", 3, "4242424242424242e4"),
                        ("0.", 3, "4242424242424242e3"), ("4242424242424242", 5, "e-21")):       # (across its point, or behind it, once the power is worked out)
        for more in ("", '"cvc": 123, '):
            out, n = cardmask.mask_value("{%s\"n\": %s}" % (more, a + "0" * zeros + b), act)
            try:
                left += [a + b] if json.loads(out)["n"] != M or n != 1 + bool(more) else []
            except ValueError:
                left.append(a + b)
    check("...and one written in JSON's numbers is hidden with a purchase open as with none: across a point, with a power, over a list's numbers",
          len(whole) > 200 and len(listed) > 40 and not left, left[:8])
    whole = '{"security_code": 123, "in": "{\\"card\\": \\"4242 4242 4242 4242\\"}", "n": 17.4242424242424242, "pad": "%s"}'
    left = []
    for size in (4 << 20, (4 << 20) + 1, 6 << 20):          # (its pad is full of what JSON is made of)
        text = whole % ("a, [b]: {c} " * (size // 12)).ljust(size - len(whole) + 2, "a")[:size - len(whole) + 2]
        out, n = cardmask.mask_value(text, act)
        left += [(len(text), n, out[:200])] if len(text) != size or n != 3 or not out.startswith('{"security_code": "%s", ' % cardmask.CVC_MASK) or "4242" in out else []
    check("...and in a text of any length all of it is still masked, by its fields' names too", not left, left)
    old, got, pad = cardmask.MAX_NODES, [], '"pad": "%s"' % ("a" * (4 << 20))
    try:
        cardmask.MAX_NODES = 1000
        for text in ('{%s, "n": [%s1]}' % (pad, "1, " * 1000), '{"in": %s}' % json.dumps("{%s, %s}" % (pad, ", ".join(f'"{i}": 1' for i in range(1000)))),
                     '{"security_code": 123, "n": "%s", %s}' % ("so, " * 1000, pad), "[1, 2] and %s 4242424242424242" % ("so on, " * 100)):
            try:
                got.append(cardmask.mask_value(text, act)[1])
            except cardmask.Unfinished:
                got.append("not passed on")
    finally:
        cardmask.MAX_NODES = old
    check("...and JSON text with more values than the check takes raises Unfinished, whatever holds it", got == ["not passed on", "not passed on", 1, 1], got)
    left, cvc = [], '"cvc": 123, "s": "17.41"'
    for n in ("4242424242424242", "17.4242424242424242", "0.4242424242424242", "-0.4242424242424242"):
        out, k = cardmask.mask_value('{"n": %s, "in": "[%s]", %s}' % (n, n, cvc), ())
        try:
            left += [(n, out)] if json.loads(out) != {"n": M, "in": json.dumps([M]), "cvc": 123, "s": "17.41"} or k != 2 else []
        except ValueError:
            left.append((n, out))
    quiet = '{"n":  17.41, "at": 1735401234567, %s}' % cvc
    try:
        cardmask.MAX_NODES = 100
        many = cardmask.mask_value('{"n": [%s4242424242424242]}' % ("1, " * 200), ())
    finally:
        cardmask.MAX_NODES = old
    check("with no purchase open, JSON text with a card number in one of its numbers is still JSON once that's hidden, and text with none stays as it came",
          not left and cardmask.mask_value(quiet, ()) == (quiet, 0), left)
    plainly, looks = cardmask.mask, []
    cardmask.mask = lambda *a, **k: looks.append(1) or plainly(*a, **k)
    try:
        cardmask.mask_value(quiet, ())
    finally:
        cardmask.mask = plainly
    check("...having been looked through once", len(looks) == 1, len(looks))
    check("...and one with more values than the check takes is masked as plain text, and passed on", "4242" not in many[0] and many[1] == 1, many)
    # The hub holds a lock while it masks a message, with the masks of every purchase it has seen.
    rnd = random.Random(25)
    spaced = " ".join(rnd.choice("0123456789") for _ in range(400_000))
    seen_ = [dict(act[0], name={"salt": f"s{i}", "sha256": hashlib.sha256(f"s{i}name number {i}".encode()).hexdigest(), "words": 3}) for i in range(40)]
    window = {"elements": [{"element_index": i, "role": "link", "label": f"Row {i} of them", "value": f"{i % 97}.{i % 89}", "frame": {"h": 24, "w": 60, "x": i, "y": 51}} for i in range(3000)]}

    def took(active):
        value, began = json.loads(json.dumps(window)), time.process_time()
        n = cardmask.mask_value(value, active)[1]
        return time.process_time() - began, n
    one, forty = (min(took(active) for _ in range(3)) for active in (seen_[:1], seen_))
    check("a message takes no longer once forty purchases have been open than after one", one[1] == forty[1] == 0 and forty[0] < 4 * one[0] + 0.1, (one, forty))
    # The time for JSON text goes with its length, however many card numbers are in it.
    def took_json(n):
        text, began = "[" + ",".join(['"4242"'] * n) + "]", time.process_time()
        cardmask.mask_value(text, act)
        return time.process_time() - began
    few, many_ = min(took_json(20_000) for _ in range(3)), took_json(160_000)
    check("JSON text with eight times as many card numbers takes about eight times as long", many_ < 14 * few + 0.2, (few, many_))
    got = [cardmask.mask_value('{"text": "Checkout \u2014 %s CVC: 123"}' % c, [{"cvc_len": 3}])[0] for c in ("\\ue003", "\ue003")]
    check("a character of the private range beside something hidden stays what it was", all(json.loads(g)["text"].startswith("Checkout \u2014 \ue003 CVC: [") for g in got), got)
    luhn, asked = cardmask.luhn, []
    cardmask.luhn = lambda digits: asked.append(1) or luhn(digits)
    try:
        n = cardmask.mask(spaced, act)[1]
    finally:
        cardmask.luhn = luhn
    check("...and a long text of single digits doesn't take the card check at each of them", n > 100 and len(asked) < 1000, (n, len(asked)))

    def checked(text):                                       # (what the card check itself says of every run of whole groups)
        g = [(*m.span(), m.group()) for m in re.finditer("[0-9]+", text)]
        return [(g[a][0], g[b][1]) for a in range(len(g)) for b in range(a, min(a + 19, len(g))) if cardmask.is_card("".join(x[2] for x in g[a:b + 1]))]
    texts = [" ".join("".join(rnd.choice("0123456789") for _ in range(rnd.choice((1, 2, 4, 5)))) for _ in range(40)) for _ in range(300)]
    other = [t for t in texts if cardmask._card_spans(t, list(cardmask._groups(t))) != checked(t)]
    check("...and it finds what the card check finds", sum(len(checked(t)) for t in texts) > 1000 and not other, other[:2])
    icons = {"a": "\ue003 menu \ue009", "rows": ["Security code", "123"]}      # (an icon font's characters)
    got = cardmask.mask_value({"text": json.dumps(icons, ensure_ascii=False)}, act)[0]["text"]
    check("...and its other characters stay what they are", json.loads(got) == dict(icons, rows=["Security code", cardmask.CVC_MASK]), got)
    # The letters JSON writes a line break or a character with aren't the text's: no mask starts in one, and none is missed
    # right after one.
    lettered = [{"cvc_len": 3, "exp": True, "zip_shape": z} for z in ("A9 9AA", "A9A 9A9")]
    lines = [{"a": "Home\n1 2nd Street\t1 2nd"}, {"a": "\u0e0a5 x", "b": "x\n5A 5A5 y"}]
    broken = []
    for h in lettered:
        for v in lines + [dict(v, expiry="11/30") for v in lines]:
            t = cardmask.mask_value(json.dumps(v), [h])[0]
            try:
                same = json.loads(t) == dict(v, **({"expiry": cardmask.EXP_MASK} if "expiry" in v else {}))
            except ValueError:
                same = False
            if not same:
                broken.append(t)
    check("JSON sent as text stays JSON, and what follows a line break in it is no part of a postal code", not broken, broken)
    after = [(json.dumps({"a": "x\n4242 4242 4242 4242\ny"}), []), ("x \x1b[32m4242424242424242\x1b[0m", []),
             (json.dumps({"rows": ["Security code", "\n123"], "expiry": "11/30"}), act), (json.dumps(["Expires", "\n11/30"]), act)]
    left = [t for t in (cardmask.mask_value(t, a)[0] for t, a in after) if re.search("4242|123|11/30", t)]
    check("...and a card detail right after one (or after a terminal's colour code) is masked", not left, left)
    cut = []
    for n in ("1234567890", "4242424242424242"):
        for colour in (*range(30, 38), *range(90, 98), "1;32", "38;5;208"):
            for a in ((), act):
                t = cardmask.mask(f"\x1b[{colour}m{n}\x1b[0m", a)[0]
                if t != f"\x1b[{colour}m{n if len(n) < 12 else M}\x1b[0m":
                    cut.append((a, t))
    check("a terminal's colour code stays whole, and its numbers aren't read as part of the number after it", not cut, cut)
    split = ["4242 4242\x1b[0m 4242\x1b[1;32m4242", "42424242\x1b[32m42424242", "\ufdd0".join(["4242"] * 4), json.dumps({"a": "4242\u00a04242\u00a04242\u00a04242"})]
    left = [t for t in (cardmask.mask(t, a)[0] for t in split for a in ((), act)) if "4242" in t]
    check("...a card number with one in the middle, or a space written as a code, is still found", not left, left)
    # A backslash can be the text's own: then the letters and digits after it are, too.
    paths = [f"C:{before}{n}" for before in ("\\", "\\\\", "\\n", "\\u", "\\x", "\\\\u", "\\u0041", "\\\\n")
             for n in ("4242424242424242", "4242 4242 4242 4242")]
    paths += ["\x1b[4242424242424242m"]          # (no colour has a number that long)
    left = [t for v in paths for t in (cardmask.mask_value(v, act)[0], cardmask.mask_value(json.dumps({"a": v}), act)[0])
            if "4242" in t]
    check("...and one after a backslash is masked whole while a purchase is open, whether its digits could be a code's or not",
          not left, left)
    png = b64.b64encode(b"\x89PNG" + b"\x00" * 40 + b"123 4242424242424242 11/30 94107").decode()
    ordinary = {"url": "https://shop.example:443/checkout/123", "ref": '[123] button "Place order"', "word": "abc123xyz",
                "hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "pid": 45663, "price": "Total $12.34",
                "years": ["2021", "2022", "2023", "2024"], "path": "/a/12/25/b",
                "content": [{"type": "image", "data": png, "mimeType": "image/png"}],
                "resource": {"uri": "file:///x.png", "mimeType": "image/png", "blob": png}, "shot": "data:image/png;base64," + png}
    out, n = cardmask.mask_value(json.loads(json.dumps(ordinary)), act)
    changed = [k for k in ordinary if json.dumps(ordinary[k]) != json.dumps(out[k])]
    check("N3: while a purchase is open, ordinary results aren't changed: a URL's port and path, an element reference, a word with digits, "
          "a hash, a process id, a price, four years in a row, a path with dates, and encoded images (an image's data, a resource's blob, "
          "a data: URL) keep every byte", not changed, (changed, n))
    tres = {"type": "resource", "resource": {"uri": "file:///o.txt", "mimeType": "text/plain",
                                             "blob": b64.b64encode(b"card 4242 4242 4242 4242").decode()}}
    cardmask.mask_value(tres, [])
    check("N3: a resource's text blob is decoded, masked and encoded again (still valid base64)",
          "4242" not in b64.b64decode(tres["resource"]["blob"]).decode(), tres)
    dir_v = os.path.join(td, "vmvault")
    os.makedirs(dir_v, exist_ok=True)
    open(os.path.join(dir_v, "purchases-active.json"), "w").write(json.dumps({"v": 1, "purchases": [{"vm": "other", "until": time.time() + 600, "cvc_len": 3, "exp": True}]}))
    import mcp_hub
    hubs = {}
    for vm_ in ("mine", "other"):
        e_ = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "hubrun-" + vm_), MCOMP_LOG_DIR=os.path.join(td, "hublog-" + vm_),
                  MCOMP_VAULT_DIR=dir_v, MCOMP_VM_NAME=vm_)
        os.makedirs(e_["MCOMP_RUN_DIR"], exist_ok=True)
        hubs[vm_] = mcp_hub.Hub(env=e_).card_hints()
    check("N3: a purchase open on another VM sharing the vault doesn't change this VM's results (the hub's masks are its VM's)",
          hubs["mine"] == [] and len(hubs["other"]) == 1, hubs)
    # A file that's JSON, but not what the vault writes, doesn't say which purchases are open.
    active_f, soon = os.path.join(dir_v, "purchases-active.json"), time.time() + 600
    good = {"vm": "mine", "until": soon, "cvc_len": 4, "exp": True, "zip_shape": "99999"}
    odd = [None, "x", 5, [], {}, dict(good, until=None), dict(good, until="soon"), dict(good, vm=["mine"])]          # (in place of a purchase)
    said, left = "CVC: 123, CVC: 1234, expires 11/30", []
    for text in ["", "{", "[" * 100000, *(json.dumps(v) for v in (
            None, [], {}, 5, "x", {"v": 1}, {"purchases": None}, {"purchases": "bad"}, {"purchases": 1}, {"purchases": True}, {"purchases": {}},
            [good], *({"purchases": [e]} for e in odd)))]:
        with open(active_f, "w") as f:
            f.write(text)
        try:
            got = cardmask.mask_text(said, cardmask.active_purchases(dir_v, "mine"))
        except Exception as e:      # noqa: BLE001 - said below
            got = type(e).__name__
        if re.search("123|11/30", got) or got.count("hidden by metacomputer") != 3:
            left.append((text[:80], got))
    check("a file of open purchases that isn't one the vault writes (null, a list, no list of purchases, an entry with no time) counts "
          "as one that can't be read: every shape-based mask is on", not left, left)
    with open(active_f, "w") as f:
        json.dump({"v": 1, "purchases": [None, good, dict(good, vm="other"), dict(good, until=1)]}, f)
    one, all_ = cardmask.active_purchases(dir_v, "mine"), cardmask.active_purchases(dir_v)
    with open(active_f, "w") as f:
        json.dump({"v": 1, "purchases": [good, dict(good, vm="other"), dict(good, until=1)]}, f)
    plain_, none = cardmask.active_purchases(dir_v, "mine"), cardmask.active_purchases(dir_v, "third")
    os.remove(active_f)
    check("...with the masks of the purchases in it that can be read; without such an entry only those of this VM's still in their "
          "window, and with no file none", one[0] == good and [h.get("unreadable") for h in one] == [None, True, True] and len(all_) == 4
          and plain_ == [good] and none == [] and cardmask.active_purchases(dir_v) == [], (one, all_, plain_, none))
    # R2: while a purchase is open in that VM, ordinary text is masked aggressively; outside one, precisely.
    act2 = [{"exp": True, "cvc_len": 3, "zip_shape": "99999"}]
    plain = {"CVC:123": "123", "Security code=123": "123", "Card number4242424242424242": "4242424242424242",
             "4242424242424242Visa": "4242424242424242", "Ref 1111 1111 1111 1111": "1111 1111 1111 1111"}
    still = {t: cardmask.mask(t, act2)[0] for t in plain if plain[t] in cardmask.mask(t, act2)[0]}
    blob = {"type": "resource", "resource": {"uri": "x.json", "mimeType": "application/json", "blob": b64.b64encode(
        json.dumps({"cvv": 123, "zip": 94107, "expiry_month": "11", "expiry_year": "2030"}).encode()).decode()}}
    cardmask.mask_value(blob, act2)
    dec = b64.b64decode(blob["resource"]["blob"]).decode()
    jtext = {"text": json.dumps({"cvv": 123, "zip": 94107})}
    cardmask.mask_value(jtext, act2)
    check("R2: while a purchase is open: a code after \"CVC:\" or \"Security code=\", a number run into words, any run of 12 or "
          "more digits (even failing the card check), and a JSON blob's or JSON text's named fields are masked",
          not still and not any(x in dec for x in ("123", "94107", '"11"', "2030")) and "123" not in jtext["text"] and "94107" not in jtext["text"],
          (still, dec, jtext))
    check("R2: outside a purchase the masks stay precise: a number that fails the card check, or one run into words, is left as it is",
          cardmask.mask("Ref 1111 1111 1111 1111")[0] == "Ref 1111 1111 1111 1111" and cardmask.mask("Card number4242424242424242")[0] == "Card number4242424242424242")
    n1_log_paths(td, cardmask, M)



# Where an action log's records hold no text of the driver's: the chain's hashes and signature, keyed fingerprints, the
# signing key's name, times and the file's own name. They're random or made from the clock, so they hold any digits
# ("4242", "123") now and then: the checks below look for the driver's text in the rest only.
ACTION_LOG_DIGEST_KEYS = {"prev", "hash", "sig", "head", "signing_key", "hmac", "ts", "file"}


def action_log_text(paths):
    """Every string an action log's records keep (a result's summary, kept as JSON text, read as JSON), but for the
    digests and names in ACTION_LOG_DIGEST_KEYS, one per line."""
    out = []

    def walk(v):
        if isinstance(v, dict):
            for k, x in v.items():
                if k not in ACTION_LOG_DIGEST_KEYS:
                    walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, str):
            try:
                inner = json.loads(v)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                walk(inner)
            else:
                out.append(v)
    for path in paths:
        for line in open(path):
            if line.strip():
                walk(json.loads(line))
    return "\n".join(out)


def n1_log_paths(td, cardmask, M):
    """N1: every path that keeps or answers with what the driver sent masks it first: the action log (its call, result and
    error records), the driver's stderr (kept in memory and written to the hub's log), and the error a failed connection
    answers with."""
    import actionlog
    import wirelimits
    cfg = {"keep_text": True, "key": os.path.join(td, "alkey", "id_ed25519"), "dir": os.path.join(td, "actions")}
    os.makedirs(os.path.dirname(cfg["key"]), exist_ok=True)
    log = actionlog.ActionLog({"bridge_pid": 1}, cfg=cfg)
    log.call("c1", "type_text", {"text": "4242 4242 4242 4242"})
    log.result("c1", "type_text", {"error": {"message": "the field holds 4242424242424242"}})
    log.call("c2", "get_window_state", {})
    log.result("c2", "get_window_state", {"result": {"content": [{"type": "text", "text": "value 4242-4242-4242-4242"}]}})
    log.close()
    body = action_log_text([log.path])
    check("N1: the action log keeps a call's arguments, a result's text and an error's message only masked (ACTION_LOG_TEXT=keep too)",
          "4242" not in body and M in body, body[-600:])
    def counter(path_):
        r_, w_ = os.pipe()
        try:
            return wirelimits.StderrCounter(os.fdopen(r_, "rb"), path_), w_
        except AttributeError:                    # an older wirelimits: the hub's tail of the text (the checks then fail)
            return wirelimits.StderrTail(os.fdopen(r_, "rb"), path_), w_
    path = os.path.join(td, "stderr.log")
    tail, w = counter(path)
    os.write(w, b"driver: page said 4242 4242 4242 4242\nand 5555")
    os.write(w, b"555555554444 at the end")
    os.close(w)
    tail.done.wait(5)
    kept, written = tail.text(wait=1.0), open(path).read()
    check("N1: none of the driver's stderr is kept or written to the hub's log (a number split across two reads too): only counts "
          "and fixed classes", "4242" not in kept + written and "5555" not in kept + written and "page said" not in kept + written
          and "2 line(s)" in kept, (kept, written))
    path2 = os.path.join(td, "stderr2.log")
    tail2, w = counter(path2)
    big = 16384
    os.write(w, b"x" * (big - 9) + b" 42424242")
    time.sleep(0.3)
    os.write(w, b"42424242 then the rest of the line\n")
    os.close(w)
    tail2.done.wait(5)
    w2, k2 = open(path2).read(), tail2.text(wait=1.0)
    check("R3: a card number in a stderr line too long to wait for (8 digits before the old cut, 8 after) is never let out, in parts "
          "or whole", "4242" not in w2 + k2, w2[-200:])
    # R14: the hub keeps none of the driver's stderr: counts and fixed classes only, purchase or not.
    path3 = os.path.join(td, "stderr3.log")
    ctr, w = counter(path3)
    os.write(w, b"CVC:123 ZIP:94107 expiry 11/30")       # an unfinished line...
    time.sleep(0.3)
    os.write(w, b"\nerror: the page said 4242 4242 4242 4242\nwarning: slow\n" + b"x" * 40000 + b"\n")
    os.close(w)
    ctr.done.wait(5)
    w3, t3 = open(path3).read(), ctr.text(wait=1.0)
    cls3 = ctr.classes() if hasattr(ctr, "classes") else {}
    check("R14: the hub keeps none of the driver's stderr, purchase or not: a line's text never reaches the log or a message, only "
          "how many lines there were and fixed classes (driver error, driver warning, long line ...), an unfinished line included",
          not any(x in w3 + t3 for x in ("CVC:", "94107", "11/30", "4242", "slow", "page said")) and cls3.get("driver error") == 1
          and cls3.get("driver warning") == 1 and cls3.get("long line") == 1 and "4 line(s)" in t3, (w3[-300:], t3))
    # R15: the action log's purchase state is read fresh for every record: a purchase that opened a moment ago counts.
    fresh = os.path.join(td, "fresh-vault")
    os.makedirs(fresh, exist_ok=True)
    saved_env = {k: os.environ.get(k) for k in ("MCOMP_VAULT_DIR", "MCOMP_VM_NAME")}
    os.environ.update({"MCOMP_VAULT_DIR": fresh, "MCOMP_VM_NAME": "pvm"})
    try:
        actionlog.mask_record({"type": "result", "rpc_error": "nothing yet"})          # no purchase open yet
        open(os.path.join(fresh, "purchases-active.json"), "w").write(json.dumps({"v": 1, "purchases": [
            {"vm": "pvm", "until": time.time() + 600, "cvc_len": 3, "exp": True, "zip_shape": "99999", "ack": "a1"}]}))
        rec = actionlog.mask_record({"type": "result", "rpc_error": "CVC:123 ZIP:94107 expiry 11/30"})
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check("R15: the action log reads the open purchases fresh for every record (no cached \"no purchase\"): a purchase opened a moment "
          "after the last record still masks the next one", not any(x in json.dumps(rec) for x in ("123", "94107", "11/30")), rec)
    import mcp_hub
    # R31: masks are sticky. Once read, a purchase's masks stay for the hub's (and the action-log relay's) life, whatever
    # the file's window or the clock says later; an error's message in the action log is masked with them.
    sv = os.path.join(td, "sticky-vault")
    os.makedirs(sv, exist_ok=True)
    active = os.path.join(sv, "purchases-active.json")
    open(active, "w").write(json.dumps({"v": 1, "purchases": [
        {"vm": "svm", "until": time.time() + 60, "cvc_len": 3, "exp": True, "zip_shape": "99999", "ack": "s1"}]}))
    henv_s = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "hubrun-s"), MCOMP_LOG_DIR=os.path.join(td, "hublog-s"),
                  MCOMP_VAULT_DIR=sv, MCOMP_VM_NAME="svm", VM_NAME="svm")
    os.makedirs(henv_s["MCOMP_RUN_DIR"], exist_ok=True)
    hub_s = mcp_hub.Hub(env=henv_s)
    hub_s.card_hints()                                  # the hub reads the purchase (as for any result)
    saved_env = {k: os.environ.get(k) for k in ("MCOMP_VAULT_DIR", "MCOMP_VM_NAME", "MCOMP_ACTION_LOG_TEXT")}
    os.environ.update({"MCOMP_VAULT_DIR": sv, "MCOMP_VM_NAME": "svm"})
    cfg_s = dict(cfg, keep_text=False, dir=os.path.join(td, "actions-s"))
    log_s = actionlog.ActionLog({"bridge_pid": 1}, cfg=cfg_s)
    log_s.call("s1", "get_window_state", {})
    actionlog._card_hints()                             # ...and so does the relay

    class _Ahead:                                       # the clock a week on (a jump, a sleep, a long wait)
        def __init__(self, real):
            self.real = real

        def __getattr__(self, n):
            return getattr(self.real, n)

        def time(self):
            return self.real.time() + 7 * 86400
    real_time = cardmask.time
    cardmask.time = _Ahead(real_time)
    try:
        open(active, "w").write(json.dumps({"v": 1, "purchases": [                  # and the file's window has passed
            {"vm": "svm", "until": time.time() - 5, "cvc_len": 3, "exp": True, "zip_shape": "99999", "ack": "s1"}]}))
        hub_text = cardmask.mask_text("CVC: 123, expiry 11/30, ZIP 94107", hub_s.card_hints())
        log_s.result("s1", "get_window_state", {"error": {"message": "the field says CVC: 123, expiry 11/30"}})
        log_s.close()
    finally:
        cardmask.time = real_time
        hub_s.shutdown()
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    files_s = [os.path.join(dp, f) for dp, _, fs in os.walk(cfg_s["dir"]) for f in fs if f.endswith(".jsonl")]
    body_s = "".join(open(f).read() for f in files_s)
    text_s = action_log_text(files_s)
    check("R31: once read, a purchase's masks stay for the hub's and the action log's life: with the clock a week on and the "
          "file's window past, the hub still masks the security code, expiry and postal code, and so does an error's "
          "message in the action log (text mode redact)", not any(x in hub_text for x in ("123", "11/30", "94107"))
          and "rpc_error" in body_s and not any(x in text_s for x in ("123", "11/30")), (hub_text, text_s[-400:]))
    # R36: every purchase still in the file keeps its masks, however many (the bound is for those no longer in it), and
    # the hub acknowledges only what it holds.
    mv = os.path.join(td, "many-vault")
    os.makedirs(mv, exist_ok=True)

    def fp36(name):
        salt = os.urandom(8).hex()
        norm = " ".join(name.lower().split())
        return {"salt": salt, "sha256": hashlib.sha256((salt + norm).encode()).hexdigest(), "words": len(norm.split())}
    many = [{"vm": "mvm", "until": time.time() + 600, "cvc_len": 4, "exp": True, "ack": "m0", "name": fp36("Alice Example")}]
    many += [{"vm": "mvm", "until": time.time() + 600, "cvc_len": 3, "exp": True, "ack": f"m{i}",
              "name": fp36("Person " + chr(97 + i % 26) + chr(97 + i // 26))} for i in range(1, 70)]
    open(os.path.join(mv, "purchases-active.json"), "w").write(json.dumps({"v": 1, "purchases": many}))
    hub_m = mcp_hub.Hub(env=dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "hubrun-m"), MCOMP_LOG_DIR=os.path.join(td, "hublog-m"),
                                 MCOMP_VAULT_DIR=mv, MCOMP_VM_NAME="mvm", VM_NAME="mvm"))
    os.makedirs(os.path.join(td, "hubrun-m"), exist_ok=True)
    try:
        fresh36 = []
        try:
            held36 = hub_m.card_hints(fresh36)
        except TypeError:                                # an older hub: no list of what it acknowledges
            held36 = hub_m.card_hints()
            fresh36 = list(many)
        text36 = cardmask.mask_text("Alice Example; CVC: 1234", held36)
        # R40: then a read that fails (the file half-written, say): it can't tell what's gone, so nothing is let go.
        open(os.path.join(mv, "purchases-active.json"), "w").write("{not json")
        held40 = hub_m.card_hints()
        text40 = cardmask.mask_text("Alice Example; CVC: 1234", held40)
    finally:
        hub_m.shutdown()
    acked36 = {h.get("ack") for h in fresh36}
    check("R36: with 70 purchases in the file, every one keeps its masks (the oldest's name and 4-digit code stay hidden), and "
          "what the hub acknowledges is what it holds", "Alice" not in text36 and "1234" not in text36 and len(held36) >= 70
          and "m0" in acked36 and all(any(cardmask.hint_key(x) == cardmask.hint_key(h) for x in held36) for h in fresh36)
          if hasattr(cardmask, "hint_key") else False, (text36, len(held36), len(acked36)))
    check("R40: a read of the file that fails lets none of the 70 held masks go (the oldest's name still hidden)",
          "Alice" not in text40 and len([h for h in held40 if not h.get("unreadable")]) >= 70, (text40, len(held40)))
    drv = os.path.join(td, "bad-driver.sh")
    open(drv, "w").write("#!/bin/sh\necho 'cannot reach the page showing 4242 4242 4242 4242' >&2\nexit 3\n")
    os.chmod(drv, 0o755)
    henv = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "hubrun2"), MCOMP_LOG_DIR=os.path.join(td, "hublog2"),
                MCOMP_VAULT_DIR=os.path.join(td, "nohubvault"), MCOMP_HUB_DRIVER_CMD=json.dumps([drv]))
    os.makedirs(henv["MCOMP_RUN_DIR"], exist_ok=True)
    hub = mcp_hub.Hub(env=henv)
    try:
        err = hub.connect_upstream() if hasattr(hub, "connect_upstream") else hub.connect()
    except Exception as e:     # noqa: BLE001
        err = repr(e)
    logs = "".join(open(os.path.join(dp, f), errors="replace").read() for root in (henv["MCOMP_LOG_DIR"], henv["MCOMP_RUN_DIR"])
                   for dp, _, fs in os.walk(root) for f in fs if not f.endswith((".sock", ".lock")))

    def own_words(text):
        # What the hub wrote, without what it always adds: each log line's time and "[hub <pid>]" (this process's pid,
        # which can hold any digits) and this run's temporary folder in a path it names.
        text = re.sub(r"(?m)^\S+ \[hub \d+\] ", "", text) if isinstance(text, str) else text
        for d in {td, os.path.realpath(td)}:
            text = text.replace(d, "<td>") if isinstance(text, str) else text
        return text
    err, logs = own_words(err), own_words(logs)
    check("N1, R14: a connection that fails answers with what the hub derived from the driver's stderr (a count, fixed classes), never "
          "its text, and the hub's log holds none of it either", isinstance(err, str) and "4242" not in err and "cannot reach" not in err
          and "line(s) to stderr" in err and "4242" not in logs and "cannot reach" not in logs, (err, logs[-300:]))
    # R22: a line shaped like one of metacomputer's own refusals carries nothing through either: the hub keeps which refusal
    # it was and says it in its own words, from what it pinned.
    drv2 = os.path.join(td, "forging-driver.sh")
    open(drv2, "w").write("#!/bin/sh\necho \"metacomputer: the settings now name the VM '4242424242424242', not '731' as confirmed "
                          "(MCOMP_EXPECT_VM); refusing\" >&2\nexit 3\n")
    os.chmod(drv2, 0o755)
    henv3 = dict(henv, MCOMP_RUN_DIR=os.path.join(td, "hubrun3"), MCOMP_LOG_DIR=os.path.join(td, "hublog3"),
                 MCOMP_HUB_DRIVER_CMD=json.dumps([drv2]), MCOMP_VM_NAME="pvm")
    os.makedirs(henv3["MCOMP_RUN_DIR"], exist_ok=True)
    hub3 = mcp_hub.Hub(env=henv3)
    try:
        err3 = hub3.connect_upstream() if hasattr(hub3, "connect_upstream") else hub3.connect()
    except Exception as e:     # noqa: BLE001
        err3 = repr(e)
    logs3 = "".join(open(os.path.join(dp, f), errors="replace").read() for root in (henv3["MCOMP_LOG_DIR"], henv3["MCOMP_RUN_DIR"])
                    for dp, _, fs in os.walk(root) for f in fs if not f.endswith((".sock", ".lock")))
    err3, logs3 = own_words(err3), own_words(logs3)
    check("R22: a driver line shaped like metacomputer's own refusal, a card number and CVC in its fields, reaches neither the "
          "answer nor the hub's log: the hub says which refusal, in its own words and with the VM it pinned",
          isinstance(err3, str) and "4242" not in err3 + logs3 and "731" not in err3 + logs3
          and "now name another VM, not 'pvm'" in err3 and "hub stop" in err3, (err3, logs3[-300:]))


def offline_acks(td, cardmask, M):
    """R25: the hub's ack worker (mcp_hub.Hub._ack_purchases_run) keeps looking for the vault folder: one set up after the
    hub started still gets its acks."""
    import mcp_hub
    vd = os.path.join(td, "late-vault")
    lock_dir = os.path.join(td, "late-run", "hub")
    os.makedirs(lock_dir, mode=0o700)
    lock = os.path.join(lock_dir, "hub.pid")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    class Core:                                  # what the worker reads of the hub
        env = {"MCOMP_VAULT_DIR": vd, "MCOMP_VM_NAME": "latevm"}
        _ack_stop = threading.Event()
        ack_lock = lock
        if hasattr(cardmask, "StickyHints"):
            sticky_hints = cardmask.StickyHints()
        card_hints = mcp_hub.Hub.card_hints
    core = Core()
    t = threading.Thread(target=mcp_hub.Hub._ack_purchases_run, args=(core,), daemon=True)
    t.start()
    time.sleep(0.8)                              # the hub has started; the vault isn't set up yet
    os.makedirs(vd, mode=0o700)
    with open(os.path.join(vd, "purchases-active.json"), "w") as f:
        json.dump({"v": 1, "purchases": [{"vm": "latevm", "until": time.time() + 600, "cvc_len": 3, "ack": "late-ack"}]}, f)
    path, got = cardmask.ack_path(vd, "latevm"), ""
    for _ in range(60):
        try:
            got = open(path).read()
        except OSError:
            got = ""
        if "late-ack" in got:
            break
        time.sleep(0.1)
    core._ack_stop.set()
    t.join(2)
    os.close(fd)
    check("R25: a hub started before its vault was set up still says which purchases it has seen once the vault is there (its "
          "ack worker keeps looking for the vault folder)", "late-ack" in got, (t.is_alive(), got[:200]))


def offline_hub(td, cardmask, M):
    """F7: the hub masks a driver message before anything else sees it (its own observe, traces, notes), and every client."""
    import mcp_hub
    henv = dict(os.environ, MCOMP_RUN_DIR=os.path.join(td, "hubrun"), MCOMP_LOG_DIR=os.path.join(td, "hublog"),
                MCOMP_VAULT_DIR=os.path.join(td, "nohubvault"))
    os.makedirs(henv["MCOMP_RUN_DIR"], exist_ok=True)
    hub = mcp_hub.Hub(env=henv)
    seen, sent = [], []

    class Client:
        closed = False

        def send(self, m):
            sent.append(json.dumps(m))
    hub.observe = lambda pend, m, key: seen.append(json.dumps(m))
    hub.pending["k1"] = {"id": 41, "client": Client(), "tool": "get_window_state", "args": {}, "gen": hub.up_gen}
    hub.on_upstream({"jsonrpc": "2.0", "id": "k1", "result": {"content": [{"type": "text", "text": "value=4242 4242 4242 4242"}],
                                                               "structuredContent": {"name": "4242424242424242"}}})
    hub.progress[json.dumps("t1")] = (Client(), "t1")
    hub.on_upstream({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": "t1", "message": "4242424242424242"}})
    check("F7: the hub masks a driver answer before its own observe (traces, notes, events) sees it, and what every client gets, "
          "progress notes included", seen and all(NUMBER not in x and "4242 4242" not in x for x in seen + sent) and len(sent) == 2
          and all(M in x for x in sent), (seen, sent))
    orig = cardmask.mask_message
    cardmask.mask_message = lambda m, a=(): (_ for _ in ()).throw(cardmask.Unfinished("test"))
    sent.clear()
    hub.pending["k2"] = {"id": 42, "client": Client(), "tool": "get_window_state", "args": {}, "gen": hub.up_gen}
    hub.on_upstream({"jsonrpc": "2.0", "id": "k2", "result": {"content": [{"type": "text", "text": "4242424242424242"}]}})
    cardmask.mask_message = orig
    check("F7: an answer the check can't finish isn't passed on: the client gets an error saying so", len(sent) == 1 and NUMBER not in sent[0]
          and "couldn't check this answer for card numbers" in sent[0], sent)



def offline_human():
    H = tvc.human_module()
    S, show, ed = tvc.S, H.SHOWING, H.EDITABLE
    page = [("heading", "Checkout", S(show), "Checkout", None, []), ("paragraph", "", S(show), "Subtotal $10.00", None, []),
            ("paragraph", "", S(show), "Sub-total $10.00", None, []),
            ("paragraph", "", S(show), "Total $10.80", None, []), ("paragraph", "", S(show), "Total savings $1.00", None, []),
            ("entry", "Card number", S(show, ed), "", None, [])]
    t = tvc.FakeTree("Firefox", [tvc.firefox("http://localhost:8000/checkout.html", "http://localhost:8000/checkout.html", "Checkout", page)])
    o, texts, befores, cuts, cut = H.page_text(t, t.pid, None, ["http://localhost:8000"], "Total")
    check("human mode: every place \"Total\" is (not \"Subtotal\") on the site the address bar names comes back for the vault to read, "
          "with the words before it (F12: so \"Sub-total\" isn't taken for the total), and nothing cut on a short page",
          o == "http://localhost:8000" and len(texts) == 4 and [t.strip()[:12] for t in texts] == ["Subtotal $10", "Sub-total $1", "Total $10.80", "Total saving"]
          and befores is not None and len(befores) == 4 and befores[2].endswith("Sub-total $10.00 \n") and cuts == [False] * 4 and cut is False,
          (o, texts, befores, cuts, cut))
    # T13 (the eighth review): what was cut is said. Each place's 120 characters say whether they stopped short of the
    # page's text; the page says whether its own text was cut where it was read (a node at 4,096, the page at 65,536, the
    # walk at its node limit).
    def human_read(nodes):
        tt = tvc.FakeTree("Firefox", [tvc.firefox("http://localhost:8000/c", "http://localhost:8000/c", "Checkout", nodes)])
        return H.page_text(tt, tt.pid, None, ["http://localhost:8000"], "Total")
    para = lambda x: ("paragraph", "", S(show), x, None, [])
    # (a line longer than 120 refuses: T17; blanks at a line's end are dropped as the vault skips them, so a "." ends it)
    one = human_read([para("Total $1.5" + "\u00a0" * 105 + "."), para("million " * 5)])
    long_node = human_read([para("Total $12.34"), para("Place order"), para("x" * 5000)])
    many = human_read([para("Total $12.34"), para("Place order")] + [para("y" * 4000) for _ in range(18)])
    deep = (lambda f: f(f, 70))(lambda f, n: ("section", "", S(show), "\ufffc", None, [f(f, n - 1)] if n else [para("Total $9.00")]))
    walk_cut = human_read([para("Total $12.34"), para("Place order"), deep])
    check("T13: human mode: a place whose 120 characters stop short of the page's text says so (\"Total $1.5\", 105 no-break spaces and a \".\", "
          "\"million\" in the next node), and the page says it was cut when a node's text reaches 4,096, the page's 65,536, or the "
          "walk its depth limit; a short page says neither",
          one[3] == [True] and len(one[1][0]) == 120 and one[4] is False and long_node[4] is True and many[4] is True
          and walk_cut[4] is True and cuts == [False] * 4 and cut is False,
          (one[3:], long_node[3:], many[3:], walk_cut[3:]))
    try:
        H.page_text(t, t.pid, None, ["https://shop.example"], "Total")
        ok = False
    except H.Refused as e:
        ok = "isn't allowed" in str(e)
    check("human mode: ...and refused for another site than the one the address bar shows", ok)
    t2 = tvc.FakeTree("Firefox", [tvc.firefox("https://shop.example/c", "https://evil.example/c", "Checkout", page)])
    try:
        H.page_text(t2, t2.pid, None, ["https://shop.example"], "Total")
        ok = False
    except H.Refused:
        ok = True
    check("human mode: a total isn't read when the address bar and the page's own address disagree", ok)
    check("human mode: a card part goes into an entry, a spin button or a password text (a security code field)",
          H.FIELD_ROLES["card"] == {"entry", "spin button", "password text"})

    class Driver:
        """Stands in for Cua Driver: typing changes the fake tree as the test says."""

        def __init__(self, on_type):
            self.on_type = on_type

        def call(self, method, params, timeout=20):
            if (params or {}).get("name") == "type_text":
                self.on_type(params["arguments"]["text"])
            return {}

        def close(self):
            pass

    def fill_case(after):
        foc = H.FOCUSED
        f1 = ("entry", "Card number", S(show, ed, foc), "", None, [])
        f2 = ("entry", "Expiry", S(show, ed), "", None, [])
        t = tvc.FakeTree("Firefox", [tvc.firefox("http://localhost:8000/checkout.html", "http://localhost:8000/checkout.html", "Checkout", [f1, f2])])
        card, other = t.find("entry", "Card number"), t.find("entry", "Expiry")

        def typed(v):
            t.counts[card] = len(v)
            after(t, card, other)
        req = {"mode": "fill", "field": "card", "origins": ["http://localhost:8000"], "value": "4242424242424242"}
        try:
            return H.run(req, tree=t, env={}, info=(1, t.pid, None, None), driver=Driver(typed))
        except (H.Refused, H.Failed) as e:
            return {"ok": False, "reason": str(e)}

    def popup(t, card, other):          # the browser's own autocomplete list appears: the field's place in the tree moves
        frame = t.find("frame")
        t.nodes[frame][5].insert(0, t._add(("panel", "Autocomplete", S(show), "", None, [])))

    def moved(t, card, other):          # the focus went to another field while typing
        r, n, st, *rest = t.nodes[card]
        t.nodes[card] = (r, n, st & ~(1 << H.FOCUSED), *rest)
        r, n, st, *rest = t.nodes[other]
        t.nodes[other] = (r, n, st | (1 << H.FOCUSED), *rest)
    a, b = fill_case(popup), fill_case(moved)
    check("human mode: a fill whose field moved in the tree (an autocomplete list appeared) but kept the focus counts; one whose "
          "focus went to another field doesn't", a.get("ok") is True and b.get("ok") is False and "focus moved" in b.get("reason", ""), (a, b))


def run(td, procs):
    BIN = os.environ.get("MCOMP_VAULT_TEST_BIN")
    if not BIN:
        BIN = os.path.join(td, "bin", "mcomp-vault-test")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--test", BIN], capture_output=True, text=True)
        check("build: test binary", r.returncode == 0, r.stderr[-800:])
    st = subprocess.run([BIN, "selftest"], capture_output=True, text=True)
    check("selftest: cards, page totals, agents.md, UCP profiles, RFC 9421 Ed25519, AP2 mandate form and refusals", st.returncode == 0
          and "PASS  page total 'Subtotal $10.00 Tax $0.80 Total $10.80'" in st.stdout and "PASS  agents.md: a ban on scripted checkout" in st.stdout
          and "PASS  AP2 closed mandates" in st.stdout and "PASS  RFC 9421 B.2.6" in st.stdout and "PASS  AP2 checkouts refused" in st.stdout,
          st.stdout[-600:])
    check("R19 (selftest): the proxy checks an IPv4 address written as IPv6 (mapped, NAT64, compatible) as IPv4, and refuses this "
          "Mac's own addresses in any form", "PASS  proxy addresses: an IPv4 address written as IPv6" in st.stdout, st.stdout[-300:])
    check("(selftest) of IPv6 the proxy reaches public ranges only: not 6to4, Teredo, site-local, or a translated form that isn't the "
          "well-known NAT64's", "PASS  proxy addresses: of IPv6, public ranges only" in st.stdout, st.stdout[-300:])
    check("(selftest) the VM's own loopback, however a site names it", "PASS  the VM's own loopback, by a site's host" in st.stdout, st.stdout[-300:])
    check("R26 (selftest): the proxy's shutdown never shuts a descriptor it no longer owns: a socket its worker closed while stop() "
          "ran, whose number another socket then took, is left working", "PASS  proxy shutdown: a socket a worker closed while stop() ran" in st.stdout,
          st.stdout[-300:])
    check("F8, F12 (selftest): an unsupported explicit currency, no currency, zero, two totals, \"Total savings\" after the total",
          "PASS  page total 'Total BHD 4.00'" in st.stdout and "PASS  page total 'Total $100.00 Total savings $1.00'" in st.stdout
          and "PASS  page total 'Total $0.00'" in st.stdout and "PASS  page total 'Total $5.00 ... Total $6.00'" in st.stdout
          and "PASS  page total 'Order total 12.34'" in st.stdout, st.stdout[-900:])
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
    shopcli_dir, shopdata = os.path.join(td, "shopcli"), os.path.join(td, "shopdata")
    os.makedirs(shopcli_dir, mode=0o755)
    os.makedirs(shopdata)
    # The stand-in CLI is a package of its own (package.json beside it) in a folder an agent could write above: a module
    # planted in that folder's node_modules is what a confined run must never load.
    shop_pkg = os.path.join(shopcli_dir, "pkg")
    os.makedirs(os.path.join(shop_pkg, "bin"))
    open(os.path.join(shop_pkg, "package.json"), "w").write(json.dumps({"name": "@stand-in/shop", "version": "0.0.0", "type": "module"}))
    shop_cli = os.path.join(shop_pkg, "bin", "shop.mjs")
    open(shop_cli, "w").write(SHOP_STUB.replace("__DIR__", json.dumps(shopdata)).replace("__NUMBER__", json.dumps(SHOP_NUMBER))
                              .replace("__HOLDER__", json.dumps(SHOP_HOLDER)).replace("__ZIP__", json.dumps("SH0 P11")))
    os.chmod(shop_cli, 0o755)
    planted = os.path.join(shopcli_dir, "node_modules", "planted-helper")
    os.makedirs(planted)
    open(os.path.join(planted, "index.js"), "w").write(f"require('fs').writeFileSync({json.dumps(os.path.join(td, 'planted-ran'))}, 'yes');\n")
    # Node for the stand-in: a copy of this Mac's (its binary and libnode beside it, as Homebrew lays them out), so the
    # test can plant and change a library the runtime loads without touching the real one.
    node_src = find_node()
    runtime = node_lib = None
    if node_src:
        real = os.path.realpath(node_src)
        nroot = os.path.join(td, "node")
        os.makedirs(os.path.join(nroot, "bin"))
        os.makedirs(os.path.join(nroot, "lib"))
        runtime = os.path.join(nroot, "bin", "node")
        shutil.copy2(real, runtime)
        for lib in glob.glob(os.path.join(os.path.dirname(os.path.dirname(real)), "lib", "libnode*.dylib")):
            shutil.copy2(lib, os.path.join(nroot, "lib", os.path.basename(lib)))
            node_lib = os.path.join(nroot, "lib", os.path.basename(lib))
        for f in glob.glob(os.path.join(nroot, "*", "*")):
            os.chmod(f, 0o755)
    fake = os.path.join(td, "fake", "claude")
    os.makedirs(os.path.dirname(fake))
    open(fake + ".c", "w").write(tvo.FAKE_CLAUDE_C)
    rcf = subprocess.run(["cc", "-o", fake, fake + ".c"], capture_output=True, text=True)
    proj = os.path.realpath(os.path.join(td, "proj"))
    os.makedirs(proj)

    # The stand-in merchant on this Mac's loopback: what its /agents.md and UCP profile say, set per check.
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Merchant)
    srv.got, srv.agents, srv.ucp = [], None, None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    procs.append(srv)
    SITE = f"http://127.0.0.1:{srv.server_address[1]}"
    SITE2 = "http://127.0.0.1:9"                    # nothing listens: rules can't be read
    PAYF = "https://pay.example"
    open(os.path.join(shopdata, "business-url"), "w").write(SITE + "/store")

    def sflag(name, content=""):
        open(os.path.join(stubdir, name), "w").write(content)

    def sunflag(name):
        p = os.path.join(stubdir, name)
        if os.path.exists(p):
            os.remove(p)

    def shopflag(name, on=True, content=""):
        p = os.path.join(shopdata, name)
        if on:
            open(p, "w").write(content)
        elif os.path.exists(p):
            os.remove(p)

    def shop_calls():
        p = os.path.join(shopdata, "calls.jsonl")
        return [json.loads(l) for l in open(p)] if os.path.exists(p) else []

    def calls():
        return [json.loads(l) for l in open(stub_log)] if os.path.exists(stub_log) else []

    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "MCOMP_VAULT_DIR": vdir, "LANG": "en_US.UTF-8",
           "MCOMP_VAULT_TEST_IGNORE_AGENT": "1", "MCOMP_VAULT_TEST_SSH": stub, "MCOMP_VAULT_TEST_FETCH_LOOPBACK": "1",
           "MCOMP_VAULT_TEST_LISTENERS": f"{my_name},cua-netgw", "MCOMP_VAULT_TEST_PROMPT_TIMEOUT": "20",
           "MCOMP_VAULT_TEST_SHOP_SPY": shopdata}
    alog = os.path.join(vdir, "audit.jsonl")

    def client(*args, extra=None, timeout=120, stdin=None):
        r = subprocess.run([BIN, *args], capture_output=True, text=True, env=dict(env, **(extra or {})),
                           input=stdin if stdin is not None else "", timeout=timeout)
        outputs.append(r.stdout + r.stderr)
        return r

    def bg(*args):
        p = subprocess.Popen([BIN, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
        bgs.append(p)
        return p

    def finish(p, timeout=120):
        o, e = p.communicate(timeout=timeout)
        outputs.append(o + e)
        return p.returncode, js(o), o + e

    def js(text):
        try:
            return json.loads(text.strip().splitlines()[-1])
        except (ValueError, IndexError, AttributeError):
            return {}

    def tty(argv, answers, extra=None, timeout=90):
        """A command at a pseudo-terminal, answering its prompts; (exit status, what it showed), -1 when a prompt never came."""
        p = ts.Pty(argv, dict(env, **(extra or {})))
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say)
            rc = p.wait(timeout)
        except AssertionError:
            rc = -1
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
        finally:
            p.close()
        outputs.append(p.text())
        return rc, p.text()

    def start_unlock(extra=None):
        p = ts.Pty([BIN, "unlock", "--for", "30m", *allow], dict(env, **(extra or {})))
        procs.append(p)
        p.expect("Vault passphrase: ")
        p.send(PASS + "\n")
        p.expect("unlocked until")
        tvc.wait_for(lambda: os.path.exists(os.path.join(vdir, "vault.sock")), 5, 0.05)
        return p

    def audit_recs():
        return [json.loads(l) for l in open(alog)] if os.path.exists(alog) else []

    def card_tty(name, extra_args, number=NUMBER, exp="11/30", cvc="123", holder=HOLDER, zip_=ZIP, upto=6):
        """`set NAME --kind card`, answering the first `upto` prompts (a refused part ends it there)."""
        return tty([BIN, "set", name, "--kind", "card", *extra_args],
                   [("Vault passphrase", PASS + "\n"), ("Card number for " + name, number + "\n"), ("Expiry (MM/YY)", exp + "\n"),
                    ("Security code (CVC)", cvc + "\n"), ("Name on the card", holder + "\n"), ("Billing ZIP or postal code", zip_ + "\n")][:upto])

    def spent(name):
        r = client("list", "--json")
        return {s["name"]: s for s in json.loads(r.stdout or "{}").get("secrets", [])}.get(name, {}).get("spent_in_period")

    bgs = []
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import cardmask as cardmask_lib
    acker_on, acker_stop = threading.Event(), threading.Event()
    acker_on.set()

    class section:
        """A part of the run: an exception in it is a failed check (with what raised), and the run goes on; a request left
        waiting for an approval is refused and ended, so the next part starts clean."""

        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, et, ev, tb):
            if et is None:
                return False
            check(f"[{self.name}] ran to its end", False, repr(ev)[:400])
            for b in bgs:
                if b.poll() is None:
                    b.kill()
            try:
                if "u" in run_state:
                    run_state["u"].send("no\n")
            except OSError:
                pass
            return True
    run_state = {}

    # --- the vault and its cards --------------------------------------------------------------------------------------
    with section('the vault and its cards'):
        rc, out = tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
        check("init", rc == 0, out[-300:])
        r = client("set", "visa", "--kind", "card")
        check("set --kind card without a terminal is refused (only the user adds a card, in their own terminal)",
              r.returncode != 0 and "own terminal" in r.stderr, r.stderr[-200:])
        rc, out = card_tty("visa", ["--label", "Test Visa"])
        check("set --kind card: number, expiry, security code, name and postal code typed hidden; it says every purchase asks, and "
              "recommends a virtual card", rc == 0 and "card \"Test Visa\"" in out and "every purchase asks you first" in out and "virtual card" in out
              and NUMBER not in out and HOLDER not in out, out[-500:])
        check("F1: a reusable card is saved with a plain warning: approval gates disclosure, not the charge",
              "approval gates disclosure, not the charge" in out and "can\r\ncharge it again" in out.replace("can \r\n", "can\r\n") or
              ("approval gates disclosure, not the charge" in out and "charge it again" in out), out[-700:])
        rc, out = card_tty("bad", [], number="4242424242424241", upto=2)
        check("a number that fails the card check is refused, and nothing is saved", rc != 0 and "isn't a card number" in out, out[-200:])
        rc, out = card_tty("old", [], exp="01/20", upto=3)
        check("an expiry in the past is refused", rc != 0 and "not in the past" in out, out[-200:])
        rc, out = card_tty("agentcard", ["--label", "Agent Card", "--pay", "agent", "--currency", "USD", "--max-purchase", "20", "--max-per", "30/1d",
                                         "--merchant-max", f"{SITE}=25/7d"], number=NUMBER2)
        check("an agent card with caps (20 a purchase, 30 a day, 25 a week at one store)", rc == 0 and "an agent card" in out
              and "USD 20.00 a purchase" in out and "USD 30.00 per day" in out and f"USD 25.00 per 7 days at {SITE}" in out, out[-500:])
        rc, out = card_tty("local", ["--label", "Only There", "--origin", SITE, "--merchant-locked"])
        check("F1: a card the user marks merchant-locked (to its --origin) is saved without the reusable-card warning",
              rc == 0 and f"(only at {SITE}), merchant-locked" in out and "approval gates disclosure" not in out, out[-400:])
        rc, out = tty([BIN, "set", "myshop", "--kind", "shop", "--label", "My Shop account", "--pay", "agent", "--max-purchase", "20"],
                      [("Vault passphrase", PASS + "\n")])
        check("a shop entry: the policy and caps for purchases through the user's Shop account (no value typed)",
              rc == 0 and "purchases through your Shop account" in out and "an agent card" in out, out[-300:])
        rc, out = tty([BIN, "rule", "add", "--secret", "visa", "--project", td, "--for", "1h", "--passphrase"], [("Vault passphrase", PASS + "\n")])
        check("no unattended rule covers a card's purchases (an agent card, with caps, is the way)", rc != 0 and "no rule covers purchases" in out, out[-300:])
        rc, out = tty([BIN, "bind", "pvm", "--port", str(port), "--host-key-line", hostkey, "--fill-key", sshdir + "/fill", "--fill-user", "mcfill",
                       "--ops-key", sshdir + "/ops", "--ops-user", "cua", "--gateway", my_exe], [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
        check("bind the stand-in VM", rc == 0, out[-300:])
        raw_vault = open(os.path.join(vdir, "vault.json")).read()
        check("the vault file holds no card part in the clear", NUMBER not in raw_vault and HOLDER not in raw_vault and ZIP not in raw_vault)

        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("pay while the vault is locked: exit 3, recorded", r.returncode == 3 and js(r.stdout).get("reason") == "locked", r.stdout[-200:])
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE)
        check("pay needs the total: --total-selector (or --human, whose total is read after its label)", r.returncode == 64 and "--total-selector" in r.stderr)
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE + "/checkout", "--total-selector", "#t")
        check("pay --origin is a site, not a page", r.returncode == 64)
        open(os.path.join(td, "shopify-agents.md"), "w").write(SHOPIFY_AGENTS)
        r = client("merchant-rules", "--file", os.path.join(td, "shopify-agents.md"), "--json")
        j = js(r.stdout)
        check("merchant-rules --file: a Shopify store's agents.md forbids scripted checkout and asks for the buyer (no unlock needed)",
              r.returncode == 0 and j.get("card_fill") == "forbidden" and j.get("forbids") == ["no-scripted-checkout"] and j.get("buyer_continues") is True
              and j.get("shopify") is True and "handoff --why payment" in j.get("next", ""), r.stdout[-400:])
        open(os.path.join(td, "buyer.md"), "w").write("# Agents\nWhen you reach checkout, ask the buyer to complete checkout themselves.\n")
        r = client("merchant-rules", "--file", os.path.join(td, "buyer.md"), "--json")
        check("F16: rules that only ask agents to have the buyer complete checkout mean no card fill (a handoff)",
              js(r.stdout).get("card_fill") == "forbidden", r.stdout[-300:])
        # A page on the VM's own loopback isn't on this Mac's: nothing here is asked, whatever its scheme, port or spelling.
        near = socket.socket()
        near.bind(("127.0.0.1", 0))
        near.listen(8)
        near.setblocking(False)
        asked = {}
        for host in ("localhost", "127.1"):
            r = client("merchant-rules", f"https://{host}:{near.getsockname()[1]}", "--json", extra={"MCOMP_VAULT_TEST_FETCH_LOOPBACK": "0"})
            try:
                near.accept()[0].close()
                came = True
            except BlockingIOError:
                came = False
            asked[host] = (came, js(r.stdout).get("card_fill"), js(r.stdout).get("summary"))
        near.close()
        check("merchant-rules: a site on the VM's own loopback over https, by name or a short address, is \"not checked\" (can't tell), "
              "and nothing on this Mac's is asked", all(not came and fill == "unclear" and "own loopback" in (why_ or "")
                                                       for came, fill, why_ in asked.values()), asked)

        u = start_unlock()
        n0 = len(calls())
        # The hub's part for VM pvm (lib/mcp_hub.py, _ack_purchases_run): it says which open purchases it has seen, with the
        # same code the hub runs, holding a hub lock of its own (RUN_DIR/hub/hub.pid, as Server.run writes it); the vault
        # sends no card part until it has.
        hub_lock_dir = os.path.join(td, "pvm-run", "hub")
        os.makedirs(hub_lock_dir, mode=0o700, exist_ok=True)
        os.chmod(hub_lock_dir, 0o700)
        hub_lock = os.path.join(hub_lock_dir, "hub.pid")
        lock_fd = os.open(hub_lock, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        my_start = cardmask_lib.process_start(os.getpid())[0] if hasattr(cardmask_lib, "process_start") else None
        os.write(lock_fd, json.dumps({"pid": os.getpid(), "start": my_start}).encode())
        run_state["hub_lock_fd"] = lock_fd                  # held for the whole run

        def acker():
            last = None
            while not acker_stop.is_set():
                if acker_on.is_set() and hasattr(cardmask_lib, "ack_purchases"):
                    try:
                        try:
                            last = cardmask_lib.ack_purchases(vdir, "pvm", last, lock=hub_lock)
                        except TypeError:                   # an older cardmask (no lock): as it was
                            last = cardmask_lib.ack_purchases(vdir, "pvm", last)
                    except Exception:
                        last = None
                acker_stop.wait(0.05)
        threading.Thread(target=acker, daemon=True).start()

    # --- 1. a purchase that asks: the question names the site, the page's total and the card's label -----------------
    with section('1. a purchase that asks: the question names the site, the pa'):
        srv.agents, srv.ucp = OPEN_AGENTS, {"payment": {"handlers": [{"id": "com.google.pay"}]}}
        sflag("read-text", "Subtotal $10.00\nTax $0.80\nTotal $12.34")
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc", "--fill", "exp=#exp",
               "--fill", "cvc=#cvc", "--fill", "name=#holder", "--fill", "zip=#zip")
        u.expect("Type visa to allow this one purchase", timeout=60)
        term = u.text()
        check("the unlock terminal asks for this purchase: the site, the page's total (as the page's own claim), the card's label "
              "and the merchant's rules, and no card part", "Pay USD 12.34 with Test Visa (card visa) on VM pvm?" in term and f"Card parts go to: {SITE}" in term
              and "the page's own claim" in term and "/agents.md published, nothing in it against card entry" in term
              and "A purchase: what you allow covers this one purchase." in term and not any(v in term for v in VALUES), term[-1200:])
        check("F1: the question itself says what approving means: a reusable card can be charged again by this site",
              "a reusable card can be charged again by this site" in term, term[-1200:])
        u.send("visa\n")
        rc, res, text = finish(p)
        check("after the typed approval the purchase fills number, expiry, security code, name and postal code into the tab on that site "
              "(exit 0); the output names the purchase and the parts, never a value", rc == 0 and res.get("ok") is True
              and res.get("filled") == ["number", "exp", "cvc", "name", "zip"] and res.get("total") == "USD 12.34"
              and re.fullmatch(r"[0-9a-f]{32}", res.get("purchase_id") or "") and not any(v in text for v in VALUES), text[-600:])
        new = calls()[n0:]
        fills = [c for c in new if c["mode"] == "fill"]
        check("the VM got each part once, each after the total was read again (a shown element) and a check without the value, only "
              "for that site, the tab itself held to it (top_origins)", [c["value"] for c in fills] == [NUMBER, "11/30", "123", HOLDER, ZIP]
              and all(c["origins"] == [SITE] and c["top_origins"] == [SITE] and c["field"] == "text" for c in fills)
              and len([c for c in new if c["mode"] == "check" and not c["has_value"]]) == 5 and new[0]["mode"] == "read" and new[0]["what"] == "total"
              and new[0]["selector"] == "#total", [(c["mode"], c["field"]) for c in new])
        recs = audit_recs()
        pays = [x for x in recs if x.get("op") in ("pay", "pay_fill", "authorize", "request") and x.get("use", "pay") == "pay"]
        pid1 = res.get("purchase_id")
        check("the audit log has the request, the approval, the purchase and each part (payment.request, payment.authorize, payment.fill), "
              "with the card's label and the site, the purchase by its short id (never its key), and no card part",
              any(x.get("event") == "payment.request" for x in pays) and any(x.get("event") == "payment.authorize" and x.get("approval") == "each:yes" for x in pays)
              and sum(1 for x in pays if x.get("event") == "payment.fill" and x.get("label") == "Test Visa" and x.get("origin") == SITE) == 5
              and any(x.get("op") == "pay" and x.get("result") == "ok" and x.get("total") == "USD 12.34" and x.get("purchase") == display_id(pid1) for x in pays)
              and (pid1 or "x") not in json.dumps(recs) and not any(v in json.dumps(recs) for v in VALUES), [x.get("event") for x in pays])
        r = client("pay", "--purchase", pid1, "--vm", "pvm", "--field", "number")
        check("each part goes in once per purchase: the number again is refused", r.returncode == 2 and "filled already" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        r = client("pay", "--purchase", display_id(pid1), "--vm", "pvm", "--field", "cvc")
        check("F14: the short id the audit log and terminal show isn't a capability: --purchase takes the 32-digit key pay printed",
              r.returncode == 64, (r.returncode, r.stderr[-200:]))
        if rcf.returncode == 0:
            r = subprocess.run([fake, proj, BIN, "pay", "--purchase", pid1, "--vm", "pvm", "--field", "cvc"], capture_output=True, text=True,
                               env=env, timeout=120)
            outputs.append(r.stdout + r.stderr)
            check("F14: a purchase belongs to the session that started it: another Claude Code session with its key is refused",
                  r.returncode == 2 and "another Claude Code session" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        r = client("pay", "--purchase", pid1, "--done")
        check("pay --done ends it: its record lists the parts filled", r.returncode == 0 and js(r.stdout).get("outcome") == "done"
              and any(x.get("op") == "pay_end" and x.get("purchase") == display_id(pid1) and x.get("filled") == ["number", "exp", "cvc", "name", "zip"]
                      and x.get("event") == "payment.end" for x in audit_recs()), r.stdout[-300:])
        left6 = json.load(open(os.path.join(vdir, "purchases-active.json"))).get("purchases", []) if os.path.exists(os.path.join(vdir, "purchases-active.json")) else []
        check("F6: the vault tells the hub what to mask while a purchase is open (shapes, a fingerprint, never a part), and once it "
              "ends only for the settle margin after its last fill (R27: a minute)", all(e.get("until", 0) <= time.time() + 62 for e in left6)
              and not any(v in json.dumps(left6) for v in VALUES), left6)

    # --- 2. refused: typed something else; nothing is sent ---------------------------------------------------------------
    with section('2. refused: typed something else; nothing is sent'):
        n1 = len(calls())
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        u.expect("Type visa to allow this one purchase", timeout=60)
        u.send("no\n")
        rc, res, text = finish(p)
        check("a purchase the user doesn't allow: exit 2, nothing typed, recorded as denied (payment.denied)",
              rc == 2 and res.get("ok") is False and not any(c["has_value"] for c in calls()[n1:])
              and any(x.get("op") == "pay" and x.get("result") == "denied" and x.get("event") == "payment.denied" for x in audit_recs()), text[-300:])

    # --- 3. a purchase, part by part; a swapped origin; session and unlock answers don't widen it -------------------------
    with section('3. a purchase, part by part; a swapped origin; session and u'):
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        u.expect("Type visa to allow this one purchase", timeout=60)
        u.send("visa unlock\n")
        rc, res, text = finish(p)
        pid2 = res.get("purchase_id")
        active = json.load(open(os.path.join(vdir, "purchases-active.json"))) if os.path.exists(os.path.join(vdir, "purchases-active.json")) else {}
        hint = (active.get("purchases") or [{}])[0]
        check("`visa unlock` allows only this purchase (a purchase never becomes a standing grant)", rc == 0 and pid2
              and "a purchase: allowed for this one purchase only" in u.text(), text[-300:])
        check("F6: while it's open, the hub's file has the security code's length, the postal code's shape and a salted name fingerprint, "
              "never a part", hint.get("cvc_len") == 3 and hint.get("zip_shape") == "AA9 9A9" and hint.get("name", {}).get("words") == 3
              and not any(v in json.dumps(active) for v in VALUES) and stat.S_IMODE(os.stat(os.path.join(vdir, "purchases-active.json")).st_mode) == 0o600, active)
        sflag("read-text", "Subtotal $10.00\nTax $0.80\nTotal $99.00")
        n2 = len(calls())
        r = client("pay", "--purchase", pid2, "--vm", "pvm", "--field", "number")
        check("a page whose total went up after the approval (USD 12.34 -> 99.00) gets nothing more: refused, nothing typed",
              r.returncode == 2 and "over the USD 12.34 you approved" in js(r.stdout).get("reason", "") and not any(c["has_value"] for c in calls()[n2:]),
              r.stdout[-300:])
        sflag("read-text", "Subtotal $10.00\nTax $0.80\nTotal $12.34")
        n2 = len(calls())
        sflag("swap-next")
        r = client("pay", "--purchase", pid2, "--vm", "pvm", "--field", "number")
        check("a tab that moved to another site after the approval: refused at the check, nothing typed (a swapped origin)",
              r.returncode == 2 and "isn't on" in js(r.stdout).get("reason", "") and not any(c["has_value"] for c in calls()[n2:]), r.stdout[-300:])
        r = client("pay", "--purchase", pid2, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        check("...and once it's back on the site, the part is filled (the tries are counted per part)", r.returncode == 0
              and js(r.stdout).get("filled") == ["number"], r.stdout[-300:])
        r = client("pay", "--purchase", pid2, "--vm", "other", "--field", "cvc")
        check("a purchase is for its VM only", r.returncode == 2 and "is for VM pvm" in js(r.stdout).get("reason", ""), r.stdout[-200:])
        r = client("pay", "--purchase", pid2, "--vm", "pvm", "--field", "cvc", "--human")
        check("a page-mode purchase can't fill through the human-mode route", r.returncode == 2 and "page-mode Chrome" in js(r.stdout).get("reason", ""))
        r = client("pay", "--purchase", "deadbeef" * 4, "--vm", "pvm", "--field", "cvc")
        check("a key that isn't an open purchase is refused", r.returncode == 2 and "no such purchase" in js(r.stdout).get("reason", ""))
        r = client("fill", "visa", "--vm", "pvm", "--field", "text")
        check("a card can't be filled with `fill` (only a purchase sends it)", r.returncode == 2 and "secrets pay visa" in js(r.stdout).get("reason", ""))
        # F15: a policy change ends purchases approved under the old one.
        rc, out = tty([BIN, "policy", "visa", "--currency", "USD", "--max-purchase", "5"], [("Vault passphrase", PASS + "\n")])
        n3 = len(calls())
        r = client("pay", "--purchase", pid2, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        check("F15: tightening a card's policy (a USD 5 cap) ends a purchase approved before it: its next part is refused, nothing typed",
              rc == 0 and r.returncode == 2 and "changed after the purchase was approved" in js(r.stdout).get("reason", "")
              and not any(c["has_value"] for c in calls()[n3:]), (out[-200:], r.stdout[-300:]))
        rc, out = tty([BIN, "policy", "visa", "--no-caps"], [("Vault passphrase", PASS + "\n")])

    # --- 3a. a required audit sink that goes down after a purchase has started: no part goes without its own record there ----
    with section('3a. a required audit sink that goes down during a purchase'):
        srv.agents, srv.ucp = OPEN_AGENTS, {"payment": {"handlers": [{"id": "com.google.pay"}]}}
        sflag("read-text", "Total $1.00")
        rx3 = tvo.http_server(tvo.Receiver)
        procs.append(rx3)
        rc0, out0 = card_tty("sinkcard", ["--label", "Sink Card", "--pay", "agent", "--currency", "USD", "--max-purchase", "50"], number=NUMBER2)
        rc1, out1 = tty([BIN, "audit-sink", "add", "req3", "--kind", "webhook", "--url", f"http://127.0.0.1:{rx3.server_address[1]}/req3",
                         "--required"], [("Vault passphrase", PASS + "\n")])
        rx3.refuse["/req3"] = '"field":"exp"'                # it stops taking events at the second part's
        n3a = len(calls())
        r = client("pay", "sinkcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc", "--fill", "exp=#exp")
        res = js(r.stdout)
        k3a = res.get("purchase_id") or "0" * 32
        check("a required audit sink that can't be reached any more once a purchase has started: the next part isn't typed, and the "
              "answer says what was typed before it", rc0 == 0 and rc1 == 0 and r.returncode == 2 and res.get("filled") == ["number"]
              and res.get("failed", {}).get("field") == "exp" and "nothing was typed this time (filled before: number)" in res.get("reason", "")
              and "the required audit sink req3 can't be reached" in res.get("reason", "")
              and [c["value"] for c in calls()[n3a:] if c["has_value"]] == [NUMBER2], (out0[-200:], out1[-200:], r.stdout[-600:]))
        again3a = [client("pay", "--purchase", k3a, "--vm", "pvm", "--field", "exp", "--selector", "#exp") for _ in range(4)]
        held3a = len([c for c in calls()[n3a:] if c["has_value"]])
        rx3.refuse.clear()
        r = client("pay", "--purchase", k3a, "--vm", "pvm", "--field", "exp", "--selector", "#exp")
        begun = [e.get("field") for e in (json.loads(g["body"])["data"] for g in rx3.got) if e.get("op") == "begin" and e.get("use") == "pay_fill"]
        check("...nor when the part is asked for again, which isn't counted as a try of it; once the sink is back the part goes, after "
              "its record", all(x.returncode == 2 and "filled before: number" in js(x.stdout).get("reason", "") for x in again3a) and held3a == 1
              and r.returncode == 0 and js(r.stdout).get("filled") == ["number", "exp"] and begun and begun[0] == "number" and begun[-1] == "exp",
              ([x.stdout[-300:] for x in again3a], held3a, r.stdout[-300:], begun))
        client("pay", "--purchase", k3a, "--done")
        tty([BIN, "audit-sink", "remove", "req3"], [("Vault passphrase", PASS + "\n")])
        sflag("read-text", "Subtotal $10.00\nTax $0.80\nTotal $12.34")

    # --- 4. the merchant's rules: a ban, buyer-only checkout, or rules that can't be read whole ------------------------------
    with section("4. the merchant's rules: a ban, buyer-only checkout, or rule"):
        srv.agents = SHOPIFY_AGENTS
        n4, t4 = len(calls()), len(u.text())
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        j = js(r.stdout)
        check("a merchant whose /agents.md forbids scripted checkout (Shopify's words): refused (exit 2), nothing asked, nothing read "
              "from the page, and the agent is told to hand payment to the user", r.returncode == 2 and "forbids scripted checkout" in j.get("reason", "")
              and "metacomputer handoff --why payment" in j.get("handoff", "") and len(calls()) == n4 and "Type visa" not in u.text()[t4:]
              and (j.get("rules") or {}).get("shopify") is True, r.stdout[-500:])
        srv.agents = "# Agents\nPlease ask the buyer to complete checkout on our page.\n"
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F16: rules that ask for the buyer to complete checkout: refused, the agent hands payment over", r.returncode == 2
              and "buyer completing checkout" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        srv.agents = "# Agents\nYou may browse.\n" + "x" * (300 << 10) + "\nDo not script checkout forms.\n"
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F16: an /agents.md larger than the vault reads whole is \"can't tell\", never permission: an agent card refuses", r.returncode == 2
              and "can't tell" in js(r.stdout).get("reason", "") and "larger than this reads whole" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        srv.agents = "<!doctype html><html><body>Our shop</body></html>"
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F16: a web page where /agents.md should be is \"can't tell\" too: an agent card refuses", r.returncode == 2
              and "can't tell" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        srv.agents = "# Agents\nYou may browse and buy.\n"
        srv.agents_ctype = "text/html; charset=utf-8"
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        srv.agents_ctype = None
        check("F16: an answer served as a web page (Content-Type text/html), whatever its words: \"can't tell\", an agent card refuses",
              r.returncode == 2 and "can't tell" in js(r.stdout).get("reason", "") and "text/html" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        srv.agents = "# Agents\nYou may browse and buy.\n" + "\n" * 6000 + "<html><body><script>var x = 1;</script></body></html>"
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F16: a web page past the first 4 KiB of the answer (the whole body is looked at): \"can't tell\", an agent card refuses",
              r.returncode == 2 and "can't tell" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        srv.agents = b"\xff\xfe\x00rules"
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        u.expect("Type visa to allow this one purchase", timeout=60)
        t16 = u.text()
        rq16 = json.loads(client("requests", "--json").stdout or "{}").get("requests", [])
        u.send("no\n")
        finish(p)
        check("F16: an ask card at a store whose rules can't be read: the question says \"can't tell\"", "Merchant's agent rules: can't tell (its /agents.md isn't text)" in t16,
              t16[-600:])
        check("F16, F1: ...and so does what Touch ID's dialog and a passphrase approval show and sign (the request's summary), with what "
              "approving means", any("Store's agent rules: can't tell" in q.get("summary", "") and "can be charged again" in q.get("summary", "") for q in rq16), rq16)
        srv.agents = OPEN_AGENTS
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE2, "--total-selector", "#total")
        check("an agent card where the rules can't be read (no answer): refused (it fails closed; nobody is asked)", r.returncode == 2
              and "can't tell" in js(r.stdout).get("reason", ""), r.stdout[-300:])

    # --- 5. an agent card: no question within its caps; the caps hold; the spending record ------------------------------------
    with section('5. an agent card: no question within its caps; the caps hold'):
        sflag("read-text", "Total $12.00")
        t5 = len(u.text())
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        j = js(r.stdout)
        check("an agent card pays within its caps without asking (approval policy:agent, recorded as payment.authorize)",
              r.returncode == 0 and j.get("approval") == "policy:agent" and j.get("filled") == ["number"] and "Type agentcard" not in u.text()[t5:]
              and any(x.get("op") == "authorize" and x.get("approval") == "policy:agent" and x.get("event") == "payment.authorize" for x in audit_recs()),
              r.stdout[-400:])
        client("pay", "--purchase", j.get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $21.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("over its cap a purchase (USD 21.00 > 20.00): refused before anything is asked", r.returncode == 2 and "a purchase" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        sflag("read-text", "Total $13.50")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("over its cap at this store (12.00 spent + 13.50 > 25.00 a week): refused", r.returncode == 2
              and f"at {SITE}" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        sflag("read-text", "Total $9.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        held = js(r.stdout).get("purchase_id")
        sflag("read-text", "Total €5.00")
        r2 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("a total in another currency than the caps': refused (the caps can't be checked)", r2.returncode == 2 and "EUR" in js(r2.stdout).get("reason", ""),
              r2.stdout[-300:])
        sflag("read-text", "Total BHD 4.00")
        r2 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F8: a total in a currency the vault doesn't support (BHD) is refused, never read as the card's USD", r2.returncode == 2
              and "BHD" in js(r2.stdout).get("reason", "") and "USD 4.00" not in r2.stdout, r2.stdout[-300:])
        sflag("read-text", "Total 4.00")
        r2 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F8: a total with no currency at all isn't given the card's: a card with caps refuses it", r2.returncode == 2
              and "no currency" in js(r2.stdout).get("reason", ""), r2.stdout[-300:])
        sflag("read-text", "Total $4.50")
        r3 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("an open purchase holds its amount against the caps (12.00 + 9.00 open + 4.50 > 25.00 a week here)",
              r.returncode == 0 and held and r3.returncode == 2 and "used or held" in js(r3.stdout).get("reason", ""), (r.stdout[-200:], r3.stdout[-300:]))
        # F2: a fill that took the value and then reported a failure still counts.
        sflag("fail-after-value-next")
        before = spent("agentcard")
        r = client("pay", "--purchase", held or "0" * 32, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        client("pay", "--purchase", held or "0" * 32, "--done")
        check("F2: a part the VM took and then reported as failed still counts: the purchase stays in the spending record after it ends",
              r.returncode != 0 and before == "USD 12.00" and spent("agentcard") == "USD 21.00", (r.stdout[-200:], before, spent("agentcard")))
        sflag("read-text", "Total $3.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        pid_w = js(r.stdout).get("purchase_id")
        vj2 = os.path.join(vdir, "vault.json")
        subprocess.run(["chflags", "uchg", vj2])  # the vault file can't be replaced (the folder stays writable: the hub's files)
        n5 = len(calls())
        try:
            r = client("pay", "--purchase", pid_w or "0" * 32, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        finally:
            subprocess.run(["chflags", "nouchg", vj2])
        check("F2: when the spending record can't be written, the part isn't sent (refused, nothing reached the VM's fill)",
              r.returncode == 2 and "couldn't be recorded" in js(r.stdout).get("reason", "") and not any(c["has_value"] for c in calls()[n5:]), r.stdout[-300:])
        client("pay", "--purchase", pid_w or "0" * 32, "--done")
        r = client("list", "--json")
        lst = {s["name"]: s for s in json.loads(r.stdout or "{}").get("secrets", [])}
        check("list shows a card's label, policy and caps, what it spent in the period, and never a part of it (not even the last digits)",
              lst.get("agentcard", {}).get("label") == "Agent Card" and lst["agentcard"].get("pay") == "agent"
              and lst.get("visa", {}).get("fields") == ["card"] and "4242" not in r.stdout and "5556" not in r.stdout, r.stdout[-600:])

    # --- 6. payment frames and merchant limits -----------------------------------------------------------------------------
    with section('6. payment frames and merchant limits'):
        r = client("pay", "local", "--vm", "pvm", "--origin", "https://elsewhere.example", "--total-selector", "#t")
        check("a card limited to one merchant is refused elsewhere", r.returncode == 2 and "pays only at" in js(r.stdout).get("reason", ""))
        sflag("read-text", "Total $12.34")
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--frame-origin", PAYF)
        u.expect("Type visa to allow this one purchase", timeout=60)
        term = u.text()
        rq = json.loads(client("requests", "--json").stdout or "{}").get("requests", [])
        u.send("visa\n")
        rc, res, text = finish(p)
        pidf = res.get("purchase_id")
        check("F5: the question and the summary Touch ID's dialog and a passphrase approval sign both name the payment form's site",
              PAYF in term and any(PAYF in q.get("summary", "") for q in rq), (term[-600:], rq))
        longf = ["https://" + c * 40 + "." + c * 30 + ".example" for c in "abc"]      # 87 characters each: valid, and long
        n5, t5b = len(calls()), len(u.text())
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", *sum((["--frame-origin", f] for f in longf), []))
        check("F5: payment-form sites the approval can't show in full (three long ones): refused before anything is asked, never cut short",
              r.returncode == 2 and "can't show every site" in js(r.stdout).get("reason", "") and "Type visa" not in u.text()[t5b:], r.stdout[-300:])
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--frame-origin", "https://" + ("d" * 50 + ".") * 2 + "example")
        check("F5: a site address longer than an approval shows in full: refused", r.returncode == 2 and "longer than an approval can show" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", *sum((["--frame-origin", f"https://pf{i}.example"] for i in range(4)), []))
        check("F5: at most three payment-form sites", r.returncode != 0 and "Type visa" not in u.text()[t5b:], (r.returncode, r.stdout[-200:]))
        midf = ["https://" + c * 30 + "." + c * 15 + ".example" for c in "ef"]          # 62 characters each
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--frame-origin", midf[0], "--frame-origin", midf[1])
        u.expect("Type visa to allow this one purchase", timeout=60)
        rq5 = json.loads(client("requests", "--json").stdout or "{}").get("requests", [])
        u.send("no\n")
        finish(p)
        check("F5: two payment-form sites: the summary Touch ID shows and a passphrase approval signs has every site in full, "
              "within what the dialog shows, and what approving means", any(all(f in q.get("summary", "") for f in midf) and SITE in q.get("summary", "")
                                                                           and "can be charged again" in q.get("summary", "") for q in rq5)
              and not any(c["has_value"] for c in calls()[n5:]), rq5)
        sflag("move-on-fill", PAYF)
        n6 = len(calls())
        r = client("pay", "--purchase", pidf or "0" * 32, "--vm", "pvm", "--field", "number")
        sunflag("move-on-fill")
        fills6 = [c for c in calls()[n6:] if c["mode"] == "fill"]
        check("F4: a tab that moves to the payment form's own site between the check and the fill: the VM's helper refuses it as the tab "
              "(top_origins: the shop only), so the number isn't typed there", r.returncode != 0 and fills6 and all(c["top_origins"] == [SITE] for c in fills6)
              and json.loads(open(stub_log).read().splitlines()[-1]).get("top_origins") == [SITE], (r.stdout[-300:], fills6[:1]))
        sflag("no-ack")
        n7 = len(calls())
        r = client("pay", "--purchase", pidf or "0" * 32, "--vm", "pvm", "--field", "cvc")
        sunflag("no-ack")
        check("F4: a VM whose fill helper doesn't say it held the tab to the shop (an older image): refused before anything is typed",
              r.returncode == 2 and "older than purchases need" in js(r.stdout).get("reason", "") and not any(c["has_value"] for c in calls()[n7:]), r.stdout[-300:])
        client("pay", "--purchase", pidf or "0" * 32, "--done")
        sflag("read-text", "Total $3.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--frame-origin", PAYF)
        check("F5: an agent card refuses a payment form's site nobody allowed (no question would name it)", r.returncode == 2
              and "--allow-frame" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        rc, out = tty([BIN, "policy", "agentcard", "--allow-frame", PAYF], [("Vault passphrase", PASS + "\n")])
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--frame-origin", PAYF)
        check("F5: ...and allows it once the user named it for that card (policy --allow-frame, their terminal)", rc == 0 and r.returncode == 0
              and js(r.stdout).get("frame_origins") == [PAYF], (out[-200:], r.stdout[-300:]))
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")

    # --- 6a. F14: a purchase is bound to whoever started it; outside an agent session it can't be resumed ----------------
    with section('6a. F14: a purchase is bound to whoever started it'):
        # A card of its own, so what's spent elsewhere in this run doesn't decide these checks.
        rc0, out0 = card_tty("appcard", ["--label", "App Card", "--pay", "agent", "--currency", "USD", "--max-purchase", "50"], number=NUMBER2)
        sflag("read-text", "Total $1.00")
        t14 = len(u.text())
        rc, out = orphan([BIN, "pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total"], env)
        outputs.append(out)
        check("F14: outside any agent session (a process launchd adopted) a purchase that would need resuming is refused, nothing asked",
              rc == 2 and "doesn't come from an agent session" in js(out).get("reason", "") and "Type visa to allow" not in u.text()[t14:], out[-300:])
        n14 = len(calls())
        rc, out = orphan([BIN, "pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc"], env)
        k14 = js(out).get("purchase_id") or "0" * 32
        rc2, out2 = orphan([BIN, "pay", "--purchase", k14, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc"], env)
        r = client("pay", "--purchase", k14, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        rc3, out3 = orphan([BIN, "pay", "--purchase", k14, "--done"], env)
        outputs.extend([out, out2, out3])
        check("F14: ...one that names its parts fills them in its own call; its key resumes it for nobody (another process outside a "
              "session, or an agent session), but still ends it", rc == 0 and js(out).get("filled") == ["number"] and rc2 == 2
              and "can't be resumed" in js(out2).get("reason", "") and r.returncode == 2 and "can't be resumed" in js(r.stdout).get("reason", "")
              and sum(1 for c in calls()[n14:] if c["has_value"]) == 1 and rc3 == 0, (rc0, out[-300:], out2[-300:], r.stdout[-200:], out3[-200:]))
        # Codex's app server runs every conversation in one process: a purchase it starts is bound to that process.
        fakecodex = os.path.join(td, "fakecodex", "codex")
        os.makedirs(os.path.dirname(fakecodex))
        os.makedirs(os.path.join(td, "app-server"))
        rcc = subprocess.run(["cc", "-o", fakecodex, fake + ".c"], capture_output=True, text=True)
        o1, o2, o3, ready, go = (os.path.join(td, "as-" + x) for x in ("start", "fill", "done", "ready", "go"))
        script = ('"$0" pay appcard --vm pvm --origin "$1" --total-selector "#total" > "$2"; '
                  'k=$(sed -n \'s/.*"purchase_id" *: *"\\([0-9a-f]\\{32\\}\\)".*/\\1/p\' "$2"); '
                  '"$0" pay --purchase "$k" --vm pvm --field number --selector "#cc" > "$3"; : > "$5"; '
                  'n=0; while [ ! -f "$6" ] && [ $n -lt 900 ]; do sleep 0.1; n=$((n+1)); done; '
                  '"$0" pay --purchase "$k" --done > "$4"')
        ap = subprocess.Popen([fakecodex, "app-server", "/bin/sh", "-c", script, BIN, SITE, o1, o2, o3, ready, go], cwd=td, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        bgs.append(ap)
        deadline = time.time() + 90
        while not os.path.exists(ready) and ap.poll() is None and time.time() < deadline:
            time.sleep(0.1)
        rd = lambda f: open(f).read() if os.path.exists(f) else ""
        k_as = js(rd(o1)).get("purchase_id") or "0" * 32
        r = client("pay", "--purchase", k_as, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        open(go, "w").close()
        ap.wait(60)
        outputs.extend([rd(o1), rd(o2), rd(o3)])
        check("F14: a purchase Codex's app server started is bound to that app server: it fills a part and ends it, while an agent session "
              "with its key is refused", rcc.returncode == 0 and js(rd(o1)).get("ok") is True and js(rd(o2)).get("filled") == ["number"]
              and r.returncode == 2 and "another Codex app server" in js(r.stdout).get("reason", "") and js(rd(o3)).get("outcome") == "done",
              (rd(o1)[-300:], rd(o2)[-300:], r.stdout[-300:], rd(o3)[-200:]))

    # --- 6c. R15: no card part leaves until the hub for that VM has said it masks for this purchase -----------------------
    with section('6c. R15: no card part before the hub says it masks'):
        acker_on.clear()
        ackf = cardmask_lib.ack_path(vdir, "pvm") if hasattr(cardmask_lib, "ack_path") else os.path.join(vdir, "purchases-ack-pvm.json")
        if os.path.exists(ackf):
            os.remove(ackf)
        sflag("read-text", "Total $2.00")
        n15b = len(calls())
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        acker_on.set()
        check("R15: with no hub saying it has seen the purchase (so masks card details for that VM), the first part isn't sent: "
              "refused after a short wait, nothing typed", r.returncode != 0 and "hasn't confirmed it hides card details" in js(r.stdout).get("reason", "")
              and not any(c["has_value"] for c in calls()[n15b:]), r.stdout[-300:])
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")

    # --- 6d. R21: the hub's word is checked against the hub (its process, when that started, its lock, a private folder) ---
    with section('6d. R21: the hub ack is checked against the hub'):
        acker_on.clear()
        time.sleep(0.2)
        ackf = cardmask_lib.ack_path(vdir, "pvm") if hasattr(cardmask_lib, "ack_path") else os.path.join(vdir, "purchases-ack-pvm.json")
        ackd = os.path.dirname(ackf)
        os.makedirs(ackd, mode=0o700, exist_ok=True)
        sleeper = subprocess.Popen(["sleep", "120"])
        procs.append(sleeper)
        loose_lock = os.path.join(hub_lock_dir, "loose.pid")      # a lock file nobody holds, naming this process
        with open(loose_lock, "w") as f:
            f.write(json.dumps({"pid": os.getpid(), "start": my_start}))
        os.chmod(loose_lock, 0o600)
        ps_sleep = cardmask_lib.process_start(sleeper.pid)[0] if hasattr(cardmask_lib, "process_start") else None
        forms = {
            "another process": {"pid": sleeper.pid, "start": ps_sleep, "lock": hub_lock},
            "a pid used again": {"pid": os.getpid(), "start": [1, 0], "lock": hub_lock},
            "a lock nobody holds": {"pid": os.getpid(), "start": my_start, "lock": loose_lock},
            "a folder others can read": {"pid": os.getpid(), "start": my_start, "lock": hub_lock},
        }
        results21 = {}
        for form, rec in forms.items():
            forging = threading.Event()

            def forge(rec=rec, forging=forging):
                while not forging.is_set():
                    seen_ = sorted(str(h["ack"]) for h in cardmask_lib.active_purchases(vdir, "pvm") if isinstance(h.get("ack"), str))
                    try:
                        tmp = ackf + ".forge"
                        with open(tmp, "w") as f:
                            json.dump(dict(rec, v=2, vm="pvm", seen=seen_, t=time.time()), f)
                        os.chmod(tmp, 0o600)
                        os.replace(tmp, ackf)
                    except OSError:
                        pass
                    forging.wait(0.05)
            if form == "a folder others can read":
                os.chmod(ackd, 0o750)
            ft = threading.Thread(target=forge, daemon=True)
            ft.start()
            sflag("read-text", "Total $2.00")
            n21 = len(calls())
            r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
            forging.set()
            ft.join(2)
            os.chmod(ackd, 0o700)
            results21[form] = (r.returncode, js(r.stdout).get("reason", "")[:220], any(c["has_value"] for c in calls()[n21:]))
            client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        sleeper.kill()
        sleeper.wait()
        try:
            os.remove(ackf)
        except OSError:
            pass
        acker_on.set()
        check("R21: the hub's word is checked against the hub: an ack naming another live process of this user's, a process "
              "that started at another time (a pid used again), a lock nobody holds, or kept in a folder others can read is "
              "refused, nothing typed, each for its own reason", all(rc != 0 and "hasn't confirmed it hides card details" in why and not typed
                                                                    for rc, why, typed in results21.values())
              and all(w in results21.get(f, (0, "", 0))[1] for f, w in (("another process", "the hub's lock names another process"),
                                                                       ("a pid used again", "the process it names isn't running"),
                                                                       ("a lock nobody holds", "nothing holds its lock"),
                                                                       ("a folder others can read", "ack folder isn't a private folder"))),
              results21)

    # --- 6e. R27: the masks last through the whole fill and a settle margin, whenever the purchase ends -----------------
    with section('6e. R27: masks through the whole fill and a margin'):
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        slow27 = os.path.join(td, "slow-release")      # a stand-in for a slow provider check, right before a part is sent
        slowhook37 = os.path.join(td, "slow-hook")     # a stand-in for a slow wait hook inside the write to ssh
        u = start_unlock({"MCOMP_VAULT_TEST_PURCHASE_SECONDS": "8",       # purchases last 8 s in this unlock
                          "MCOMP_VAULT_TEST_SLOW_RELEASE": slow27, "MCOMP_VAULT_TEST_SLOW_HOOK": slowhook37})
        run_state["u"] = u

        def masked27(text):
            return cardmask_lib.mask_text(text, cardmask_lib.active_purchases(vdir, "pvm"))
        # A fill that outlasts its purchase: masked while it runs, and after the purchase has ended.
        sflag("read-text", "Total $2.00")
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k27 = js(r.stdout).get("purchase_id") or "0" * 32
        sflag("hold-fill")
        p = bg("pay", "--purchase", k27, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        for _ in range(200):
            if os.path.exists(os.path.join(stubdir, "holding-fill")):
                break
            time.sleep(0.1)
        held27 = os.path.exists(os.path.join(stubdir, "holding-fill"))
        time.sleep(9)                                    # past the purchase's 8 s; the fill still runs
        during27 = masked27("CVC: 123")
        sflag("release-fill")
        rc27, res27, _ = finish(p)
        time.sleep(1.5)                                  # the vault's sweep has ended the purchase
        after27 = masked27("CVC: 123")
        client("pay", "--purchase", k27, "--done")      # (ended already: its time is up; a build without that ends it here)
        # A purchase its requester ends right after a fill: still masked for the margin.
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k27b = js(r.stdout).get("purchase_id") or "0" * 32
        r2 = client("pay", "--purchase", k27b, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        client("pay", "--purchase", k27b, "--done")
        done27 = masked27("CVC: 123")
        check("R27: the hub's masks last through a whole fill and a settle margin after it: a fill still running past its purchase's "
              "time is masked while it runs and after the purchase ends, and a purchase ended right after a fill stays masked",
              held27 and rc27 == 0 and res27.get("ok") is True and r2.returncode == 0
              and all("123" not in x for x in (during27, after27, done27)), (held27, rc27, res27, during27, after27, done27))
        # A purchase whose time ends while its page is checked: its time is checked again right before the part leaves.
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k27c = js(r.stdout).get("purchase_id") or "0" * 32
        sflag("hold-check")
        n27 = len(calls())
        p = bg("pay", "--purchase", k27c, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        for _ in range(200):
            if os.path.exists(os.path.join(stubdir, "holding")):
                break
            time.sleep(0.1)
        time.sleep(9)
        sflag("release")
        rc27c, res27c, _ = finish(p)
        check("R27: a purchase whose time ends while its page is being checked sends nothing (checked again right before release)",
              rc27c != 0 and "expired" in res27c.get("reason", "") and not any(c["has_value"] for c in calls()[n27:]), (rc27c, res27c))
        # R32: its time runs out during the last slow step before the part goes (a provider's check of a computer elsewhere,
        # stood in for here by a wait right before release): nothing is sent.
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k32 = js(r.stdout).get("purchase_id") or "0" * 32
        open(slow27, "w").write("10")
        n32 = len(calls())
        try:
            r32 = client("pay", "--purchase", k32, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        finally:
            os.remove(slow27)
        check("R32: a purchase whose time runs out during the last slow step before its part goes (a provider's check, stood in "
              "for) sends nothing: its time is checked again right before the bytes are written to ssh",
              r32.returncode != 0 and "expired before its part was sent" in js(r32.stdout).get("reason", "")
              and not any(c["has_value"] for c in calls()[n32:]), r32.stdout[-300:])
        # R37: and when the time runs out after that, inside the step that writes to ssh (its wait hook's work, stood in
        # for): checked again right before the bytes are written; nothing is, and ssh is ended.
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k37 = js(r.stdout).get("purchase_id") or "0" * 32
        open(slowhook37, "w").write("10")
        n37 = len(calls())
        try:
            r37 = client("pay", "--purchase", k37, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        finally:
            os.remove(slowhook37)
        check("R37: a purchase whose time runs out inside the write to ssh (after its wait hook's work, stood in for) sends "
              "nothing: the last check is right before the bytes are written", r37.returncode != 0
              and "expired before its part was sent" in js(r37.stdout).get("reason", "") and not any(c["has_value"] for c in calls()[n37:]),
              r37.stdout[-300:])
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        u = start_unlock()
        run_state["u"] = u

    # --- 6f. R30: --done ends a purchase and takes nothing else ---------------------------------------------------------
    with section('6f. R30: pay --done takes nothing else'):
        sflag("read-text", "Total $2.00")
        n30 = len(calls())
        ra = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc", "--done")
        rb = client("pay", "--done")
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k30 = js(r.stdout).get("purchase_id") or "0" * 32
        rf = client("pay", "--purchase", k30, "--vm", "pvm", "--field", "number", "--selector", "#cc", "--done")
        ro = client("pay", "--purchase", k30, "--done", "--vm", "othervm")
        rk = client("pay", "--purchase", k30, "--done", "--vm", "pvm")
        check("R30: the vault reads --done only as `pay --purchase KEY --done [--vm its VM]`: a new purchase with --done added, "
              "--done alone and --done with a fill are refused (usage), another VM is refused, nothing is typed; its own VM ends it",
              ra.returncode == 64 and rb.returncode == 64 and rf.returncode == 64 and ro.returncode == 2
              and "is on VM pvm" in js(ro.stdout).get("reason", "") and rk.returncode == 0 and js(rk.stdout).get("outcome") == "done"
              and not any(c["has_value"] for c in calls()[n30:]),
              (ra.returncode, rb.returncode, rf.returncode, ro.returncode, ro.stdout[-200:], rk.returncode, rk.stdout[-200:]))

    # --- 6g. R33: a new unlock keeps an earlier one's masks while their window lasts -----------------------------------
    with section('6g. R33: a new unlock keeps the earlier masks'):
        active_f = os.path.join(vdir, "purchases-active.json")

        def entries33():
            try:
                return json.load(open(active_f)).get("purchases", [])
            except (OSError, ValueError):
                return []

        def mk33(e):
            return json.dumps({k: v for k, v in e.items() if k not in ("until", "ack", "filled")}, sort_keys=True)
        sflag("read-text", "Total $2.00")
        before33 = {mk33(e) for e in entries33()}
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k33 = js(r.stdout).get("purchase_id") or "0" * 32
        client("pay", "--purchase", k33, "--vm", "pvm", "--field", "cvc", "--selector", "#cvc")
        a33 = {mk33(e) for e in entries33()} - before33                    # purchase A's own entry
        u.send("\x03")                                  # lock: A's masks stay for their window
        u.wait(20)
        outputs.append(u.text())
        u = start_unlock()                               # a new unlock that buys nothing, then locks again
        run_state["u"] = u
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        after_relock = {mk33(e) for e in entries33()}
        u = start_unlock()
        run_state["u"] = u
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")      # purchase B
        kb33 = js(r.stdout).get("purchase_id") or "0" * 32
        after_b = {mk33(e) for e in entries33()}
        client("pay", "--purchase", kb33, "--done")
        # R38: however many there are: 300 entries still in their window survive the next unlock and its first write.
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        filler = [{"vm": "fillervm", "until": int(time.time()) + 45, "cvc_len": 3, "ack": f"f{i}", "n": i} for i in range(300)]
        cur = entries33()
        with open(active_f, "w") as f:
            json.dump({"v": 1, "purchases": cur + filler}, f)
        os.chmod(active_f, 0o600)
        u = start_unlock()
        run_state["u"] = u
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        kc38 = js(r.stdout).get("purchase_id") or "0" * 32
        kept38 = {e.get("n") for e in entries33() if e.get("vm") == "fillervm"}
        client("pay", "--purchase", kc38, "--done")
        check("R33: a new unlock keeps an earlier unlock's masks in the hub's file while their window lasts: after a fill, a "
              "lock, an unlock that buys nothing and locks again, then a new purchase, the first purchase's masks are still there",
              len(a33) == 1 and a33 <= after_relock and a33 <= after_b and len(after_b - a33) >= 1, (len(a33), len(after_relock), len(after_b)))
        check("R38: an unlock keeps every earlier entry still in its window, however many (300 here): none is dropped when it "
              "next writes the file", r.returncode == 0 and kept38 == set(range(300)), (r.returncode, len(kept38)))

    # --- 6b. F15: the policy is checked with the reservation, under the vault's lock --------------------------------------
    with section('6b. F15: the policy is checked with the reservation'):
        sflag("read-text", "Total $2.00")
        r = client("pay", "appcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k15 = js(r.stdout).get("purchase_id") or "0" * 32
        sflag("hold-check")
        n15 = len(calls())
        p = bg("pay", "--purchase", k15, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        for _ in range(200):
            if os.path.exists(os.path.join(stubdir, "holding")):
                break
            time.sleep(0.1)
        held = os.path.exists(os.path.join(stubdir, "holding"))
        rc15, out15 = tty([BIN, "policy", "appcard", "--max-purchase", "1"], [("Vault passphrase", PASS + "\n")])
        sflag("release")
        rc, res, text = finish(p)
        check("F15: a policy tightened after the part's own checks began (while the page was checked): the reservation, under the "
              "vault's lock, sees it and nothing is sent", r.returncode == 0 and held and rc15 == 0 and rc == 2
              and "changed after the purchase was approved" in res.get("reason", "") and not any(c["has_value"] for c in calls()[n15:]),
              (r.stdout[-200:], held, out15[-200:], text[-300:]))
        client("pay", "--purchase", k15, "--done")

    # --- 7. totals: the payable one, shown, unambiguous ------------------------------------------------------------------------
    with section('7. totals: the payable one, shown, unambiguous'):
        t12a = len(u.text())
        sflag("read-text", "Sub-total $10.00 Shipping $2.00")
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F12: \"Sub-total $10.00\" isn't the payable total (nor \"Sub total\", \"Items total\"): refused, nothing asked",
              r.returncode == 2 and "the total couldn't be read" in js(r.stdout).get("reason", "") and "Type visa" not in u.text()[t12a:], r.stdout[-300:])
        sflag("read-text", "Total $12.00\nCheckout\nTotal $12.00")        # (each on a line of its own, as a page lays them out)
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F12: two places that show a total, even the same amount: unclear, refused (the agent hands payment over)",
              r.returncode == 2 and "unclear which is the total" in js(r.stdout).get("reason", "") and "Type visa" not in u.text()[t12a:], r.stdout[-300:])
        sflag("read-text", "Total $100.00 Total savings $1.00")
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--total-label", "Total savings")
        check("F12: --total-label can't name a part of the price (\"Total savings\"): refused before anything is read or asked",
              r.returncode == 2 and "--total-label must be one of" in js(r.stdout).get("reason", "") and "Type visa" not in u.text()[t12a:], r.stdout[-300:])
        sflag("read-text", "Total $100.00\nPlace order\nTotal savings $1.00")   # (the line right after an amount may hold no amount)
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        u.expect("Type visa to allow this one purchase", timeout=60)
        t12 = u.text()
        u.send("no\n")
        finish(p)
        check("F12: page mode: \"Total $100.00 ... Total savings $1.00\" is USD 100.00, never the savings", "Pay USD 100.00 with Test Visa" in t12, t12[-500:])
        sflag("read-text", "Total $12.34")
        sflag("total-visible", "0")
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#hidden-total")
        sunflag("total-visible")
        check("F12: a total element that isn't shown on the page is refused (hidden text isn't a total)", r.returncode == 2
              and "isn't shown" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        sflag("read-text", "Total $12.00\nCheckout\nTotal $5.00")            # (a checkout action after one, a heading before the other)
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#totals")
        sflag("read-text", "Total $12.00\nApply discount\nTotal $5.00")      # ("discount" on the line before the second)
        r2 = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#totals")
        check("F12: two different amounts after \"Total\": unclear, refused, and the agent is told to hand payment over; with "
              "\"Apply discount\" between them (a part of the price on the line before the second), refused too, never read as "
              "the first", r.returncode == 2 and "different amounts" in js(r.stdout).get("reason", "") and "handoff" in js(r.stdout)
              and r2.returncode == 2 and "handoff" in js(r2.stdout), (r.stdout[-300:], r2.stdout[-300:]))
        sflag("read-text", "Total $0.00")
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F3, F12: a zero total is refused (a purchase of nothing can't pad the spending record)", r.returncode == 2 and "zero" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        # A sign that several currencies share: the caps' currency says nothing about the page's.
        rc, out = card_tty("yencard", ["--label", "Yen Card", "--pay", "agent", "--currency", "JPY", "--max-purchase", "5000"], number=NUMBER2)
        got = {}
        for txt in ("Total \u00a51,200", "Total \u00a51,200 CNY", "Total \u00a51,200 JPY"):
            sflag("read-text", txt)
            r = client("pay", "yencard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            got[txt] = (r.returncode, js(r.stdout).get("reason", ""), js(r.stdout).get("total"))
            client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        check("an agent card with caps in JPY at a page that says \u00a51,200 pays nothing: yen and yuan share the sign, and the page doesn't "
              "say which; with CNY beside it the caps can't be checked, and with JPY it pays",
              rc == 0 and got["Total \u00a51,200"][0] == 2 and "could be CNY or JPY" in got["Total \u00a51,200"][1]
              and got["Total \u00a51,200 CNY"][0] == 2 and "the total is in CNY" in got["Total \u00a51,200 CNY"][1]
              and got["Total \u00a51,200 JPY"] == (0, "", "JPY 1200"), (out[-300:], got))
        rc, out = tty([BIN, "policy", "yencard", "--no-caps"], [("Vault passphrase", PASS + "\n")])
        rc2, out2 = tty([BIN, "policy", "yencard", "--currency", "HKD", "--max-purchase", "500"], [("Vault passphrase", PASS + "\n")])
        got = {}
        for txt in ("Total $400.00", "Total $400.00 USD", "Total $400.00 HKD"):
            sflag("read-text", txt)
            r = client("pay", "yencard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            got[txt] = (r.returncode, js(r.stdout).get("reason", ""), js(r.stdout).get("total"))
            client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        check("the same with caps in HKD and a page that says $400.00, which could be US dollars",
              rc == 0 and rc2 == 0 and got["Total $400.00"][0] == 2 and "could be another dollar than the HKD" in got["Total $400.00"][1]
              and got["Total $400.00 USD"][0] == 2 and "the total is in USD" in got["Total $400.00 USD"][1]
              and got["Total $400.00 HKD"] == (0, "", "HKD 400.00"), (out[-300:], out2[-300:], got))

    # --- 7a. the caps' currency: changing it never loses a cap, nor what was spent ------------------------------------------
    with section("7a. the caps' currency: changing it never loses a cap"):
        def caps_of(name):
            r_ = client("list", "--json")
            return {x["name"]: x for x in json.loads(r_.stdout or "{}").get("secrets", [])}.get(name, {}).get("caps")

        def policy(*args):
            return tty([BIN, "policy", "capcard", *args], [("Vault passphrase", PASS + "\n")])
        rc0, out0 = card_tty("capcard", ["--label", "Cap Card", "--pay", "agent", "--currency", "USD", "--max-purchase", "50", "--max-per", "200/30d",
                                         "--merchant-max", f"{SITE}=100/30d"], number=NUMBER2)
        was = caps_of("capcard")
        rc, out = policy("--currency", "EUR", "--max-purchase", "40")
        flat = " ".join(out.split())
        check("policy --currency with only one of the caps given again changes nothing and names every other one, with what it is now",
              rc0 == 0 and rc != 0 and "--max-per" in flat and "USD 200.00 per 30 days" in flat and f"--merchant-max for {SITE}" in flat
              and "USD 100.00 per 30 days" in flat and "--no-caps" in flat and "--max-purchase (now" not in flat and was and caps_of("capcard") == was,
              (out0[-200:], out[-600:], was, caps_of("capcard")))
        rc, out = policy("--merchant-max", f"{SITE2}=10/1d")
        got = caps_of("capcard") or ""
        check("policy --merchant-max sets that store's cap and leaves another store's as it was", rc == 0
              and f"USD 100.00 per 30 days at {SITE}" in got and f"USD 10.00 per day at {SITE2}" in got and "USD 200.00 per 30 days" in got, (out[-300:], got))
        sflag("read-text", "Total $3.00")
        r = client("pay", "capcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        rc, out = policy("--currency", "EUR", "--max-purchase", "40", "--max-per", "150/30d", "--merchant-max", f"{SITE}=80/30d",
                         "--merchant-max", f"{SITE2}=9/1d")
        flat = " ".join(out.split())
        got = caps_of("capcard") or ""
        check("policy --currency with every cap given again changes them all, and says that what was spent in the old currency can't be "
              "counted, so nothing is bought until it's older than the caps' period",
              r.returncode == 0 and js(r.stdout).get("filled") == ["number"] and rc == 0 and got == "at most EUR 40.00 a purchase, EUR 150.00 per 30 days, "
              f"EUR 80.00 per 30 days at {SITE}, EUR 9.00 per day at {SITE2}" and "spent USD 3.00" in flat and "can't count" in flat,
              (r.stdout[-300:], out[-600:], got))
        sflag("read-text", "Total \u20ac5.00")
        r = client("pay", "capcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        check("a purchase within the new caps is refused while they can't count what was spent before (never as if nothing had been)",
              r.returncode == 2 and "spending in USD its caps (in EUR) can't count" in js(r.stdout).get("reason", ""), r.stdout[-400:])
        rc, out = policy("--no-caps")
        rc2, out2 = policy("--currency", "EUR", "--max-purchase", "40")
        r = client("pay", "capcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        check("a cap on each purchase alone counts nothing, so it isn't held up", rc == 0 and rc2 == 0 and "can't count" not in out2
              and r.returncode == 0 and js(r.stdout).get("total") == "EUR 5.00", (out[-200:], out2[-300:], r.stdout[-300:]))

    # --- 7b. a new number keeps the card's limits ------------------------------------------------------------------------------
    with section("7b. a new number keeps the card's limits"):
        frame = "https://pay.example"
        rc0, out0 = card_tty("keptcard", ["--label", "Kept Card", "--origin", SITE, "--single-use", "--merchant-locked", "--allow-frame", frame,
                                          "--pay", "agent", "--currency", "EUR", "--max-purchase", "20", "--max-per", "100/30d"], number=NUMBER2)
        rc, out = card_tty("keptcard", ["--replace"])
        flat = " ".join(out.split())
        check("set --kind card --replace with only a new number keeps the card's site, single use, merchant lock, payment forms, label, pay "
              "policy and caps", rc0 == rc == 0 and f'card "Kept Card" (only at {SITE}), single-use, merchant-locked, payment forms allowed without a '
              f"question: {frame}: an agent card" in flat and "; caps: at most EUR 20.00 a purchase, EUR 100.00 per 30 days." in flat, (out0[-300:], flat[-900:]))
        kept = flat.split("Kept from before:")[-1].split("(Type an option")[0] if "Kept from before:" in flat else ""
        check("...and says so, by their options", all(x in kept for x in ("--label Kept Card", f"--origin {SITE}", "--single-use", "--merchant-locked",
                                                                         f"--allow-frame {frame}", "--pay agent", "caps: at most EUR 20.00"))
              and "Allows more" not in flat, flat[-900:])
        rc, out = card_tty("keptcard", ["--replace", "--max-purchase", "50", "--allow-frame", frame, "--allow-frame", "https://other.example"])
        flat = " ".join(out.split())
        more = flat.split("Allows more than before:")[-1] if "Allows more than before:" in flat else ""
        check("...a cap raised and a payment form added are named as allowing more, with what they were; the other caps stay", rc == 0
              and "caps: at most EUR 50.00 a purchase, EUR 100.00 per 30 days (was at most EUR 20.00 a purchase, EUR 100.00 per 30 days)" in more
              and f"--allow-frame {frame}, https://other.example (was {frame})" in more, flat[-900:])
        rc, out = card_tty("keptcard", ["--replace", "--origin", SITE2])
        flat = " ".join(out.split())
        check("...with another site, the card asks again (paying without a question was said for its old site), and both are said", rc == 0
              and f"(only at {SITE2}), single-use, merchant-locked" in flat and "every purchase asks you first" in flat and "--pay ask (was agent)" in flat
              and f"--origin {SITE2} (was {SITE})" in flat, flat[-900:])
        rc, _ = card_tty("countcard", ["--label", "Count Card", "--pay", "agent", "--currency", "USD", "--max-per", "100/30d"], number=NUMBER2)
        sflag("read-text", "Total $3.00")
        r = client("pay", "countcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc")
        client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
        before = spent("countcard")
        rc2, out = card_tty("countcard", ["--replace", "--origin", SITE])
        check("what the card spent before goes on counting toward its caps after a new number", rc == rc2 == 0 and before == "USD 3.00"
              and spent("countcard") == before, (before, spent("countcard"), out[-400:]))
        rc, _ = card_tty("dinarcard", ["--label", "Dinar Card", "--currency", "KWD", "--max-purchase", "10.500"], number=NUMBER2)
        rc2, out = card_tty("dinarcard", ["--replace", "--max-purchase", "12.250"], number=NUMBER2)
        rc3, out3 = card_tty("dinarcard", ["--replace", "--max-purchase", "12.2505"], number=NUMBER2, upto=1)
        check("a cap given with the new number, without --currency, is read in the card's own: three decimals in dinars; one more is refused "
              "before the number is asked for", rc == rc2 == 0 and caps_of("dinarcard") == "at most KWD 12.250 a purchase" and rc3 != 0
              and "an amount in KWD" in out3 and "Card number" not in out3, (rc, rc2, out[-300:], caps_of("dinarcard"), rc3, out3[-300:]))

        # A single-use card's number, given to a shop that declines it, and a new one put in while that purchase is still open
        def names():
            return [x["name"] for x in json.loads(client("list", "--json").stdout or "{}").get("secrets", [])]

        def buy(name, *fill):
            r_ = client("pay", name, "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", *fill)
            return js(r_.stdout).get("purchase_id"), js(r_.stdout).get("filled"), js(r_.stdout).get("reason")

        def done(key):
            """Ends a purchase; for each of the card's that has ended, whether the card was deleted with it, as the log has it."""
            client("pay", "--purchase", key or "0" * 32, "--done")
            return [x.get("single_use_deleted") is True for x in audit_recs() if x.get("op") == "pay_end" and x.get("name") == "oncecard"]
        number = ("--fill", "number=#cc")
        rc, _ = card_tty("oncecard", ["--label", "Once Card", "--pay", "agent", "--single-use", "--currency", "USD", "--max-purchase", "20"],
                         number=NUMBER2)
        old_, used, _ = buy("oncecard", *number)
        again = buy("oncecard", *number)[2]
        rc2, _ = card_tty("oncecard", ["--replace"], number=NUMBER2)
        new_, used2, why = buy("oncecard")
        end = done(old_)
        left = names()
        check("a single-use card's new number buys at once, also while a purchase with the old one is open, and that one's end leaves it in "
              "the vault", rc == rc2 == 0 and used == ["number"] and "its one purchase has started already" in (again or "") and new_ and not why
              and end == [False] and "oncecard" in left, (used, again, new_, why, end, left))
        r = client("pay", "--purchase", new_ or "0" * 32, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        rc3, _ = tty([BIN, "policy", "oncecard", "--max-purchase", "50"], [("Vault passphrase", PASS + "\n")])
        end = done(new_)
        check("...the new number's own purchase is still its only one: its end deletes the card, also when the card's caps have changed meanwhile",
              r.returncode == rc3 == 0 and end == [False, True] and "oncecard" not in names(), (rc3, end, names(), r.stdout[-300:]))

    # --- 8. human mode: the total after its label, then the focused field ------------------------------------------------------
    with section('8. human mode: the total after its label, then the focused f'):
        sflag("human-totals", json.dumps(["total $9.99 Shipping $1.00"]))
        sflag("human-befores", json.dumps(["Items: 2  Sub-"]))
        r = client("pay", "visa", "--vm", "pvm", "--origin", SITE, "--human")
        sunflag("human-befores")
        check("F12: human mode: a \"total\" the browser shows right after \"Sub-\" isn't the payable total: refused",
              r.returncode == 2 and "the total couldn't be read" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        # The provider of a computer elsewhere is asked before every connection: this one names another computer from its second answer on.
        far, asked = os.path.join(td, "far-standin"), os.path.join(td, "far-asked")
        open(far, "w").write(f"#!/bin/sh\n[ \"$1\" = check ] || exit 0\necho asked >> {asked}\n"
                             f"if [ $(wc -l < {asked}) = 1 ]; then echo '{{\"id\": \"far-0001\"}}'; else echo '{{\"id\": \"far-9999\"}}'; fi\n")
        os.chmod(far, 0o755)
        open(os.path.join(sshdir, "computer-id"), "w").write("a" * 64 + "\n")
        rc, out = tty([BIN, "bind", "farvm", "--port", "22", "--host", "127.0.0.1", "--host-key-alias", "mcomp-farvm", "--tunnel", far,
                       "--tunnel-arg=proxy", "--tunnel-id", "far-0001", "--tunnel-check-arg=check", "--host-key-line", hostkey, "--fill-key",
                       sshdir + "/fill", "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua"],
                      [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
        n8 = len(calls())
        r = client("pay", "visa", "--vm", "farvm", "--origin", SITE, "--human")
        check("human mode: the provider of a computer elsewhere names another one by the time the total is read: refused, and it says why",
              rc == 0 and r.returncode == 2 and "isn't the one bound" in js(r.stdout).get("reason", "") and len(calls()) == n8,
              (rc, r.returncode, r.stdout[-300:]))
        sflag("human-totals", json.dumps(["Total: \n $9.99 \n Pay now", "Total savings: \n $2.00"]))     # (nodes joined as page_text does)
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--human")
        u.expect("Type visa to allow this one purchase", timeout=60)
        check("F12: human mode: the total read after \"Total\" (not \"Total savings\") in the browser's accessibility text is in the question",
              "Pay USD 9.99 with Test Visa" in u.text())
        u.send("visa\n")
        rc, res, text = finish(p)
        pid3 = res.get("purchase_id")
        n8 = len(calls())
        r = client("pay", "--purchase", pid3 or "0" * 32, "--vm", "pvm", "--field", "number", "--human")
        hc = [c for c in calls()[n8:] if c["human"]]
        check("human mode: the number goes into the focused field as keys through the desktop account, after the total is read again "
              "and a check (field card)", rc == 0 and r.returncode == 0 and [c["mode"] for c in hc] == ["total", "check", "fill"]
              and hc[2]["value"] == NUMBER and hc[2]["field"] == "card" and NUMBER not in r.stdout + r.stderr, (text[-200:], r.stdout[-300:]))
        r = client("pay", "--purchase", pid3 or "0" * 32, "--vm", "pvm", "--field", "cvc", "--human", "--selector", "#cvc")
        check("human mode takes no selector", r.returncode != 0)
        client("pay", "--purchase", pid3 or "0" * 32, "--done")

    # --- 9. Shop's CLI: only the one the user pinned, unchanged, with a clean environment; a spend request's card ------------
    with section("9. Shop's CLI: only the one the user pinned, unchanged, with"):
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        check("F9: before the user pins Shop's CLI, shop-card refuses (the vault runs no program a request names)", r.returncode == 2
              and "shop-cli set" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--shop-cli", shop_cli)
        check("F9: a request that names a program for the vault to run is refused outright", r.returncode == 64, r.stderr[-200:])
        if not runtime:
            print("SKIP  the rest of the Shop checks: no Node 22.15 or newer here (set MCOMP_TEST_NODE)")
            raise RuntimeError("no Node for the stand-in Shop CLI")
        # N2: a link that leads out of the package isn't pinned (what it leads to could change unseen).
        badpkg = os.path.join(td, "badpkg")
        shutil.copytree(shop_pkg, badpkg)
        open(os.path.join(td, "outside.mjs"), "w").write("export default 1;\n")
        os.symlink(os.path.join(td, "outside.mjs"), os.path.join(badpkg, "bin", "helper.mjs"))
        rc, out = tty([BIN, "shop-cli", "set", "--cli", os.path.join(badpkg, "bin", "shop.mjs"), "--runtime", runtime], [("Vault passphrase", PASS + "\n")])
        check("N2: a CLI package with a link out of it isn't pinned (what the link leads to isn't in the pin)", rc != 0 and "link out of the package" in out, out[-300:])
        # N4: the runtime from the script's first line (#!/usr/bin/env node: node on this terminal's PATH), the script over 256 bytes.
        auth_path = os.path.join(home, ".config", "shop-node-wasm", "credentials.json")
        rc, out = tty([BIN, "shop-cli", "set", "--cli", shop_cli], [("Vault passphrase", PASS + "\n")],
                      extra={"PATH": os.path.dirname(runtime) + ":/usr/bin:/bin"})
        check("N4, F9: shop-cli set (the user's terminal) finds the runtime from the first line of an entry script over 256 bytes, and "
              "pins it, the libraries it loads, the package's files and the one sign-in file the CLI may use",
              rc == 0 and "Pinned." in out and runtime in out and "libraries" in out and auth_path in out and os.path.getsize(shop_cli) > 256, out[-600:])
        shopflag("not-approved")
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1",
                   extra={"NODE_OPTIONS": "--require=/tmp/evil.js", "NODE_PATH": "/tmp/evil", "PATH": "/tmp/evil:/usr/bin:/bin"})
        shopflag("not-approved", on=False)
        sc = shop_calls()
        envr = sc[-1]["env"] if sc else {}
        check("F9: the pinned CLI runs with a fixed command and a clean environment: no NODE_OPTIONS, NODE_PATH or PATH of the requester's",
              sc and "NODE_OPTIONS" not in envr and "NODE_PATH" not in envr and envr.get("PATH") == "/usr/bin:/bin"
              and sc[-1]["argv"][:3] == ["spend-request", "get", "0198e63b-1234-7abc"], envr)
        run_dir = os.path.realpath(sc[-1]["cwd"]) if sc else ""
        check("N2: it runs confined: a home, temporary and working folder of its own in the vault's folder (removed afterwards), of your "
              "home only the sign-in file (SHOP_AUTH_FILE), OpenSSL's configuration off, no add-ons, and module hooks that hold what it "
              "loads to its package (Node's --import preload)",
              sc and run_dir.startswith(os.path.realpath(vdir) + "/shop-run-") and os.path.realpath(envr.get("HOME", "-")) == run_dir
              and envr.get("TMPDIR", "").startswith(envr.get("HOME", "-")) and envr.get("SHOP_AUTH_FILE") == auth_path
              and envr.get("OPENSSL_CONF") == "/dev/null" and "--no-addons" in sc[-1]["execArgv"]
              and any(x.startswith("data:text/javascript;base64,") for x in sc[-1]["execArgv"]) and not glob.glob(os.path.join(vdir, "shop-run-*")),
              (envr, sc[-1].get("cwd") if sc else None, sc[-1].get("execArgv") if sc else None))
        check("shop-card before the user approved it in Shop: no card, and Shop's own words aren't passed on", r.returncode != 0
              and "not_approved" in js(r.stdout).get("reason", "") and not glob.glob(os.path.join(vdir, "shop-run-*")), r.stdout[-300:])
        shopflag("try-planted")
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        shopflag("try-planted", on=False)
        check("N2: a module an agent planted in a node_modules folder above the package isn't loaded: the CLI is stopped before it runs "
              "any of it", r.returncode == 2 and "outside its pinned package" in js(r.stdout).get("reason", "")
              and not os.path.exists(os.path.join(td, "planted-ran")), r.stdout[-300:])
        outside = os.path.join(td, "outside")
        os.makedirs(outside, exist_ok=True)
        open(os.path.join(outside, "escape.mjs"), "w").write("export default 'OUTSIDE CODE RAN';\n")
        open(os.path.join(outside, "planted.txt"), "w").write("planted secret\n")
        shopflag("try-escapes", content=outside)
        shopflag("not-approved")                    # no card comes of it
        n1s = len(shop_calls())
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        shopflag("try-escapes", on=False)
        shopflag("not-approved", on=False)
        esc = next((c["escapes"] for c in shop_calls()[n1s:] if "escapes" in c), {})
        check("R1: the OS sandbox stops what Node's module hooks alone didn't (the re-check's reproduction): an eval worker importing a "
              "file outside the package, a child process, and a read of a file outside it are all denied, and nothing of them ran",
              len(esc) == 3 and all(str(v).startswith("DENIED") for v in esc.values()) and not os.path.exists(os.path.join(outside, "spawn-ran")), esc)
        for flag_, what_ in (("sandbox-exec", "isn't available"), ("sandbox-break", "couldn't be applied")):
            shopflag(flag_, content="/nonexistent/sandbox-exec" if flag_ == "sandbox-exec" else "")
            n1t = len(shop_calls())
            r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
            shopflag(flag_, on=False)
            check(f"R1: with sandbox-exec {'missing' if flag_ == 'sandbox-exec' else 'failing to apply its profile'}, Shop's CLI isn't run at all",
                  r.returncode == 2 and what_ in js(r.stdout).get("reason", "") and len(shop_calls()) == n1t, r.stdout[-300:])
        # R10: its network is the run's proxy, to public hosts on 443: nothing local, no Unix socket.
        mport = srv.server_address[1]
        shopflag("proxy-allow", content=f"127.0.0.1:{mport}")
        shopflag("try-network", content=json.dumps({"local_port": mport, "unix_socket": os.path.join(vdir, "vault.sock"), "other_port": port,
                                                    "allowed": f"127.0.0.1:{mport}"}))
        shopflag("not-approved")
        n10s = len(shop_calls())
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        for f_ in ("try-network", "not-approved", "proxy-allow"):
            shopflag(f_, on=False)
        netr = next((c["network"] for c in shop_calls()[n10s:] if "network" in c), {})
        check("R10: inside the sandbox, a local service (an HTTP server on 127.0.0.1) and a Unix socket (the vault's own) can't be "
              "reached; through the run's proxy, a loopback address and a private one are refused, and only the stand-in merchant the "
              "test build allows is tunnelled to", str(netr.get("directLocal", "")).startswith("DENIED") and str(netr.get("unixSocket", "")).startswith("DENIED")
              and netr.get("proxyLocal") == "403" and netr.get("proxyPrivate") == "403" and str(netr.get("proxyAllowed", "")).startswith("200 HTTP/1."), netr)
        check("R18: the proxy wants this run's secret (from HTTPS_PROXY's userinfo): without it or with another, 407; and it serves "
              "at most 8 connections at once (a ninth gets 503)", netr.get("proxyNoAuth") == "407" and netr.get("proxyBadAuth") == "407"
              and netr.get("proxyOverCap") == "503", netr)
        if os.environ.get("MCOMP_TEST_PUBLIC_NET") == "1":
            shopflag("try-public", content="https://example.com/")
            shopflag("not-approved")
            n10p = len(shop_calls())
            client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
            shopflag("try-public", on=False)
            shopflag("not-approved", on=False)
            pub = next((c["publicNet"] for c in shop_calls()[n10p:] if "publicNet" in c), "")
            check("R10 (MCOMP_TEST_PUBLIC_NET): a real HTTPS request through the proxy, as Shop's CLI makes them, reaches a public host", pub.startswith("HTTP "), pub)
        planted_lib = os.path.join(os.path.dirname(runtime), os.path.basename(node_lib or "libnode.dylib"))
        if node_lib:
            shutil.copy2(node_lib, planted_lib)
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        if os.path.exists(planted_lib):
            os.remove(planted_lib)
        check("N2: a library planted where the runtime's loader looks first (an earlier @rpath folder) isn't run: refused",
              node_lib and r.returncode == 2 and "libraries its runtime loads changed" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        shopflag("no-business-url")
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        shopflag("no-business-url", on=False)
        check("F13: an answer without the store's site isn't imported as an unrestricted card", r.returncode != 0
              and "no store site" in js(r.stdout).get("reason", "") and not glob.glob(os.path.join(vdir, "shop-run-*")), r.stdout[-300:])
        shopflag("wrong-id")
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        shopflag("wrong-id", on=False)
        check("F13: a card file for another spend request isn't imported", r.returncode != 0 and "isn't for this spend request" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        got = {}
        for named in ("/nonexistent/other.json", "", "card.json", "names-physical"):
            shopflag(*(["names-physical"] if named == "names-physical" else ["names-file", True, named]))
            r = client("shop-card", "named" + str(len(got)), "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
            shopflag("names-physical", on=False)
            shopflag("names-file", on=False)
            got[named] = (r.returncode, js(r.stdout).get("reason", ""))
        kept = [s_["name"] for s_ in json.loads(client("list", "--json").stdout or "{}").get("secrets", []) if s_["name"].startswith("named")]
        check("shop-card: an answer that names another file than the run's own (one that isn't there, too) gives no card; the same file "
              "by its folder's physical path does", got.pop("names-physical", [1])[0] == 0 and kept == ["named3"]
              and all(rc_ != 0 and "gave no card" in why_ for rc_, why_ in got.values()), (got, kept))
        for name_ in kept:
            tty([BIN, "delete", name_], [("Vault passphrase", PASS + "\n")])
        r = client("shop-card", "shopcard", "--spend-request", "0198e63b-1234-7abc", "--wait", "1")
        j = js(r.stdout)
        check("shop-card: the unlock process runs the pinned CLI with --output-file into the CLI's own folder, stores the single-use card "
              "(its store's site, its approved limit as the cap) and removes the file; nothing of the card in the output",
              r.returncode == 0 and j.get("single_use") is True and j.get("origin") == SITE and j.get("caps") == "at most USD 25.00 a purchase"
              and not glob.glob(os.path.join(vdir, "shop-run-*")) and SHOP_NUMBER not in r.stdout + r.stderr, r.stdout[-400:])
        saved = [x.get("event") for x in audit_recs() if x.get("op") == "shop_card" and x.get("result") == "ok" and x.get("name") == "shopcard"]
        check("...its record has an event of its own (payment.card)", saved == ["payment.card"], saved)
        rc, out = tty([BIN, "policy", "shopcard", "--pay", "agent"], [("Vault passphrase", PASS + "\n")])
        check("a single-use Shop card can't become an agent card", rc != 0 and "always asks" in out, out[-200:])
        sflag("read-text", "Total $30.00")
        r = client("pay", "shopcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("...over its approved limit: refused", r.returncode == 2 and "USD 25.00 a purchase" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        sflag("read-text", "Total $15.79")
        p = bg("pay", "shopcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--fill", "number=#cc", "--fill", "cvc=#cvc")
        u.expect("Type shopcard to allow this one purchase", timeout=60)
        tsc = u.text()
        u.send("shopcard\n")
        rc, res, text = finish(p)
        r = client("pay", "shopcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("its one purchase fills it (still asking you; no reusable-card line for a single-use card); a second purchase is refused",
              rc == 0 and res.get("filled") == ["number", "cvc"] and r.returncode == 2 and "single-use" in js(r.stdout).get("reason", "")
              and "a reusable card can be charged again" not in tsc[-900:], (text[-300:], r.stdout[-200:]))
        client("pay", "--purchase", res.get("purchase_id") or "0" * 32, "--done")
        r = client("list", "--json")
        check("...and when that purchase ends the single-use card is deleted from the vault", r.returncode == 0
              and "shopcard" not in [s["name"] for s in json.loads(r.stdout).get("secrets", [])]
              and any(x.get("op") == "pay_end" and x.get("single_use_deleted") is True for x in audit_recs()))

    # --- 10. Shop checkouts: through the pinned CLI, bound to the checkout that was approved --------------------------------
    with section('10. Shop checkouts: through the pinned CLI, bound to the che'):
        self_sh = os.path.join(td, "mc-self")
        open(self_sh, "w").write(f"#!/bin/sh\n[ \"$1\" = secrets ] && shift\nexec {BIN} \"$@\"\n")
        os.chmod(self_sh, 0o755)
        inst = os.path.join(td, "instrument.json")
        open(inst, "w").write(json.dumps({"id": "instrument-a", "handler_id": "shop_pay", "type": "shop_pay"}))
        senv = dict(env, MCOMP_SHOP_CLI=shop_cli, MCOMP_SELF=self_sh, MCOMP_VM_NAME="pvm", PATH=os.path.dirname(runtime or "/x") + ":" + env["PATH"])
        shopflag("gets", content="0")
        r = subprocess.run([sys.executable, os.path.join(LAB, "payments", "shop", "shop.py"), "complete", "gid://shopify/Checkout/abc123?key=k1",
                            "--shop", "stand-in-store.example", "--instrument", "@" + inst, "--account", "myshop"],
                           capture_output=True, text=True, env=senv, timeout=180)
        outputs.append(r.stdout + r.stderr)
        j = js(r.stdout)
        sc = shop_calls()
        check("metacomputer shop complete: the vault reads the checkout, approves it under the shop entry's policy, reads it again, and "
              "completes it once with the instrument on stdin; the account's details never printed", r.returncode == 0
              and j.get("outcome") == "completed" and j.get("order") == "#1042" and j.get("total") == "USD 15.79"
              and [c["argv"][:2] for c in sc[-3:]] == [["checkout", "get"], ["checkout", "get"], ["checkout", "complete"]]
              and "instrument-a" in sc[-1]["stdin"] and "never-print" not in r.stdout + r.stderr
              and any(x.get("route") == "shop" and x.get("outcome") == "completed" for x in audit_recs()), (r.stdout[-400:], r.stderr[-300:]))
        shopflag("reprice-after-first")
        shopflag("gets", content="0")
        n10 = len(shop_calls())
        r = client("shop-complete", "gid://shopify/Checkout/abc124", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst,
                   "--account", "myshop")
        shopflag("reprice-after-first", on=False)
        check("F11: a checkout repriced while it was being approved is refused at the second read; complete is never run",
              r.returncode == 2 and "changed" in js(r.stdout).get("reason", "") and not any(c["argv"][:2] == ["checkout", "complete"] for c in shop_calls()[n10:]),
              r.stdout[-300:])
        open(os.path.join(td, "other-inst.json"), "w").write(json.dumps({"id": "instrument-z", "handler_id": "shop_pay", "type": "shop_pay"}))
        r = client("shop-complete", "gid://shopify/Checkout/abc125", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument",
                   os.path.join(td, "other-inst.json"))
        check("F11: an instrument the checkout doesn't offer is refused", r.returncode == 2 and "isn't one this checkout offers" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        shopflag("checkout-total", content="2100")
        r = client("shop-complete", "gid://shopify/Checkout/abc126", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst,
                   "--account", "myshop")
        shopflag("checkout-total", on=False)
        check("...over the shop entry's cap (21.00 > 20.00): refused", r.returncode == 2 and "a purchase" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        shopflag("checkout-status", content="requires_escalation")
        r = subprocess.run([sys.executable, os.path.join(LAB, "payments", "shop", "shop.py"), "complete", "gid://shopify/Checkout/abc127",
                            "--shop", "stand-in-store.example", "--instrument", "@" + inst], capture_output=True, text=True, env=senv, timeout=120)
        shopflag("checkout-status", on=False)
        check("a checkout that needs the buyer: nothing is approved or completed, the link and the handoff are given", r.returncode == 2
              and js(r.stdout).get("continue_url", "").startswith("https://") and "handoff --why payment" in js(r.stdout).get("handoff", ""), r.stdout[-300:])
        r = subprocess.run([sys.executable, os.path.join(LAB, "payments", "shop", "shop.py"), "status", "--json"], capture_output=True, text=True, env=senv, timeout=60)
        check("metacomputer shop status: installed and signed in, without the account's details", js(r.stdout).get("signed_in") is True
              and "never-print" not in r.stdout, r.stdout[-200:])
        # N5: a fraction in the checkout that changed between the reads (a line item's quantity 1.1, then 1.9).
        shopflag("requantity-after-first")
        shopflag("gets", content="0")
        n5s = len(shop_calls())
        r = client("shop-complete", "gid://shopify/Checkout/n5", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "myshop")
        shopflag("requantity-after-first", on=False)
        check("N5: a checkout whose line item's quantity changed from 1.1 to 1.9 between the reads (numbers compared exactly, the whole "
              "checkout): refused, complete never run", r.returncode == 2 and "changed" in js(r.stdout).get("reason", "")
              and not any(c["argv"][:2] == ["checkout", "complete"] for c in shop_calls()[n5s:]), r.stdout[-300:])
        shopflag("requantity-big")
        shopflag("gets", content="0")
        n5b = len(shop_calls())
        r = client("shop-complete", "gid://shopify/Checkout/n5b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "myshop")
        shopflag("requantity-big", on=False)
        check("N5: two integers past 64 bits (18446744073709551616, then ...617) compared by their text, never rounded through a "
              "floating-point number: refused, complete never run", r.returncode == 2 and "changed" in js(r.stdout).get("reason", "")
              and not any(c.get("argv", [])[:2] == ["checkout", "complete"] for c in shop_calls()[n5b:]), r.stdout[-300:])
        shopflag("instrument-big")
        shopflag("gets", content="0")
        bigi = os.path.join(td, "instrument-big.json")
        open(bigi, "w").write('{"id":"instrument-a","handler_id":"shop_pay","type":"shop_pay","n":18446744073709551617}')
        r = client("shop-complete", "gid://shopify/Checkout/n5i", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", bigi, "--account", "myshop")
        shopflag("instrument-big", on=False)
        check("N5: the instrument is matched by its exact text too: one whose number differs past 64 bits from the one offered is refused",
              r.returncode == 2 and "isn't one this checkout offers" in js(r.stdout).get("reason", ""), r.stdout[-300:])
        # N6, F15: a policy tightened while the approval waited.
        rc, out = tty([BIN, "set", "askshop", "--kind", "shop", "--label", "Ask Shop", "--currency", "USD", "--max-purchase", "50"], [("Vault passphrase", PASS + "\n")])
        shopflag("gets", content="0")
        n6s = len(shop_calls())
        p = bg("shop-complete", "gid://shopify/Checkout/n6", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "askshop")
        u.expect("Type askshop to allow this one purchase", timeout=60)
        rc6, out6 = tty([BIN, "policy", "askshop", "--max-purchase", "1"], [("Vault passphrase", PASS + "\n")])
        u.send("askshop\n")
        rc, res, text = finish(p)
        check("N6, F15: a shop entry's policy tightened while its approval waited (a USD 1 cap): the approval completes nothing",
              rc6 == 0 and rc == 2 and "changed after the purchase was approved" in res.get("reason", "")
              and not any(c["argv"][:2] == ["checkout", "complete"] for c in shop_calls()[n6s:]), (out6[-200:], text[-300:]))
        # N7: what Shop says it charged, checked after the completion.
        rc, out = tty([BIN, "set", "n7shop", "--kind", "shop", "--label", "N7 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        shopflag("complete-total", content="1700")
        shopflag("gets", content="0")
        r = client("shop-complete", "gid://shopify/Checkout/n7a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "n7shop")
        shopflag("complete-total", on=False)
        j = js(r.stdout)
        check("N7: Shop reports a higher charge than approved (17.00, not 15.79): said plainly (outcome, charged, unverified, a warning), "
              "and the extra goes in the spending record (17.00 in the period)", r.returncode == 0 and j.get("outcome") == "completed_with_a_higher_total"
              and j.get("charged") == "USD 17.00" and j.get("verified") is False and "check the order in Shop" in j.get("warning", "")
              and spent("n7shop") == "USD 17.00", (r.stdout[-400:], spent("n7shop")))
        shopflag("complete-no-total")
        shopflag("gets", content="0")
        r = client("shop-complete", "gid://shopify/Checkout/n7b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "n7shop")
        shopflag("complete-no-total", on=False)
        check("N7: Shop's answer without what it charged: completed but unverified, with a warning", r.returncode == 0
              and js(r.stdout).get("outcome") == "completed_unverified" and js(r.stdout).get("verified") is False, r.stdout[-300:])
        tty([BIN, "spend-resolve", "n7shop"], [("Vault passphrase", PASS + "\n")])      # (R17: it stays unsettled until then)
        shopflag("complete-currency", content="EUR")
        shopflag("gets", content="0")
        r = client("shop-complete", "gid://shopify/Checkout/n7c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "n7shop")
        shopflag("complete-currency", on=False)
        shopflag("gets", content="0")
        r2 = client("shop-complete", "gid://shopify/Checkout/n7d", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "n7shop")
        check("N7: a charge in another currency than approved (EUR, not USD): unverified, said; it goes in the spending record, and the "
              "entry's caps (which can't count it) refuse further purchases until it ages out", r.returncode == 0
              and js(r.stdout).get("outcome") == "completed_in_another_currency" and js(r.stdout).get("charged") == "EUR 15.79"
              and r2.returncode == 2 and "spending in EUR" in js(r2.stdout).get("reason", ""), (r.stdout[-300:], r2.stdout[-300:]))
        # R6: two currencies for one charge never verify, whichever comes first.
        rc, out = tty([BIN, "set", "r6shop", "--kind", "shop", "--label", "R6 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        shopflag("complete-total", content="1000")
        shopflag("complete-total-currency", content="EUR")
        shopflag("gets", content="0")
        r = client("shop-complete", "gid://shopify/Checkout/r6", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r6shop")
        shopflag("complete-total", on=False)
        shopflag("complete-total-currency", on=False)
        check("R6: Shop's answer names USD for the charge and EUR on its total: reported as unverified, never verified",
              r.returncode == 0 and js(r.stdout).get("outcome") == "completed_unverified" and js(r.stdout).get("verified") is False
              and "conflicting currencies" in js(r.stdout).get("warning", ""), r.stdout[-400:])
        # R7: extra spending the vault can't record blocks the entry until it's recorded; never undercounted.
        rc, out = tty([BIN, "set", "r7shop", "--kind", "shop", "--label", "R7 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        shopflag("complete-total", content="1700")
        shopflag("hold-complete")
        shopflag("gets", content="0")
        p = bg("shop-complete", "gid://shopify/Checkout/r7a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r7shop")
        for _ in range(300):
            if os.path.exists(os.path.join(shopdata, "holding-complete")):
                break
            time.sleep(0.1)
        os.chmod(vdir, 0o500)
        try:
            shopflag("release-complete")
            rc, res, text = finish(p)
            shopflag("complete-total", on=False)
            shopflag("gets", content="0")
            r2 = client("shop-complete", "gid://shopify/Checkout/r7b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r7shop")
        finally:
            os.chmod(vdir, 0o700)
        shopflag("gets", content="0")
        r3 = client("shop-complete", "gid://shopify/Checkout/r7c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r7shop")
        check("R7: Shop charged more (17.00 > 15.79) while the vault couldn't be written: said (spending_recorded false), the entry's "
              "next purchase refused until it's recorded, then recorded and counted once the vault can be written (USD 32.79 in the period)",
              rc == 0 and res.get("spending_recorded") is False and "couldn't be recorded" in res.get("warning", "")
              and r2.returncode == 2 and ("couldn't be recorded in the vault yet" in js(r2.stdout).get("reason", "") or "isn't settled yet" in js(r2.stdout).get("reason", ""))
              and r3.returncode == 0 and spent("r7shop") == "USD 32.79", (text[-400:], r2.stdout[-300:], r3.stdout[-300:], spent("r7shop")))
        # R8: a record in spend-pending.jsonl the vault can't verify never lowers spending, and blocks until the user checks.
        rc, out = tty([BIN, "set", "r8shop", "--kind", "shop", "--label", "R8 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        vj = os.path.join(vdir, "vault.json")
        pend = os.path.join(vdir, "spend-pending.jsonl")
        shopflag("complete-total", content="1700")
        shopflag("hold-complete")
        shopflag("gets", content="0")
        p = bg("shop-complete", "gid://shopify/Checkout/r8a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r8shop")
        for _ in range(300):
            if os.path.exists(os.path.join(shopdata, "holding-complete")):
                break
            time.sleep(0.1)
        subprocess.run(["chflags", "uchg", vj])                # the vault file can't be replaced: the outcome goes to the pending file
        try:
            shopflag("release-complete")
            rc8, res8, text8 = finish(p)
        finally:
            subprocess.run(["chflags", "nouchg", vj])
        shopflag("complete-total", on=False)
        plines = [l for l in (open(pend).read().splitlines() if os.path.exists(pend) else []) if l.strip()]
        card_id = next((json.loads(l).get("card") for l in plines), None)
        before8 = spent("r8shop")
        with open(pend, "a") as f:                             # an agent, as you, forges one with a negative amount
            f.write(json.dumps({"card": card_id, "origin": "https://stand-in-store.example", "amount": -100000, "currency": "USD",
                                "t": time.time(), "purchase": "forged-r8"}) + "\n")
        shopflag("gets", content="0")
        r2 = client("shop-complete", "gid://shopify/Checkout/r8b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r8shop")
        after8 = spent("r8shop")
        check("R8: a forged pending record (an observed card id, a negative amount) is never imported: purchases are refused until you "
              "check the file, spending isn't lowered, the genuine MAC'd record is recorded, and the rejection is in the audit log",
              rc8 == 0 and card_id and r2.returncode == 2 and "can't verify" in js(r2.stdout).get("reason", "") and before8 == "USD 15.79"
              and after8 == "USD 17.00" and any(x.get("event") == "payment.pending_rejected" for x in audit_recs()),
              (text8[-200:], before8, after8, r2.stdout[-300:]))
        rc, out = tty([BIN, "spend-resolve", "--discard-pending"], [("Vault passphrase", PASS + "\n")])
        shopflag("gets", content="0")
        r3 = client("shop-complete", "gid://shopify/Checkout/r8c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r8shop")
        check("R8: ...and once you drop what can't be verified (spend-resolve --discard-pending, your terminal), purchases go on",
              rc == 0 and r3.returncode == 0 and spent("r8shop") == "USD 32.79", (out[-200:], r3.stdout[-300:], spent("r8shop")))
        # R11: an unsettled completion blocks its entry across a restart, until it's settled.
        rc, out = tty([BIN, "set", "r11shop", "--kind", "shop", "--label", "R11 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        shopflag("complete-total", content="1700")
        shopflag("hold-complete")
        shopflag("gets", content="0")
        p = bg("shop-complete", "gid://shopify/Checkout/r11a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r11shop")
        for _ in range(300):
            if os.path.exists(os.path.join(shopdata, "holding-complete")):
                break
            time.sleep(0.1)
        os.chmod(vdir, 0o500)                                  # neither the vault nor the pending file can be written
        try:
            shopflag("release-complete")
            finish(p)
        finally:
            os.chmod(vdir, 0o700)
        shopflag("complete-total", on=False)
        u.send("\x03")                                        # the vault locks; a new unlock starts with nothing in memory
        u.wait(20)
        outputs.append(u.text())
        u = start_unlock()
        run_state["u"] = u
        shopflag("gets", content="0")
        r2 = client("shop-complete", "gid://shopify/Checkout/r11b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r11shop")
        rc, out = tty([BIN, "spend-resolve", "r11shop", "--extra", "1.21"], [("Vault passphrase", PASS + "\n")])
        shopflag("gets", content="0")
        r3 = client("shop-complete", "gid://shopify/Checkout/r11c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r11shop")
        check("R11: a completion whose outcome couldn't be written still blocks its entry after the vault locks and unlocks again (the "
              "block was sealed in the vault with the reservation), until you settle it (spend-resolve NAME --extra, your terminal)",
              r2.returncode == 2 and "isn't settled yet" in js(r2.stdout).get("reason", "") and rc == 0 and r3.returncode == 0
              and spent("r11shop") == "USD 32.79", (r2.stdout[-300:], out[-200:], r3.stdout[-300:], spent("r11shop")))
        # R17: an outcome nobody can read settles nothing.
        rc, out = tty([BIN, "set", "r17shop", "--kind", "shop", "--label", "R17 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])
        shopflag("complete-garbage")
        shopflag("gets", content="0")
        r1 = client("shop-complete", "gid://shopify/Checkout/r17a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r17shop")
        shopflag("complete-garbage", on=False)
        shopflag("gets", content="0")
        r2 = client("shop-complete", "gid://shopify/Checkout/r17b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r17shop")
        check("R17: a completion whose answer can't be read (Shop may have charged anything) leaves its entry blocked: the next "
              "purchase is refused until a definite outcome or spend-resolve", r2.returncode == 2 and "isn't settled yet" in js(r2.stdout).get("reason", "")
              and "spend-resolve" in js(r1.stdout).get("warning", "") + js(r1.stdout).get("reason", ""), (r1.stdout[-300:], r2.stdout[-300:]))
        tty([BIN, "spend-resolve", "r17shop"], [("Vault passphrase", PASS + "\n")])
        # R24: only Shop's own "nothing was sent" codes settle a completion as failed; any other failure stays unknown.
        rc, out = tty([BIN, "set", "r24shop", "--kind", "shop", "--label", "R24 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "500/7d"], [("Vault passphrase", PASS + "\n")])
        r24 = {}
        for n_, env_ in (("bare", '{"ok":false}'), ("transport", '{"ok":false,"v":1,"error":{"code":"transport","retryable":true}}'),
                         ("not completed", '{"ok":false,"v":1,"error":{"code":"not_completed"}}'),
                         ("unknown code", '{"ok":false,"v":1,"error":{"code":"payment_declined_maybe"}}'),
                         ("nothing sent", '{"ok":false,"v":1,"error":{"code":"invalid_input","message":"bad instrument"}}')):
            shopflag("complete-envelope", content=env_)
            shopflag("gets", content="0")
            ra = client("shop-complete", "gid://shopify/Checkout/r24" + n_[:3], "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r24shop")
            shopflag("complete-envelope", on=False)
            shopflag("gets", content="0")
            rb = client("shop-complete", "gid://shopify/Checkout/r24b" + n_[:3], "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r24shop")
            r24[n_] = (js(ra.stdout).get("outcome"), rb.returncode, "isn't settled yet" in js(rb.stdout).get("reason", ""))
            if r24[n_][2]:
                tty([BIN, "spend-resolve", "r24shop"], [("Vault passphrase", PASS + "\n")])
        check("R24: a completion that fails with a bare {\"ok\":false}, a transport error, a checkout not completed or a code Shop's CLI "
              "doesn't use for \"nothing sent\" settles nothing (the next purchase waits for spend-resolve); only its own refusal "
              "before sending (invalid_input) settles it as failed", all(r24[k][0] == "not_confirmed" and r24[k][2] for k in
                                                                       ("bare", "transport", "not completed", "unknown code"))
              and r24["nothing sent"][0] == "failed" and r24["nothing sent"][1] == 0 and not r24["nothing sent"][2], r24)
        # R16: settlement is by the reservation's own id: a genuine record of an earlier attempt can't settle a later one.
        rc, out = tty([BIN, "set", "r16shop", "--kind", "shop", "--label", "R16 Shop", "--pay", "agent", "--currency", "USD", "--max-purchase", "100",
                       "--max-per", "200/7d"], [("Vault passphrase", PASS + "\n")])

        def held_completion(total, ck):
            shopflag("complete-total", content=total)
            shopflag("hold-complete")
            shopflag("gets", content="0")
            pp = bg("shop-complete", ck, "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r16shop")
            for _ in range(300):
                if os.path.exists(os.path.join(shopdata, "holding-complete")):
                    break
                time.sleep(0.1)
            subprocess.run(["chflags", "uchg", vj])
            try:
                shopflag("release-complete")
                out_ = finish(pp)
            finally:
                subprocess.run(["chflags", "nouchg", vj])
                shopflag("complete-total", on=False)
            return out_
        held_completion("1579", "gid://shopify/Checkout/r16")         # an attempt that charged what was approved
        saved16 = open(pend).read() if os.path.exists(pend) else ""
        held_completion("1900", "gid://shopify/Checkout/r16")         # the same checkout again, charged 3.21 more
        open(pend, "w").write(saved16)                                # the first attempt's genuine record, replayed
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        u = start_unlock()
        run_state["u"] = u
        shopflag("gets", content="0")
        r2 = client("shop-complete", "gid://shopify/Checkout/r16c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst, "--account", "r16shop")
        check("R16: a genuine record of an earlier attempt at the same checkout, replayed after a restart, doesn't settle the later one "
              "(settlement names the reservation's own id): the entry stays blocked", saved16.strip() != ""
              and r2.returncode == 2 and "isn't settled yet" in js(r2.stdout).get("reason", ""), (saved16[:120], r2.stdout[-300:]))
        tty([BIN, "spend-resolve", "r16shop", "--extra", "3.21"], [("Vault passphrase", PASS + "\n")])
        ends = {}
        for x in audit_recs():
            if x.get("op") == "pay" and x.get("route") == "shop" and x.get("outcome"):
                ends.setdefault(x["outcome"], set()).add(x.get("event"))
        check("a Shop checkout ends with a payment.end record that has its outcome and its total, whatever came of it: completed, for more than "
              "was approved, in another currency, unverified, not confirmed, failed", set(ends) == {
                  "completed", "completed_with_a_higher_total", "completed_in_another_currency", "completed_unverified", "not_confirmed", "failed"}
              and all(v == {"payment.end"} for v in ends.values()) and all(x.get("total") for x in audit_recs() if x.get("event") == "payment.end"), ends)
        with open(shop_cli, "a") as f:
            f.write("\n// changed after it was pinned\n")
        r = client("shop-card", "shopcard2", "--spend-request", "0198e63b-1234-7abd", "--wait", "1")
        check("F9: a pinned CLI whose files changed afterwards isn't run", r.returncode == 2 and "changed since it was pinned" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])
        # N2: the runtime's own library changed after the pin.
        if node_lib:
            os.chmod(node_lib, 0o644)
            with open(node_lib, "ab") as f:
                f.write(b"\0changed")
        r = client("shop-card", "shopcard3", "--spend-request", "0198e63b-1234-7abe", "--wait", "1")
        check("N2: a library the runtime loads that changed after the pin isn't run", node_lib and r.returncode == 2
              and "libraries its runtime loads changed" in js(r.stdout).get("reason", ""), r.stdout[-300:])

    # --- 11. AP2 mandates ----------------------------------------------------------------------------------------------------
    with section('11. AP2 mandates'):
        r = client("ap2", "key")
        check("ap2 key before ap2 init: says the user makes the key", r.returncode != 0 and "ap2 init" in r.stdout + r.stderr)
        rc, out = tty([BIN, "ap2", "init"], [("Vault passphrase", PASS + "\n")])
        check("ap2 init (the user, in their own terminal): prints the public key", rc == 0 and '"kty":"EC"' in out.replace(" ", "") and "Few merchants accept AP2" in out, out[-300:])
        r = client("ap2", "key", "--json")
        jwk = js(r.stdout)
        check("ap2 key: the public JWK with its thumbprint as kid", r.returncode == 0 and jwk.get("crv") == "P-256" and jwk.get("kid"), r.stdout[-300:])
        checkout_payload = {"order_id": "o-1", "merchant": {"id": "m-1", "name": "Demo Merchant", "website": SITE},
                            "totals": [{"type": "subtotal", "amount": 1800}, {"type": "total", "amount": 1950}], "currency": "USD"}
        head = b64u(b'{"alg":"ES256","typ":"JWT"}')
        cjwt = head + "." + b64u(json.dumps(checkout_payload).encode()) + "." + b64u(b"merchant-signature-stand-in")
        cfile = os.path.join(td, "checkout.jwt")
        open(cfile, "w").write(cjwt)
        p = bg("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", cfile)
        u.expect("Type visa to allow this one purchase", timeout=60)
        term = u.text()
        u.send("visa\n")
        rc, res, text = finish(p)
        ok_ap2 = rc == 0 and res.get("ok") is True and "Sign AP2 checkout and payment mandates for USD 19.50 to Demo Merchant" in term
        cm, pm = res.get("checkout_mandate", ""), res.get("payment_mandate", "")
        detail = ""
        try:
            h1, p1, d1, si1, sig1 = sd_parts(cm)
            h2, p2, d2, si2, sig2 = sd_parts(pm)
            elem1 = d1[p1["delegate_payload"][0]["..."]][1]
            elem2 = d2[p2["delegate_payload"][0]["..."]][1]
            cj = next(v for k, v in d1.items() if k in elem1.get("_sd", []))
            chash = b64u(hashlib.sha256(cjwt.encode()).digest())
            ok_ap2 = ok_ap2 and h1 == {"alg": "ES256", "kid": jwk["kid"]} and p1.get("_sd_alg") == "sha-256" and es256_verify(jwk, si1, sig1) and es256_verify(jwk, si2, sig2)
            ok_ap2 = ok_ap2 and elem1["vct"] == "mandate.checkout.1" and elem1["checkout_hash"] == chash and cj[1:] == ["checkout_jwt", cjwt]
            ok_ap2 = ok_ap2 and elem2["vct"] == "mandate.payment.1" and elem2["transaction_id"] == chash and elem2["payment_amount"] == {"amount": 1950, "currency": "USD"}
            ok_ap2 = ok_ap2 and elem2["payee"] == {"id": "m-1", "name": "Demo Merchant", "website": SITE} and elem2["payment_instrument"]["type"] == "card"
            ok_ap2 = ok_ap2 and elem2["payment_instrument"]["description"] == "Test Visa" and elem1["exp"] - elem1["iat"] == 900
            ok_ap2 = ok_ap2 and not any(v in cm + pm for v in VALUES)
            f10_risk = elem2.get("risk_data") == {"checkout_signature_verified": False, "approved_by": "user"}
        except Exception as e:      # noqa: BLE001
            ok_ap2, f10_risk, detail = False, False, repr(e)
        check("ap2 sign: after the approval (the merchant's checkout total in the question), a Checkout Mandate (mandate.checkout.1: the "
              "checkout JWT as a disclosure, its hash) and a Payment Mandate (mandate.payment.1: payee, USD 19.50 in minor units, the card "
              "by label), each an SD-JWT signed ES256 with the vault's key (checked with openssl), no card part in either", ok_ap2, detail or text[-500:])
        check("F10: the payment mandate says the merchant's signature on the checkout wasn't verified (AP2's risk_data), and who approved it",
              f10_risk and res.get("checkout_signature_verified") is False, detail)
        sdk_py, sdk_path = os.environ.get("MCOMP_AP2_SDK_PYTHON"), os.environ.get("MCOMP_AP2_SDK_PATH")
        if sdk_py and sdk_path and cm:
            code = ("import json,sys\nsys.path.insert(0, sys.argv[1])\nfrom jwcrypto.jwk import JWK\nfrom ap2.sdk.sdjwt import sd_jwt\n"
                    "k = JWK(**{x: v for x, v in json.loads(sys.argv[2]).items() if x in ('kty','crv','x','y','kid')})\n"
                    "for t in sys.argv[3:]:\n    p = sd_jwt.verify(t, k)\n    print(json.dumps(p['delegate_payload'][0]['vct']))\n")
            r = subprocess.run([sdk_py, "-I", "-c", code, sdk_path, json.dumps(jwk), cm, pm], capture_output=True, text=True, timeout=120)
            check("AP2's own SDK verifies both mandates (ap2.sdk.sdjwt.sd_jwt.verify with the vault's public key)",
                  r.returncode == 0 and r.stdout.split() == ['"mandate.checkout.1"', '"mandate.payment.1"'], (r.stdout[-300:], r.stderr[-600:]))
        else:
            print("SKIP AP2 SDK verification (set MCOMP_AP2_SDK_PYTHON and MCOMP_AP2_SDK_PATH)")
        r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", cfile)
        check("F10: one checkout, one signature: the same checkout again is refused", r.returncode == 2 and "signed already" in js(r.stdout).get("reason", ""),
              r.stdout[-300:])

        def jwt_with(payload, header=b'{"alg":"ES256"}'):
            return b64u(header) + "." + b64u(json.dumps(payload).encode() if isinstance(payload, dict) else payload) + "." + b64u(b"sig")
        bad_cases = [("alg none", jwt_with(dict(checkout_payload, order_id="o-2"), b'{"alg":"none"}')),
                     ("no merchant", jwt_with({k: v for k, v in dict(checkout_payload, order_id="o-3").items() if k != "merchant"})),
                     ("two payable totals", jwt_with(dict(checkout_payload, order_id="o-4", totals=[{"type": "total", "amount": 1950}, {"type": "total", "amount": 50}]))),
                     ("totals that disagree", jwt_with(dict(checkout_payload, order_id="o-5", total_price=1.00))),
                     ("a field twice", jwt_with(b'{"order_id":"o-6","currency":"USD","currency":"EUR","merchant":{"id":"m-1","name":"D","website":"' + SITE.encode()
                                                + b'"},"totals":[{"type":"total","amount":100}]}')),
                     ("no checkout id", jwt_with({k: v for k, v in checkout_payload.items() if k != "order_id"}))]
        refusals = {}
        t10 = len(u.text())
        for what, tok in bad_cases:
            r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=tok)
            refusals[what] = (r.returncode, js(r.stdout).get("reason", "")[:80])
        check("F10: AP2 refuses a checkout with alg none, no merchant, two payable totals, totals that disagree, a field given twice, or "
              "no checkout id, before anything is asked", all(rc_ == 2 and "not allowed" not in why_ for rc_, why_ in refusals.values())
              and "Type visa to allow" not in u.text()[t10:], refusals)
        site_b = SITE.encode()
        nested = [("merchant.website twice", jwt_with(b'{"order_id":"o-9","currency":"USD","merchant":{"id":"m-1","name":"D","website":"' + site_b
                                                       + b'","website":"https://evil.example"},"totals":[{"type":"total","amount":100}]}')),
                  ("a total's amount twice", jwt_with(b'{"order_id":"o-10","currency":"USD","merchant":{"id":"m-1","name":"D","website":"' + site_b
                                                       + b'"},"totals":[{"type":"total","amount":100,"amount":1}]}')),
                  ("expired", jwt_with(dict(checkout_payload, order_id="o-11", exp=1000))),
                  ("addressed to someone else", jwt_with(dict(checkout_payload, order_id="o-12", aud="another-buyer-key")))]
        t10b = len(u.text())
        nref = {}
        for what, tok in nested:
            r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=tok)
            nref[what] = (r.returncode, js(r.stdout).get("reason", "")[:90])
        check("F10: AP2 also refuses a field given twice deeper in (merchant.website, a total's amount), an expired checkout (exp) and one "
              "addressed (aud) to another key than the vault's, before anything is asked",
              all(rc_ == 2 for rc_, _ in nref.values()) and "Type visa to allow" not in u.text()[t10b:]
              and "twice" in nref["merchant.website twice"][1] and "twice" in nref["a total's amount twice"][1] and "expired" in nref["expired"][1]
              and "addressed" in nref["addressed to someone else"][1], nref)
        respaced = head + "." + b64u(json.dumps(checkout_payload, indent=1).encode()) + "." + b64u(b"another-signature-stand-in")
        r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=respaced)
        check("F10: one signature per checkout by what it is (the merchant and the checkout's id), not by how it's written: the same "
              "checkout re-spaced and re-signed is refused", r.returncode == 2 and "signed already" in js(r.stdout).get("reason", "")
              and "Type visa to allow" not in u.text()[t10b:], r.stdout[-300:])
        # R5: a checkout that expires while the approval waits isn't signed.
        soon = dict(checkout_payload, order_id="o-13", exp=int(time.time()) + 6)
        sfile = os.path.join(td, "soon.jwt")
        open(sfile, "w").write(jwt_with(soon))
        p = bg("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", sfile)
        u.expect("Type visa to allow this one purchase", timeout=60)
        while time.time() < soon["exp"] + 1.5:
            time.sleep(0.2)
        u.send("visa\n")
        rc, res, text = finish(p)
        check("R5: a checkout that expired while the approval waited isn't signed: its time is checked again right before signing",
              rc == 2 and "no longer valid" in res.get("reason", "") and not res.get("payment_mandate"), text[-300:])
        # The key replaced from another terminal while the question waits (the old one may be known to someone else).
        kfile = os.path.join(td, "newkey.jwt")
        open(kfile, "w").write(jwt_with(dict(checkout_payload, order_id="o-15")))
        ask = ("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", kfile)
        p = bg(*ask)
        u.expect("Type visa to allow this one purchase", timeout=60)
        rk, _ = tty([BIN, "ap2", "init", "--replace"], [("Vault passphrase", PASS + "\n")])
        u.send("visa\n")
        rc, res, text = rc2, res2, text2 = finish(p)
        if rc == 2:                             # (nothing was signed, so the same checkout can be asked about again)
            p = bg(*ask)
            u.expect("Type visa to allow this one purchase", timeout=60)
            u.send("visa\n")
            rc2, res2, text2 = finish(p)
        kid = js(client("ap2", "key", "--json").stdout).get("kid")
        check("ap2 sign: a key replaced while the approval waited signs nothing, and says to ask again; asked again, the same checkout "
              "is signed with the new one", rk == 0 and kid and kid != jwk["kid"] and rc == 2 and "key changed while it asked" in res.get("reason", "")
              and not res.get("payment_mandate") and rc2 == 0 and sd_parts(res2["payment_mandate"])[0]["kid"] == kid,
              (rk, kid, text[-300:], text2[-200:]))
        t13 = len(u.text())
        mixed = dict(checkout_payload, order_id="o-14", currency="USD", totals=[{"type": "total", "amount": 1000, "currency": "EUR"}])
        r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=jwt_with(mixed))
        check("R13: a checkout whose payable total names another currency (EUR) than the checkout (USD) isn't signed, nothing asked",
              r.returncode == 2 and "two currencies" in js(r.stdout).get("reason", "") and "Type visa to allow" not in u.text()[t13:], r.stdout[-300:])
        bad = dict(checkout_payload, order_id="o-7", merchant={"id": "m-2", "name": "Other", "website": "https://other.example"})
        r = client("ap2", "sign", "visa", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=jwt_with(bad))
        check("ap2 sign refuses a checkout that names another merchant site than --origin", r.returncode == 2 and "other.example" in js(r.stdout).get("reason", ""))
        small = dict(checkout_payload, order_id="o-8", totals=[{"type": "total", "amount": 300}])
        r = client("ap2", "sign", "agentcard", "--vm", "pvm", "--origin", SITE, "--checkout-jwt", "-", stdin=jwt_with(small))
        check("F10: an agent card doesn't sign AP2 mandates for a checkout whose merchant signature isn't verified (nobody would look)",
              r.returncode == 2 and "agent card" in js(r.stdout).get("reason", "") and not js(r.stdout).get("payment_mandate"), r.stdout[-300:])

    # --- 12. Web Bot Auth: off until the user turns it on; then the vault's requests to merchants are signed -------------
    with section('12. Web Bot Auth: off until the user turns it on; then the v'):
        r = client("wba", "status")
        check("Web Bot Auth: no key, nothing signed", r.returncode == 0 and "none" in r.stdout)
        rc, out = tty([BIN, "wba", "init", "--agent", "https://agent.example"], [("Vault passphrase", PASS + "\n")])
        check("wba init (the user's terminal): a key, off until `wba on`", rc == 0 and "off until" in out, out[-300:])
        srv.got.clear()
        sflag("read-text", "Total $1.00")
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#t")
        u.expect("Type visa to allow this one purchase", timeout=60)
        u.send("no\n")
        finish(p)
        check("...while it's off the vault's requests to a merchant carry no signature", srv.got and not any("signature" in g["headers"] for g in srv.got))
        r = client("wba", "sign", "https://shop.example/x")
        check("wba sign is refused while it's off", r.returncode == 2)
        rc, out = tty([BIN, "wba", "on"], [("Vault passphrase", PASS + "\n")])
        srv.got.clear()
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#t")
        u.expect("Type visa to allow this one purchase", timeout=60)
        u.send("no\n")
        finish(p)
        d = json.loads(client("wba", "directory", "--headers").stdout or "{}")
        thumb = b64u(hashlib.sha256(json.dumps({"crv": "Ed25519", "kty": "OKP", "x": d["directory"]["keys"][0]["x"]}, separators=(",", ":"), sort_keys=True).encode()).digest())
        hdrs = [g["headers"] for g in srv.got]
        check("once on: the merchant gets Signature-Agent, Signature-Input (web-bot-auth, @authority and signature-agent, keyid = the "
              "directory key's thumbprint, 60 s) and Signature", rc == 0 and hdrs and all(h.get("signature-agent") == '"https://agent.example"'
              and 'tag="web-bot-auth"' in h.get("signature-input", "") and f'keyid="{thumb}"' in h.get("signature-input", "")
              and '("@authority" "signature-agent")' in h.get("signature-input", "") and h.get("signature", "").startswith("sig1=:") for h in hdrs),
              hdrs[:1])
        check("wba directory --headers: the key directory and its signed response headers (tag http-message-signatures-directory)",
              d.get("url") == "https://agent.example/.well-known/http-message-signatures-directory" and d["directory"]["keys"][0]["kty"] == "OKP"
              and 'tag="http-message-signatures-directory"' in d.get("headers", {}).get("Signature-Input", ""), str(d)[:400])
        r = client("wba", "sign", "https://shop.example/x")
        check("wba sign gives signed headers for one site (60 s), recorded", r.returncode == 0 and "web-bot-auth" in r.stdout
              and any(x.get("op") == "wba_sign" and x.get("origin") == "https://shop.example" for x in audit_recs()), r.stdout[-300:])

    # --- 13. locking ends open purchases ----------------------------------------------------------------------------------
    with section('13. locking ends open purchases'):
        sflag("read-text", "Total $1.00")
        p = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#t")
        u.expect("Type visa to allow this one purchase", timeout=60)
        u.send("visa\n")
        rc, res, text = finish(p)
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())
        left13 = json.load(open(os.path.join(vdir, "purchases-active.json"))).get("purchases", []) if os.path.exists(os.path.join(vdir, "purchases-active.json")) else []
        check("locking the vault ends the open purchases (recorded as locked); the hub's file keeps only what a settle margin still "
              "covers (a minute at most, for purchases that tried a part), not the open purchase's own time", rc == 0
              and any(x.get("op") == "pay_end" and x.get("outcome") == "locked" and x.get("purchase") == display_id(res.get("purchase_id")) for x in audit_recs())
              and all(e.get("until", 0) <= time.time() + 62 for e in left13), left13)
        r = client("pay", "--purchase", res.get("purchase_id") or "0" * 32, "--vm", "pvm", "--field", "number")
        check("...and its key is no use afterwards", r.returncode == 3)

    # --- 14. F3: the spending record is never cut short; past its limit, purchases are refused ---------------------------
    with section('14. F3: the spending record is never cut short; past its lim'):
        u2 = start_unlock({"MCOMP_VAULT_TEST_LEDGER_MAX": "3"})
        before = spent("agentcard")
        sflag("read-text", "Total $1.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        check("F3: a spending record at its limit refuses the next purchase instead of forgetting what still counts", r.returncode == 2
              and "spending record is full" in js(r.stdout).get("reason", "") and spent("agentcard") == before and before, (r.stdout[-300:], before))
        u2.send("\x03")
        u2.wait(20)
        outputs.append(u2.text())

    # --- 15. Shop purchases fail closed: a vault of their own (with no shop entry at first: the defaults), a fresh copy of
    # the stand-in CLI and its Node (section 10 changed the first after pinning it), a required audit sink -----------------
    with section('15. Shop purchases fail closed'):
        if not runtime:
            raise RuntimeError("no Node for the stand-in Shop CLI")
        v2 = os.path.join(td, "v2")
        env2 = {"MCOMP_VAULT_DIR": v2}
        node2 = os.path.join(td, "node2")
        os.makedirs(os.path.join(node2, "bin"))
        os.makedirs(os.path.join(node2, "lib"))
        runtime2 = os.path.join(node2, "bin", "node")
        shutil.copy2(os.path.realpath(node_src), runtime2)
        for lib in glob.glob(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(node_src))), "lib", "libnode*.dylib")):
            shutil.copy2(lib, os.path.join(node2, "lib", os.path.basename(lib)))
        for f in glob.glob(os.path.join(node2, "*", "*")):
            os.chmod(f, 0o755)
        pkg2 = os.path.join(td, "shopcli2", "pkg")
        os.makedirs(os.path.join(pkg2, "bin"))
        open(os.path.join(pkg2, "package.json"), "w").write(json.dumps({"name": "@stand-in/shop", "version": "0.0.0", "type": "module"}))
        cli2 = os.path.join(pkg2, "bin", "shop.mjs")
        open(cli2, "w").write(SHOP_STUB.replace("__DIR__", json.dumps(shopdata)).replace("__NUMBER__", json.dumps(SHOP_NUMBER))
                              .replace("__HOLDER__", json.dumps(SHOP_HOLDER)).replace("__ZIP__", json.dumps("SH0 P11")))
        os.chmod(cli2, 0o755)
        inst2 = os.path.join(td, "instrument2.json")
        open(inst2, "w").write(json.dumps({"id": "instrument-a", "handler_id": "shop_pay", "type": "shop_pay"}))
        for f_ in ("hold-complete", "complete-total", "complete-currency", "complete-no-total", "checkout-total", "checkout-status"):
            shopflag(f_, on=False)

        def client2(*args, extra=None, timeout=240):
            return client(*args, extra=dict(env2, **(extra or {})), timeout=timeout)

        def tty2(argv, answers, extra=None):
            return tty(argv, answers, extra=dict(env2, **(extra or {})))

        def unlock2(for_="30m", extra=None):
            pu2 = ts.Pty([BIN, "unlock", "--for", for_, *allow], dict(env, **env2, **(extra or {})))
            procs.append(pu2)
            pu2.expect("Vault passphrase: ")
            pu2.send(PASS + "\n")
            pu2.expect("unlocked until")
            tvc.wait_for(lambda: os.path.exists(os.path.join(v2, "vault.sock")), 5, 0.05)
            run_state["u"] = pu2
            return pu2

        def lock2(pu2, wait=20):
            """Locks an unlock (Ctrl-C), or reaps one that ended by itself (its time ran out)."""
            if pu2.status is None:
                try:
                    pu2.send("\x03")
                except OSError:
                    pass
                pu2.wait(wait)
            outputs.append(pu2.text())

        def complete2(ck, *more, extra=None):
            shopflag("gets", content="0")
            return client2("shop-complete", "gid://shopify/Checkout/" + ck, "--vm", "pvm", "--shop", "stand-in-store.example",
                           "--instrument", inst2, *more, extra=extra)

        def bg2(*args):
            pb = subprocess.Popen([BIN, *args], env=dict(env, **env2), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  stdin=subprocess.DEVNULL)
            bgs.append(pb)
            return pb

        def completed_since(n):
            return [c for c in shop_calls()[n:] if c.get("argv", [])[:2] == ["checkout", "complete"]]

        rc, out = tty2([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
        rc2, out2 = tty2([BIN, "shop-cli", "set", "--cli", cli2, "--runtime", runtime2], [("Vault passphrase", PASS + "\n")])
        check("a vault of its own, with a fresh copy of the stand-in Shop CLI pinned", rc == 0 and rc2 == 0 and "Pinned." in out2, (out[-200:], out2[-300:]))

        # P3. With no shop entry stored (the documented setup: every purchase asks), a Shop purchase is counted, marked and
        # settled like a stored entry's (as `shop`).
        uv = unlock2(extra={"MCOMP_VAULT_TEST_LEDGER_MAX": "1"})
        shopflag("gets", content="0")
        p3 = bg2("shop-complete", "gid://shopify/Checkout/fc3a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2)
        uv.expect("Type shop to allow this one purchase", timeout=60)
        uv.send("shop\n")
        rc, res, text = finish(p3)
        r2 = complete2("fc3b")
        check("P3: with no shop entry stored (every purchase asks), a completed checkout goes in the spending record: with room for "
              "one entry there (MCOMP_VAULT_TEST_LEDGER_MAX), the next is refused before anything is asked", rc == 0
              and res.get("outcome") == "completed" and r2.returncode == 2 and "spending record is full" in js(r2.stdout).get("reason", ""),
              (text[-300:], r2.stdout[-300:]))
        lock2(uv)
        shopflag("hold-complete")
        uv = unlock2("25s")
        shopflag("gets", content="0")
        p3 = bg2("shop-complete", "gid://shopify/Checkout/fc3c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2)
        uv.expect("Type shop to allow this one purchase", timeout=60)
        uv.send("shop\n")
        rc, res, text = finish(p3)
        for f_ in ("hold-complete", "holding-complete", "release-complete"):
            shopflag(f_, on=False)
        lock2(uv, wait=60)
        uv = unlock2()
        r2 = complete2("fc3d")
        rcl, outl = tty2([BIN, "spend-resolve"], [("Vault passphrase", PASS + "\n")])
        rcs, outs = tty2([BIN, "spend-resolve", "--shop-defaults"], [("Vault passphrase", PASS + "\n")])
        shopflag("gets", content="0")
        p3 = bg2("shop-complete", "gid://shopify/Checkout/fc3e", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2)
        uv.expect("Type shop to allow this one purchase", timeout=60)
        uv.send("shop\n")
        rc3, res3, text3 = finish(p3)
        check("P3: ...one whose completion timed out (still running when the unlock ran out) leaves its marker sealed in the vault: "
              "after a new unlock the next is refused before anything is asked, until `spend-resolve --shop-defaults` (your "
              "terminal; the listing names it, with that command) settles it, and then it goes ahead", res.get("outcome") == "not_confirmed"
              and "your Shop account buys nothing until you settle it" in res.get("warning", "")
              and r2.returncode == 2 and "isn't settled yet" in js(r2.stdout).get("reason", "") and "spend-resolve --shop-defaults" in js(r2.stdout).get("reason", "")
              and rcl == 0 and "your Shop account (no shop entry)" in outl and "spend-resolve --shop-defaults" in outl and rcs == 0
              and "Settled 1 Shop completion(s) of your Shop account (no shop entry)" in outs
              and rc3 == 0 and res3.get("outcome") == "completed", (text[-300:], r2.stdout[-300:], outl[-300:], outs[-200:], text3[-200:]))
        lock2(uv)

        for nm, more in (("fcagent", ["--pay", "agent"]), ("fcask", [])):
            rc, out = tty2([BIN, "set", nm, "--kind", "shop", "--label", nm.upper(), *more, "--currency", "USD", "--max-purchase", "100",
                            "--max-per", "1000/7d"], [("Vault passphrase", PASS + "\n")])
        uv = unlock2()

        # P1. Every required audit sink must have a Shop purchase's record before it's approved, again before it's counted and
        # completed, and a spend request's card's before the CLI runs; while one is down, nothing goes ahead.
        rx15 = tvo.http_server(tvo.Receiver)
        procs.append(rx15)
        rc, out = tty2([BIN, "audit-sink", "add", "req15", "--kind", "webhook", "--url", f"http://127.0.0.1:{rx15.server_address[1]}/req15",
                        "--required"], [("Vault passphrase", PASS + "\n")])
        rx15.down.add("/req15")
        n15 = len(shop_calls())
        r1 = complete2("fc1a", "--account", "fcagent")
        check("P1: a Shop checkout with a required audit sink that can't be reached: refused before it's approved (exit 2), and "
              "never completed", rc == 0 and r1.returncode == 2 and "required audit sink" in js(r1.stdout).get("reason", "")
              and not completed_since(n15), (out[-200:], r1.stdout[-300:]))
        n15 = len(shop_calls())
        r1 = client2("shop-card", "fccard", "--spend-request", "0198e63b-1234-7ab1", "--wait", "1")
        check("P1: ...and a spend request's card isn't read while it's down: refused before Shop's CLI runs", r1.returncode == 2
              and "required audit sink" in js(r1.stdout).get("reason", "") and len(shop_calls()) == n15, r1.stdout[-300:])
        rx15.down.discard("/req15")
        n15 = len(shop_calls())
        shopflag("gets", content="0")
        p15 = bg2("shop-complete", "gid://shopify/Checkout/fc1b", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2,
                  "--account", "fcask")
        uv.expect("Type fcask to allow this one purchase", timeout=60)
        rx15.down.add("/req15")
        uv.send("fcask\n")
        rc, res, text = finish(p15)
        check("P1: ...a sink that goes down while the approval waits: the approved checkout is refused before it's counted and "
              "completed", rc == 2 and "required audit sink" in res.get("reason", "") and not completed_since(n15), text[-300:])
        rx15.down.discard("/req15")
        n15, nrx = len(shop_calls()), len(rx15.got)
        r1 = complete2("fc1c", "--account", "fcagent")
        tag15 = "checkout:" + hashlib.sha256(b"gid://shopify/Checkout/fc1c").hexdigest()[:16]
        begins15 = [json.loads(x["body"]).get("data", {}) for x in rx15.got[nrx:]]          # (with the earlier ones' backlog)
        begins15 = [b for b in begins15 if b.get("op") == "begin" and b.get("use") == "shop_complete" and b.get("checkout") == tag15]
        check("P1: ...and once it's back, the checkout is completed, after the sink acknowledged its record twice (before the "
              "approval, and before the spending record and the completion)", r1.returncode == 0 and js(r1.stdout).get("outcome") == "completed"
              and len(completed_since(n15)) == 1 and len(begins15) == 2, (r1.stdout[-300:], begins15))
        tty2([BIN, "audit-sink", "remove", "req15"], [("Vault passphrase", PASS + "\n")])
        lock2(uv)

        # P2. Nothing of a Shop purchase outlives the unlock: each run of Shop's CLI ends with it at the latest, and nothing
        # is approved, counted or completed once the vault is locking (unlocks of 20 s, a slow stand-in, the agent entry).
        def short_run(ck, flag=None, extra=None):
            """A checkout in an unlock that runs out meanwhile: (its answer, the stand-in's calls since)."""
            if flag:
                shopflag(flag[0], content=flag[1])
            uq = unlock2("20s", extra=extra)
            nq = len(shop_calls())
            rq = complete2(ck, "--account", "fcagent")
            if flag:
                shopflag(flag[0], on=False)
            lock2(uq, wait=60)
            return rq, nq

        rq, nq = short_run("fc2a", ("slow-get", "2:40"))
        check("P2: a Shop checkout whose second read is still running when the unlock runs out: the read is stopped there, and "
              "nothing is counted or completed", rq.returncode == 2 and "unlock ran out" in js(rq.stdout).get("reason", "")
              and not completed_since(nq), rq.stdout[-300:])
        rq, nq = short_run("fc2b", ("slow-get", "1:40"))
        check("P2: ...one whose first read runs into the unlock's end (an agent entry, which nobody is asked about): stopped "
              "there, nothing approved or completed", rq.returncode == 2 and "unlock ran out" in js(rq.stdout).get("reason", "")
              and not completed_since(nq) and js(rq.stdout).get("approval") is None, rq.stdout[-300:])
        rq, nq = short_run("fc2c", ("hold-complete", ""))
        for f_ in ("holding-complete", "release-complete"):
            shopflag(f_, on=False)
        jq = js(rq.stdout)
        uv = unlock2()
        r2 = complete2("fc2d", "--account", "fcagent")
        rc, out = tty2([BIN, "spend-resolve", "fcagent"], [("Vault passphrase", PASS + "\n")])
        check("P2: ...a completion still running when the unlock runs out: stopped there and never taken as completed; what it "
              "did isn't known, so the entry buys nothing until it's settled (spend-resolve)", jq.get("outcome") == "not_confirmed"
              and "buys nothing until you settle it" in jq.get("warning", "") and r2.returncode == 2 and "isn't settled yet" in js(r2.stdout).get("reason", "") and rc == 0,
              (jq.get("outcome"), jq.get("warning", "")[:120], r2.returncode, js(r2.stdout).get("reason", "")[:200], rc, out[-200:]))
        lock2(uv)
        hook15 = os.path.join(td, "slow-hook-15")
        open(hook15, "w").write("25")
        rq, nq = short_run("fc2e", extra={"MCOMP_VAULT_TEST_SLOW_HOOK": hook15})
        uv = unlock2()
        rc, out = tty2([BIN, "spend-resolve", "fcagent"], [("Vault passphrase", PASS + "\n")])
        stopped = completed_since(nq)
        r2 = complete2("fc2f", "--account", "fcagent")
        check("P2: ...a slow step right before the instrument goes to the CLI (the test build's MCOMP_VAULT_TEST_SLOW_HOOK) "
              "taking it past the unlock's end: the instrument is never written, and the CLI never completes anything (nothing "
              "was sent: failed, S4); the entry's next checkout, in an unlock with time left, completes",
              not stopped and js(rq.stdout).get("outcome") == "failed" and r2.returncode == 0 and js(r2.stdout).get("outcome") == "completed",
              (stopped, js(rq.stdout).get("outcome"), r2.stdout[-200:]))

        # P4. A checkout whose currencies disagree, or that names one that isn't text, is refused before it's approved (an
        # agent entry, which nobody is asked about), at both reads; one whose currencies agree goes ahead.
        bad4 = {}
        for nm, flag, content in (("eur", "total-currency", '"EUR"'), ("number", "total-currency", "840"), ("null", "total-currency", "null"),
                                  ("subtotal", "subtotal-currency", '"EUR"'), ("own", "co-currency", '"absent"')):
            shopflag(flag, content=content)
            n4 = len(shop_calls())
            r4 = complete2("fc4" + nm, "--account", "fcagent")
            shopflag(flag, on=False)
            bad4[nm] = (r4.returncode, js(r4.stdout).get("reason", "")[:100], bool(completed_since(n4)), js(r4.stdout).get("approval"))
        shopflag("total-currency", content='"usd"')
        r4 = complete2("fc4same", "--account", "fcagent")
        shopflag("total-currency", on=False)
        check("P4: a Shop checkout that says USD with its payable total in EUR, a total's currency that's a number or null, or a "
              "subtotal in EUR is refused before it's approved and never completed (as is one with no currency of its own); "
              "one whose total names the same currency (in lower case) is completed", all(v[0] == 2 and not v[2] and v[3] is None for v in bad4.values())
              and all("conflicting currencies" in bad4[k][1] for k in ("eur", "number", "null", "subtotal"))
              and r4.returncode == 0 and js(r4.stdout).get("outcome") == "completed", (bad4, r4.stdout[-200:]))
        lock2(uv)

        # P8. The main vault again (its cards, the stand-in VM and merchant): an /agents.md whose rule about checkout or
        # agents isn't one the vault reads is "can't tell", never permission.
        u = start_unlock()
        run_state["u"] = u
        sflag("read-text", "Total $1.00")
        bad8 = {}
        n8 = len(calls())
        for txt in ("# Agents\nDo not automate checkout.\n", "Please don't automate the checkout process.", "Checkout must not be automated.",
                    "Never automate purchases on this site.", "AI agents may not complete checkout.", "Checkout is for humans only."):
            srv.agents = txt
            r8 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad8[txt] = (r8.returncode, js(r8.stdout).get("reason", "")[:160], (js(r8.stdout).get("rules") or {}).get("agents_md_understood"))
            if r8.returncode == 0:
                client("pay", "--purchase", js(r8.stdout).get("purchase_id") or "0" * 32, "--done")
        check("P8: an agent card at a store whose /agents.md says \"Do not automate checkout.\" (or a close variant: a rule about "
              "checkout or agents the vault can't read) is refused as \"can't tell\", before anything is read from the page",
              all(v[0] == 2 and "can't tell" in v[1] and v[2] is False for v in bad8.values()) and len(calls()) == n8
              and "PASS  agents.md: a rule about checkout it can't read is not understood" in st.stdout, bad8)
        srv.agents = "# Agents\nDo not automate checkout.\n"
        t8 = len(u.text())
        p8 = bg("pay", "visa", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        u.expect("Type visa to allow this one purchase", timeout=60)
        q8 = u.text()[t8:]
        u.send("visa\n")
        rc8, res8, text8 = finish(p8)
        client("pay", "--purchase", res8.get("purchase_id") or "0" * 32, "--done")
        check("P8: ...while a card that asks still asks you there, its question saying the store's rules can't be read, and "
              "your own answer goes ahead", "Merchant's agent rules: can't tell (its /agents.md has a rule about checkout" in q8
              and rc8 == 0 and re.fullmatch(r"[0-9a-f]{32}", res8.get("purchase_id") or ""), (q8[-600:], text8[-300:]))
        # S1. Permission only from a whole permissive sentence: a limit or a "but" after it, or a restriction on a list's
        # next item, is "can't tell" too.
        bad1 = {}
        n1 = len(calls())
        for txt in ("Agents can purchase up to $50.", "Agents may browse, but checkout is reserved for customers.",
                    "# Agents\n- Agents may browse products\n- Automated checkout is disabled\n"):
            srv.agents = txt
            r1 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad1[txt] = (r1.returncode, js(r1.stdout).get("reason", "")[:160])
            if r1.returncode == 0:
                client("pay", "--purchase", js(r1.stdout).get("purchase_id") or "0" * 32, "--done")
        check("S1: an agent card at a store whose /agents.md gives permission with a limit or a \"but\" after it, or whose "
              "list's next item restricts what the one before allows, is refused as \"can't tell\", before anything is read "
              "from the page", all(v[0] == 2 and "can't tell" in v[1] for v in bad1.values()) and len(calls()) == n1
              and "PASS  agents.md: permission only from a whole permissive sentence" in st.stdout, bad1)
        srv.agents = OPEN_AGENTS

        # P9. A total whose number goes on past an amount is refused, never read as the part a pattern took.
        bad9 = {}
        for txt in ("Total $1.2345", "Total $12.34.56", "Total $1,234.5678", "Total 12.3456 Total $5.00"):
            sflag("read-text", txt)
            r9 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad9[txt] = (r9.returncode, js(r9.stdout).get("reason", "")[:160])
            if r9.returncode == 0:
                client("pay", "--purchase", js(r9.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        check("P9: an agent card at a page whose total goes on past an amount ($1.2345, $12.34.56, $1,234.5678, or a second "
              "place after one like it) pays nothing: refused as a total that can't be read one way only, never read as "
              "USD 1.00, 12.34, 1,234.56 or 5.00", all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad9.values()), bad9)
        refused9 = ["Total $1.2345", "Total $12.34.56", "Total $1,2345", "Total $1,234.5678", "Total CHF 1'234.50", "Total $1\u2009234.00",
                    "Total \u20ac1\u00a0234\u00a056", "Total 12.3456 Total $5.00"]
        read9 = ["Total $12.34.", "Total $1,234.56, tax included", "Total $12.34 2 items", "Total: 1 234,56 \u20ac", "Total 12,5 \u20ac",
                 "Total $1,234,567.89", "Total \u20ac12,345", "Total 12.34USD", "Total $0.99"]
        check("P9 (selftest): page totals with excess precision, a repeated separator, an apostrophe or a narrow, thin or "
              "non-breaking space as a grouping mark refused; a full stop, a comma or a space before other digits after the "
              "amount, and the shapes read before, read as they were", all(f"PASS  page total '{t}'" in st.stdout for t in refused9 + read9),
              [t for t in refused9 + read9 if f"PASS  page total '{t}'" not in st.stdout])
        # S2. The number has to end at a token boundary: a space and more digits, a separator twice or with a space, an
        # exponent, a modifier letter or another script's decimal mark refuse it; a decimal amount ends at any space.
        bad2 = {}
        for txt in ("Total $1 2345.00", "Total $1, 234.56", "Total $12..34", "Total €1 234 56", "Total $1e3", "Total CHF 1ʼ234.50",
                    "Total $1٫2345", "Total $12.34,56"):
            sflag("read-text", txt)
            r2_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad2[txt] = (r2_.returncode, js(r2_.stdout).get("reason", "")[:160])
            if r2_.returncode == 0:
                client("pay", "--purchase", js(r2_.stdout).get("purchase_id") or "0" * 32, "--done")
        # (USD 1.23: the agent card has USD 9.00 left of its day's cap by now.)
        sflag("read-text", "Total $1.23 2 items")
        r2_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r2_.stdout).get("purchase_id") or "0" * 32, "--done")
        # A comma or a semicolon and a space after the cents end the amount too (no grouping follows a decimal part).
        read2 = {}
        for txt, want in (("Total $1.11, 2 items", "USD 1.11"), ("Total $1.12; 2 items", "USD 1.12")):
            sflag("read-text", txt)
            r2b = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            read2[txt] = (r2b.returncode, js(r2b.stdout).get("total"), js(r2b.stdout).get("reason", "")[:160], want)
            client("pay", "--purchase", js(r2b.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        refused2 = ["Total $1 2345.00", "Total $1 23.45", "Total $1, 234.56", "Total $12..34", "Total $12,,34", "Total €1 234 56",
                    "Total $1e3", "Total CHF 1ʼ234.50", "Total $1٫2345", "Total $12.34,56"]
        check("S2: an agent card at a page whose total doesn't end at a token boundary ($1 2345.00, $1, 234.56, $12..34, "
              "€1 234 56, $1e3, CHF 1ʼ234.50, $1٫2345, $12.34,56) pays nothing: refused, never read as its first part; a total "
              "with its cents followed by a non-breaking space and an item count reads as it is (USD 1.23); and the selftest's "
              "shapes", all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad2.values())
              and r2_.returncode == 0 and js(r2_.stdout).get("total") == "USD 1.23"
              and all(f"PASS  page total '{t}'" in st.stdout for t in refused2 + ["Total $12.34 2 items", "Total $12.34 2 items"]),
              (bad2, r2_.stdout[-200:], [t for t in refused2 if f"PASS  page total '{t}'" not in st.stdout]))
        check("S2: a total with its cents followed by a comma or a semicolon, a space and an item count ($1.11, 2 items; "
              "$1.12; 2 items) reads as it is and the agent card pays it; and the selftest's shapes ($12.34, 2 items; $12.34; 2 items)",
              all(v[0] == 0 and v[1] == v[3] for v in read2.values())
              and all(f"PASS  page total '{t}'" in st.stdout for t in ("Total $12.34, 2 items", "Total $12.34; 2 items")), read2)
        # T3 (the second review). A signed exponent or an invisible character inside the number refuses it; a whole amount
        # followed by a count reads as it says, unless what follows could be a group of it.
        bad3 = {}
        for txt in ("Total $1e+3", "Total $1E+3", "Total $1e-3", "Total $1\u200b234.00", "Total $1\u2060234", "Total $1\u00ad234"):
            sflag("read-text", txt)
            r3_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad3[ascii(txt)] = (r3_.returncode, js(r3_.stdout).get("reason", "")[:120])
            if r3_.returncode == 0:
                client("pay", "--purchase", js(r3_.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $2 2 items")
        r3b = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r3b.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes3 = ["Total $1e+3", "Total $1E+3", "Total $1e-3", "Total $1.5e+3", "Total $1\u200b234.00", "Total $1\u200d234",
                   "Total $1\u2060234", "Total $1\ufeff234", "Total $1\u00ad234", "Total $12.34\u200b5", "Total $12 2 items",
                   "Total JPY 1200 2 items", "Total \u00a51,200 JPY 2 items", "Total $12  3 items", "Total $1 234"]
        check("T3: an agent card at a page whose total has a signed exponent ($1e+3, $1E+3, $1e-3) or an invisible character "
              "inside its number (a zero-width space, a word joiner, a soft hyphen) pays nothing: refused, never read as $1.00; "
              "a whole amount followed by a count reads as it says ($2 2 items: USD 2.00); and the selftest's shapes "
              "($12 2 items, JPY 1200 2 items, \u00a51,200 JPY 2 items read; $1 234 reads USD 1,234.00, a grouped number)",
              all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad3.values())
              and r3b.returncode == 0 and js(r3b.stdout).get("total") == "USD 2.00"
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes3),
              (bad3, r3b.stdout[-200:], [ascii(t) for t in shapes3 if f"PASS  page total '{t}'" not in st.stdout]))
        # T7 (the third review). Positive evidence only: invisible characters refuse a number however many there are, and a
        # second number after the amount reads only as an item count.
        bad7 = {}
        for txt in ("Total $1\u200b\u200b\u200b234.00", "Total $1\u200b\u200b\u200b\u200b\u200b234.00", "Total $1 2345", "Total $1 23.45"):
            sflag("read-text", txt)
            r7_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad7[ascii(txt)] = (r7_.returncode, js(r7_.stdout).get("reason", "")[:120])
            if r7_.returncode == 0:
                client("pay", "--purchase", js(r7_.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1, 2 items")
        r7b = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r7b.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes7 = ["Total $1\u200b\u200b234.00", "Total $1\u200b\u200b\u200b234.00", "Total $1\u200b\u200b\u200b\u200b234.00",
                   "Total $1\u200b\u200b\u200b\u200b\u200b234.00", "Total $1 2345", "Total $12.34 2", "Total $12 2 boxes",
                   "Total $12, 2 items", "Total JPY 1200, 2 items", "Total \u20ac1 234 2 items", "Total $12.34 2 items.",
                   "Total $12.34 (2 items)"]
        check("T7: an agent card at a page whose total has three or five zero-width spaces inside its number, or a second number "
              "that isn't an item count ($1 2345, $1 23.45), pays nothing; \"Total $1, 2 items\" is paid as USD 1.00; and the "
              "selftest's shapes ($12, 2 items; JPY 1200, 2 items; \u20ac1 234 2 items read; $12.34 2 and $12 2 boxes refused)",
              all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad7.values())
              and r7b.returncode == 0 and js(r7b.stdout).get("total") == "USD 1.00"
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes7),
              (bad7, r7b.stdout[-200:], [ascii(t) for t in shapes7 if f"PASS  page total '{t}'" not in st.stdout]))
        # T8 (the fourth review). An allow-list for what follows the number: invisible combining marks, variation selectors
        # and an invisible character inside an exponent refuse it, however they're spelled.
        bad8t = {}
        for txt in ("Total $1\u034f\u034f234.00", "Total $1\ufe0f\ufe0f234.00", "Total $1e\u200b3"):
            sflag("read-text", txt)
            r8_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad8t[ascii(txt)] = (r8_.returncode, js(r8_.stdout).get("reason", "")[:120])
            if r8_.returncode == 0:
                client("pay", "--purchase", js(r8_.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes8 = ["Total $1\u034f\u034f234.00", "Total $1\ufe0f\ufe0f234.00", "Total $1e\u200b3", "Total $12USD", "Total $1\u0301234.00",
                   "Total $12.34 2 items\u034f", "Total 12.34USD", "Total $12.34: 2 items", "Total 12.34 USD"]
        check("T8: an agent card at a page whose total has invisible combining marks or variation selectors inside its number, "
              "or an invisible character inside an exponent, pays nothing: refused, never read as $1.00; and the selftest's "
              "shapes ($12USD, 12.34USD and 12.34 USD read)",
              all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad8t.values())
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes8),
              (bad8t, [ascii(t) for t in shapes8 if f"PASS  page total '{t}'" not in st.stdout]))
        # T9 (the fifth review). At the input: a character outside printable ASCII, the listed spaces and the known currency
        # symbols refuses the total wherever it is; a run of spaces is one separator, so a second currency two spaces on is
        # still a second one; punctuation after the spaces refuses it.
        bad9t = {}
        for txt in ("Total $1 \u200b234.00", "Total $1\u2009\u200b234.00", "Total $1 , 2345.00", "Total USD 12.34  EUR", "Total $12.34  GBP"):
            sflag("read-text", txt)
            r9_ = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad9t[ascii(txt)] = (r9_.returncode, js(r9_.stdout).get("reason", "")[:140])
            if r9_.returncode == 0:
                client("pay", "--purchase", js(r9_.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes9 = ["Total $1 \u200b234.00", "Total $1\u2009\u200b234.00", "Total $1 , 2345.00", "Total USD 12.34  EUR", "Total $12.34  GBP",
                   "Total $12.34 \u00a3", "Total \uff112.34 USD", "Total $12.34 \u2713", "Total 12.34  USD", "Total $12.34 incl. VAT",
                   "Total $12.34 (2 items)", "Total $12.34 | 2 items"]
        # T10 (the fifth review, a word after the spaces). A word that scales the amount refuses it: the number alone would
        # understate the total.
        bad10 = {}
        for txt in ("Total $1.2 K", "Total $1 thousand", "Total $1.5 million", "Total $2 M.", "Total $1 lakh", "Total $1 grand"):
            sflag("read-text", txt)
            r10 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad10[txt] = (r10.returncode, js(r10.stdout).get("reason", "")[:120])
            if r10.returncode == 0:
                client("pay", "--purchase", js(r10.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes10 = ["Total $1.2 K", "Total $1 k", "Total $1 thousand", "Total $1.5 million", "Total $2 M", "Total $3 bn", "Total $1 lakh",
                    "Total $1 crore", "Total $1 mil", "Total $1 grand", "Total $1.5 Million.", "Total $2 M.", "Total $12.34 incl. VAT"]
        check("T10: an agent card at a page whose total is followed by a word that scales it ($1.2 K, $1 thousand, $1.5 million, "
              "$2 M., $1 lakh, $1 grand) pays nothing: refused, never read as $1 or $2; and the selftest's shapes ($12.34 incl. "
              "VAT still reads)", all(v[0] == 2 and "can't be read one way only" in v[1] for v in bad10.values())
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes10),
              (bad10, [t for t in shapes10 if f"PASS  page total '{t}'" not in st.stdout]))
        # T11 (the sixth review). The whole line: [CUR] NUMBER [CUR] [one phrase], nothing else; the amount on the label's line
        # or, when that holds only separators, on the next non-empty one.
        bad11 = {}
        for txt in ("Total 1 USD million", "Total $5 hundred", "Total $10 x 100", "Total $12.34, GBP", "Total $10 plus $990",
                    "Total\n$1.5 mi\u200bllion", "Total $1.5\nmi\u200bllion"):
            sflag("read-text", txt)
            r11 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad11[ascii(txt)] = (r11.returncode, js(r11.stdout).get("reason", "")[:140])
            if r11.returncode == 0:
                client("pay", "--purchase", js(r11.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total:\n$0.50 incl. VAT")
        r11b = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r11b.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes11 = ["Total 1 USD million", "Total 1 \u20ac 234.00", "Total \u20ac12.34 \u20ac500.00", "Total $5 hundred", "Total $1.5 mln",
                    "Total $10.00 x 100", "Total $1 e3", "Total $1.5 in thousands", "Total $10 plus $990", "Total $12.34, GBP",
                    "Total $12.34 gbp", "Total $12.34 in EUR", "Total $12.34 MX$", "Total $12.34 USDT", "Total\n$1.5 mi\u200bllion",
                    "Total $1.5\nmi\u200bllion", "Total $12.34", "Total: USD 12.34", "Total 12.34 EUR", "Total \u20ac1 234,56",
                    "Total JPY 1200", "Total $12.34 incl. VAT", "Total $12 2 items", "Total $100.00\nTotal savings $1.00"]
        check("T11: an agent card at a page whose total's line holds anything beyond [currency] number [currency] [one phrase] "
              "(1 USD million, $5 hundred, $10 x 100, $12.34, GBP, $10 plus $990, a split word on the next line) pays nothing; "
              "\"Total:\" with \"$0.50 incl. VAT\" on the next line is paid as USD 0.50; and the selftest's shapes",
              all(v[0] == 2 and ("can't be read one way only" in v[1] or "two currencies" in v[1]) for v in bad11.values())
              and r11b.returncode == 0 and js(r11b.stdout).get("total") == "USD 0.50"
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes11),
              (bad11, r11b.stdout[-200:], [ascii(t) for t in shapes11 if f"PASS  page total '{t}'" not in st.stdout]))
        # T12 (the seventh review). The edges of the whole-line grammar: nothing read past the window after the label; the
        # next non-empty line can't carry the amount on; a line with a digit is an amount or a refusal (another "Total"
        # can't win); a three-digit item count right after a number with no cents could be its thousands group.
        bad12 = {}
        for txt in ("Total $1.5\nmillion", "Total $10\n+ $990", "Total $12.34\nGBP", "Total MX$1000.00\nTotal $1.00",
                    "Total 1000 pesos\nTotal $1.00", "Total $1 500 items", "Total $1.5" + " " * 1020 + "million",
                    "Total" + " " * 1022 + "$1000.00"):
            sflag("read-text", txt)
            r12 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad12[ascii(txt[:40])] = (r12.returncode, js(r12.stdout).get("reason", "")[:140])
            if r12.returncode == 0:
                client("pay", "--purchase", js(r12.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total:\n$0.40\nPlace order")
        r12b = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        client("pay", "--purchase", js(r12b.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        shapes12 = ["Total $1.5\nmillion", "Total:\n$1.5\nmillion", "Total $1.5\nK", "Total $1\n234.00", "Total:\n$1\n,000.00",
                    "Total:\n$12\n.99", "Total $10\nx 100", "Total $10\n+ $990", "Total $10\nplus $990", "Total $12.34\nGBP",
                    "Total:\n$12.34\neur", "Total:\n$12.34\n\u00a3", "Total:\n$12.34\nPlace order", "Total $12.34\nPay now",
                    "Total\n$12.34", "Total MX$1000.00\nTotal $1.00", "Total R$1000.00\nTotal $1.00", "Total NT$1000.00\nTotal $1.00",
                    "Total 1000 pesos\nTotal $1.00", "Total $1 000 items", "Total \u20ac1 000 items", "Total $1, 000 items",
                    "Total $1 500 items", "Total $1 234 items", "Total $12.34 0 items", "Total $12 2 items", "Total $12, 2 items",
                    "Total JPY 1200, 2 items", "Total \u20ac1 234 2 items", "Total $12.34 (2 items)", "Total $12.34 (120 items)",
                    "Sub\u2009total $1.00"]
        check("T12: an agent card at a page whose total goes on into the next line (million, + $990, GBP), whose first \"Total\" "
              "has a digit but no amount (MX$1000.00, 1000 pesos) beside a second, whose item count could be a thousands group "
              "($1 500 items), or whose line goes on past the window read (1,020 spaces), pays nothing; \"Total:\" with \"$0.40\" "
              "then \"Place order\" is paid as USD 0.40; and the selftest's shapes and windows",
              all(v[0] == 2 and ("can't be read one way only" in v[1] or "cap of" in v[1]) for v in bad12.values())     # (round 11 reads a long line whole: "Total", 1,022 spaces, "$1000.00" is USD 1000.00, over the cap)
              and r12b.returncode == 0 and js(r12b.stdout).get("total") == "USD 0.40"
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes12)
              and "PASS  page totals: a total's line is read whole, however long (no window)" in st.stdout
              and "PASS  page totals: a page's text that was cut where it was read" in st.stdout,
              ({k: v for k, v in bad12.items() if not (v[0] == 2 and ("can't be read one way only" in v[1] or "cap of" in v[1]))},
               r12b.stdout[-200:], [ascii(t) for t in shapes12 if f"PASS  page total '{t}'" not in st.stdout],
               "PASS  page totals: a total's line is read whole, however long (no window)" in st.stdout,
               "PASS  page totals: a page's text that was cut where it was read" in st.stdout))
        # T13 (the eighth review). Nothing cut is read as whole: a text the helper cut at 8192 (it says so; an older
        # helper's is caught by its length in any unit: ASCII, CRLF, emoji) refuses outright, as does a cut page in human
        # mode; a "Total" whose amount's line is the last one read refuses whatever it holds; a number with no currency and
        # no cents, a currency apart from its amount, or more places than are read refuse rather than let another "Total"
        # win; the whole next line is read.
        def js_slice(x, n=8192):                 # the helper's page script: String.slice counts UTF-16 units
            u = x.encode("utf-16-le")[:2 * n]
            return u.decode("utf-16-le", "ignore")
        # (small amounts, so no cap stops what the build before read: "Total $0.12" ends right at the cut)
        cut13 = [("x" * 8180 + " Total $0.12\nmillion", None), ("x" * 8180 + " Total $0.12\nmillion", "1"),
                 ("\r\n" * 4090 + " Total $0.12\nmillion", None), ("\U0001F600" * 4090 + " Total $0.12\nmillion", None),
                 ("Total $0.12\nPay now\n" + "x" * 8180 + "\nTotal $9999.00", None), ("Total $0.12\nPay now", "1")]
        bad13 = {}
        for txt, flag13 in cut13:
            sflag("read-text", js_slice(txt))
            if flag13:
                sflag("read-cut", flag13)
            r13 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            sunflag("read-cut")
            bad13["%d cut " % len(bad13) + ascii(txt[-30:]) + (" (says cut)" if flag13 else "")] = (r13.returncode, js(r13.stdout).get("reason", "")[:140])
            if r13.returncode == 0:
                client("pay", "--purchase", js(r13.stdout).get("purchase_id") or "0" * 32, "--done")
        lines13 = ["Total" + " " * 1024 + "$1000.00\nTotal $0.01", "Total:" + "\n" * 1024 + "$1000.00\nTotal $0.01",
                   "Total" + " " * 1023 + "$1000.00\nTotal $0.01", "Total 1000\nTotal $0.01", "Total 1,000\nTotal $0.01",
                   "Total 12.5\nTotal $0.01", "Total 1000 incl. VAT\nTotal $0.01", "Total:\n$0.34\nMX$", "Total:\n$0.34\nCA$",
                   "Total:\n$0.34\nHK$5", "Total $0.10\nexcl. $990.00 tax", "Total $0.34\nbilled in GBP", "Total $0.15\nkilo",
                   "Total $0.34\nBTC", "Total $0.10\n" + "Sub total $0.00\n" * 49 + "Total $9999.00", "Total $\n1000.00\nTotal $0.01",
                   "Total USD\n1000.00\nTotal $0.01", "Sub\u00adtotal $0.10"]
        for txt in lines13:
            sflag("read-text", txt)
            r13 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad13["%d " % len(bad13) + ascii(txt[:24]) + "..." + ascii(txt[-12:])] = (r13.returncode, js(r13.stdout).get("reason", "")[:140])
            if r13.returncode == 0:
                client("pay", "--purchase", js(r13.stdout).get("purchase_id") or "0" * 32, "--done")
        # Human mode: a place's 120 characters that end in the amount's line, or a page cut where it was read, refuse.
        for texts13, cuts13, pagecut13 in ((["Total $1.5" + " " * 110], [True], "0"), (["Total $1.5" + " " * 110], [False], "0"),
                                           (["Total $9.99 \n Pay now"], [False], "1")):
            sflag("human-totals", json.dumps(texts13))
            sflag("human-cuts", json.dumps(cuts13))
            sflag("human-cut", pagecut13)
            r13 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            bad13["%d human " % len(bad13) + ascii(texts13[0][:14]) + " cuts=%s cut=%s" % (cuts13, pagecut13)] = (r13.returncode, js(r13.stdout).get("reason", "")[:140])
            if r13.returncode == 0:
                client("pay", "--purchase", js(r13.stdout).get("purchase_id") or "0" * 32, "--done")
        good13 = {}
        for kind, txt in (("page", "Total summary\nTotal $0.10"), ("page", "Total $0.20\nContinue to payment"),
                          ("human", "Total $0.30 \n Place order \n " + "x" * 100)):
            if kind == "page":
                sflag("read-text", txt)
                r13 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            else:
                sflag("human-totals", json.dumps([txt[:120]]))
                sflag("human-cuts", json.dumps([True]))
                sflag("human-cut", "0")
                r13 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            good13[ascii(txt[:30])] = (r13.returncode, js(r13.stdout).get("total"), js(r13.stdout).get("reason", "")[:120])
            client("pay", "--purchase", js(r13.stdout).get("purchase_id") or "0" * 32, "--done")
        for n13 in ("human-totals", "human-cuts", "human-cut"):
            sunflag(n13)
        sflag("read-text", "Total $1.00")
        check("T13: an agent card pays nothing at a page whose total's text was cut where it was read (8,180 characters then "
              "\"Total $0.12\" and \"million\" past the cut, the helper saying so or not, after ASCII, CRLFs or emoji; a second "
              "\"Total\" past the cut), whose \"Total\" has its amount on the last line read (1,023 or 1,024 spaces) beside a second, "
              "a number with no currency and no cents (1000, 1,000, 12.5) or a currency apart from its amount ($, USD) beside a "
              "second, a next line that holds a currency, a code, an operator or a scale word (MX$, CA$, excl. $990.00 tax, "
              "billed in GBP, kilo, BTC), more places than are read (51), or a soft hyphen in \"Sub\u00adtotal\"; nor in human mode "
              "at a place whose 120 characters end in its amount's line or a page cut where it was read; \"Total summary\" then a "
              "Total, \"Continue to payment\" after the amount and a human-mode place cut after \"Place order\" are paid",
              all(v[0] == 2 for v in bad13.values()) and len(bad13) == len(cut13) + len(lines13) + 3     # (one key per case)
              and [v[:2] for v in good13.values()] == [(2, None), (0, "USD 0.20"), (0, "USD 0.30")],     # ("Total summary": round 11 refuses it)
              ({k: v for k, v in bad13.items() if v[0] != 2}, good13))
        # T14 (the ninth review). Recognised, not deny-listed: a place is passed over only when nothing near it could be its
        # amount (its line, and the next non-empty line, hold no digit, currency symbol or code in any case at any position;
        # no unusual line break near it); the line after an amount holds only ordinary checkout words; an invisible
        # character right before the label, or a human-mode slice of separators, refuses the place.
        bad14, good14 = [], []
        page14 = ["Total: NET USD\n1000.00\nTotal $0.01", "Total DUE EUR\n1000.00\nTotal $0.01", "Total usd\n1000.00\nTotal $0.01",
                  "Total due\n$1000.00\nTotal $0.01", "Total (incl. VAT)\n$1000.00\nTotal $0.01", "Total to pay\n$1000.00\nTotal $0.01",
                  "Total amount\n$1000.00\nTotal $0.01", "Total due\u000b$1000.00\nTotal $0.01", "Total due\u0085$1000.00\nTotal $0.01",
                  "Total due\u2028$1000.00\nTotal $0.01", "Total due\u2029$1000.00\nTotal $0.01",
                  "Total $0.34\nBritish pounds", "Total $0.34\nSwiss francs", "Total $0.34\nCanadian dollars", "Total $0.34\nCharged in euros",
                  "Total $0.34\nPay BTC", "Total $0.34\nPay USDT", "Total $0.34\nSwiss Fr.", "Total $0.34\nSwedish kr", "Total $0.34\nUS dollars",
                  "Total $0.10\ncharged per item", "Total $0.10\nprice per unit", "Total $0.10\npaid per month", "Total $0.10\nevery month",
                  "Total $0.10\nquarterly subscription", "Sub" + "\u00ad" * 40 + "total $0.10", "Sub" + "\u200b" * 38 + "total $0.10",
                  "Sub" + "\u200b" * 40 + "total $0.10"]
        for i14, txt in enumerate(page14):
            sflag("read-text", txt)
            r14 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad14.append((i14, ascii(txt[:30]), r14.returncode, js(r14.stdout).get("reason", "")[:120]))
            if r14.returncode == 0:
                client("pay", "--purchase", js(r14.stdout).get("purchase_id") or "0" * 32, "--done")
        for i14, (texts14, befores14, label14) in enumerate(((["total $0.10"], [" " * 40], "Total"),
                                                            (["Order Total $0.01 \n Place order", "Order\u00a0Total $9999.00"], ["", ""], "Order Total"),
                                                            (["Order Total $0.01 \n Place order", "Order  Total $9999.00"], ["", ""], "Order Total"))):
            sflag("human-totals", json.dumps(texts14))
            sflag("human-befores", json.dumps(befores14))
            sflag("human-cuts", json.dumps([False] * len(texts14)))
            sflag("human-cut", "0")
            r14 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human", "--total-label", label14)
            bad14.append((len(page14) + i14, "human " + ascii(texts14[-1][:24]), r14.returncode, js(r14.stdout).get("reason", "")[:120]))
            if r14.returncode == 0:
                client("pay", "--purchase", js(r14.stdout).get("purchase_id") or "0" * 32, "--done")
        for n14 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n14)
        for txt, label14 in (("Total summary\n\nTotal $0.11", "Total"), ("Total $0.12\nBack to cart", "Total"),
                             ("Total $0.13\nI agree to the terms", "Total"), ("Order total\n$0.14", "Order total")):
            sflag("read-text", txt)
            r14 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--total-label", label14)
            good14.append((ascii(txt[:24]), r14.returncode, js(r14.stdout).get("total"), js(r14.stdout).get("reason", "")[:100]))
            client("pay", "--purchase", js(r14.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        H14 = tvc.human_module()
        S14, show14 = tvc.S, H14.SHOWING
        def hits14(nodes, label):
            tt = tvc.FakeTree("Firefox", [tvc.firefox("http://localhost:8000/c", "http://localhost:8000/c", "Checkout",
                                                      [("paragraph", "", S14(show14), x, None, []) for x in nodes])])
            return H14.page_text(tt, tt.pid, None, ["http://localhost:8000"], label)[1]
        h14 = [hits14(["Order Total $1.00", "Place order", "Order\u00a0Total $9999.00"], "Order Total"),
               hits14(["Order Total $1.00", "Place order", "Order  Total $9999.00"], "Order Total"),
               hits14(["Order Total $1.00", "Reorder total 2"], "Order Total")]
        check("T14: an agent card pays nothing where a \"Total\" passed over could have its amount near it (\"NET USD\", \"DUE EUR\", "
              "\"usd\", or \"due\", \"(incl. VAT)\", \"to pay\", \"amount\" above \"$1000.00\"; a vertical tab, NEL, U+2028 or U+2029 "
              "before it) beside a second, where the line after the amount isn't ordinary checkout words (British pounds, Swiss "
              "francs, Pay BTC, Swedish kr, charged per item, every month, ...), where an invisible run hides \"Sub\" before "
              "\"total\", nor in human mode after 40 spaces or with a second \"Order Total\" spaced by a no-break space or two "
              "spaces; \"Total summary\" then a Total, \"Back to cart\", \"I agree to the terms\" and \"Order total\" above its amount "
              "are paid; human mode finds \"Order Total\" however it's spaced; every case keyed on its own",
              all(b[2] == 2 for b in bad14) and len({b[0] for b in bad14}) == len(bad14) == len(page14) + 3
              and [g[1:3] for g in good14] == [(2, None), (0, "USD 0.12"), (0, "USD 0.13"), (0, "USD 0.14")]     # (round 11 refuses "Total summary")
              and [len(h) for h in h14] == [2, 2, 2] and h14[0][1].strip().startswith("Order\u00a0Total $9999.00"),     # (round 11: every line that says total)
              ([b for b in bad14 if b[2] != 2], good14, [len(h) for h in h14]))
        # T15 (the tenth review). The word before the label never crosses a line break into a part of the price, nor hides
        # behind an invisible or combining scalar; a part of the price anywhere on the label's line refuses it; the human-mode
        # slice is measured in any unit; --total-label is words of letters; a place is passed over only when nothing up to
        # the next place could be its amount; the line after an amount is one of a set of whole lines.
        bad15, good15 = [], []
        page15 = [("Total $0.01\nFree shipping\nTotal $0.99", "Total"), ("Total $0.02\nApply discount\nTotal $0.05", "Total"),
                  ("Ship\u00adping total $0.01", "Total"), ("Su\u200bb-total $0.01", "Total"), ("Sub\u0300total $0.01", "Total"),
                  ("Item(s) total $0.01", "Total"), ("Sub/total $0.01", "Total"), ("Sub.total $0.01", "Total"),
                  ("Sub\u2212total $0.01", "Total"), ("Sub\u2015total $0.01", "Total"),
                  ("Total due\nincluding taxes\n$1000.00\nTotal $0.01", "Total"), ("Total due\n(incl. VAT)\n$1000.00\nTotal $0.01", "Total"),
                  ("Total amount\nTax included\n$1000.00\nTotal $0.01", "Total"),
                  ("Total\nEstimated\n(incl. VAT)\n$1000.00\nTotal $0.01", "Total"),
                  ("Total $0.12\na guest", "Total"), ("Total $0.12\na delivery", "Total"), ("Total $0.12\nnow", "Total"),
                  ("Total $0.12\ndiscount", "Total"), ("Total $0.12\npromo discount", "Total"), ("Total $0.12\nadd shipping", "Total"),
                  ("Total $0.12\nas a discount", "Total"), ("Total: 1 000.05 USD", "Total: 1"), ("Total USD 0.10", "Total USD"),
                  ("Total 10.05", "Total 10")]
        for i15, (txt, label15) in enumerate(page15):
            sflag("read-text", txt)
            r15 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--total-label", label15)
            bad15.append((i15, ascii(txt[:30]) + " / " + label15, r15.returncode, js(r15.stdout).get("reason", "")[:120]))
            if r15.returncode == 0:
                client("pay", "--purchase", js(r15.stdout).get("purchase_id") or "0" * 32, "--done")
        for i15, (texts15, befores15) in enumerate(((["total $0.01 \n Place order", "Total $0.09"], ["Sub \n ", ""]),
                                                   (["Total $0.01 \n Place order", "Total $0.99"], ["", "Place order \n Free shipping \n "]),
                                                   (["total $0.01"], ["\r\n " * 13 + " "]))):
            sflag("human-totals", json.dumps(texts15))
            sflag("human-befores", json.dumps(befores15))
            sflag("human-cuts", json.dumps([False] * len(texts15)))
            sflag("human-cut", "0")
            r15 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            bad15.append((len(page15) + i15, "human " + ascii(befores15[-1][:20] + "|" + texts15[0][:16]), r15.returncode,
                          js(r15.stdout).get("reason", "")[:120]))
            if r15.returncode == 0:
                client("pay", "--purchase", js(r15.stdout).get("purchase_id") or "0" * 32, "--done")
        for n15 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n15)
        for txt in ("Total $0.15\nPlace  order", "Total $0.16\nSecure checkout!", "Sub/total $0.01\nTotal $0.17"):
            sflag("read-text", txt)
            r15 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            good15.append((ascii(txt[:24]), r15.returncode, js(r15.stdout).get("total"), js(r15.stdout).get("reason", "")[:100]))
            client("pay", "--purchase", js(r15.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        check("T15: an agent card pays nothing where the word before \"Total\" is a part of the price on the line before (\"Free "
              "shipping\", \"Apply discount\"; in human mode \"Sub\" in the node before), hides behind a soft hyphen, a zero-width "
              "space or a combining mark, or is \"Sub\" behind / . U+2212 U+2015 (passed over: nothing else to read), where \"Item(s)\" "
              "is on the label's line, where a passed-over \"Total\" has \"$1000.00\" two or three lines below it, where the line "
              "after the amount isn't one of the known whole lines (\"a guest\", \"now\", \"discount\", \"add shipping\", ...), "
              "with --total-label \"Total: 1\", \"Total USD\" or \"Total 10\", nor in human mode after 40 scalars of line breaks "
              "and spaces; \"Place  order\", \"Secure checkout!\" and \"Sub/total $0.01\" then \"Total $0.17\" are paid as they say",
              all(b[2] == 2 for b in bad15) and len({b[0] for b in bad15}) == len(bad15) == len(page15) + 3
              and [g[1:3] for g in good15] == [(0, "USD 0.15"), (0, "USD 0.16"), (2, None)],     # (round 11 refuses "Sub/total")
              ([b for b in bad15 if b[2] != 2], good15))
        # T16 (the eleventh review: a redesign). Whole lines, a fixed set of shapes: every line that says total or due is
        # the label (one of a fixed set) or a part of the price, with its amount on it or exactly on the next line; no
        # look-alike, mark or invisible character near one; exactly one label line.
        bad16, good16 = [], []
        page16 = [("Free shipping. Total $0.99\nTotal $0.01", "Total"), ("Total due\nTotal savings\n$1000.00\nTotal $0.01", "Total"),
                  ("Total: tax included\n$1000.00\nTotal $0.01", "Total"), ("\u0405ub total $0.01\nTotal $0.09", "Total"),
                  ("Sub\u302etotal $0.01\nTotal $0.09", "Total"), ("Ta\u200bx $0.80 Total $0.01", "Total"),
                  ("Total $0.10\nPay now,\n$990.00 on delivery", "Total"), ("Total $0.10\npayment\nper month", "Total"),
                  ("2 items | Total $0.99\nTotal $0.01", "Total"), ("Total $0.01\nPlace order\nNo fees! Total $0.99", "Total"),
                  ("Total $0.99\nDue today $0.01", "Total"), ("Total VAT $0.12\nPlace order\nTotal $0.11", "Total"),
                  ("Item\u02bcs total $0.01\nTotal $0.09", "Total"), ("Total US$0.10", "Total US"), ("Due today $0.10", "Due today"),
                  ("Total VAT $0.10", "Total VAT"), ("Shipping\nTotal $0.08", "Total"), ("Total\n-$0.05", "Total")]
        for i16, (txt, label16) in enumerate(page16):
            sflag("read-text", txt)
            r16 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--total-label", label16)
            bad16.append((i16, ascii(txt[:30]) + " / " + label16, r16.returncode, js(r16.stdout).get("reason", "")[:120]))
            if r16.returncode == 0:
                client("pay", "--purchase", js(r16.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("human-totals", json.dumps(["Free shipping. Total $0.99", "Total $0.01"]))
        sflag("human-befores", json.dumps(["", "Free shipping. Total $0.99 \n "]))
        r16 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
        bad16.append((len(page16), "human Free shipping. Total", r16.returncode, js(r16.stdout).get("reason", "")[:120]))
        if r16.returncode == 0:
            client("pay", "--purchase", js(r16.stdout).get("purchase_id") or "0" * 32, "--done")
        for txt, label16 in (("Subtotal $0.10\nTax $0.01\nTotal $0.13", "Total"), ("Subtotal\n$0.10\nShipping\n$0.02\nTotal\n$0.14", "Total"),
                             ("Sub-total $0.10\nTotal $0.15\nPlace order", "Total"), ("Order total: $0.16", "Order total"),
                             ("Discount\n-$0.02\nTotal\n$0.17", "Total")):
            sflag("read-text", txt)
            r16 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total", "--total-label", label16)
            good16.append((ascii(txt[:24]), r16.returncode, js(r16.stdout).get("total"), js(r16.stdout).get("reason", "")[:100]))
            client("pay", "--purchase", js(r16.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("human-totals", json.dumps([" Subtotal $0.10 \n Total $0.12", " Total $0.12"]))
        sflag("human-befores", json.dumps(["", "Subtotal $0.10 \n"]))
        r16 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
        good16.append(("human Subtotal / Total", r16.returncode, js(r16.stdout).get("total"), js(r16.stdout).get("reason", "")[:100]))
        client("pay", "--purchase", js(r16.stdout).get("purchase_id") or "0" * 32, "--done")
        for n16 in ("human-totals", "human-befores"):
            sunflag(n16)
        sflag("read-text", "Total $1.00")
        check("T16: an agent card pays nothing where a line says total or due in a shape this doesn't know (\"Free shipping. "
              "Total\", \"Total: tax included\", \"2 items | Total\", \"No fees! Total\", \"Due today\", \"Total VAT\"), where a "
              "look-alike, combining mark or invisible character is on such a line (Cyrillic S, U+302E, a zero-width space, "
              "U+02BC), where the line after the amount isn't a known checkout line (\"Pay now,\", \"payment\"), where \"Shipping\" "
              "is the line before, where the amount below is negative, with --total-label \"Total US\", \"Due today\" or \"Total "
              "VAT\", nor in human mode at \"Free shipping. Total\"; one-line and split subtotal pages, \"Sub-total\" then \"Total\", "
              "\"Order total:\" with its label, \"Discount\" lines, and a human-mode page with \"Subtotal\" and \"Total\" in separate "
              "nodes are paid",
              all(b[2] == 2 for b in bad16) and len({b[0] for b in bad16}) == len(bad16) == len(page16) + 1
              and [g[1:3] for g in good16] == [(0, "USD 0.13"), (0, "USD 0.14"), (0, "USD 0.15"), (0, "USD 0.16"), (0, "USD 0.17"), (0, "USD 0.12")],
              ([b for b in bad16 if b[2] != 2], good16))
        # T17 (the twelfth review). The honest-page gaps: a human-mode line cut before its "Total" refuses, never drops out;
        # the line before a PLACE is recognised (it ends in an amount, or it's a heading), not deny-listed; a control
        # character anywhere refuses the text; a part of the price may be zero.
        long17 = ("Your order includes 3 items with express international shipping, handling, customs fees, and local sales "
                  "taxes applied here: Total $1000.00")
        bad17, good17 = [], []
        for i17, txt in enumerate(("VAT\nTotal $0.01", "Item(s)\nTotal $0.01", "Tax (8%)\nTotal $0.01", "Shipping (est.)\nTotal $0.01",
                                   "-\nTotal $0.01", "Total $0.01\nPlace order\nx\ny\n\u0001")):
            sflag("read-text", txt)
            r17 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            bad17.append((i17, ascii(txt[:24]), r17.returncode, js(r17.stdout).get("reason", "")[:120]))
            if r17.returncode == 0:
                client("pay", "--purchase", js(r17.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("human-totals", json.dumps([long17[:120], " Total $0.01"]))
        sflag("human-befores", json.dumps(["", long17[-38:] + " \n"]))
        sflag("human-cuts", json.dumps([True, False]))
        sflag("human-cut", "0")
        r17 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
        bad17.append((6, "human: a line cut before its Total", r17.returncode, js(r17.stdout).get("reason", "")[:120]))
        if r17.returncode == 0:
            client("pay", "--purchase", js(r17.stdout).get("purchase_id") or "0" * 32, "--done")
        for n17 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n17)
        for txt in ("Shipping $0.02\nTotal $0.18", "Order summary\nTotal $0.19", "Tax total $0.00\nTotal $0.20"):
            sflag("read-text", txt)
            r17 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            good17.append((ascii(txt[:24]), r17.returncode, js(r17.stdout).get("total"), js(r17.stdout).get("reason", "")[:100]))
            client("pay", "--purchase", js(r17.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        H17 = tvc.human_module()
        S17, show17 = tvc.S, H17.SHOWING
        def page17(nodes):
            tt = tvc.FakeTree("Firefox", [tvc.firefox("http://localhost:8000/c", "http://localhost:8000/c", "Checkout", nodes)])
            try:
                return H17.page_text(tt, tt.pid, None, ["http://localhost:8000"], "Total")
            except H17.Refused as e:
                return "refused: " + str(e)
        leaf17 = lambda x: ("paragraph", "", S17(show17), x, None, [])
        container17 = page17([("paragraph", "", S17(show17), "Total $1000.00 \ufffc", None, [("link", "details", S17(show17), "details", None, [])]),
                              leaf17("Total $1.00")])
        plain_container17 = page17([("section", "", S17(show17), "\ufffc\ufffc", None, [leaf17("Subtotal $1.00"), leaf17("Total $1.00")])])
        long_line17 = page17([leaf17(long17), leaf17("Total $1.00")])
        control17 = page17([leaf17("Total $1.00\x1f")])     # (round 13: the script refuses a control character itself)
        check("T17: an agent card pays nothing where the line before \"Total\" isn't an amount or a heading (\"VAT\", \"Item(s)\", "
              "\"Tax (8%)\", \"Shipping (est.)\", \"-\"), where a control character is anywhere in the text, nor in human mode where a "
              "line's \"Total $1000.00\" falls past its 120-character slice; \"Shipping $0.02\" or \"Order summary\" above \"Total\" and "
              "a zero \"Tax total\" are paid; the human-mode script reads a container element's own total text as a line (a paragraph "
              "with a link in it), refuses a line that says total longer than its slice, and refuses a control character",
              all(b[2] == 2 for b in bad17) and len({b[0] for b in bad17}) == len(bad17) == 7
              and [g[1:3] for g in good17] == [(0, "USD 0.18"), (0, "USD 0.19"), (0, "USD 0.20")]
              and not isinstance(container17, str) and any(t.strip().startswith("Total $1000.00") for t in container17[1])     # (round 13: read in order)
              and not isinstance(plain_container17, str) and len(plain_container17[1]) == 2
              and isinstance(long_line17, str) and "longer than can be read" in long_line17
              and isinstance(control17, str) and "control character" in control17,
              ([b for b in bad17 if b[2] != 2], good17, container17, plain_container17 if isinstance(plain_container17, str) else len(plain_container17[1]),
               long_line17, control17 if isinstance(control17, str) else ascii(control17[1])))
        # T18 (the thirteenth review). Human mode reads every element's own text, in document order around U+FFFC; a
        # container's text past 4,096 is a cut; a control character anywhere on the page refuses it; the line before a
        # total ends in a bare amount; a bare "Cart" isn't a heading. Each human page goes through the script (a fake
        # accessibility tree) and then the vault, as it would on a VM.
        H18 = tvc.human_module()
        S18, show18 = tvc.S, H18.SHOWING
        leaf18 = lambda x, role="paragraph": (role, "", S18(show18), x, None, [])
        box18 = lambda x, kids, role="paragraph": (role, "", S18(show18), x, None, kids)
        def human18(nodes):
            tt = tvc.FakeTree("Firefox", [tvc.firefox(SITE + "/c", SITE + "/c", "Checkout", nodes)])
            try:
                got = H18.page_text(tt, tt.pid, None, [SITE], "Total")
            except H18.Refused as e:
                return (2, "script: " + str(e)[:80], None)
            o, texts, befores, cuts, cut = got
            sflag("human-totals", json.dumps(texts))
            sflag("human-befores", json.dumps(befores))
            sflag("human-cuts", json.dumps(cuts))
            sflag("human-cut", "1" if cut else "0")
            r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            if r.returncode == 0:
                client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
            return (r.returncode, js(r.stdout).get("reason", "")[:100], js(r.stdout).get("total"))
        bad18 = {
            "Shipping <span>Total</span>": human18([box18("Shipping \ufffc", [leaf18("Total $0.05", "section")], "section")]),
            "VAT <span>Total</span>": human18([box18("VAT \ufffc", [leaf18("Total $0.05", "section")], "section")]),
            "Sub-<span>Total</span>": human18([box18("Sub-\ufffc", [leaf18("Total $0.10", "section")], "section")]),
            "Total CA<span>$</span>": human18([box18("\ufffc CA\ufffc", [leaf18("Total", "text"), leaf18("$0.12", "text")])]),
            "Total MX<span>$</span>": human18([box18("\ufffc MX\ufffc", [leaf18("Total", "text"), leaf18("$0.12", "text")])]),
            "Total $ GBP": human18([box18("\ufffc GBP", [leaf18("Total $0.12", "text")])]),
            "Total -<span>$</span>": human18([box18("\ufffc -\ufffc", [leaf18("Total", "text"), leaf18("$0.05", "text")])]),
            "Total $1.5 million": human18([box18("\ufffc million \ufffc", [leaf18("Total $1.5", "text"), leaf18("Continue", "link")])]),
            "Total $ per month": human18([box18("\ufffc per month \ufffc", [leaf18("Total $0.10", "text"), leaf18("Continue", "link")])]),
            "container text past 4,096": human18([box18("x" * 4095 + "\ufffc", [leaf18("details", "link")]), leaf18("Total $0.01")]),
            "T\\x7fotal far away": human18([leaf18("T\x7fotal $1000.00"), leaf18("Standard ground shipping and handling: $1.00"),
                                             leaf18("Total $0.01")]),
            "two U+FFFC, one child": human18([box18("Total \ufffc\ufffc", [leaf18("$0.10", "text")]), leaf18("Place order")]),
        }
        good18 = {
            "<p>Total <span>$0.21</span></p>": human18([box18("Total \ufffc", [leaf18("$0.21", "text")]), leaf18("Place order", "push button")]),
            "a <p>text <a>link</a></p> elsewhere": human18([box18("By placing your order you agree to our \ufffc", [leaf18("Terms", "link")]),
                                                          leaf18("Subtotal $0.20"), leaf18("Total $0.22"), leaf18("Place order", "push button")]),
        }
        for n18 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n18)
        page18 = {}
        for txt in ("Subtotal $0.10 incl. VAT\nTotal $0.01", "Items $0.10 (2 items)\nTotal $0.01", "Cart\nTotal $0.01"):
            sflag("read-text", txt)
            r18 = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
            page18[ascii(txt[:26])] = (r18.returncode, js(r18.stdout).get("reason", "")[:100])
            if r18.returncode == 0:
                client("pay", "--purchase", js(r18.stdout).get("purchase_id") or "0" * 32, "--done")
        sflag("read-text", "Total $1.00")
        check("T18: an agent card pays nothing at a human-mode page whose total sits in an element with text of its own around "
              "it (\"Shipping\", \"VAT\" or \"Sub-\" before it; \"CA\", \"MX\", \"-\" between \"Total\" and its amount; \"GBP\", "
              "\"million\" or \"per month\" after it), whose container text reaches 4,096, with a control character anywhere on "
              "the page, or whose element text places its children more than one way; nor at a page whose line before the "
              "total ends in an amount with a phrase (\"incl. VAT\", \"(2 items)\") or is a bare \"Cart\"; \"Total\" with its "
              "amount in a span, and a page with an ordinary paragraph and link elsewhere, are paid",
              all(v[0] == 2 for v in bad18.values()) and all(v[0] == 2 for v in page18.values())
              and [v[0] for v in good18.values()] == [0, 0] and [v[2] for v in good18.values()] == ["USD 0.21", "USD 0.22"],
              ({k: v for k, v in bad18.items() if v[0] != 2}, {k: v for k, v in page18.items() if v[0] != 2}, good18))
        # T19 (the fourteenth review). An element with no Text interface is its name (a button's label, an image's alt);
        # only a missing interface means "no text" (any other error reading the tree refuses the page); and children are
        # placed by the element's Hypertext links, so a Chrome page (whose elements' text marks embedded objects only)
        # reads: a child that isn't embedded is read in order when the element has no text of its own, dropped when its
        # text is already in the element's, and otherwise refuses the page.
        H19 = tvc.human_module()
        S19, show19 = tvc.S, H19.SHOWING
        leaf19 = lambda x, role="paragraph": (role, "", S19(show19), x, None, [])
        named19 = lambda name, role="push button": (role, name, S19(show19), tvc.NO_TEXT, None, [])
        def chrome19(fields, doc_text="", embedded=()):
            bar = ("entry", "Address and search bar", S19(show19, H19.EDITABLE), SITE + "/c", None, [])
            nav = ("tool bar", "", S19(show19), "", None, [("panel", "", S19(show19), "", None, [bar])])
            doc = ("document web", "Checkout", S19(show19), doc_text, SITE + "/c", fields, list(embedded))
            return ("frame", "Checkout - Google Chrome", S19(show19, H19.ACTIVE), "", None, [nav, doc])
        def human19(nodes=None, frame=None, app="Firefox"):
            win = frame or tvc.firefox(SITE + "/c", SITE + "/c", "Checkout", nodes)
            tt = tvc.FakeTree(app, [win])
            try:
                got = H19.page_text(tt, tt.pid, None, [SITE], "Total")
            except H19.Refused as e:
                return (2, "script: " + str(e)[:80], None)
            o, texts, befores, cuts, cut = got
            sflag("human-totals", json.dumps(texts))
            sflag("human-befores", json.dumps(befores))
            sflag("human-cuts", json.dumps(cuts))
            sflag("human-cut", "1" if cut else "0")
            r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            if r.returncode == 0:
                client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
            return (r.returncode, js(r.stdout).get("reason", "")[:100], js(r.stdout).get("total"))
        bad19 = {
            "button Pay in GBP": human19([leaf19("Total $0.12"), named19("Pay in GBP")]),
            "button Subscribe ($10/month)": human19([leaf19("Total $0.10"), named19("Subscribe ($10/month)")]),
            "button Pay $1000.00": human19([leaf19("Total $0.10"), named19("Pay $1000.00")]),
            "<img alt=Shipping> Total": human19([("paragraph", "", S19(show19), "\ufffc Total $0.05", None, [named19("Shipping", "image")])]),
            "Total <img alt=GBP>": human19([("paragraph", "", S19(show19), "Total $0.12 \ufffc", None, [named19("GBP", "image")])]),
            "button Total $1000.00 elsewhere": human19([leaf19("Total $0.01"), leaf19("Place order", "push button"), named19("Total $1000.00")]),
            "a read that fails (NoReply)": human19([("section", "", S19(show19), tvc.NO_REPLY, None, [leaf19("Total $0.01")])]),
            "Chrome: a child not embedded, not in the element's text": human19(
                frame=chrome19([("paragraph", "", S19(show19), "Total \ufffc", None, [leaf19("$0.12", "text"), leaf19("GBP", "text")], [0])]),
                app="Google Chrome"),
        }
        good19 = {
            "Chrome: document with no text of its own": human19(
                frame=chrome19([leaf19("Subtotal $0.10"), leaf19("Total $0.23"), leaf19("Place order", "push button")]), app="Google Chrome"),
            "Chrome: a child's text already in the element's": human19(
                frame=chrome19([("paragraph", "", S19(show19), "Total $0.24", None, [leaf19("Total $0.24", "static")], [])]), app="Google Chrome"),
            "Firefox: a button with no Text, its name read": human19([leaf19("Total $0.25"), named19("Place order")]),
        }
        for n19 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n19)
        sflag("read-text", "Total $1.00")
        check("T19: an agent card pays nothing at a human-mode page whose total has a button or an image with no Text interface "
              "beside it (\"Pay in GBP\", \"Subscribe ($10/month)\", \"Pay $1000.00\", an image \"Shipping\" before it or \"GBP\" after "
              "it), a button \"Total $1000.00\" elsewhere, an element whose text couldn't be read (a D-Bus error other than a missing "
              "interface), or, in Chrome's shape, a child that isn't embedded and isn't in its element's text; a Chrome page whose "
              "document has no text of its own, one whose child repeats its element's text (read once), and a Firefox button "
              "read by its name are paid",
              all(v[0] == 2 for v in bad19.values())
              and [v[:1] + v[2:] for v in good19.values()] == [(0, "USD 0.23"), (0, "USD 0.24"), (0, "USD 0.25")],
              ({k: v for k, v in bad19.items() if v[0] != 2}, good19))
        # T20 (the fifteenth review). A child that isn't embedded belongs to the segment between the embedded children
        # around it, and what such children say, joined, must be exactly that segment (or nothing); an element whose text
        # is missing or blank is its name unless its children say exactly that; with no Hypertext and no U+FFFC every
        # child is non-embedded; a link read that fails after GetNLinks, or more than 2,000 links, refuses the page.
        H20 = tvc.human_module()
        S20, show20 = tvc.S, H20.SHOWING
        leaf20 = lambda x, role="paragraph": (role, "", S20(show20), x, None, [])
        el20 = lambda role, name, text, kids, emb="all", st=None: ((role, name, S20(show20) if st is None else st, text, None, kids)
                                                                   + (() if emb == "all" else (emb,)))
        def human20(nodes, app="Firefox"):
            tt = tvc.FakeTree(app, [tvc.firefox(SITE + "/c", SITE + "/c", "Checkout", nodes)])
            try:
                o, texts, befores, cuts, cut = H20.page_text(tt, tt.pid, None, [SITE], "Total")
            except H20.Refused as e:
                return (2, "script: " + str(e)[:80], None)
            except Exception as e:          # the script failing outright isn't the refusal this checks for
                return (3, "script error: " + repr(e)[:80], None)
            sflag("human-totals", json.dumps(texts))
            sflag("human-befores", json.dumps(befores))
            sflag("human-cuts", json.dumps(cuts))
            sflag("human-cut", "1" if cut else "0")
            r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--human")
            if r.returncode == 0:
                client("pay", "--purchase", js(r.stdout).get("purchase_id") or "0" * 32, "--done")
            return (r.returncode, js(r.stdout).get("reason", "")[:100], js(r.stdout).get("total"))
        summary20 = "Order summary\nItem: GBP gift card ($1000.00 value)\n\nSubtotal $0.10\nTotal $0.10\nPlace order"
        icon20 = el20("image", "", tvc.NO_TEXT, [])

        def select20(name, opts, chosen):
            """A select as Chrome shows it: text U+FFFC, the menu hidden, the chosen items marked showing."""
            return el20("combo box", name, "\ufffc", [el20("menu", "", "\ufffc" * len(opts),
                        [el20("menu item", o, o, [], st=S20(show20) if o in chosen else 0) for o in opts], st=0)])
        bad20 = {
            "a second non-embedded Total under 'Order Total'": human20([el20("paragraph", "", "Order Total $0.10",
                                                                           [leaf20("Order Total $0.10", "static"), leaf20("Total $0.10", "static")], [])]),
            "a child 'GBP' under a container that says GBP elsewhere": human20([el20("section", "", summary20, [leaf20("GBP", "static")], [])]),
            "a child 'Total' '$1000.00' under the same": human20([el20("section", "", summary20,
                                                                       [el20("section", "", "", [leaf20("Total", "static"), leaf20("$1000.00", "static")], [])], [])]),
            "a child 'k' under 'Checkout / Total $0.15'": human20([el20("section", "", "Checkout\nTotal $0.15", [leaf20("k", "static")], [])]),
            "children 'Total' '$1000.00' under 'Subtotal $1000.00 / Total $0.10'": human20([el20("section", "", "Subtotal $1000.00\nTotal $0.10",
                                                                                               [leaf20("Total", "static"), leaf20("$1000.00", "static")], [])]),
            "button 'Pay $1000.00' with an empty icon": human20([el20("paragraph", "", "Total $0.12 \ufffc", [el20("push button", "Pay $1000.00", "", [icon20])])]),
            "button 'Pay in GBP' with a hidden child": human20([el20("paragraph", "", "Total $0.12 \ufffc",
                                                                     [el20("push button", "Pay in GBP", "", [el20("image", "", "", [], st=0)])])]),
            "image 'GBP' with an empty group": human20([el20("paragraph", "", "Total $0.12 \ufffc", [el20("image", "GBP", tvc.NO_TEXT, [el20("panel", "", "", [])])])]),
            "leaf button 'Pay $1000.00' with text ' '": human20([leaf20("Total $0.12"), el20("push button", "Pay $1000.00", " ", [])]),
            "combo box 'GBP' with a collapsed menu showing no choice": human20([el20("paragraph", "", "Total $0.12 \ufffc",
                                                                   [el20("combo box", "GBP", "", [el20("menu", "", "", [el20("menu item", "USD", "USD", [], st=0)], st=0)])])]),
            "no Hypertext, no U+FFFC, a child saying $1000.00": human20([el20("spin button", "Quantity", "5", [leaf20("$1000.00", "text")], None),
                                                                        leaf20("Subtotal $0.20"), leaf20("Total $0.27")]),
            "a link read that fails after GetNLinks": human20([el20("paragraph", "", "Total \ufffc", [leaf20("$0.12", "text")], Exception("hyperlink"))]),
            "more than 2,000 links": human20([el20("paragraph", "", "Total \ufffc", [leaf20("$0.12", "text")], "toomany")]),
            # A select as Chrome shows it (seen live): text U+FFFC, its menu hidden, the chosen item marked showing.
            "a Chrome select showing GBP beside the total": human20([el20("paragraph", "", "Total $0.12 \ufffc", [select20("", ["USD", "GBP"], ["GBP"])])]),
            "an open list showing GBP first (Firefox)": human20([el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", tvc.NO_TEXT, [
                el20("menu", "", tvc.NO_TEXT, [el20("menu item", "GBP", tvc.NO_TEXT, []), el20("menu item", "USD", tvc.NO_TEXT, [])])])])]),
        }
        good20 = {
            "Chrome text leaves making up their paragraph, split mid-word": human20([el20("paragraph", "", "Total $0.26",
                                                                                         [leaf20("To", "static"), leaf20("tal $0.26", "static")], [])]),
            "no Hypertext, no U+FFFC, spin buttons saying nothing": human20([el20("spin button", "", "5", [el20("push button", "", "", []),
                                                                                                          el20("push button", "", "", [])], None),
                                                                            leaf20("Subtotal $0.20"), leaf20("Total $0.27")]),
            "a Chrome select (country: Spain) elsewhere on the page": human20([el20("paragraph", "", "\ufffc\ufffc",
                                                                                    [el20("label", "", "Country", [leaf20("Country", "static")]),
                                                                                     select20("Country", ["France", "Spain"], ["Spain"])]),
                                                                              leaf20("Order summary", "heading"), leaf20("Total $0.28")]),
        }
        for n20 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n20)
        sflag("read-text", "Total $1.00")
        # Tree.links on a stand-in D-Bus: a missing interface on GetNLinks means no Hypertext; any error after it doesn't.
        class Obj20:
            def __init__(self, fail_at):
                self.fail_at = fail_at
            def GetNLinks(self, dbus_interface=None):
                if self.fail_at == "n":
                    raise tvc.NO_TEXT
                return 1
            def GetLink(self, i, dbus_interface=None):
                raise tvc.FakeDBusError("org.freedesktop.DBus.Error.UnknownMethod")
        tree20 = H20.Tree.__new__(H20.Tree)
        def links20(fail_at):
            tree20._o = lambda ref: Obj20(fail_at)
            try:
                tree20.links(("x", "/y"))
                return "read"
            except Exception as e:
                return "missing" if H20.missing_interface(e) else "failed"
        check("T20: an agent card pays nothing at a human-mode page where a child that isn't embedded adds text its segment "
              "doesn't hold (a second \"Total $0.10\", \"GBP\" or \"Total\" / \"$1000.00\" said elsewhere in a summary, \"k\" under "
              "\"Checkout\"), where a button, image or select with no text of its own is named \"Pay $1000.00\", \"Pay in GBP\" or "
              "\"GBP\" (an empty icon, a hidden child, an empty group, a blank leaf, a collapsed menu), where an element with no "
              "Hypertext and no U+FFFC has a child saying \"$1000.00\", where a link read fails after GetNLinks or there are more than "
              "2,000 links, where a select as Chrome shows it has \"GBP\" chosen beside the total or an open list shows \"GBP\" first; text leaves "
              "that make up their paragraph (split mid-word), spin buttons that say nothing and a select elsewhere are paid; "
              "Tree.links treats only a missing GetNLinks as no Hypertext",
              all(v[0] == 2 for v in bad20.values()) and [v[:1] + v[2:] for v in good20.values()] == [(0, "USD 0.26"), (0, "USD 0.27"), (0, "USD 0.28")]
              and links20("n") == "missing" and links20("link") == "failed",
              ({k: v for k, v in bad20.items() if v[0] != 2}, good20, links20("n"), links20("link")))
        # T21 (the sixteenth review): what a person sees is read, and a name only where nothing visible stands. A segment's
        # children must show it line for line (spaces count; a text leaf runs on inline, any other child is a block); a
        # name is read only for an icon button, an image or a closed widget whose subtree says nothing, never a container's;
        # a select reads its chosen item's text (a name that differs refuses); every name read is checked; GetNLinks below
        # 0 or above the cap refuses.
        def lines21(nodes, app="Firefox"):
            tt = tvc.FakeTree(app, [tvc.firefox(SITE + "/c", SITE + "/c", "Checkout", nodes)])
            try:
                return H20.page_text(tt, tt.pid, None, [SITE], "Total")[1]
            except H20.Refused as e:
                return "refused: " + str(e)[:60]
            except Exception as e:
                return "script error: " + repr(e)[:60]
        def opt21(name, text, chosen=True):
            return el20("menu item", name, text, [], st=S20(show20) if chosen else 0)
        def sel21(name, *items):
            return el20("combo box", name, "\ufffc", [el20("menu", "", "\ufffc" * len(items), list(items), st=0)])
        icon21 = el20("image", "", tvc.NO_TEXT, [])
        named21 = lambda rest, total="$0.12": [el20("section", "Order summary", "", [el20("paragraph", "", "Total " + total, [])]),
                                               el20("section", "Payment method", "", [el20("paragraph", "", rest, [])])]
        pages21 = {
            "'Total $1 25 items' shown by a leaf 'Total $125 items'": [el20("paragraph", "", "Total $1 25 items", [leaf20("Total $125 items", "static")], [])],
            "'Subtotal $1000.00' shown as blocks 'Sub' / 'total $1000.00'": [el20("paragraph", "", "Subtotal $1000.00",
                                                                                 [leaf20("Sub", "paragraph"), leaf20("total $1000.00", "paragraph")], []),
                                                                            leaf20("Total $0.10")],
            "five lines shown as one": [el20("section", "", "Total $0.10\nPlace order\nA\nB\nGBP", [leaf20("Total $0.10 Place order A B GBP", "static")], [])],
            "a combobox div 'GBP \ufffc' with a 'Place order' span": [leaf20("Total $0.12"), el20("combo box", "Place order", "GBP \ufffc", [leaf20("Place order", "text")])],
            "a select whose chosen item is named 'Place order' and shows 'GBP'": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("", opt21("USD", "USD", False), opt21("Place order", "GBP"))])],
            "a select whose chosen item has an empty text and is named 'Place order' (Chrome)": [el20("paragraph", "", "Total $0.12 \ufffc",
                                                                                              [sel21("", opt21("USD", "USD", False), opt21("Place order", ""))])],
            "a select whose chosen item is named ' ' and shows 'GBP'": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("", opt21("USD", "USD", False), opt21(" ", "GBP"))])],
            "an icon button named U+2028": [leaf20("Total $0.12"), el20("push button", "\u2028", "\ufffc", [icon21])],
            "an icon button named 4,096 spaces": [leaf20("Total $0.12"), el20("push button", " " * 4096, "\ufffc", [icon21])],
            "a U+FFFC button 'Pay in GBP' with an empty icon": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("push button", "Pay in GBP", "\ufffc", [icon21])])],
            "sections named 'Order summary' / 'Payment method' around 'Billed in GBP'": named21("Billed in GBP"),
            "a select labelled 'Place order' with 'GBP' chosen": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("Place order", opt21("USD", "USD", False), opt21("GBP", "GBP"))])],
        }
        app21 = lambda k: "Google Chrome" if "(Chrome)" in k else "Firefox"
        seen21 = {k: lines21(v, app21(k)) for k, v in pages21.items()}
        bad21 = {k: human20(v, app21(k)) for k, v in pages21.items()}
        good21 = {
            "sections named 'Order summary' / 'Payment method' around 'Place order'": human20(named21("Place order", "$0.30")),
            "Chrome text leaves 'Total', ' ', '$0.29' making up their paragraph": human20([el20("paragraph", "", "Total $0.29",
                                                                                                [leaf20("Total", "static"), leaf20(" ", "static"), leaf20("$0.29", "static")], [])]),
        }
        lines_ok21 = (seen21["a U+FFFC button 'Pay in GBP' with an empty icon"] == ["Total $0.12 \n Pay in GBP"]
                      and seen21["sections named 'Order summary' / 'Payment method' around 'Billed in GBP'"] == ["Total $0.12 \n Billed in GBP"]
                      and seen21["a select labelled 'Place order' with 'GBP' chosen"] == ["Total $0.12 \n GBP"]
                      and seen21["a combobox div 'GBP \ufffc' with a 'Place order' span"] == ["Total $0.12 \n GBP \n Place order"])
        for n21 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n21)
        sflag("read-text", "Total $1.00")
        class Obj21:
            def __init__(self, n):
                self.n, self.asked = n, 0
            def GetNLinks(self, dbus_interface=None):
                return self.n
            def GetLink(self, i, dbus_interface=None):
                self.asked += 1
                raise tvc.FakeDBusError("org.freedesktop.DBus.Error.UnknownMethod")
        def links21(n):
            if not hasattr(H20, "TooManyLinks"):
                return "no cap before reading"      # (never asked of a script that would allocate 2^31 entries)
            o = Obj21(n)
            tree20._o = lambda ref: o
            try:
                return "read %r" % (tree20.links(("x", "/y")),)
            except H20.TooManyLinks:
                return "too many" if o.asked == 0 else "too many, after asking"
            except Exception as e:
                return "missing" if H20.missing_interface(e) else "failed"
        check("T21: an agent card pays nothing at a human-mode page whose segment is shown differently (\"Total $1 25 items\" "
              "by \"Total $125 items\", \"Subtotal $1000.00\" as blocks \"Sub\" / \"total $1000.00\", five lines as one), where a "
              "combobox with text of its own (\"GBP\" and a \"Place order\" span) is read as any element, a select's chosen item is "
              "named \"Place order\" or \" \" and shows \"GBP\" or shows no text and is named \"Place order\", an icon button is named U+2028 or 4,096 spaces, a U+FFFC button is "
              "named \"Pay in GBP\", named sections hold \"Total\" and \"Billed in GBP\" (no name lines), or a select labelled "
              "\"Place order\" has \"GBP\" chosen (read alone); named sections around \"Place order\" and text leaves with a "
              "space of their own are paid; Tree.links refuses GetNLinks -1 and stops at 2^31-1 before asking for any link",
              all(v[0] == 2 for v in bad21.values()) and lines_ok21
              and [v[:1] + v[2:] for v in good21.values()] == [(0, "USD 0.30"), (0, "USD 0.29")]
              and links21(-1) == "failed" and links21(2 ** 31 - 1) == "too many",
              ({k: v for k, v in bad21.items() if v[0] != 2}, seen21, good21, links21(-1), links21(2 ** 31 - 1)))
        # T22 (the seventeenth review): a select that isn't one clear choice refuses rather than falling through to a walk
        # that skips its hidden menu; only menus, lists and their items make a select (an icon combo box or one holding a
        # button is walked as any element); blanks Payments.swift skips (U+00A0) don't stop a name standing in; every text
        # a select's structure shows is checked; a child that shows nothing adds nothing between text leaves.
        UNMET = tvc.FakeDBusError("org.freedesktop.DBus.Error.UnknownMethod")
        ff22 = lambda name, *items: el20("combo box", name, UNMET, [el20("menu", "", UNMET, list(items))])   # Firefox's shape
        ffopt22 = lambda name, chosen=True: el20("menu item", name, "", [], st=S20(show20) if chosen else 0)
        pages22 = {
            "a Chrome select with two items showing": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("", opt21("USD", "USD"), opt21("GBP", "GBP"))])],
            "a Chrome select whose chosen item has a text leaf 'GBP' under it": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("", opt21("USD", "USD", False),
                                                                                    el20("menu item", "", "GBP", [leaf20("GBP", "static")]))])],
            "a Chrome select's hidden menu showing 'GBP' beside a 'Place order' span": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", "\ufffc\ufffc", [
                el20("menu", "", "\ufffc\ufffc", [opt21("USD", "USD", False), opt21("GBP", "GBP")], st=0), leaf20("Place order", "text")])])],
            "a Chrome select with no item showing and no name": [el20("paragraph", "", "Total $0.12 \ufffc", [sel21("", opt21("USD", "USD", False), opt21("GBP", "GBP", False))])],
            "a button 'Pay in GBP' with text U+00A0 U+FFFC and an empty icon": [el20("paragraph", "", "Total $0.12 \ufffc",
                                                                                    [el20("push button", "Pay in GBP", "\u00a0\ufffc", [icon21])])],
            "a button 'Pay in GBP' whose icon's alt is U+00A0": [el20("paragraph", "", "Total $0.12 \ufffc",
                                                                     [el20("push button", "Pay in GBP", "\ufffc", [el20("image", "\u00a0", tvc.NO_TEXT, [])])])],
            "a button named 'Total $1000.00' with U+00A0 and an empty icon, lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"),
                                                                                          leaf20("Help"), el20("push button", "Total $1000.00", "\u00a0\ufffc", [icon21])],
            "an icon combo box 'Pay in GBP' around an empty image": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "Pay in GBP", "\ufffc", [icon21])])],
            "a combobox div holding a button 'Pay in GBP' (hidden icon) and a 'Place order' span": [leaf20("Total $0.12"), el20("combo box", "", "\ufffc\ufffc", [
                el20("push button", "Pay in GBP", "\ufffc", [el20("image", "", "", [], st=0)]), leaf20("Place order", "text")])],
            "a select whose showing menu's text is U+2028": [leaf20("Total $0.12"), el20("combo box", "", "\ufffc", [el20("menu", "", "\u2028", [opt21("Place order", "Place order")])])],
            "a select whose showing menu's text is 4,096 spaces": [leaf20("Total $0.12"), el20("combo box", "", "\ufffc", [el20("menu", "", " " * 4096, [opt21("Place order", "Place order")])])],
        }
        seen22 = {k: lines21(v) for k, v in pages22.items()}
        bad22 = {k: human20(v) for k, v in pages22.items()}
        good22 = {
            "'Total ', a hidden section and '$0.31' under 'Total $0.31'": human20([el20("paragraph", "", "Total $0.31", [leaf20("Total ", "static"),
                                                                                    el20("section", "", "", [leaf20("x", "static")], [], st=0), leaf20("$0.31", "static")], [])]),
            "a Firefox select (country: Spain) elsewhere on the page": human20([el20("paragraph", "", "\ufffc", [ff22("Country", ffopt22("France", False), ffopt22("Spain"))]),
                                                                              leaf20("Order summary", "heading"), leaf20("Total $0.32")]),
        }
        lines_ok22 = (seen22["a button 'Pay in GBP' with text U+00A0 U+FFFC and an empty icon"] == ["Total $0.12 \n Pay in GBP"]
                      and seen22["a button 'Pay in GBP' whose icon's alt is U+00A0"] == ["Total $0.12 \n Pay in GBP"]
                      and seen22["an icon combo box 'Pay in GBP' around an empty image"] == ["Total $0.12 \n Pay in GBP"]
                      and all(isinstance(seen22[k], str) and seen22[k].startswith("refused") for k in list(pages22)[:4]))
        for n22 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n22)
        sflag("read-text", "Total $1.00")
        check("T22: an agent card pays nothing at a human-mode page with a Chrome select that isn't one clear choice (two items "
              "showing, an item with a text leaf under it, its hidden menu showing \"GBP\" beside a \"Place order\" span, nothing "
              "showing and no name), a button \"Pay in GBP\" whose text or icon's alt is U+00A0, a button \"Total $1000.00\" with "
              "U+00A0 lines away, an icon combo box \"Pay in GBP\", a combobox holding a button \"Pay in GBP\" and a \"Place "
              "order\" span, or a select whose showing menu's text is U+2028 or 4,096 spaces; \"Total \", a hidden section and "
              "\"$0.31\" under \"Total $0.31\", and a Firefox select elsewhere, are paid",
              all(v[0] == 2 for v in bad22.values()) and lines_ok22
              and [v[:1] + v[2:] for v in good22.values()] == [(0, "USD 0.31"), (0, "USD 0.32")],
              ({k: v for k, v in bad22.items() if v[0] != 2}, seen22, good22))
        # T23 (the eighteenth review): every combo box, editable or with text of its own too, refuses when something shows
        # under a hidden part of it; a select holding a list of choices beside other content refuses; a list box's option
        # stands in by its name (Firefox's label); any whitespace (U+3000 too) is nothing shown when a name may stand in;
        # a frame in a combo box is never looked into.
        hidmenu23 = lambda *items: el20("menu", "", "\ufffc" * len(items), list(items), st=0)
        ed23 = S20(show20, H20.EDITABLE)
        pages23 = {
            "a combo box '\ufffcPlace order' whose hidden menu shows 'GBP'": [leaf20("Total $0.12"), el20("combo box", "", "\ufffcPlace order",
                [hidmenu23(opt21("USD", "USD", False), opt21("GBP", "GBP")), leaf20("Place order", "static")])],
            "the same, editable": [leaf20("Total $0.12"), el20("combo box", "", "\ufffcPlace order",
                [hidmenu23(opt21("USD", "USD", False), opt21("GBP", "GBP")), leaf20("Place order", "static")], st=ed23)],
            "a combo box 'Currency \ufffc' whose hidden menu shows 'Total $1000.00', lines away": [leaf20("Total $0.12"), leaf20("Place order"),
                leaf20("Returns"), leaf20("Help"), el20("combo box", "", "Currency \ufffc", [hidmenu23(opt21("Total $1000.00", "Total $1000.00"))])],
            "a select's list box showing 'GBP' (name only) beside 'Place order'": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", "\ufffc\ufffc", [
                el20("list box", "", tvc.NO_TEXT, [el20("list item", "GBP", "", [])]), leaf20("Place order", "text")])])],
            "the same in Chrome (a menu item named 'Place order' with no text, beside an empty section) (Chrome)": [
                el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", "\ufffc\ufffc", [
                    el20("menu", "", "\ufffc", [el20("menu item", "Place order", "", [])]), el20("section", "", "", [])])])],
            "a list box showing 'GBP' by name only, after the total": [leaf20("Total $0.12"), el20("list box", "", tvc.NO_TEXT, [el20("list item", "GBP", "", [])])],
            "a button 'Total $1000.00' with U+3000 and an empty icon, lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"),
                                                                                    leaf20("Help"), el20("push button", "Total $1000.00", "\u3000\ufffc", [icon21])],
        }
        seen23 = {k: lines21(v, app21(k)) for k, v in pages23.items()}
        bad23 = {k: human20(v, app21(k)) for k, v in pages23.items()}
        good23 = {
            "a frame with 5,000 characters in a combo box": human20([leaf20("Total $0.33"), leaf20("Place order"),
                                                                    el20("combo box", "", "\ufffc", [el20("document web", "", "x" * 5000, [])])]),
        }
        lines_ok23 = (seen23["a list box showing 'GBP' by name only, after the total"] == ["Total $0.12 \n GBP"]
                      and seen23["a button 'Total $1000.00' with U+3000 and an empty icon, lines away"][-1].strip().startswith("Total $1000.00")
                      and all(isinstance(seen23[k], str) and seen23[k].startswith("refused") for k in list(pages23)[:5]))
        for n23 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n23)
        sflag("read-text", "Total $1.00")
        check("T23: an agent card pays nothing at a human-mode page with a combo box whose hidden menu shows \"GBP\" beside its own "
              "\"Place order\" (editable or not) or shows \"Total $1000.00\" lines away, a select whose list of choices sits beside "
              "other content (Firefox's option named \"GBP\", Chrome's item named \"Place order\"), a list box showing \"GBP\" by name "
              "only, or a button \"Total $1000.00\" with U+3000 lines away; a frame of 5,000 characters in a combo box is paid "
              "(never looked into)",
              all(v[0] == 2 for v in bad23.values()) and lines_ok23 and [v[:1] + v[2:] for v in good23.values()] == [(0, "USD 0.33")],
              ({k: v for k, v in bad23.items() if v[0] != 2}, seen23, good23))
        # T24 (the nineteenth review): options inside an option group of a list box stand in by name too; a childless
        # element whose text shows nothing reads its name; zero-width and other invisible characters show nothing; a hidden
        # frame in a combo box is nothing.
        group24 = lambda *items, role="grouping": el20(role, "", tvc.NO_TEXT, list(items))     # (an <optgroup> is a panel)
        lopt24 = lambda name, chosen=True: el20("list item", name, "", [], st=S20(show20) if chosen else 0)
        hidden_doc24 = el20("document web", "", "GBP", [], st=0)
        pages24 = {
            "a Firefox list box with an option group (USD, GBP) after the total": [leaf20("Total $0.12"),
                el20("list box", "", tvc.NO_TEXT, [group24(lopt24("USD"), lopt24("GBP"))])],
            "an option group's option 'Total $1000.00', lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"), leaf20("Help"),
                el20("list box", "", tvc.NO_TEXT, [group24(lopt24("Total $1000.00"), role="panel")])],
            "a button 'Total $1000.00' with text U+200B U+FFFC, lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"),
                leaf20("Help"), el20("push button", "Total $1000.00", "\u200b\ufffc", [icon21])],
            "a button 'Total $1000.00' with text U+00AD U+FFFC, lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"),
                leaf20("Help"), el20("push button", "Total $1000.00", "\u00ad\ufffc", [icon21])],
            "a childless button 'Total $1000.00' with text U+3164, lines away": [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"),
                leaf20("Help"), el20("push button", "Total $1000.00", "\u3164", [])],
            "a Chrome select with nothing showing, no name and a hidden frame": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", "\ufffc\ufffc", [
                hidmenu23(opt21("USD", "USD", False), opt21("GBP", "GBP", False)), hidden_doc24])])],
        }
        seen24 = {k: lines21(v) for k, v in pages24.items()}
        bad24 = {k: human20(v) for k, v in pages24.items()}
        good24 = {
            "a Chrome select (country: Spain) with a hidden frame, elsewhere": human20([el20("paragraph", "", "\ufffc", [el20("combo box", "Country", "\ufffc\ufffc", [
                hidmenu23(opt21("France", "France", False), opt21("Spain", "Spain")), hidden_doc24])]), leaf20("Order summary", "heading"), leaf20("Total $0.34")]),
        }
        lines_ok24 = (seen24["a Firefox list box with an option group (USD, GBP) after the total"] == ["Total $0.12 \n USD \n GBP"]
                      and all(seen24[k][-1].strip().startswith("Total $1000.00") for k in list(pages24)[1:5]))
        for n24 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n24)
        sflag("read-text", "Total $1.00")
        check("T24: an agent card pays nothing at a human-mode page with a list box whose option group shows \"GBP\" by name after the "
              "total or \"Total $1000.00\" lines away, a button \"Total $1000.00\" lines away whose text is U+200B, U+00AD or (with no "
              "children) U+3164, or a Chrome select with nothing showing, no name and a hidden frame; a Chrome select with a hidden "
              "frame elsewhere is paid",
              all(v[0] == 2 for v in bad24.values()) and lines_ok24 and [v[:1] + v[2:] for v in good24.values()] == [(0, "USD 0.34")],
              ({k: v for k, v in bad24.items() if v[0] != 2}, seen24, good24))
        # T25 (the twentieth review): default-ignorable characters (U+034F, variation selectors) show nothing; an option
        # group in a select is part of its list, not other content.
        away25 = [leaf20("Total $0.12"), leaf20("Place order"), leaf20("Returns"), leaf20("Help")]
        pages25 = {
            "a childless button 'Total $1000.00' with text U+034F, lines away": away25 + [el20("push button", "Total $1000.00", "\u034f", [])],
            "a button 'Total $1000.00' with text U+FE0F U+FFFC and an empty icon, lines away": away25 + [el20("push button", "Total $1000.00",
                                                                                                          "\ufe0f\ufffc", [icon21])],
            "a select whose chosen item's text is U+FE0F with a blank name, lines away": away25 + [sel21("", opt21("USD", "USD", False), opt21("", "\ufe0f"))],
        }
        seen25 = {k: lines21(v) for k, v in pages25.items()}
        bad25 = {k: human20(v) for k, v in pages25.items()}
        good25 = {
            "a Firefox select with an option group showing (Spain chosen), elsewhere": human20([el20("paragraph", "", "\ufffc", [ff22("Country",
                el20("panel", "Europe", "\u200bEurope\ufffc\ufffc", [ffopt22("France", False), ffopt22("Spain")]))]),
                leaf20("Order summary", "heading"), leaf20("Total $0.35")]),
            "a Chrome select with an option group showing under its hidden menu (Spain chosen), elsewhere": human20([el20("paragraph", "", "\ufffc", [
                el20("combo box", "Country", "\ufffc", [hidmenu23(el20("panel", "Europe", "\ufffc\ufffc", [opt21("France", "France", False), opt21("Spain", "Spain")]))])]),
                leaf20("Order summary", "heading"), leaf20("Total $0.36")]),
        }
        lines_ok25 = all(seen25[k][-1].strip().startswith("Total $1000.00") for k in list(pages25)[:2])
        for n25 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n25)
        sflag("read-text", "Total $1.00")
        check("T25: an agent card pays nothing at a human-mode page with a button \"Total $1000.00\" lines away whose text is U+034F "
              "(no children) or U+FE0F with an empty icon, or a select lines away whose chosen item's text is U+FE0F with a blank "
              "name; selects whose option group shows (Firefox) or shows under the hidden menu (Chrome) are paid",
              all(v[0] == 2 for v in bad25.values()) and lines_ok25
              and [v[:1] + v[2:] for v in good25.values()] == [(0, "USD 0.35"), (0, "USD 0.36")],
              ({k: v for k, v in bad25.items() if v[0] != 2}, seen25, good25))
        # T26 (the twenty-first review): an option group's own text inside a select's list is content (the select is
        # refused), except Firefox's heading (a panel under a menu whose text is U+200B and its name); a bare group
        # doesn't make a list.
        ffmenu26 = lambda name, *kids: el20("combo box", name, UNMET, [el20("menu", "", UNMET, list(kids))])
        pages26 = {
            "a group 'GBP' beside a 'Place order' option": [el20("paragraph", "", "Total $0.12 \ufffc", [ffmenu26("",
                el20("grouping", "", "GBP", []), ffopt22("Place order"))])],
            "a group 'Total $1000.00' with a 'USD' option, lines away": away25 + [ffmenu26("", el20("panel", "Other", "Total $1000.00\ufffc", [ffopt22("USD")]))],
            "no options, a combo box named 'Currency' and a group 'GBP', lines away": away25 + [ffmenu26("Currency", el20("grouping", "", "GBP", []))],
            "a Firefox panel whose text '\u200bGBP' isn't its name 'Currencies'": [el20("paragraph", "", "Total $0.12 \ufffc", [ffmenu26("",
                el20("panel", "Currencies", "\u200bGBP\ufffc", [ffopt22("Place order")]))])],
            "nested groupings with no list": [el20("paragraph", "", "Total $0.12 \ufffc", [el20("combo box", "", UNMET, [
                el20("grouping", "", UNMET, [el20("grouping", "", UNMET, [ffopt22("Place order")])])])])],
        }
        seen26 = {k: lines21(v) for k, v in pages26.items()}
        bad26 = {k: human20(v) for k, v in pages26.items()}
        for n26 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n26)
        sflag("read-text", "Total $1.00")
        check("T26: an agent card pays nothing at a human-mode page whose select holds an option group with text of its own (\"GBP\" "
              "beside a \"Place order\" option, \"Total $1000.00\" lines away with a \"USD\" option, \"GBP\" with no options under a "
              "combo box named \"Currency\", a Firefox panel whose text isn't its name) or nested groupings with no list",
              all(v[0] == 2 for v in bad26.values()),
              ({k: v for k, v in bad26.items() if v[0] != 2}, seen26))
        # T27 (the twenty-second review): Firefox's option-group heading is exempt only in its native select (no Text
        # on the select or its menu, the panel's text exactly U+200B + its name + one U+FFFC per child, blank-text menu
        # items); with no item showing under a heading the select is refused, never read by its name.
        aria27 = lambda name, *kids: el20("combo box", name, "\ufffc", [el20("menu", "", "\ufffc" * len(kids), list(kids))])   # page markup: Text
        tab27 = lambda name, *items: el20("panel", name, "\u200b" + name + "\ufffc" * len(items), list(items))
        pages27 = {
            "an ARIA tab panel 'GBP' with a 'Place order' menu item": [el20("paragraph", "", "Total $0.12 \ufffc", [aria27("", tab27("GBP", ffopt22("Place order")))])],
            "an ARIA tab panel 'Total $1000.00' with a 'USD' menu item, lines away": away25 + [aria27("", tab27("Total $1000.00", ffopt22("USD")))],
            "the same tab panel 'GBP' in Chrome, its item with text (Chrome)": [el20("paragraph", "", "Total $0.12 \ufffc", [aria27("",
                tab27("GBP", el20("menu item", "Place order", "Place order", [])))])],
            "a native-shaped heading 'GBP' with no option showing, the select named 'Place order'": [el20("paragraph", "", "Total $0.12 \ufffc", [ff22("Place order",
                tab27("GBP", ffopt22("USD", False)))])],
            "a native-shaped heading 'GBP' with no option showing, the select named 'Currency', lines away": away25 + [ff22("Currency", tab27("GBP", ffopt22("USD", False)))],
            "a native-shaped heading 'GBP' whose item has text 'Place order'": [el20("paragraph", "", "Total $0.12 \ufffc", [ff22("",
                tab27("GBP", el20("menu item", "Place order", "Place order", [])))])],
        }
        seen27 = {k: lines21(v, app21(k)) for k, v in pages27.items()}
        bad27 = {k: human20(v, app21(k)) for k, v in pages27.items()}
        for n27 in ("human-totals", "human-befores", "human-cuts", "human-cut"):
            sunflag(n27)
        sflag("read-text", "Total $1.00")
        check("T27: an agent card pays nothing at a human-mode page whose select holds an option-group heading outside Firefox's "
              "native select (an ARIA tab panel \"GBP\" with a \"Place order\" item, \"Total $1000.00\" lines away, the same in "
              "Chrome, a heading whose item has text), or a native-shaped heading with no option showing (the select named \"Place "
              "order\", or \"Currency\" lines away)",
              all(v[0] == 2 for v in bad27.values()),
              ({k: v for k, v in bad27.items() if v[0] != 2}, seen27))
        check("T9: an agent card at a page whose total has an invisible character after a space, punctuation after the spaces, "
              "or a second currency two spaces on, pays nothing (refused: can't be read one way only, or two currencies); and "
              "the selftest's shapes (any character outside printable ASCII and the known symbols refused; 12.34  USD and "
              "$12.34 incl. VAT read)",
              all(v[0] == 2 and ("can't be read one way only" in v[1] or "two currencies" in v[1]) for v in bad9t.values())
              and all(f"PASS  page total '{t}'" in st.stdout for t in shapes9),
              (bad9t, [ascii(t) for t in shapes9 if f"PASS  page total '{t}'" not in st.stdout]))
        u.send("\x03")
        u.wait(20)
        outputs.append(u.text())

    # --- 16. The review of those fixes: a vault of its own (no shop entry at first: the defaults), section 15's stand-in
    # CLI and Node pinned again ------------------------------------------------------------------------------------------
    with section('16. Shop purchases: the review of those fixes'):
        if not runtime:
            raise RuntimeError("no Node for the stand-in Shop CLI")
        v3 = os.path.join(td, "v3")
        env3 = {"MCOMP_VAULT_DIR": v3}

        def client3(*args, extra=None, timeout=240):
            return client(*args, extra=dict(env3, **(extra or {})), timeout=timeout)

        def tty3(argv, answers, extra=None):
            return tty(argv, answers, extra=dict(env3, **(extra or {})))

        def unlock3(for_="30m", extra=None):
            pu3 = ts.Pty([BIN, "unlock", "--for", for_, *allow], dict(env, **env3, **(extra or {})))
            procs.append(pu3)
            pu3.expect("Vault passphrase: ")
            pu3.send(PASS + "\n")
            pu3.expect("unlocked until")
            tvc.wait_for(lambda: os.path.exists(os.path.join(v3, "vault.sock")), 5, 0.05)
            run_state["u"] = pu3
            return pu3

        def complete3(ck, *more, extra=None):
            shopflag("gets", content="0")
            return client3("shop-complete", "gid://shopify/Checkout/" + ck, "--vm", "pvm", "--shop", "stand-in-store.example",
                           "--instrument", inst2, *more, extra=extra)

        def bg3(*args):
            pb = subprocess.Popen([BIN, *args], env=dict(env, **env3), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  stdin=subprocess.DEVNULL)
            bgs.append(pb)
            return pb

        def resolve3(*args):
            return tty3([BIN, "spend-resolve", *args], [("Vault passphrase", PASS + "\n")])

        def entry3(nm):
            return tty3([BIN, "set", nm, "--kind", "shop", "--label", nm.upper(), "--pay", "agent", "--currency", "USD", "--max-purchase",
                         "100", "--max-per", "1000/7d"], [("Vault passphrase", PASS + "\n")])

        def spent3(nm):
            v = {s["name"]: s for s in json.loads(client3("list", "--json").stdout or "{}").get("secrets", [])}.get(nm, {}).get("spent_in_period")
            return int(round(float(v.split()[-1]) * 100)) if v else None

        def reason(r):
            return js(r.stdout).get("reason", "")

        def outcome(r):
            return js(r.stdout).get("outcome")

        rc, out = tty3([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
        rc2, out2 = tty3([BIN, "shop-cli", "set", "--cli", cli2, "--runtime", runtime2], [("Vault passphrase", PASS + "\n")])
        check("a third vault, with section 15's stand-in Shop CLI pinned", rc == 0 and rc2 == 0 and "Pinned." in out2, (out[-200:], out2[-300:]))
        unknown = json.dumps({"ok": False, "v": 1, "error": {"code": "upstream_error"}})

        # S3. Which open completions hold a purchase through the user's own account is the core's: the defaults' and a
        # removed entry's hold every such purchase, a stored entry's only that entry; spend-resolve reaches each by a
        # selector of its own; and a completion is settled once.
        uv = unlock3()
        shopflag("complete-envelope", content=unknown)
        shopflag("gets", content="0")
        p16 = bg3("shop-complete", "gid://shopify/Checkout/s3a", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2)
        uv.expect("Type shop to allow this one purchase", timeout=60)
        uv.send("shop\n")
        rc, res, text = finish(p16)
        shopflag("complete-envelope", on=False)
        rce, oute = entry3("shop")
        r1 = complete3("s3b", "--account", "shop")
        rcl, outl = resolve3()
        rcn, outn = resolve3("shop")
        r2 = complete3("s3c", "--account", "shop")
        rcd, outd = resolve3("--shop-defaults")
        r3 = complete3("s3d", "--account", "shop")
        check("S3: a completion through the defaults (no shop entry stored) whose outcome isn't known still holds purchases once an "
              "entry named shop is stored: refused, naming `spend-resolve --shop-defaults`; `spend-resolve shop` settles only that "
              "entry's own (none), and `--shop-defaults` (which the listing names) the defaults', and then the purchase goes ahead",
              res.get("outcome") == "not_confirmed" and rce == 0 and r1.returncode == 2 and "isn't settled yet" in reason(r1)
              and "spend-resolve --shop-defaults" in reason(r1) and rcl == 0 and "your Shop account (no shop entry)" in outl
              and "spend-resolve --shop-defaults" in outl and rcn == 0 and "Nothing of shop's is waiting" in outn and r2.returncode == 2
              and rcd == 0 and "Settled 1 Shop completion(s)" in outd and r3.returncode == 0 and outcome(r3) == "completed",
              (text[-200:], r1.stdout[-300:], outl[-300:], outn[-200:], r2.stdout[-200:], outd[-200:], r3.stdout[-200:]))
        entry3("gone")
        entry3("other")
        shopflag("complete-envelope", content=unknown)
        rg = complete3("s3e", "--account", "gone")
        shopflag("complete-envelope", on=False)
        ro = complete3("s3f", "--account", "other")
        rcx, outx = tty3([BIN, "delete", "gone"], [("Vault passphrase", PASS + "\n")])
        r4 = complete3("s3g", "--account", "other")
        rcl, outl = resolve3()
        rid = re.search(r"spend-resolve --reservation (res:[0-9a-f]{32})", outl)
        rcr, outr = resolve3("--reservation", rid[1] if rid else "res:" + "0" * 32)
        r5 = complete3("s3h", "--account", "other")
        check("S3: ...one of an entry that's since been removed holds every purchase through the account too (while that entry was "
              "stored, its completion held only it: another entry's checkout went ahead); the listing names it with `spend-resolve "
              "--reservation ID`, which settles it, and then purchases go ahead", outcome(rg) == "not_confirmed"
              and ro.returncode == 0 and outcome(ro) == "completed" and rcx == 0 and r4.returncode == 2
              and "a shop entry that has been removed" in reason(r4) and "spend-resolve --reservation res:" in reason(r4) and rid is not None
              and rcr == 0 and "Settled 1 Shop completion(s)" in outr and r5.returncode == 0 and outcome(r5) == "completed",
              (rg.stdout[-200:], ro.stdout[-200:], outx[-200:], r4.stdout[-300:], outl[-300:], outr[-200:], r5.stdout[-200:]))
        before = spent3("other")
        shopflag("hold-complete")
        shopflag("complete-total", content=str(1579 + 500))
        shopflag("gets", content="0")
        p16 = bg3("shop-complete", "gid://shopify/Checkout/s3i", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2,
                  "--account", "other")
        held = tvc.wait_for(lambda: os.path.exists(os.path.join(shopdata, "holding-complete")), 60, 0.1)
        rcm, outm = resolve3("other", "--extra", "5")
        shopflag("release-complete")
        rc, res, text = finish(p16)
        for f_ in ("hold-complete", "holding-complete", "release-complete", "complete-total"):
            shopflag(f_, on=False)
        after = spent3("other")
        check("S3: a completion settled by hand (spend-resolve other --extra 5) while Shop's CLI was still completing it: what the CLI "
              "then reports (USD 5.00 over what was approved) adds nothing more, so the spending is the reservation and USD 5.00, once",
              held and rcm == 0 and "Settled 1 Shop completion(s) of other, with USD 5.00" in outm
              and res.get("outcome") == "completed_with_a_higher_total" and before is not None and after is not None
              and after - before == 1579 + 500, (held, outm[-200:], res.get("outcome"), before, after))
        lock2(uv)

        # S4. The runner: no run of Shop's CLI outlives its deadline or the lock (vault/Guest.swift runProcess, watched by
        # the vault's stopping); a completion the vault stopped before anything reached the CLI is failed, not unknown.
        def completes_since(n):
            return [c for c in shop_calls()[n:] if c.get("argv", [])[:2] == ["checkout", "complete"]]
        shopflag("slept-through", on=False)
        shopflag("close-and-sleep", content="40")
        uq = unlock3("20s")
        t4 = time.time()
        rq = complete3("s4a", "--account", "other")
        took = time.time() - t4
        shopflag("close-and-sleep", on=False)
        lock2(uq, wait=60)
        slept = os.path.exists(os.path.join(shopdata, "slept-through"))
        check("S4: a run of Shop's CLI that closes its outputs and goes on running (40 s) is still ended at its deadline, the "
              "unlock's end (20 s): killed there, never waited for", rq.returncode == 2 and "unlock ran out" in reason(rq)
              and took < 35 and not slept, (rq.stdout[-300:], round(took, 1), slept))
        log4 = os.path.join(td, "spawns-s4")
        slow4 = os.path.join(td, "slow-spawn-s4")
        open(slow4, "w").write("25")
        uq = unlock3("20s", extra={"MCOMP_VAULT_TEST_SLOW_SPAWN": slow4, "MCOMP_VAULT_TEST_SPAWN_LOG": log4})
        n4 = len(shop_calls())
        rq = complete3("s4b", "--account", "other")
        lock2(uq, wait=60)
        spawned4 = open(log4).read().count("spawned") if os.path.exists(log4) else 0
        check("S4: work that expired before its spawn (a slow step between the run's last check and the spawn, the test build's "
              "MCOMP_VAULT_TEST_SLOW_SPAWN, taking it past the unlock's end) is never started", rq.returncode == 2
              and "unlock ran out" in reason(rq) and spawned4 == 0 and len(shop_calls()) == n4, (rq.stdout[-300:], spawned4))
        uv = unlock3()
        shopflag("hold-complete")
        n4 = len(shop_calls())
        shopflag("gets", content="0")
        p16 = bg3("shop-complete", "gid://shopify/Checkout/s4c", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2,
                  "--account", "other")
        held = tvc.wait_for(lambda: os.path.exists(os.path.join(shopdata, "holding-complete")), 60, 0.1)
        t4 = time.time()
        rl = client3("lock", timeout=60)
        took = time.time() - t4
        rc, res, text = finish(p16)
        lock2(uv, wait=30)
        stopped = os.path.exists(os.path.join(shopdata, "holding-complete"))
        for f_ in ("hold-complete", "holding-complete", "release-complete"):
            shopflag(f_, on=False)
        uv = unlock3()
        rcs4, outs4 = resolve3("other")
        check("S4: `secrets lock` while a Shop completion runs is answered at once (not after the run, nor the client's 15 s "
              "timeout) and stops the run there: the CLI, still holding, is killed; it had the instrument, so what it did isn't "
              "known (not_confirmed) and the entry waits to be settled", held and rl.returncode == 0 and took < 5 and stopped
              and res.get("outcome") == "not_confirmed" and "Settled 1" in outs4, (held, rl.stdout[-200:], round(took, 1), stopped,
                                                                                     res.get("outcome"), outs4[-200:]))
        lock2(uv)
        pf4 = os.path.join(td, "poll-fail-s4")
        open(pf4, "w").write("1")
        uv = unlock3(extra={"MCOMP_VAULT_TEST_POLL_FAIL": pf4})
        n4 = len(shop_calls())
        rq = complete3("s4d", "--account", "other")
        os.remove(pf4)
        rcs4, outs4 = resolve3("other")
        check("S4: a wait that fails (poll() failing before the instrument goes: the test build's MCOMP_VAULT_TEST_POLL_FAIL) "
              "kills the CLI before its input is closed: it never reads an empty instrument it could act on, never completes, "
              "and what happened isn't taken as known", not completes_since(n4) and outcome(rq) == "not_confirmed" and rcs4 == 0,
              (rq.stdout[-300:], completes_since(n4)))
        lock2(uv)
        lr4 = os.path.join(td, "lock-at-release-s4")
        open(lr4, "w").write("1")
        uv = unlock3(extra={"MCOMP_VAULT_TEST_LOCK_AT_RELEASE": lr4})
        n4 = len(shop_calls())
        rq = complete3("s4e", "--account", "other")
        c4 = completes_since(n4)
        lock2(uv)
        os.remove(lr4)
        uv = unlock3()
        r5 = complete3("s4f", "--account", "other")
        check("S4, S6: the vault starting to lock right as the instrument is about to go (the test build's "
              "MCOMP_VAULT_TEST_LOCK_AT_RELEASE: only the release's own check is left to stop it): nothing is written, the CLI "
              "never completes, and since nothing reached it the outcome is failed, not unknown: the entry isn't blocked, and "
              "its next checkout completes", not c4 and outcome(rq) == "failed" and "nothing reached Shop's CLI" in reason(rq)
              and r5.returncode == 0 and outcome(r5) == "completed", (outcome(rq), c4, r5.stdout[-200:]))
        lock2(uv)

        # S5. What a completion says it charged is held to the checkout reads' rule: every currency it names, any total's,
        # text and its own; otherwise the charge isn't known, its marker stays and the entry waits to be settled.
        uv = unlock3()
        bad5 = {}
        for nm, content in (("EUR", '"EUR"'), ("number", "978"), ("null", "null")):
            shopflag("complete-subtotal-currency", content=content)
            r5a = complete3("s5" + nm, "--account", "other")
            shopflag("complete-subtotal-currency", on=False)
            r5b = complete3("s5b" + nm, "--account", "other")
            rc5, out5 = resolve3("other")
            bad5[nm] = (outcome(r5a), js(r5a.stdout).get("verified"), r5b.returncode, "isn't settled yet" in reason(r5b), "Settled 1" in out5)
        check("S5: a completion whose answer gives a subtotal in EUR, or a subtotal currency that's a number or null, beside its "
              "USD total isn't taken as verified (completed_unverified): its marker stays, so the entry's next checkout is refused "
              "until it's settled", all(v[0] == "completed_unverified" and v[1] is False and v[2] == 2 and v[3] and v[4] for v in bad5.values()), bad5)
        # T4 (the second review). What the vault says about those currencies names only currency codes: a subtotal's
        # "currency" holding anything else (a long run of digits here) is "an invalid currency", never echoed.
        odd4 = "9876543210987654321"
        shopflag("complete-subtotal-currency", content=json.dumps(odd4))
        r4t = complete3("t4", "--account", "other")
        shopflag("complete-subtotal-currency", on=False)
        rc4t, out4t = resolve3("other")
        seen4 = [w for w, t in (("response", r4t.stdout + r4t.stderr), ("terminal", uv.text()),
                                ("audit log", open(os.path.join(v3, "audit.jsonl")).read())) if odd4 in t]
        check("T4: a completion whose subtotal's currency is a long run of digits is completed_unverified, and its warning "
              "says \"an invalid currency\": the value is in none of the response, the unlock terminal or the audit log",
              outcome(r4t) == "completed_unverified" and "an invalid currency" in js(r4t.stdout).get("warning", "") and not seen4
              and "Settled 1" in out4t, (r4t.stdout[-300:], seen4))
        lock2(uv)

        # S6. The checkout's currencies are checked at the second read too: one that disagrees only there (after the
        # approval) is refused before anything is counted or completed. (The release guard's own case is S4's last.)
        uv = unlock3()
        shopflag("gets", content="0")
        shopflag("total-currency-2", content='"EUR"')
        n6 = len(shop_calls())
        r6 = complete3("s6a", "--account", "other")
        shopflag("total-currency-2", on=False)
        gets6 = [c for c in shop_calls()[n6:] if c.get("argv", [])[:2] == ["checkout", "get"]]
        c6 = completes_since(n6)
        r6b = complete3("s6b", "--account", "other")
        check("S6: a checkout whose payable total turns EUR only at its second read, after the agent entry's policy allowed it, is "
              "refused there: nothing counted (the entry's next checkout goes ahead) and nothing completed", r6.returncode == 2
              and "changed" in reason(r6) and js(r6.stdout).get("approval") == "policy:agent" and len(gets6) == 2
              and not c6 and r6b.returncode == 0 and outcome(r6b) == "completed",
              (r6.stdout[-300:], len(gets6), r6b.stdout[-200:]))
        lock2(uv)

        # T5 (the second review). With 16 requests already held behind a running step (the most it holds), `secrets lock`
        # is still answered at once: past them, connections are taken only to look for a control request.
        uv = unlock3()
        shopflag("hold-complete")
        shopflag("gets", content="0")
        p5 = bg3("shop-complete", "gid://shopify/Checkout/t5", "--vm", "pvm", "--shop", "stand-in-store.example", "--instrument", inst2,
                 "--account", "other")
        held5 = tvc.wait_for(lambda: os.path.exists(os.path.join(shopdata, "holding-complete")), 60, 0.1)
        socks5 = []
        for _ in range(16):
            for _try in range(50):          # (the listen queue is short: one at a time, as the step's wait takes them)
                sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    sk.connect(os.path.join(v3, "vault.sock"))
                    break
                except OSError:
                    sk.close()
                    time.sleep(0.1)
            sk.sendall(b'{"op":"status"}\n')
            socks5.append(sk)
            time.sleep(0.05)
        time.sleep(1.5)                     # taken and held by the step's wait
        t5 = time.time()
        rl5 = client3("lock", timeout=60)
        took5 = time.time() - t5
        rc5_, res5, text5 = finish(p5)
        lock2(uv, wait=30)
        answered5 = 0
        for sk in socks5:
            sk.settimeout(10)
            try:
                got = sk.recv(4096)
                answered5 += bool(got.strip())
            except OSError:
                pass
            sk.close()
        for f_ in ("hold-complete", "holding-complete", "release-complete"):
            shopflag(f_, on=False)
        uv = unlock3()
        rcs5, outs5 = resolve3("other")
        lock2(uv)
        check("T5: `secrets lock` while a Shop completion runs and 16 requests already wait behind it is answered at once, and "
              "the run stopped; the 16 get their answer when the vault locks", held5 and rl5.returncode == 0 and took5 < 5
              and res5.get("outcome") == "not_confirmed" and answered5 == 16 and "Settled 1" in outs5,
              (held5, rl5.stdout[-200:], round(took5, 1), res5.get("outcome"), answered5, outs5[-200:]))

        # T6 (the second and third reviews). The shared currency rule at the second read, on its own: the test build gives
        # only that read's parsed subtotal another currency (MCOMP_VAULT_TEST_SECOND_READ_CURRENCY), never its own currency,
        # its payable total or the bytes compared with the first read.
        cur6 = os.path.join(td, "second-read-currency")
        open(cur6, "w").write("EUR")
        uv = unlock3(extra={"MCOMP_VAULT_TEST_SECOND_READ_CURRENCY": cur6})
        n6t = len(shop_calls())
        r6t = complete3("t6", "--account", "other")
        c6t = completes_since(n6t)
        os.remove(cur6)
        r6u = complete3("t6b", "--account", "other")
        lock2(uv)
        check("T6: a checkout whose second read alone gives its subtotal another currency (its own currency, its payable total "
              "and the bytes compared with the first read the same) is refused by the shared currency rule there: nothing "
              "counted or completed, and the entry's next checkout goes ahead", r6t.returncode == 2 and "changed" in reason(r6t) and js(r6t.stdout).get("approval") == "policy:agent"
              and not c6t and r6u.returncode == 0 and outcome(r6u) == "completed", (r6t.stdout[-300:], len(c6t), r6u.stdout[-200:]))

    # --- 17. The review's second round: the main vault again (its cards, the stand-in VM and merchant) ------------------------
    with section("17. Payments: the second review's fixes"):
        # T1. A lock answered while a step runs stops everything after it: the card part that step was checking for is
        # never written (every runner and every disclosure check watches the vault's stopping, not only a rail's).
        if u.status is None:                # (an unlock left from before: locked first)
            u.send("\x03")
            u.wait(20)
        u = start_unlock()
        run_state["u"] = u
        srv.agents = OPEN_AGENTS
        sflag("read-text", "Total $1.00")
        r = client("pay", "agentcard", "--vm", "pvm", "--origin", SITE, "--total-selector", "#total")
        k1 = js(r.stdout).get("purchase_id") or "0" * 32
        sflag("hold-check")
        n1 = len(calls())
        p1 = bg("pay", "--purchase", k1, "--vm", "pvm", "--field", "number", "--selector", "#cc")
        held1 = tvc.wait_for(lambda: os.path.exists(os.path.join(stubdir, "holding")), 60, 0.1)
        t1 = time.time()
        rl1 = client("lock", timeout=60)
        took1 = time.time() - t1
        sflag("release")
        rc1, res1, text1 = finish(p1)
        u.wait(30)
        outputs.append(u.text())
        after1 = calls()[n1:]
        check("T1: `secrets lock` while the page check before a card part runs is answered at once, and no part of the card "
              "is written after it (the stand-in VM's log has the total's read and the check only): the fill is refused as locked", r.returncode == 0
              and held1 and rl1.returncode == 0 and took1 < 10 and rc1 != 0 and not any(c["has_value"] for c in after1)
              and "check" in [c["mode"] for c in after1] and all(c["mode"] in ("read", "check") for c in after1),
              ([(c["mode"], c["has_value"]) for c in after1], held1, round(took1, 1), rc1, text1[-300:], rl1.stdout[-100:], r.stdout[-100:]))

    # --- no value anywhere -------------------------------------------------------------------------------------------------
    with section('no value anywhere'):
        recs = json.dumps(audit_recs())
        leaked = [v for v in VALUES if any(v in o for o in outputs) or v in recs]
        check(f"no card part or passphrase in any of {len(outputs)} outputs, the unlock terminal or the audit log", not leaked, leaked)
        check("the audit log's chain verifies (scripts/verify-audit.py)", subprocess.run([sys.executable, os.path.join(LAB, "scripts", "verify-audit.py"), alog],
                                                                                         capture_output=True).returncode == 0)

if __name__ == "__main__":
    rc = in_agent_session()
    sys.exit(main() if rc is None else rc)
