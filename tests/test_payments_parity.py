#!/usr/bin/env python3
"""Parity of the payment rails' move into folders (payments/<rail>/, item 27): the same sequences through two checkouts'
TEST builds of mcomp-vault (and their Python), the outputs compared byte for byte once what differs on every run is
masked (temporary folders, ports, times, process ids, random ids and keys, signatures).

Not a no-VM suite of its own (it needs the checkout it compares with): run it when the payment code moves.

    python3 tests/test_payments_parity.py --old-ref REF            REF (a commit) against this checkout, each built here
    python3 tests/test_payments_parity.py --old-tree DIR [--new-tree DIR] [--old-bin BIN] [--new-bin BIN]
        [--keep DIR] [--twice] [--parts static,cli,scenario]

What it drives, each through both builds, and compares:
  static     `help`, `selftest`, `_argspecs`; every form's refusals (no words, an unknown option, a request for usage, a
             value option without its value or with an option for it, a flag twice, a word too many) and its valid line
             parse-only (MCOMP_PARSE_ONLY=1); the payment commands with no vault, or with an empty one (locked, refused,
             their usage); `merchant-rules --file/--ucp-file` on a set of /agents.md texts and UCP profiles (the rules'
             decisions); `version --json` (its source hash masked)
  cli        the Shop rail's Python (`metacomputer shop`): its help, its refusals, `status` with a stand-in Shop CLI,
             `complete` and `card` handing over to a stand-in `metacomputer secrets`; and `metacomputer help shop`
  scenario   tests/test_vault_payments.py's whole scenario (each checkout's own copy) against each build: every vault
             command line it runs and its answer (exit status, stdout, stderr), the unlock terminal's transcript, the
             audit log, the VM stand-in's and the Shop CLI stand-in's calls, every check's name and outcome, and each AP2
             mandate decoded (its header's bytes, each disclosure's JSON bytes with only the salt masked, the payload's
             bytes with only the digests masked)
--twice runs the old build's scenario twice first: what differs between those two runs is noise this masking misses.
Exit 0 when everything compared is the same.
"""
import argparse
import base64
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)


# --- masking: what differs on every run ----------------------------------------------------------------------------
B64U = r"[A-Za-z0-9_-]"


def decode_sdjwt(tok):
    """An SD-JWT (header.payload.signature~disclosure~...~) as its parts' bytes, with what's random on every signing
    masked: the signature, each disclosure's salt and every digest (each checked first to be the SHA-256 of a disclosure
    of this token, base64url). None when it isn't one."""
    import hashlib
    parts = tok.split("~")
    jws = parts[0].split(".")
    if len(jws) != 3 or not parts[-1] == "":
        return None

    def dec(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    try:
        header, payload = dec(jws[0]), dec(jws[1])
        discs = [dec(d) for d in parts[1:-1]]
    except ValueError:
        return None
    digests = {base64.urlsafe_b64encode(hashlib.sha256(d.encode()).digest()).rstrip(b"=").decode(): i
               for i, d in enumerate(parts[1:-1])}
    out = {"header": header.decode(errors="replace")}

    def mask_digests(text):
        def sub(m):
            i = digests.get(m.group(1))
            return f'"<digest of disclosure {i}>"' if i is not None else '"<digest of nothing here>"'
        return re.sub(rf'"({B64U}{{43}})"', sub, text)
    out["payload"] = mask_digests(payload.decode(errors="replace"))
    ds = []
    for d in discs:
        t = d.decode(errors="replace")
        t = re.sub(rf'^\["{B64U}{{22}}",', '["<salt>",', t)
        ds.append(mask_digests(t))
    out["disclosures"] = ds
    out["signature"] = f"<{len(dec(jws[2]))} bytes>"
    return out


def masker(tree, binpath):
    lab = os.path.realpath(tree)
    subs = [
        (re.escape(os.path.realpath(binpath)), "<BIN>"), (re.escape(binpath), "<BIN>"),
        (r"(?<![\w.-])" + re.escape(os.path.basename(binpath)) + r"(?![\w.-])", "<BIN>"),     # the program's name
        (re.escape(lab), "<LAB>"), (re.escape(tree), "<LAB>"),
        (r"(?:/private)?/tmp/mcvp-[A-Za-z0-9_]+", "<TD>"),
        (r"(?:/private)?/var/folders/[A-Za-z0-9_+/-]+", "<TMP>"),
        (r"<LAB>/(?:lib/shop\.py|payments/shop/shop\.py)", "<SHOP_PY>"),
        (r"(?:lib/shop\.py|payments/shop/shop\.py)", "<SHOP_PY>"),
        (r"(127\.0\.0\.1|localhost):\d+", r"\1:<PORT>"),
        (r"\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?", "<ISO>"),
        (r"(?<!\d)\d\d:\d\d:\d\d(?!\d)", "<CLOCK>"),
        (r"\b(?:pid|PID|process) \d+", "<PID>"),
        (r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b", "<UUID>"),
        (r":[A-Za-z0-9+/]{16,}={0,2}:", ":<SIG>:"),
        (r"\b(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/]+={0,2}", r"\1 <KEY>"),
        (rf"(?<![A-Za-z0-9_-]){B64U}{{40,}}", "<R>"),
        (r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}", "<R>"),
        (r"\b[0-9a-f]{8,}\b", "<R>"),
        (r"\b\d{9,}(?:\.\d+)?\b", "<R>"),
        (r'"(t|ts|at|start|expires_in_s|valid_s|age_s|until|created|iat|exp|last_used|when|elapsed_ms|ms|pid|peer_pid|'
         r'client_pid|claude_pid|host_pid|on_behalf_pid|ppid|ssh_port|port)"(\s*):(\s*)[0-9.]+', r'"\1"\2:\3<N>'),
    ]
    comp = [(re.compile(a), b) for a, b in subs]
    base = os.path.basename(binpath)

    def mask(v):
        if isinstance(v, str):
            for rx, rep in comp:
                v = rx.sub(rep, v)
            return v
        if isinstance(v, list):
            out = [mask(x) for x in v]
            for i in range(1, len(v)):          # a command line's port (the stand-in VM's, a listener's)
                if v[i - 1] == "--port" and isinstance(v[i], str) and v[i].isdigit():
                    out[i] = "<N>"
            return out
        if isinstance(v, dict):
            return {mask(k): ("<N>" if k in NUMBER_KEYS and isinstance(x, (int, float)) and not isinstance(x, bool)
                              else "<BIN>" if k == "client" and x == base else mask(x)) for k, x in v.items()}
        return v
    return mask


# Fields whose numbers differ on every run: times, durations, process ids, ports.
NUMBER_KEYS = {"t", "ts", "at", "start", "expires_in_s", "valid_s", "age_s", "until", "created", "iat", "exp", "last_used",
               "when", "elapsed_ms", "ms", "pid", "peer_pid", "client_pid", "claude_pid", "host_pid", "on_behalf_pid", "ppid",
               "ssh_port", "port"}


def mandates(text):
    """Every SD-JWT in a text, decoded and masked (decode_sdjwt)."""
    out = []
    for m in re.finditer(rf"{B64U}+\.{B64U}+\.{B64U}+(?:~{B64U}+)+~", text):
        d = decode_sdjwt(m.group(0))
        if d:
            out.append(d)
    return out


# --- static: the vault's own outputs -------------------------------------------------------------------------------
AGENTS_CASES = [
    "## Checkout\nDo not work around the tools by *scripting* checkout forms or page controls.\n"
    "If checkout tools are unavailable, ask the buyer to continue on the checkout page. Do not fall back to scripted form fills.\nPowered by Shopify.",
    "Agents must never enter card details for a buyer.",
    "# Agents\nYou may browse and compare. Checkout is open to agents acting for a buyer.",
    "# Agents\nWhen you reach checkout, ask the buyer to complete checkout themselves.\n",
    "No automated checkouts.", "Bot purchases are prohibited here.", "Don't type payment details into our forms.",
    "Hand off to the customer at payment.", "Automated purchasing is welcome.", "", "x" * 300,
    "You must not submit credit card information. Thanks!", "Agents: do NOT fallback to scripts.",
]
UCP_CASES = [
    '{"payment":{"handlers":[{"id":"dev.shopify.shop_pay"},{"id":"com.google.pay"}]},"capabilities":["dev.ucp.shopping.ap2_mandate"]}',
    '{"payment":{"handlers":[]}}', '[1,2,3]', '{"x": {"payment_handler": "com.example.card"}}', "not json",
    '{"handlers": ["com.Example.PAY", "a.b"], "name": "Card.Pay.Network"}',
]


def static_runs(tree, binpath, work):
    """[(label, argv, env extra, stdin)] for the static part."""
    vd_empty = os.path.join(work, "vd-empty")
    os.makedirs(vd_empty, exist_ok=True)
    base = {"MCOMP_VAULT_DIR": vd_empty}
    runs = [("help", ["help"], {}, ""), ("-h", ["-h"], {}, ""), ("no command", [], {}, ""),
            ("selftest", ["selftest"], {}, ""), ("argspecs", ["_argspecs"], base, ""),
            ("version", ["version", "--json"], {}, ""), ("unknown command", ["shopify-pay"], base, "")]
    specs = json.loads(subprocess.run([binpath, "_argspecs"], capture_output=True, text=True,
                                      env=dict(os.environ, **base)).stdout)
    for form in sorted(specs):
        s = specs[form]
        words = form.split(" ")
        cmd, sub = words[0], words[1:]
        if cmd.startswith("-") or cmd == "help":
            continue
        pick = []
        if len(sub) == 1 and sub[0].startswith("--"):          # a form an option picks (pay --done)
            pick = [sub[0]] + (["x"] if sub[0] in ("--purchase", "--request") else [])
            sub = []
        head = [cmd] + sub + pick
        lines = [("bare", head), ("bogus", head + ["--bogus"]), ("help", head + ["--help"]), ("hx", head + ["-hx"]),
                 ("words+1", head + ["w"] * (min(s["max"], 4) + 1))]
        # The option that picks the form is in head already: its own cases put it there once (without its value, or
        # with an option for one), and "twice" is head's plus one more.
        for v in s["values"][:6]:
            if f"--{v}" in pick:
                lines += [(f"--{v} last", [cmd] + sub + [f"--{v}"]), (f"--{v} --x", [cmd] + sub + [f"--{v}", "--x"]),
                          (f"--{v} twice", head + [f"--{v}", "b"])]
            else:
                lines += [(f"--{v} last", head + [f"--{v}"]), (f"--{v} --x", head + [f"--{v}", "--x"]),
                          (f"--{v} twice", head + [f"--{v}", "a", f"--{v}", "b"])]
        for f in s["flags"][:6]:
            lines.append((f"--{f} twice", head + [f"--{f}"] if f"--{f}" in pick else head + [f"--{f}", f"--{f}"]))
        valid = head + ["w"] * s["min"]
        for v in s["values"]:
            if f"--{v}" not in pick:
                valid += [f"--{v}", "1"]
        for f in s["flags"]:
            if f"--{f}" not in pick:
                valid.append(f"--{f}")
        for label, argv in lines:
            runs.append((f"form {form}: {label}", argv, base, ""))
        runs.append((f"form {form}: parse-only", valid, dict(base, MCOMP_PARSE_ONLY="1"), ""))
    pay = [("pay, no vault", ["pay", "visa", "--vm", "v", "--origin", "https://shop.example", "--total-selector", "#t"]),
           ("pay --purchase, no vault", ["pay", "--purchase", "0" * 32, "--vm", "v", "--field", "number"]),
           ("pay --done, no vault", ["pay", "--purchase", "0" * 32, "--done"]),
           ("shop-complete, no vault", ["shop-complete", "gid://shopify/Checkout/1", "--vm", "v", "--shop", "a.example",
                                        "--instrument", os.path.join(work, "inst.json")]),
           ("shop-complete, bad shop", ["shop-complete", "c", "--vm", "v", "--shop", "A_B", "--instrument", "-"]),
           ("shop-card, no vault", ["shop-card", "n", "--spend-request", "spend_12345678"]),
           ("shop-card, bad wait", ["shop-card", "n", "--spend-request", "spend_12345678", "--wait", "500"]),
           ("shop-cli show, no terminal", ["shop-cli", "show"]), ("shop-cli set, no terminal", ["shop-cli", "set"]),
           ("shop-cli, no sub", ["shop-cli"]), ("shop-cli bad", ["shop-cli", "x"]),
           ("spend-resolve, no terminal", ["spend-resolve"]), ("spend-resolve bad", ["spend-resolve", "--discard-pending", "x"]),
           ("ap2 init, no terminal", ["ap2", "init"]), ("ap2 key, no vault", ["ap2", "key"]), ("ap2, no sub", ["ap2"]),
           ("ap2 sign, no vault", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                   os.path.join(work, "co.jwt")]),
           ("ap2 sign, bad jwt", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                  os.path.join(work, "inst.json")]),
           ("ap2 sign, bad ttl", ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt",
                                  os.path.join(work, "co.jwt"), "--ttl", "2h"]),
           ("wba, no sub", ["wba"]), ("wba init, no terminal", ["wba", "init", "--agent", "https://a.example"]),
           ("wba init, bad agent", ["wba", "init", "--agent", "http://a.example"]), ("wba on, no terminal", ["wba", "on"]),
           ("wba status, no vault", ["wba", "status"]), ("wba directory --days", ["wba", "directory", "--days", "5"]),
           ("wba directory --headers bad days", ["wba", "directory", "--headers", "--days", "99"]),
           ("wba sign, bad url", ["wba", "sign", "ftp://a.example"]), ("wba sign, no vault", ["wba", "sign", "https://a.example/x"]),
           ("merchant-rules, no site", ["merchant-rules"]), ("merchant-rules, bad site", ["merchant-rules", "shop.example"]),
           ("merchant-rules, loopback", ["merchant-rules", "http://127.0.0.1:9"]),
           ("merchant-rules, loopback json", ["merchant-rules", "http://127.0.0.1:9", "--json"]),
           ("merchant-rules, file and site", ["merchant-rules", "https://a.example", "--file", os.path.join(work, "a0.md")]),
           ("merchant-rules, bad ucp file", ["merchant-rules", "--ucp-file", os.path.join(work, "u4.json")])]
    open(os.path.join(work, "inst.json"), "w").write('{"id": "i"}')
    open(os.path.join(work, "co.jwt"), "w").write("eyJhbGciOiJFUzI1NiJ9.eyJ4IjoxfQ.c2ln\n")
    for label, argv in pay:
        runs.append((label, argv, base, ""))
    for i, t in enumerate(AGENTS_CASES):
        open(os.path.join(work, f"a{i}.md"), "w").write(t)
        for fmt in ([], ["--json"]):
            runs.append((f"merchant-rules --file a{i} {fmt}", ["merchant-rules", "--file", os.path.join(work, f"a{i}.md")] + fmt,
                         base, ""))
    for i, t in enumerate(UCP_CASES):
        open(os.path.join(work, f"u{i}.json"), "w").write(t)
        runs.append((f"merchant-rules --ucp-file u{i}", ["merchant-rules", "--file", os.path.join(work, "a2.md"), "--ucp-file",
                                                          os.path.join(work, f"u{i}.json"), "--json"], base, ""))
    # An empty vault (made, never unlocked): the commands that need it unlocked, or a terminal.
    return runs


def run_static(tree, binpath, work):
    out = {}
    os.makedirs(work, exist_ok=True)
    mask = masker(tree, binpath)
    wmask = re.compile(re.escape(os.path.realpath(work)) + "|" + re.escape(work))
    for label, argv, extra, stdin in static_runs(tree, binpath, work):
        r = subprocess.run([binpath] + argv, capture_output=True, text=True, input=stdin, timeout=60,
                           env=dict(os.environ, HOME=os.path.join(work, "home"), **extra))
        rec = {"argv": argv, "rc": r.returncode, "out": r.stdout, "err": r.stderr}
        if label == "version":
            rec["out"] = re.sub(r'"source":"[0-9a-f]+"', '"source":"<hash>"', rec["out"])
        out[label] = mask(json.loads(wmask.sub("<WORK>", json.dumps(rec))))
    return out


# --- cli: the Shop rail's Python ------------------------------------------------------------------------------------
SHOP_STANDIN = """#!/bin/sh
# A stand-in for Shopify's shop CLI (status and login only): answers from $SHOP_STANDIN_MODE.
case "$SHOP_STANDIN_MODE:$1:$2" in
  in:account:) echo '{"ok": true, "data": {"signed_in": true, "email": "never-print@example.com"}}' ;;
  out:account:) echo '{"ok": false, "error": {"code": "auth_required"}}' ;;
  odd:account:) echo 'not json' ;;
  *:account:login) echo '{"ok": true, "data": {"pending": {"verification_uri_complete": "https://shop.app/device?code=ABCD-1234", "user_code": "ABCD-1234"}}}' ;;
  *) echo '{"ok": false}'; exit 3 ;;
esac
"""
SECRETS_STANDIN = """#!/bin/sh
# A stand-in for `metacomputer secrets ...`: what it was given, and a fixed answer.
printf '%s\\n' "$*" >> "$STANDIN_LOG"
cat >> "$STANDIN_LOG"
echo '{"ok": true, "outcome": "completed", "total": "USD 1.00"}'
"""


def shop_program(tree):
    for p in ("payments/shop/shop.py", "lib/shop.py"):
        if os.path.isfile(os.path.join(tree, p)):
            return os.path.join(tree, p)
    raise SystemExit(f"{tree}: no Shop program")


def run_cli(tree, binpath, work):
    out = {}
    os.makedirs(work, exist_ok=True)
    mask = masker(tree, binpath)
    wmask = re.compile(re.escape(os.path.realpath(work)) + "|" + re.escape(work))
    prog = shop_program(tree)
    shop = os.path.join(work, "shop")
    open(shop, "w").write(SHOP_STANDIN)
    os.chmod(shop, 0o755)
    sec = os.path.join(work, "mc")
    open(sec, "w").write(SECRETS_STANDIN)
    os.chmod(sec, 0o755)
    inst = os.path.join(work, "inst.json")
    open(inst, "w").write('{"id": "instrument-a"}')
    log = os.path.join(work, "standin.log")
    home = os.path.join(work, "home")
    os.makedirs(home, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "en_US.UTF-8", "MCOMP_SHOP_CLI": shop, "MCOMP_SELF": sec,
           "STANDIN_LOG": log}
    cases = [("help", ["--help"], {}), ("no sub", [], {}), ("bad sub", ["x"], {}),
             ("status help", ["status", "--help"], {}), ("login help", ["login", "--help"], {}),
             ("complete help", ["complete", "--help"], {}), ("card help", ["card", "--help"], {}),
             ("status in", ["status"], {"SHOP_STANDIN_MODE": "in"}), ("status in json", ["status", "--json"], {"SHOP_STANDIN_MODE": "in"}),
             ("status out", ["status"], {"SHOP_STANDIN_MODE": "out"}), ("status odd", ["status", "--json"], {"SHOP_STANDIN_MODE": "odd"}),
             ("status none", ["status", "--json"], {"MCOMP_SHOP_CLI": ""}),
             ("login", ["login", "--wait", "0"], {"SHOP_STANDIN_MODE": "in"}),
             ("login wait bad", ["login", "--wait", "500"], {}),
             ("complete", ["complete", "gid://shopify/Checkout/1?key=k", "--shop", "a-store.example", "--instrument", "@" + inst,
                           "--account", "myshop"], {"MCOMP_VM_NAME": "pvm"}),
             ("complete stdin", ["complete", "gid://shopify/Checkout/2", "--shop", "a-store.example", "--instrument", "-"], {}),
             ("complete bad shop", ["complete", "c1", "--shop", "A_B", "--instrument", "-"], {}),
             ("complete bad checkout", ["complete", "c 1", "--shop", "a.example", "--instrument", "-"], {}),
             ("complete inline instrument", ["complete", "c1", "--shop", "a.example", "--instrument", '{"id":1}'], {}),
             ("complete bad account", ["complete", "c1", "--shop", "a.example", "--instrument", "-", "--account", "a/b"], {}),
             ("card", ["card", "mycard", "--spend-request", "spend_12345678", "--wait", "5"], {}),
             ("card bad", ["card", "my card", "--spend-request", "x"], {}),
             ("parse-only complete", ["complete", "c1", "--shop", "a.example", "--instrument", "-"], {"MCOMP_PARSE_ONLY": "1"})]
    for label, argv, extra in cases:
        if os.path.exists(log):
            os.remove(log)
        r = subprocess.run([sys.executable, prog] + argv, capture_output=True, text=True, timeout=60,
                           input='{"id": "instrument-b"}', env=dict(env, **extra))
        rec = {"argv": argv, "rc": r.returncode, "out": r.stdout, "err": r.stderr,
               "standin": open(log).read() if os.path.exists(log) else ""}
        out[label] = mask(json.loads(wmask.sub("<WORK>", json.dumps(rec))))
    # `metacomputer help shop` and its subcommands (bin/metacomputer runs the rail's program for them).
    for label, argv in (("mc help shop", ["help", "shop"]), ("mc help shop complete", ["help", "shop", "complete"]),
                        ("mc shop --help", ["shop", "--help"]), ("mc shop complete --help", ["shop", "complete", "--help"]),
                        ("mc shop card --help", ["shop", "card", "--help"]), ("mc shop status --help", ["shop", "status", "--help"]),
                        ("mc help secrets", ["help", "secrets"])):
        r = subprocess.run([os.path.join(tree, "bin", "metacomputer")] + argv, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, HOME=home, MCOMP_SESSIONS_DIR=os.path.join(work, "sessions")),
                           stdin=subprocess.DEVNULL)
        out[label] = mask(json.loads(wmask.sub("<WORK>", json.dumps({"argv": argv, "rc": r.returncode, "out": r.stdout,
                                                                     "err": r.stderr}))))
    return out


# --- scenario: tests/test_vault_payments.py, recorded ----------------------------------------------------------------
def record(tree, binpath, outfile):
    """(In a child process.) Runs TREE's tests/test_vault_payments.py against BIN, recording what parity compares."""
    sys.path.insert(0, os.path.join(tree, "tests"))
    os.environ["MCOMP_VAULT_TEST_BIN"] = binpath
    import test_secrets as ts
    import test_vault_payments as tvp
    rec = {"runs": [], "ptys": [], "files": {}, "checks": []}
    local = threading.local()
    real_run, real_popen, real_rmtree = subprocess.run, subprocess.Popen, shutil.rmtree
    lock = threading.Lock()

    def ours(argv):
        a = [str(x) for x in (argv if isinstance(argv, (list, tuple)) else [argv])]
        return any(x == binpath or x.endswith("shop.py") or x.endswith("/mc-self") for x in a)

    def text(v):
        return v.decode(errors="replace") if isinstance(v, bytes) else v

    def run(*a, **k):
        local.inner = True
        try:
            r = real_run(*a, **k)
        finally:
            local.inner = False
        argv = a[0] if a else k.get("args")
        if ours(argv):
            with lock:
                rec["runs"].append({"argv": [str(x) for x in argv], "input": text(k.get("input")), "rc": r.returncode,
                                    "out": text(r.stdout), "err": text(r.stderr)})
        return r

    class Popen(real_popen):
        def __init__(self, args, *a, **k):
            super().__init__(args, *a, **k)
            self._rec = None
            if ours(args) and not getattr(local, "inner", False):
                self._rec = {"argv": [str(x) for x in args], "bg": True}
                with lock:
                    rec["runs"].append(self._rec)

        def communicate(self, *a, **k):
            o, e = super().communicate(*a, **k)
            if self._rec is not None:
                self._rec.update({"rc": self.returncode, "out": text(o), "err": text(e)})
            return o, e

    real_init = ts.Pty.__init__

    def pty_init(self, argv, env):
        real_init(self, argv, env)
        with lock:
            rec["ptys"].append((list(argv), self))

    def rmtree(path, *a, **k):
        p = str(path)
        if re.search(r"/tmp/mcvp-", p) and os.path.isdir(os.path.join(p, "v")):
            for rel in ("v/audit.jsonl", "stub/calls.jsonl", "shopdata/calls.jsonl"):
                f = os.path.join(p, rel)
                if os.path.isfile(f):
                    rec["files"][rel] = open(f, encoding="utf-8", errors="replace").read()
            rec["files"]["v/ (names)"] = sorted(os.listdir(os.path.join(p, "v")))
        return real_rmtree(path, *a, **k)

    real_check = ts.check

    def check(name, cond, detail=""):
        rec["checks"].append([name, bool(cond)])
        return real_check(name, cond, detail)

    subprocess.run, subprocess.Popen, shutil.rmtree = run, Popen, rmtree
    ts.Pty.__init__ = pty_init
    ts.check = tvp.check = check
    try:
        rc = tvp.main()
    finally:
        subprocess.run, subprocess.Popen, shutil.rmtree = real_run, real_popen, real_rmtree
    rec["rc"] = rc
    rec["ptys"] = [{"argv": a, "out": p.buf.decode(errors="replace")} for a, p in rec["ptys"]]
    with open(outfile, "w") as f:
        json.dump(rec, f)
    return 0


def run_scenario(tree, binpath, work, n, reuse=False):
    out = os.path.join(work, f"scenario-{n}.json")
    log = os.path.join(work, f"scenario-{n}.log")
    if reuse and os.path.exists(out):
        return digest(tree, binpath, json.load(open(out)))
    with open(log, "w") as lf:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "_record", tree, binpath, out], stdout=lf,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=tree,
                           env=dict(os.environ, MCOMP_SESSIONS_DIR=os.path.join(work, f"sessions-{n}")), timeout=3600)
    if r.returncode != 0 or not os.path.exists(out):
        raise SystemExit(f"the scenario didn't run through ({tree}; its log: {log})")
    return digest(tree, binpath, json.load(open(out)))


def digest(tree, binpath, raw):
    """A recorded scenario, masked, with its mandates decoded and its audit log read."""
    mask = masker(tree, binpath)
    found = []
    for x in raw["runs"]:
        for k in ("out", "err"):
            found += mandates(x.get(k) or "")
    ptys = mask(raw["ptys"])
    for p in ptys:                  # the purchases a lock ends, in the order the vault's dictionary gives (random)
        p["out"] = "\n".join(unordered(p["out"].split("\n"), lambda ln: re.search(r"purchase \S+ \(.*\) ended: ", ln)))
    files = mask(raw["files"])
    audit = [mask(json.loads(l)) for l in raw["files"].get("v/audit.jsonl", "").splitlines() if l.strip()]
    audit = unordered(audit, lambda r: r.get("op") == "pay_end" and r.get("outcome") in ("locked", "expired"))
    if "v/audit.jsonl" in files:
        files["v/audit.jsonl"] = "\n".join(unordered(files["v/audit.jsonl"].split("\n"),
                                                     lambda ln: '"op":"pay_end"' in ln and re.search(r'"outcome":"(locked|expired)"', ln)))
    return {"rc": raw["rc"], "checks": raw["checks"], "runs": mask(raw["runs"]), "ptys": ptys, "files": files,
            "mandates": mask(found), "audit": audit}


def unordered(items, alike):
    """items, with each run of neighbours that `alike` picks sorted: what the vault writes in its dictionary's order."""
    out, run = [], []
    for x in items + [None]:
        if x is not None and alike(x):
            run.append(x)
            continue
        out += sorted(run, key=lambda v: json.dumps(v, sort_keys=True))
        run = []
        if x is not None:
            out.append(x)
    return out


# --- comparing -----------------------------------------------------------------------------------------------------
def split_lines(v):
    """Text with line breaks as its lines (so a difference shows as the lines that differ)."""
    if isinstance(v, str) and "\n" in v:
        return v.split("\n")
    if isinstance(v, list):
        return [split_lines(x) for x in v]
    if isinstance(v, dict):
        return {k: split_lines(x) for k, x in v.items()}
    return v


def lines_of(v):
    return json.dumps(split_lines(v), indent=1, sort_keys=True, ensure_ascii=False).splitlines()


def compare(name, a, b, report):
    if a == b:
        report.append(f"same: {name}")
        return True
    diff = list(difflib.unified_diff(lines_of(a), lines_of(b), "old", "new", n=2, lineterm=""))
    report.append(f"DIFFERENT: {name} ({len(diff)} diff lines)")
    report.extend("    " + d for d in diff[:200])
    return False


def build(tree, out):
    r = subprocess.run([os.path.join(tree, "scripts", "build-vault.sh"), "--test", out], capture_output=True, text=True,
                       cwd=tree)
    if r.returncode != 0:
        raise SystemExit(f"{tree}: the test build failed:\n{r.stderr[-2000:]}")
    return out


def main(argv):
    if argv[:1] == ["_record"]:
        return record(*argv[1:4])
    ap = argparse.ArgumentParser(prog="tests/test_payments_parity.py")
    ap.add_argument("--old-ref")
    ap.add_argument("--old-tree")
    ap.add_argument("--new-tree", default=LAB)
    ap.add_argument("--old-bin")
    ap.add_argument("--new-bin")
    ap.add_argument("--keep")
    ap.add_argument("--twice", action="store_true")
    ap.add_argument("--parts", default="static,cli,scenario")
    ap.add_argument("--reuse", action="store_true", help="compare the scenarios --keep's folder recorded already")
    a = ap.parse_args(argv)
    if bool(a.old_ref) == bool(a.old_tree):
        ap.error("one of --old-ref REF or --old-tree DIR")
    work = a.keep or tempfile.mkdtemp(prefix="mcpp-")
    os.makedirs(work, exist_ok=True)
    old = a.old_tree
    if a.old_ref:
        old = os.path.join(work, "old-tree")
        os.makedirs(old, exist_ok=True)
        arch = subprocess.run(["git", "-C", LAB, "archive", a.old_ref], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", old], input=arch, check=True)
    new = a.new_tree
    # Each build under the same name, in a folder of its own (the unlock terminal names the program that asked).
    ob, nb = os.path.join(work, "old", "mcomp-vault-test"), os.path.join(work, "new", "mcomp-vault-test")
    old_bin = a.old_bin or (ob if a.reuse else build(old, ob))
    new_bin = a.new_bin or (nb if a.reuse else build(new, nb))
    parts = a.parts.split(",")
    report, same = [], True
    if "static" in parts:
        so = run_static(old, old_bin, os.path.join(work, "static-old"))
        sn = run_static(new, new_bin, os.path.join(work, "static-new"))
        report.append(f"static: {len(so)} runs old, {len(sn)} new")
        same &= compare("static: the run list", sorted(so), sorted(sn), report)
        for k in sorted(set(so) & set(sn)):
            same &= compare(f"static: {k}", so[k], sn[k], report)
    if "cli" in parts:
        co = run_cli(old, old_bin, os.path.join(work, "cli-old"))
        cn = run_cli(new, new_bin, os.path.join(work, "cli-new"))
        for k in sorted(set(co) | set(cn)):
            same &= compare(f"cli: {k}", co.get(k), cn.get(k), report)
    if "scenario" in parts:
        runs = []
        if a.twice:
            runs.append(("old (a second time)", run_scenario(old, old_bin, work, "old2", a.reuse)))
        ro = run_scenario(old, old_bin, work, "old", a.reuse)
        rn = run_scenario(new, new_bin, work, "new", a.reuse)
        pairs = [("old against old", runs[0][1], ro)] if runs else []
        pairs.append(("old against new", ro, rn))
        for label, x, y in pairs:
            report.append(f"scenario, {label}: {len(x['runs'])}/{len(y['runs'])} vault runs, {len(x['audit'])}/{len(y['audit'])} "
                          f"audit records, {len(x['mandates'])}/{len(y['mandates'])} mandates, "
                          f"{sum(c[1] for c in x['checks'])}/{len(x['checks'])} and {sum(c[1] for c in y['checks'])}/"
                          f"{len(y['checks'])} checks passed")
            for k in ("rc", "checks", "runs", "ptys", "audit", "files", "mandates"):
                same &= compare(f"scenario, {label}: {k}", x[k], y[k], report)
    report.append("ALL THE SAME" if same else "DIFFERENCES FOUND")
    text = "\n".join(report) + "\n"
    open(os.path.join(work, "report.txt"), "w").write(text)
    print("\n".join(r for r in report if not r.startswith("    ")))
    print(f"(the report, with every difference: {os.path.join(work, 'report.txt')})")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
