"""The Shop rail's own checks (tests/test_payments.py runs them): `metacomputer shop`'s program (shop.py) with a stand-in
for Shopify's CLI and one for `metacomputer secrets`. No network, no vault, no Shop account."""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAM = os.path.join(os.path.dirname(HERE), "shop.py")
SHOP = """#!/bin/sh
case "$SHOP_STANDIN_MODE:$1:$2" in
  in:account:) echo '{"ok": true, "data": {"signed_in": true, "email": "never-print@example.com"}}' ;;
  out:account:) echo '{"ok": false, "error": {"code": "auth_required"}}' ;;
  *:account:login) echo '{"ok": true, "data": {"pending": {"verification_uri_complete": "https://shop.app/device?code=ABCD-1234", "user_code": "ABCD-1234"}}}' ;;
  *) echo '{"ok": false}'; exit 3 ;;
esac
"""
SECRETS = """#!/bin/sh
printf '%s\\n' "$*" >> "$STANDIN_LOG"
cat >> "$STANDIN_LOG"
echo '{"ok": true, "outcome": "completed", "total": "USD 1.00"}'
"""


def run(ctx):
    """ctx: tmp (a folder of its own), check(name, ok, detail)."""
    t = ctx["tmp"]
    shop, sec, log, inst = (os.path.join(t, n) for n in ("shop", "mc", "standin.log", "instrument.json"))
    for path, text in ((shop, SHOP), (sec, SECRETS)):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o755)
    with open(inst, "w") as f:
        f.write('{"id": "instrument-a"}')
    env = {"PATH": "/usr/bin:/bin", "HOME": t, "LANG": "en_US.UTF-8", "MCOMP_SHOP_CLI": shop, "MCOMP_SELF": sec,
           "STANDIN_LOG": log}

    def shop_py(*args, extra=None, stdin=""):
        if os.path.exists(log):
            os.remove(log)
        r = subprocess.run([sys.executable, PROGRAM, *args], capture_output=True, text=True, input=stdin, timeout=60,
                           env=dict(env, **(extra or {})))
        return r, (open(log).read() if os.path.exists(log) else "")
    r, _ = shop_py("status", "--json", extra={"SHOP_STANDIN_MODE": "in"})
    try:
        j = json.loads(r.stdout)
    except ValueError:
        j = {}
    ctx["check"]("shop: `shop status --json` says the CLI is there and an account signed in, never the account's details",
                 r.returncode == 0 and j.get("installed") is True and j.get("signed_in") is True
                 and "never-print" not in r.stdout, r.stdout[-300:])
    r, _ = shop_py("status", extra={"SHOP_STANDIN_MODE": "out"})
    ctx["check"]("shop: `shop status` with no account signed in says to sign in", r.returncode == 0
                 and "not signed in: metacomputer shop login" in r.stdout, r.stdout[-300:])
    r, _ = shop_py("login", "--wait", "0", extra={"SHOP_STANDIN_MODE": "in"})
    ctx["check"]("shop: `shop login` gives Shop's own link and code, for the user", r.returncode == 0
                 and "https://shop.app/device?code=ABCD-1234" in r.stdout and "(code ABCD-1234)" in r.stdout, r.stdout[-300:])
    r, got = shop_py("complete", "gid://shopify/Checkout/1?key=k", "--shop", "a-store.example", "--instrument", "@" + inst,
                     "--account", "myshop", extra={"MCOMP_VM_NAME": "pvm"})
    ctx["check"]("shop: `shop complete` hands the checkout to the vault (secrets shop-complete), the instrument by its file, "
                 "for this VM", r.returncode == 0 and got.startswith("secrets shop-complete gid://shopify/Checkout/1?key=k "
                                                                      f"--shop a-store.example --instrument {inst} --account myshop --vm pvm"),
                 (got, r.stderr[-200:]))
    r, got = shop_py("complete", "c1", "--shop", "a-store.example", "--instrument", "-", stdin='{"id": "instrument-b"}')
    ctx["check"]("shop: ...or on stdin, passed on as it came", r.returncode == 0 and "--instrument -" in got
                 and '{"id": "instrument-b"}' in got, got)
    bad = [("--shop", ["complete", "c1", "--shop", "A_B", "--instrument", "-"]),
           ("CHECKOUT", ["complete", "c 1", "--shop", "a.example", "--instrument", "-"]),
           ("--instrument @FILE or -", ["complete", "c1", "--shop", "a.example", "--instrument", '{"id":1}']),
           ("--account", ["complete", "c1", "--shop", "a.example", "--instrument", "-", "--account", "a/b"]),
           ("usage: metacomputer shop card", ["card", "my card", "--spend-request", "x"])]
    wrong = []
    for word, args in bad:
        r, got = shop_py(*args)
        if r.returncode != 1 or word not in r.stderr or got:
            wrong.append((args, r.returncode, r.stderr[-200:], got))
    ctx["check"]("shop: a domain, checkout, instrument on the command line, account or card name it can't take is refused, "
                 "and nothing reaches the vault", not wrong, wrong)
    r, got = shop_py("card", "mycard", "--spend-request", "spend_12345678", "--wait", "5")
    ctx["check"]("shop: `shop card` hands the spend request to the vault (secrets shop-card)", r.returncode == 0
                 and got.startswith("secrets shop-card mycard --spend-request spend_12345678 --wait 5"), got)
