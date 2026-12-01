"""The AP2 rail's own checks (tests/test_payments.py runs them, with a test build of the vault): its selftest lines, and
its commands with no vault (each refused or locked, saying so). No network, no unlock."""
import os
import subprocess


def run(ctx):
    """ctx: bin (a test build), tmp (a folder of its own), check(name, ok, detail)."""
    st = subprocess.run([ctx["bin"], "selftest"], capture_output=True, text=True, timeout=120)
    ap2 = [ln for ln in st.stdout.splitlines() if ln[6:].startswith("AP2 ")]
    ctx["check"]("ap2: the selftest signs closed mandates (ES256, disclosures, the checkout's hash) and refuses the checkouts "
                 "it must (alg none, a field twice at any depth, two totals, no merchant, another currency, expired, "
                 "another audience)", len(ap2) == 4 and all(ln.startswith("PASS  ") for ln in ap2), ap2)
    env = dict(os.environ, MCOMP_VAULT_DIR=os.path.join(ctx["tmp"], "no-vault"))
    jwt = os.path.join(ctx["tmp"], "checkout.jwt")
    with open(jwt, "w") as f:
        f.write("eyJhbGciOiJFUzI1NiJ9.eyJ4IjoxfQ.c2ln\n")
    notjwt = os.path.join(ctx["tmp"], "not.jwt")
    with open(notjwt, "w") as f:
        f.write("{}\n")

    def vault(*args):
        return subprocess.run([ctx["bin"], *args], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
    sign = ["ap2", "sign", "visa", "--vm", "v", "--origin", "https://shop.example", "--checkout-jwt"]
    r = vault(*sign, notjwt)
    ctx["check"]("ap2: `ap2 sign` takes a compact checkout JWT only", r.returncode == 64 and "--checkout-jwt" in r.stderr,
                 r.stderr[-300:])
    r = vault(*sign, jwt, "--ttl", "2h")
    ctx["check"]("ap2: the mandates' lifetime is 1m to 1h", r.returncode == 64 and "--ttl: 1m to 1h" in r.stderr, r.stderr[-300:])
    r = vault(*sign, jwt)
    ctx["check"]("ap2: `ap2 sign` with the vault locked says so (exit 3), signing nothing", r.returncode == 3
                 and "checkout_mandate" not in r.stdout, (r.stdout + r.stderr)[-300:])
    r = vault("ap2", "init")
    ctx["check"]("ap2: `ap2 init` is the user's, in their own terminal", r.returncode != 0 and "terminal" in r.stderr, r.stderr[-300:])
