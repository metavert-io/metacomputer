"""The Web Bot Auth rail's own checks (tests/test_payments.py runs them, with a test build of the vault): its selftest
lines, and its commands with no vault (each refused or locked, saying so). No network, no unlock."""
import os
import subprocess


def run(ctx):
    """ctx: bin (a test build), tmp (a folder of its own), check(name, ok, detail)."""
    st = subprocess.run([ctx["bin"], "selftest"], capture_output=True, text=True, timeout=120)
    ctx["check"]("web-bot-auth: the selftest signs and checks RFC 9421's Ed25519 example and makes RFC 8037's thumbprint",
                 "PASS  RFC 9421 B.2.6 Ed25519 signature base and key" in st.stdout
                 and "PASS  JWK thumbprint (RFC 8037 appendix A.3)" in st.stdout, st.stdout[-400:])
    env = dict(os.environ, MCOMP_VAULT_DIR=os.path.join(ctx["tmp"], "no-vault"))

    def vault(*args):
        return subprocess.run([ctx["bin"], *args], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
    r = vault("wba", "init", "--agent", "http://agent.example")
    ctx["check"]("web-bot-auth: `wba init` takes only an https:// agent address", r.returncode == 64
                 and "--agent: the https:// address" in r.stderr, r.stderr[-300:])
    r = vault("wba", "on")
    ctx["check"]("web-bot-auth: `wba on` is the user's, in their own terminal", r.returncode != 0 and "terminal" in r.stderr,
                 r.stderr[-300:])
    r = vault("wba", "directory", "--days", "5")
    ctx["check"]("web-bot-auth: --days goes with --headers", r.returncode == 64 and "--days goes with --headers" in r.stderr,
                 r.stderr[-300:])
    r = vault("wba", "sign", "ftp://agent.example/x")
    ctx["check"]("web-bot-auth: `wba sign` takes an http(s) address", r.returncode == 64 and "usage: wba sign" in r.stderr,
                 r.stderr[-300:])
    r = vault("wba", "status")
    ctx["check"]("web-bot-auth: `wba status` with the vault locked says so (exit 3)", r.returncode == 3, (r.stdout + r.stderr)[-300:])
