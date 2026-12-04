"""The merchants' rules rail's own checks (tests/test_payments.py runs them, with a test build of the vault): what
`mcomp-vault merchant-rules --file` makes of each /agents.md in cases.json. No network, no vault, no unlock."""
import json
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))


def run(ctx):
    """ctx: bin (a test build), tmp (a folder of its own), check(name, ok, detail)."""
    cases = json.load(open(os.path.join(HERE, "cases.json")))["cases"]
    wrong = []
    for i, c in enumerate(cases):
        f = os.path.join(ctx["tmp"], f"agents-{i}.md")
        with open(f, "w") as fh:
            fh.write(c["text"])
        r = subprocess.run([ctx["bin"], "merchant-rules", "--file", f, "--json"], capture_output=True, text=True,
                           env=dict(os.environ, MCOMP_VAULT_DIR=os.path.join(ctx["tmp"], "no-vault")), timeout=60)
        try:
            j = json.loads(r.stdout)
        except ValueError:
            j = {}
        got = {k: j.get(k) for k in ("card_fill", "forbids", "buyer_continues", "shopify")}
        want = {k: c[k] for k in got}
        if r.returncode != 0 or got != want:
            wrong.append((i, got, want, r.stderr[-200:]))
    ctx["check"](f"merchant-rules: what `merchant-rules --file` makes of each of {len(cases)} /agents.md texts (a ban, a "
                 "handoff to the buyer, nothing against it, a rule about checkout or agents it can't read), as tests/cases.json says",
                 not wrong, wrong)
