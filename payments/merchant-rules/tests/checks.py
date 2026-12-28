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

    def fill(text):
        """What's made of a file with this text, within a minute (the unlocked vault does nothing else meanwhile)."""
        f = os.path.join(ctx["tmp"], "agents-long.md")
        with open(f, "w") as fh:
            fh.write(text)
        try:
            r = subprocess.run([ctx["bin"], "merchant-rules", "--file", f, "--json"], capture_output=True, text=True,
                               env=dict(os.environ, MCOMP_VAULT_DIR=os.path.join(ctx["tmp"], "no-vault")), timeout=60)
            return json.loads(r.stdout).get("card_fill")
        except subprocess.TimeoutExpired:
            return "no answer"
        except ValueError:
            return r.stderr[-200:]

    # Forty verbs, then a word that makes the sentence no permission: a pattern that could read any of them two ways
    # would try every combination before it said so.
    verbs = "Agents may checkout" + ", checkout" * 40 + ", x.\n"
    got = {"alone": fill(verbs), "beside a ban": fill(verbs + "\nNever enter card details for a buyer.\n")}
    ctx["check"]("merchant-rules: a long list of verbs that ends as no permission is answered at once: can't tell, and a ban "
                 "beside it still forbids", got == {"alone": "unclear", "beside a ban": "forbidden"}, got)
    got = {"a permission 400 characters long": fill("Agents may " + "buy, " * 78 + "buy.\n"),
           "more sentences than are read": fill("Agents may buy.\n\n" * 2001),
           "more lines than are read": fill("Agents may buy.\n" + "\n" * 2000 + "Agents may order.\n"),
           "a ban before them": fill("No automated checkout.\n\n" + "Agents may buy.\n\n" * 2001)}
    ctx["check"]("merchant-rules: past what's read of a file (300 characters of one permission, 2,000 sentences, 2,000 lines) "
                 "it's can't tell, and a ban before that still forbids",
                 got == dict.fromkeys(got, "unclear") | {"a ban before them": "forbidden"}, got)
    got = [fill(x) for x in ("Agents may checkout.\n", "Agents may browse, buy and checkout.\n", "Agents may buy, check out and order.\n",
                             "Agents may buy.\n\n" * 900)]
    ctx["check"]("merchant-rules: \"checkout\" written as one word is still read as a permission's verb, and a file of 900 plain "
                 "permissions as one", got == ["allowed"] * 4, got)
