"""The payment rails: an explicit list, so adding one is its folder plus one reviewed line here.

Each rail is a folder payments/<rail>/ at the top of the repository (payments/README.md says what one holds): its
manifest (manifest.json: what it is, the checkout signals it reads, its vault commands, its words, its docs, its owners;
lib/paykit/manifests.py), its Swift (vault/*.swift, compiled into mcomp-vault by scripts/build-vault.sh, which compiles
the registered rails' files only), its Python if it has any, its page for contributors (README.md) and its tests
(tests/).

Their order here is the order of everything made from them: the Swift registry (`paymentRails`, through which the vault
finds a rail's commands and requests), docs/payments-rails.md and CODEOWNERS' block. Where the vault's help and selftest
list a rail's lines is each rail's own (its Swift says it), so the listings stay as they were when the rails had no
folders. Works under any python3 (macOS's 3.9 included)."""
import json
import os

RAILS = (
    "shop",
    "ap2",
    "web-bot-auth",
    "merchant-rules",
)

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "payments")
_JSON = {}


def folder(rail):
    """payments/<rail>, for a registered rail; KeyError otherwise."""
    if rail not in RAILS:
        raise KeyError(rail)
    return os.path.join(ROOT, rail)


def data(rail):
    """payments/<rail>/manifest.json, read once."""
    if rail not in _JSON:
        with open(os.path.join(folder(rail), "manifest.json"), encoding="utf-8") as f:
            _JSON[rail] = json.load(f)
    return _JSON[rail]
