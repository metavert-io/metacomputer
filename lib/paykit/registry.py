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

# The rails the vault can't be built without, each for its reason: the core's own Swift uses theirs by name, or a rail
# the core needs does. lib/paykit/vault.py refuses a registry without one, naming it and why, before swiftc would stop
# on a name it can't find. tests/test_payments.py works out from the Swift what the core and the rails use, and fails
# when this says otherwise. Any other rail can be taken out of RAILS and the vault still builds.
NEEDED = {
    "shop": "vault/Store.swift's sealed `shop_cli` field is a ShopCLIPin (payments/shop/vault/ShopCommands.swift)",
    "web-bot-auth": "vault/Store.swift's sealed `wba` field is a WebBotAuthKey, and the merchants' rules sign their requests "
                    "with its headers (payments/web-bot-auth/vault/WebBotAuth.swift)",
    "merchant-rules": "the card fill's first step reads the merchant's rules for agents (vault/PaymentServer.swift opPay: "
                      "merchantRules, payments/merchant-rules/vault/MerchantRules.swift)",
}

LAB = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.join(LAB, "payments")
_JSON = {}


def folder(rail):
    """payments/<rail>, for a registered rail; KeyError otherwise."""
    if rail not in RAILS:
        raise KeyError(rail)
    return os.path.join(ROOT, rail)


def path_problem(rail, *parts):
    """Why payments/<rail>/<parts> isn't the rail's own, or None: a link anywhere on its way from the repository
    (payments/, the rail's folder, every folder below it, the file itself), or a place outside the repository's
    payments/<rail>/ once every link is followed. Asked before anything of a rail's is read, hashed or compiled
    (manifests.py, vault.py): a rail's folder and files are its own, never links."""
    folder(rail)
    steps = ["payments", rail] + list(parts)
    p = LAB
    for i, s in enumerate(steps):
        p = os.path.join(p, s)
        if os.path.islink(p):
            return f"{'/'.join(steps[:i + 1])} is a link (a rail's folder and files are its own, never links)"
    if os.path.realpath(p) != os.path.join(os.path.realpath(LAB), *steps):
        return f"{'/'.join(steps)} isn't inside the repository's payments/{rail}/ (once its links are followed)"
    return None


class NotOwn(ValueError):
    """A rail's path that path_problem refuses."""


def data(rail):
    """payments/<rail>/manifest.json, read once: never through a link (NotOwn, saying why)."""
    if rail not in _JSON:
        why = path_problem(rail, "manifest.json")
        if why:
            raise NotOwn(why)
        fd = os.open(os.path.join(folder(rail), "manifest.json"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, encoding="utf-8") as f:
            _JSON[rail] = json.load(f)
    return _JSON[rail]
