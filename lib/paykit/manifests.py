"""What shared code needs from each payment rail, read from its manifest (payments/<rail>/manifest.json), so no shared
program names one.

A manifest is a JSON object, checked by check():
    label      its name in docs ("Shop")
    about      what it is, in a line (docs/payments-rails.md)
    docs       its section for people (docs/<page>.md#<section>, or its folder's README.md)
    owners     who reviews its folder (.github/CODEOWNERS)
    words      the words that name it, which no shared code may use (tests/test_payments.py's lint): one in lowercase
               matches in any case, its - as a -, an _, a space or a change of case (web-bot-auth: WebBotAuth,
               web_bot_auth, "Web Bot Auth"); one that starts with a capital matches in that case only (Shop, the
               product, never a shop), also as a part of a name written in camelCase (runShop, ShopProxy, shopName)
    signals    the checkout signals it reads, each in a line (docs/payments-rails.md); none for a rail that reads none
    commands   the vault commands it adds (`mcomp-vault COMMAND ...`; its Swift declares and runs them)
    requests   the unlock process's requests it serves (its Swift's `ops`), never one of the core's own (CORE_REQUESTS):
               no two rails may name one, and tests/test_payments.py compares them with what the vault evaluates
    route      optional: the word its purchases carry as their route (the audit log's `route`, the spending record);
               never one of the core's own (CORE_ROUTES)
    vault      optional: its Swift type that conforms to PaymentRail (vault/PaymentRails.swift), declared in one of its
               vault/*.swift files, which scripts/build-vault.sh compiles into mcomp-vault (lib/paykit/vault.py)
    cli        optional, with program: the metacomputer command that runs its Python (`metacomputer shop`)
    program    its Python program, in its folder (bin/metacomputer runs it for cli)
Only lib/paykit, scripts/gen-payments.py, scripts/build-vault.sh (through vault.py) and the tests read it. A manifest is
a contributor's input (a pull request may touch its folder only), and its values reach generated Swift, CODEOWNERS and
docs: check() holds each to a whitelist of its own (lib/gensafe.py), and they're written for where they land. Works
under any python3 (macOS's 3.9 included)."""
import os
import re

from . import registry

KEYS = {"label", "about", "docs", "owners", "words", "signals", "commands", "requests", "route", "vault", "cli", "program"}
REQUIRED = ("label", "about", "docs", "owners", "words")
RAIL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")            # a rail's name (its folder, its registry line)
# A word that names a rail: lowercase (any case, - for a separator, . as itself), or one capitalized word (that case).
LOWER_WORD = re.compile(r"[a-z0-9]+(?:[-.][a-z0-9]+)*")
CAPITAL_WORD = re.compile(r"[A-Z][a-z0-9]+")
COMMAND = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
REQUEST = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")
ROUTE = re.compile(r"[a-z][a-z0-9]{1,15}")
SWIFT_TYPE = re.compile(r"[A-Z][A-Za-z0-9]{0,40}Rail")
PROGRAM = re.compile(r"[a-z][a-z0-9_]{0,31}\.py")
# The routes the core writes itself, which no rail may take: `card`, a card fill's purchases (the core decides by it:
# the reusable-card warning, what the hub masks while a purchase is open, how a purchase ends), and `element` and
# `keyboard`, how a fill typed (the audit log's `route` holds those too). tests/test_payments.py checks the core's
# Swift names no other.
CORE_ROUTES = ("card", "element", "keyboard")
# The unlock process's own requests (vault/Server.swift coreOps, its dispatch's), which no rail may name: the vault never
# lets a rail serve one, make one withdrawable or name its audit event, and a manifest that names one is refused before
# anything is built. tests/test_payments.py checks this list against the vault's set and its dispatch.
CORE_REQUESTS = ("approve", "audit_verify", "capture", "capture_info", "code_ask", "code_fill", "code_give", "code_put",
                 "code_relay", "code_status", "deny", "disconnect", "fill", "list", "lock", "login", "mint", "mint_info",
                 "mint_retry", "pay", "pay_end", "pay_fill", "renew", "requests", "revoke", "rule_add", "rule_list",
                 "rule_remove", "session_load", "session_save", "settle", "sink_flush", "sinks", "status", "token", "tokens")
# Each text field's longest: one line of printable characters (lib/gensafe.py text).
TEXT = {"label": 64, "about": 200}
SIGNAL_TEXT = 160


def manifest(rail):
    """The rail's manifest with its defaults filled in."""
    raw = registry.data(rail)
    out = dict(raw)
    out["owners"] = tuple(raw.get("owners") or ())
    out["words"] = tuple(raw.get("words") or ())
    out["signals"] = tuple(raw.get("signals") or ())
    out["commands"] = tuple(raw.get("commands") or ())
    out["requests"] = tuple(raw.get("requests") or ())
    for k in ("route", "vault", "cli", "program"):
        out[k] = raw.get(k)
    return out


def check(rail):
    """What's wrong with a rail's manifest and folder: [str] (empty: nothing). Each problem names its field."""
    import gensafe              # lib/gensafe.py
    if not (isinstance(rail, str) and RAIL.fullmatch(rail) and len(rail) <= 32):
        return [f"the rail's name {rail!r} isn't a lowercase word (letters and digits, words joined by -)"]
    try:
        raw = registry.data(rail)
    except registry.NotOwn as e:
        return [str(e)]
    except (OSError, ValueError) as e:
        return [f"payments/{rail}/manifest.json can't be read ({type(e).__name__})"]
    if not isinstance(raw, dict):
        return [f"payments/{rail}/manifest.json isn't an object"]
    bad = [f"unknown key {k!r}" for k in sorted(set(raw) - KEYS, key=str)]
    bad += [f"{k!r} is missing" for k in REQUIRED if not raw.get(k)]
    for k in ("label", "about"):
        if k in raw and gensafe.text(raw[k], TEXT[k]):
            bad.append(f"{k!r} isn't {gensafe.text(raw[k], TEXT[k])}")
    if "docs" in raw and not (isinstance(raw["docs"], str)
                              and re.fullmatch(rf"(docs/[a-z0-9_-]+|payments/{re.escape(rail)}/README)\.md(#[a-z0-9-]+)?",
                                               raw["docs"])):
        bad.append(f"its docs aren't a page under docs/ or payments/{rail}/README.md (and a section of it)")
    if not isinstance(raw.get("owners"), list) or gensafe.owners(raw["owners"]):
        bad.append(f"'owners' isn't {gensafe.owners(None)}")
    words = raw.get("words")
    if not (isinstance(words, list) and 0 < len(words) <= 24 and all(
            isinstance(w, str) and 2 <= len(w) <= 40 and (LOWER_WORD.fullmatch(w) or CAPITAL_WORD.fullmatch(w))
            for w in words)) or (isinstance(words, list) and len(set(map(str, words))) != len(words)):
        bad.append("'words' isn't a list of 1 to 24 different words, each 2 to 40 characters: lowercase letters and "
                   "digits joined by - or . (any case), or one word that starts with a capital (that case)")
    sig = raw.get("signals", [])
    if not (isinstance(sig, list) and len(sig) <= 8 and all(gensafe.text(s, SIGNAL_TEXT) is None for s in sig)):
        bad.append(f"'signals' isn't a list of at most 8 lines, each {gensafe.text(None)} (at most {SIGNAL_TEXT})")
    cmds = raw.get("commands", [])
    if not (isinstance(cmds, list) and len(cmds) <= 16 and len(set(map(str, cmds))) == len(cmds)
            and all(isinstance(c, str) and len(c) <= 32 and COMMAND.fullmatch(c) for c in cmds)):
        bad.append("'commands' isn't a list of different vault command words (lowercase, words joined by -)")
    reqs = raw.get("requests", [])
    if not (isinstance(reqs, list) and len(reqs) <= 16 and len(set(map(str, reqs))) == len(reqs)
            and all(isinstance(q, str) and len(q) <= 32 and REQUEST.fullmatch(q) for q in reqs)):
        bad.append("'requests' isn't a list of different request names (lowercase, words joined by _)")
    elif set(reqs) & set(CORE_REQUESTS):
        bad.append(f"'requests' names the core's own {sorted(set(reqs) & set(CORE_REQUESTS))} (lib/paykit/manifests.py "
                   "CORE_REQUESTS): a rail serves requests of its own")
    if "route" in raw and gensafe.matches(raw["route"], ROUTE, "x"):
        bad.append("'route' isn't a lowercase word of 2 to 16 letters and digits")
    elif "route" in raw and raw["route"] in CORE_ROUTES:
        bad.append(f"'route' {raw['route']!r} is the core's own (lib/paykit/manifests.py CORE_ROUTES): a rail's purchases "
                   "carry a word of their own")
    if "vault" in raw and gensafe.matches(raw["vault"], SWIFT_TYPE, "x"):
        bad.append("'vault' isn't a Swift type's name ending in Rail (letters and digits, a capital first)")
    if ("cli" in raw) != ("program" in raw):
        bad.append("'cli' and 'program' go together")
    if "cli" in raw and gensafe.matches(raw["cli"], COMMAND, "x", 32):
        bad.append("'cli' isn't a metacomputer command's word (lowercase, words joined by -)")
    if "program" in raw:
        if gensafe.matches(raw["program"], PROGRAM, "x"):
            bad.append("'program' isn't a Python file's name in its folder (lowercase, ending in .py)")
        elif not _plain_file(rail, raw["program"]):
            bad.append(f"payments/{rail}/{raw['program']} (its program) is missing, or isn't a plain file of its own")
    if not _plain_file(rail, "README.md"):
        bad.append(f"payments/{rail}/README.md is missing, or isn't a plain file of its own")
    if "vault" not in raw and cmds:
        bad.append("'commands' are the vault's: a rail without 'vault' has none")
    if "vault" not in raw and reqs:
        bad.append("'requests' are the vault's: a rail without 'vault' has none")
    return bad


def _plain_file(rail, name):
    """payments/<rail>/<name> is a file of the rail's own: no link on its way, inside its folder (registry.path_problem)."""
    return registry.path_problem(rail, name) is None and os.path.isfile(os.path.join(registry.folder(rail), name))


def conflicts():
    """What two rails both claim (a word, a command, a request, a route, a Swift type, a label, a cli command): [str]."""
    out, seen = [], {}
    for r in registry.RAILS:
        m = manifest(r)
        claims = ([("label", str(m.get("label")).lower())] + [("word", str(w).lower()) for w in m["words"]]
                  + [("command", c) for c in m["commands"]] + [("request", q) for q in m["requests"]]
                  + [("route", m["route"])] * bool(m["route"])
                  + [("vault", m["vault"])] * bool(m["vault"]) + [("cli", m["cli"])] * bool(m["cli"]))
        for v in claims:
            if v in seen and seen[v] != r:
                out.append(f"{r} and {seen[v]} both have {v[0]} {v[1]!r}")
            seen.setdefault(v, r)
    return out
