#!/usr/bin/env python3
"""What scripts/build-vault.sh compiles into mcomp-vault from the payment rails (payments/<rail>/; payments/README.md):
each registered rail's Swift files, and the registry as Swift. Nothing else of a rail's folder reaches the vault, and
no folder that isn't registered (lib/paykit/registry.py) does at all.

    python3 lib/paykit/vault.py check    the rails' manifests and Swift files: exit 1 and say what's wrong (each problem
                                         names the rail and the field or the file)
    python3 lib/paykit/vault.py files    the Swift files the build compiles, one a line, relative to the repository: each
                                         rail's vault/*.swift (sorted), in the registry's order
    python3 lib/paykit/vault.py swift    the registry as Swift (what build-vault.sh compiles in): `paymentRails`, each
                                         rail's PaymentRail type in the registry's order

Each command checks first and writes nothing when a rail isn't sound (exit 1, saying why on stderr): the build stops
there. A rail's Swift file is a plain file (never a link) named like a Swift type, and no two files the build compiles
have the same name (the core's vault/*.swift, every rail's and the ones the build writes): swiftc refuses a name given
twice, and a rail's file must never take a core file's place. Works under any python3 (macOS's 3.9 included)."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
from paykit import manifests, registry  # noqa: E402

SWIFT_FILE = re.compile(r"[A-Z][A-Za-z0-9]{0,63}\.swift")
# The files scripts/build-vault.sh writes for each build, beside the vault's own.
GENERATED = ("BuildInfo.swift", "Recognition.swift", "SinkDefs.swift", "PaymentRailList.swift")


def _vault_dir(rail):
    return os.path.join(registry.folder(rail), "vault")


def rail_files(rail):
    """(the rail's Swift files, relative to the repository, sorted; [problems])."""
    d = _vault_dir(rail)
    if os.path.islink(d):
        return [], [f"payments/{rail}/vault is a link"]
    if not os.path.isdir(d):
        return [], []
    files, bad = [], []
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if not n.endswith(".swift"):
            if n != "__pycache__":
                bad.append(f"payments/{rail}/vault/{n} isn't a Swift file (only *.swift go there)")
            continue
        if not SWIFT_FILE.fullmatch(n):
            bad.append(f"payments/{rail}/vault/{n}: a Swift file's name is a type's (a capital, then letters and digits)")
        elif os.path.islink(p) or not os.path.isfile(p):
            bad.append(f"payments/{rail}/vault/{n} isn't a plain file (a link, or a folder)")
        else:
            files.append(os.path.relpath(p, LAB))
    return files, bad


def problems():
    """Everything wrong with the rails, for the build: [str]."""
    bad = []
    if len(set(registry.RAILS)) != len(registry.RAILS):
        bad.append("lib/paykit/registry.py names a rail twice")
    for r in registry.RAILS:
        bad += [f"payments/{r}: {p}" for p in manifests.check(r)]
    if bad:
        return bad
    bad += manifests.conflicts()
    core = {n.lower(): "vault/" + n for n in os.listdir(os.path.join(LAB, "vault")) if n.endswith(".swift")}
    taken = dict(core)
    taken.update({n.lower(): "the build's own " + n for n in GENERATED})
    for r in registry.RAILS:
        m = manifests.manifest(r)
        files, fbad = rail_files(r)
        bad += fbad
        if not m["vault"]:
            if files:
                bad.append(f"payments/{r} has Swift files but no 'vault' type in its manifest: they'd never be built")
            continue
        if not files:
            bad.append(f"payments/{r}: its manifest names {m['vault']}, but it has no vault/*.swift")
        declared = False
        for f in files:
            n = os.path.basename(f).lower()
            if n in taken:
                bad.append(f"{f}: its name is {taken[n]}'s too (swiftc takes a file's name once)")
            taken.setdefault(n, f)
            with open(os.path.join(LAB, f), encoding="utf-8") as fh:
                text = fh.read()
            if re.search(rf"(?m)^(?:enum|struct) {re.escape(m['vault'])}\s*:\s*PaymentRail\s*\{{", text):
                declared = True
        if files and not declared:
            bad.append(f"payments/{r}: none of its vault/*.swift declares `enum {m['vault']}: PaymentRail {{` "
                       "(its manifest's 'vault')")
    return bad


def files():
    out = []
    for r in registry.RAILS:
        if manifests.manifest(r)["vault"]:
            out += rail_files(r)[0]
    return out


def swift():
    """The registry as Swift source (scripts/build-vault.sh compiles it with the vault's own files)."""
    types = [manifests.manifest(r)["vault"] for r in registry.RAILS if manifests.manifest(r)["vault"]]
    for t in types:                                       # checked already; never written unless it's a plain name
        if not manifests.SWIFT_TYPE.fullmatch(t):
            raise ValueError(f"not a Swift type's name: {t!r}")
    return "\n".join([
        "// Generated by scripts/build-vault.sh from lib/paykit/registry.py and the rails' manifests (lib/paykit/vault.py",
        "// swift): the payment rails compiled in, in the registry's order (vault/PaymentRails.swift). Not kept in the",
        "// repository.",
        "var paymentRails: [any PaymentRail.Type] { [" + ", ".join(t + ".self" for t in types) + "] }",
        ""])


def main(argv):
    import strictargs           # its command line, by metacomputer's rules, before anything is done
    what = strictargs.expect(argv, ["check|files|swift"], prog="vault.py", usage=__doc__).words[0]
    try:
        bad = problems()
    except (OSError, ValueError, KeyError) as e:
        bad = [f"the rails can't be read ({type(e).__name__}: {e})"]
    if bad:
        for b in bad:
            sys.stderr.write(f"payment rails: {b}\n")
        return 1
    if what == "files":
        sys.stdout.write("".join(f + "\n" for f in files()))
    elif what == "swift":
        sys.stdout.write(swift())
    else:
        sys.stdout.write(f"payment rails: {len(registry.RAILS)} sound\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
