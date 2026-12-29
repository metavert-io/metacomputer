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
there. A rail's Swift file is a plain file named like a Swift type, with no link on its way (payments/, the rail's
folder, vault/, the file: registry.path_problem, also asked before a manifest is read), and no two files the build
compiles have the same name (the core's vault/*.swift, every rail's and the ones the build writes): swiftc refuses a
name given twice, and a rail's file must never take a core file's place. Anything else in a rail's vault/ is refused
too, unless it's what a Mac or an editor leaves there and git doesn't track (stray()): never compiled or hashed, it
can't change the build. Works under any python3 (macOS's 3.9 included)."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
from paykit import manifests, registry  # noqa: E402

SWIFT_FILE = re.compile(r"[A-Z][A-Za-z0-9]{0,63}\.swift")
# The files scripts/build-vault.sh writes for each build, beside the vault's own.
GENERATED = ("BuildInfo.swift", "Recognition.swift", "SinkDefs.swift", "PaymentRailList.swift")


# An editor's leftovers beside a file it edits: a backup (Foo.swift~), an autosave (#Foo.swift#), a swap file
# (Foo.swift.swp, .swo, .swx; vim's own start with a dot as well).
LEFTOVER = re.compile(r".+~|#.+#|.+\.sw[opx]")


def _git(args, stdin=None):
    """git's answer about the repository's files (the paths it prints, NUL-separated), or None when there's no git
    repository here (a copy that isn't a checkout: then nothing is tracked or ignored). It gets none of the caller's GIT_*
    variables: a git hook's GIT_DIR, say, would make it another repository's answer."""
    try:
        r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", LAB] + args, input=stdin, capture_output=True,
                           timeout=60, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode not in (0, 1):          # check-ignore: 1 when nothing is ignored; 128 outside a repository
        return None
    return [x for x in r.stdout.decode("utf-8", "surrogateescape").split("\0") if x]


def stray(rail, names):
    """The names in payments/<rail>/vault/ (none of them a Swift file's) that the build leaves alone: what git doesn't
    track and either ignores (.DS_Store, __pycache__/: .gitignore) or a Mac or an editor leaves there (a dotfile, an
    editor's leftover). Never compiled or hashed, so they can't change the build. A file git tracks is never one: it
    goes to every checkout, so a tracked file that isn't Swift is refused (a link is refused before this is asked)."""
    rel = f"payments/{rail}/vault/"
    tracked = {p[len(rel):].split("/")[0] for p in (_git(["ls-files", "-z", "--", rel]) or []) if p.startswith(rel)}
    left = [n for n in names if n not in tracked]
    ignored = set()
    if left:
        out = _git(["check-ignore", "-z", "--stdin"], stdin="".join(rel + n + "\0" for n in left).encode())
        ignored = {p[len(rel):] for p in (out or []) if p.startswith(rel)}
    return {n for n in left if n in ignored or n.startswith(".") or n == "__pycache__" or LEFTOVER.fullmatch(n)}


def _vault_dir(rail):
    return os.path.join(registry.folder(rail), "vault")


def rail_files(rail):
    """(the rail's Swift files, relative to the repository, sorted; [problems])."""
    d = _vault_dir(rail)
    why = registry.path_problem(rail, "vault")
    if why:
        return [], [why]
    if not os.path.isdir(d):
        return [], []
    files, bad = [], []
    names = sorted(os.listdir(d))
    links = {n for n in names if os.path.islink(os.path.join(d, n))}
    left = stray(rail, [n for n in names if not n.endswith(".swift") and n not in links])
    for n in names:
        p = os.path.join(d, n)
        if n in links:
            bad.append(f"payments/{rail}/vault/{n} is a link (a rail's files are its own, never links)")
            continue
        if not n.endswith(".swift"):
            if n not in left:
                bad.append(f"payments/{rail}/vault/{n} isn't a Swift file (only *.swift go there; what a Mac or an editor "
                           "leaves there is passed over unless git tracks it)")
            continue
        if not SWIFT_FILE.fullmatch(n):
            bad.append(f"payments/{rail}/vault/{n}: a Swift file's name is a type's (a capital, then letters and digits)")
        elif registry.path_problem(rail, "vault", n):
            bad.append(registry.path_problem(rail, "vault", n))
        elif not os.path.isfile(p):
            bad.append(f"payments/{rail}/vault/{n} isn't a plain file (a folder)")
        else:
            files.append(os.path.relpath(p, LAB))
    return files, bad


def problems():
    """Everything wrong with the rails, for the build: [str]."""
    bad = []
    if len(set(registry.RAILS)) != len(registry.RAILS):
        bad.append("lib/paykit/registry.py names a rail twice")
    for r, why in registry.NEEDED.items():
        if r not in registry.RAILS:
            bad.append(f"the core needs the {r} rail, which lib/paykit/registry.py doesn't list: {why}")
    for r in registry.RAILS:
        bad += [f"payments/{r}: {p}" for p in manifests.check(r)]
    if bad:
        return bad
    for r in registry.RAILS:
        if r in registry.NEEDED and not manifests.manifest(r)["vault"]:
            bad.append(f"payments/{r}: the core needs its Swift ({registry.NEEDED[r]}), but its manifest names no 'vault' type")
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
