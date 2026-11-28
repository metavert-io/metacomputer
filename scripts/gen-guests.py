#!/usr/bin/env python3
"""Write what's made from the guests' manifests (guests/<name>/manifest.json, in lib/guestkit/registry.py's order), so a
new guest operating system is its folder, one registry line and a CHANGELOG line, and these follow from them:

    lib/guestkit/guests.sh  the data metacomputer's bash needs (scripts/lib.sh, the build scripts, bin/metacomputer,
                            install.sh): no guest is named in the shared scripts themselves

    python3 scripts/gen-guests.py           write them
    python3 scripts/gen-guests.py --check   change nothing; exit 1 and list what isn't current (tests/test_guests.py)

A manifest is a contributor's input: nothing is made from the manifests until every one passes its checks (lib/guestkit/
manifests.py check, which names the guest and the field of each problem), and each value is then written for where it
lands (lib/gensafe.py: a shell word).

Works under any python3 (macOS's 3.9 included)."""
import os
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import gensafe  # noqa: E402
from guestkit import manifests, registry  # noqa: E402

# What a manifest gives bash, by mc_gs GUEST KEY.
SHELL_KEYS = ("dir", "label", "version", "article", "vm_words", "desktop", "display", "accessibility", "first_boot",
              "package_tool", "package_name", "setup_time", "arch_command", "lume_os", "payload", "payload_entry",
              "finalize", "remote", "bootstrap", "firewall", "inspect", "build_checks", "health_watch", "settings")

sh_quote = gensafe.sh_quote     # one shell word, in single quotes


def shell_value(name, key):
    m = manifests.manifest(name)
    parts = m["parts"]
    rel = (lambda p: f"guests/{name}/{p}" if p else "")
    if key == "dir":
        return f"guests/{name}"
    if key == "vm_words":
        return manifests.vm_words(name)
    if key == "payload":
        return rel(parts["provision"])
    if key == "payload_entry":
        return parts["entry"][len(parts["provision"]) + 1:]
    if key in ("finalize", "remote", "bootstrap", "firewall", "inspect"):
        return rel(parts.get(key))
    if key == "build_checks":
        return " ".join(m["health"]["build"])
    if key == "health_watch":
        return " ".join(m["health"]["watch"])
    if key == "settings":
        return " ".join(m["settings"])
    return m[key]


def guests_sh():
    out = ["# metacomputer's guest operating systems, as bash reads them: made from guests/<name>/manifest.json by",
           "# scripts/gen-guests.py (don't edit by hand: its --check fails a copy that isn't current). Sourced by",
           "# scripts/lib.sh; data and one lookup only, nothing runs.",
           f"MC_GUESTS={sh_quote(' '.join(registry.GUESTS))}",
           f"MC_GUEST_DEFAULT={sh_quote(registry.DEFAULT)}",
           "mc_gs() { # GUEST KEY: that guest's dir (its folder), label, version, article, vm_words, desktop, display,",
           "  # accessibility, first_boot, package_tool, package_name, setup_time, arch_command, lume_os, payload (its",
           "  # folder), payload_entry (its setup, in the payload), finalize, remote, bootstrap, firewall, inspect (paths from",
           "  # the repository's root; empty: none), build_checks (the status keys a build prints), health_watch (the ones",
           "  # the event watcher reports) or settings (its own, in what a VM's guest is built from); status 1: no such guest",
           "  # or key",
           "  case \"$1:$2\" in"]
    for n in registry.GUESTS:
        if not registry.NAME.fullmatch(n):        # a case pattern: checked again where it's written
            raise ValueError(f"guests/{n}: its name isn't a plain lowercase word")
        for key in SHELL_KEYS:
            out.append(f"    {n}:{key}) printf '%s' {sh_quote(shell_value(n, key))} ;;")
    out += ["    *) return 1 ;;", "  esac", "}"]
    return "\n".join(out) + "\n"


def wanted():
    """{path: contents} of everything made here."""
    bad = [f"guests/{n}/manifest.json: {b}" for n in registry.GUESTS for b in manifests.check(n)]
    if not bad:
        bad = [f"guests/{n}: {b}" for n in registry.GUESTS for b in manifests.missing_parts(n)] + manifests.conflicts()
    if registry.DEFAULT not in registry.GUESTS:
        bad.append(f"lib/guestkit/registry.py: DEFAULT {registry.DEFAULT!r} isn't one of GUESTS")
    if bad:
        raise ValueError("; ".join(bad))
    return {"lib/guestkit/guests.sh": guests_sh()}


def read(rel):
    with open(os.path.join(LAB, rel), encoding="utf-8") as f:
        return f.read()


def main(argv):
    import strictargs           # anything but [--check] (-hx, --bogus, a word) is refused before anything is written
    check = bool(strictargs.expect(argv, ["[--check]"], prog="gen-guests.py", usage=__doc__).opts.get("--check"))
    try:
        want = wanted()
    except (ValueError, OSError) as e:
        print(f"gen-guests.py: {e}", file=sys.stderr)
        return 1
    stale = [rel for rel, text in want.items() if not os.path.isfile(os.path.join(LAB, rel)) or read(rel) != text]
    if check:
        for rel in stale:
            print(f"not current: {rel} (python3 scripts/gen-guests.py writes it)")
        return 1 if stale else 0
    for rel in stale:
        p = os.path.join(LAB, rel)
        mode = os.stat(p).st_mode & 0o777 if os.path.exists(p) else 0o644
        tmp = p + ".gen-guests.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(want[rel])
        os.chmod(tmp, mode)
        os.replace(tmp, p)
        print(f"wrote {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
