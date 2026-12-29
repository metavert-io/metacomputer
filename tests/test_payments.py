#!/usr/bin/env python3
"""The payment rails as packages (payments/<rail>/; payments/README.md): every registered rail's folder, its manifest and
its own checks; what the vault's build compiles in (each registered rail's Swift, the registry as Swift) and the
source hash that `metacomputer update` compares (a changed rail file is a changed source); the generated files being
current (scripts/gen-payments.py: docs/payments-rails.md, CODEOWNERS) and the parity harness's self-test; a test
build's help, forms and selftest carrying every rail's; hostile manifests refused (tests/hostile_manifests.py
payments); and no shared code naming a rail outside its folder and the framework (rail_words, against shared_files:
what's allowed is LINT_FILES, LINT_PREFIXES, PRINTED, LINT_WORDS and LINT_ALLOW, each for its reason).

A test build of the vault is made once (about two minutes), or MCOMP_VAULT_TEST_BIN names one. No VM, no network.

Run: python3 tests/test_payments.py
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(LAB, "tests")
sys.path.insert(0, os.path.join(LAB, "lib"))
sys.path.insert(0, TESTS)
from paykit import manifests, registry, vault  # noqa: E402
import hostile_manifests  # noqa: E402

results = []
PY = sys.executable


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + ("" if cond else f"\n      {str(detail)[:1500]}"))


# --- the folders ---------------------------------------------------------------------------------------------------
def rail_folders(lab):
    """The folders in lab's payments/ that hold something: a file git tracks, or one it doesn't ignore. A folder left
    with only what git ignores (payments/<old>/__pycache__/ after a branch switch or a rename) holds nothing; outside a
    git checkout, only __pycache__/ is passed over."""
    top = os.path.join(lab, "payments")
    out = []
    for d in sorted(os.listdir(top)):
        if not os.path.isdir(os.path.join(top, d)) or d == "__pycache__":
            continue
        rel = f"payments/{d}"
        ls = subprocess.run(["git", "-C", lab, "ls-files", "-z", "--", rel], capture_output=True)
        if ls.returncode == 0 and ls.stdout:
            out.append(d)
            continue
        files = []
        for base, ds, fs in os.walk(os.path.join(top, d)):
            ds[:] = [x for x in ds if ls.returncode == 0 or x != "__pycache__"]
            files += [os.path.relpath(os.path.join(base, f), lab) for f in fs]
        ign = subprocess.run(["git", "-C", lab, "check-ignore", "-z", "--stdin"], input="".join(f + "\0" for f in files).encode(),
                             capture_output=True) if files and ls.returncode == 0 else None
        ignored = set(ign.stdout.decode().split("\0")) if ign is not None and ign.returncode in (0, 1) else set()
        if any(f not in ignored for f in files):
            out.append(d)
    return out


SWIFT_DECL = re.compile(r"^(?:(?:public|internal|nonisolated) )*(?:final )?(?:struct|enum|class|actor|protocol|typealias|func|let|"
                        r"var) ([A-Za-z_][A-Za-z0-9_]*)", re.M)
SWIFT_MEMBER = re.compile(r"^    (?:(?:static|nonisolated|@discardableResult) )*(?:func|var|let) ([A-Za-z_][A-Za-z0-9_]*)")


def swift_code(text):
    """Swift source without its comments (a // inside a string literal isn't one)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"' or c == "\n":
                in_str = False
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
            in_str = c == '"'
        i += 1
    return "".join(out)


def swift_names(text):
    """The names a Swift file declares for others to use: at the top level, and in an extension of another type (the
    unlock process's requests, say); a private one isn't."""
    names = set(SWIFT_DECL.findall(text))
    ext = False
    for line in text.split("\n"):
        if line.startswith("extension "):
            ext = True
        elif line[:1] not in ("", " ", "}"):
            ext = False
        m = SWIFT_MEMBER.match(line) if ext else None
        if m and "private" not in line.split("(")[0]:
            names.add(m[1])
    return names


def swift_needs(lab=LAB):
    """{who: the rails whose Swift it uses by name}: who is "core" (vault/*.swift) or a rail, each rail's names being
    what it declares (swift_names) and nothing the core declares too."""
    def read(paths):
        return {p: open(p, encoding="utf-8").read() for p in paths}
    core = read(sorted(os.path.join(lab, "vault", f) for f in os.listdir(os.path.join(lab, "vault")) if f.endswith(".swift")))
    rails = {r: read(sorted(os.path.join(lab, "payments", r, "vault", f) for f in os.listdir(os.path.join(lab, "payments", r, "vault"))
                            if f.endswith(".swift"))) for r in registry.RAILS if os.path.isdir(os.path.join(lab, "payments", r, "vault"))}
    core_names = set().union(*[swift_names(t) for t in core.values()])
    declared = {r: set().union(*[swift_names(t) for t in fs.values()]) - core_names for r, fs in rails.items()}
    out = {}
    for who, texts in [("core", core)] + list(rails.items()):
        code = swift_code("\n".join(texts.values()))
        used = set(re.findall(r"(?<![A-Za-z0-9_.])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_])", code))
        out[who] = sorted(r for r, names in declared.items() if r != who and names & used)
    return out


def folders_checks():
    print("every rail's folder: its manifest, its page, its Swift, its own checks")
    # The rails the vault can't be built without (lib/paykit/registry.py NEEDED) are the ones the core's Swift uses by
    # name, and the ones a rail it needs uses: worked out from the Swift, so the list can't go stale.
    needs = swift_needs()
    needed = set(needs.get("core", []))
    while True:
        more = needed | {x for r in needed for x in needs.get(r, [])}
        if more == needed:
            break
        needed = more
    check("the rails the vault can't be built without (registry.NEEDED: " + ", ".join(sorted(registry.NEEDED)) + ") are those "
          "the core's Swift uses by name, and those they use in turn", set(registry.NEEDED) == needed and needs.get("core"),
          (needs, sorted(registry.NEEDED)))
    check("...and every other rail's own Swift uses only rails the vault can't be built without (so taking any rail out of "
          "the registry that the build allows leaves nothing it uses missing)",
          all(set(v) <= set(registry.NEEDED) for k, v in needs.items() if k != "core"), needs)
    top = os.path.join(LAB, "payments")
    folders = rail_folders(LAB)
    check("every folder in payments/ that holds something is a registered rail, and every rail has its folder (an "
          "unregistered folder's Swift is never built)", folders == sorted(registry.RAILS), (folders, registry.RAILS))
    # ...counted by what git keeps: a folder left with only ignored files (payments/<old>/__pycache__/) isn't a rail's;
    # one with a file git tracks, or doesn't ignore, is.
    t = tempfile.mkdtemp(prefix="mcpay-folders-")
    try:
        g = lambda *a: subprocess.run(["git", "-C", t] + list(a), check=True, capture_output=True)  # noqa: E731
        g("init", "-q")
        for rel, text in ((".gitignore", "__pycache__/\n.DS_Store\n"), ("payments/tracked/manifest.json", "{}"),
                          ("payments/leftover/__pycache__/checks.cpython-39.pyc", "x"), ("payments/leftover/.DS_Store", "x"),
                          ("payments/untracked/README.md", "# new"), ("payments/empty/vault/.keep-not", "")):
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            with open(os.path.join(t, rel), "w") as f:
                f.write(text)
        os.remove(os.path.join(t, "payments/empty/vault/.keep-not"))
        g("add", ".gitignore", "payments/tracked")
        got = rail_folders(t)
        check("...a folder holding only what git ignores (__pycache__/, .DS_Store) or nothing isn't counted; one with a "
              "tracked file, or a file git doesn't ignore, is", got == ["tracked", "untracked"], got)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    check("the registry names each rail once", len(set(registry.RAILS)) == len(registry.RAILS), registry.RAILS)
    check("the folder isn't one Gemini CLI loads as part of the extension (gemini-extension.json is at the root)",
          os.path.basename(top) not in ("commands", "hooks", "agents", "policies", "skills", "contexts", "extensions"))
    for r in registry.RAILS:
        bad = manifests.check(r)
        check(f"payments/{r}: its manifest passes its checks (lib/paykit/manifests.py)", not bad, bad)
        m = manifests.manifest(r)
        check(f"payments/{r}: README.md and tests/checks.py are there", all(
            os.path.isfile(os.path.join(top, r, f)) for f in ("README.md", os.path.join("tests", "checks.py"))))
        page = m["docs"].partition("#")[0]
        check(f"payments/{r}: its docs page ({m['docs']}) is there", os.path.isfile(os.path.join(LAB, page)), m["docs"])
    check("no two rails claim one word, command, route, Swift type, label or metacomputer command",
          not manifests.conflicts(), manifests.conflicts())
    # The core's own routes are reserved (lib/paykit/manifests.py CORE_ROUTES): every route the core's Swift writes or
    # decides by, but a rail's (reserveSpend's marker for Shop's completions names Shop's), is one of them.
    core_text = "\n".join(open(os.path.join(LAB, "vault", f)).read() for f in sorted(os.listdir(os.path.join(LAB, "vault")))
                          if f.endswith(".swift"))
    written = set(re.findall(r'\broute(?:: | == )"([a-z0-9]+)"', core_text))
    written |= {w for lst in re.findall(r'\[((?:"[a-z]+", )*"[a-z]+")\]\.contains\((?:route|r)\)', core_text)
                for w in re.findall(r'"([a-z]+)"', lst)}
    rail_routes = {manifests.manifest(r)["route"] for r in registry.RAILS} - {None}
    check("the core's own routes are reserved: every route the core's Swift writes, or decides a purchase or a fill by, is "
          "in CORE_ROUTES (card, element, keyboard), and no rail has one", "card" in written and written - rail_routes
          <= set(manifests.CORE_ROUTES) and not rail_routes & set(manifests.CORE_ROUTES), (sorted(written), rail_routes))
    check("the vault's build takes the rails (lib/paykit/vault.py check: manifests, Swift files, names)",
          not vault.problems(), vault.problems())
    gitignored = subprocess.run(["git", "-C", LAB, "check-ignore", "-q", "payments/shop/vault/ShopRail.swift"]).returncode
    check("the rails' files aren't ignored by git", gitignored != 0)


# --- the vault's build: what it compiles in, and its source hash ------------------------------------------------------
def build_copy(t):
    """A copy of what scripts/build-vault.sh reads, with stand-ins for swiftc (it records its arguments and the source
    hash the build wrote, then fails, so nothing is built) and codesign."""
    root = os.path.join(t, "lab")
    for d in ("lib", "sinks", "coding-agents", "vault", "payments", "config"):
        shutil.copytree(os.path.join(LAB, d), os.path.join(root, d), ignore=shutil.ignore_patterns("__pycache__"))
    os.makedirs(os.path.join(root, "scripts"))
    for f in ("build-vault.sh", "strictargs.sh", "safe-rmtree.sh", "lib.sh"):
        shutil.copy2(os.path.join(LAB, "scripts", f), os.path.join(root, "scripts", f))
    # A checkout's git: what it tracks and ignores is what lib/paykit/vault.py asks about a rail's vault/.
    shutil.copy2(os.path.join(LAB, ".gitignore"), os.path.join(root, ".gitignore"))
    subprocess.run(["git", "init", "-q", root], check=True, capture_output=True)
    subprocess.run(["git", "-C", root, "add", "-A"], check=True, capture_output=True)
    stubs = os.path.join(t, "stubs")
    os.makedirs(stubs)
    rec = os.path.join(t, "swiftc-args")
    with open(os.path.join(stubs, "swiftc"), "w") as f:
        f.write(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{rec}'\n"
                "for a in \"$@\"; do case \"$a\" in */BuildInfo.swift) cat \"$a\" >> '" + rec + ".hash' ;; esac; done\nexit 1\n")
    os.chmod(os.path.join(stubs, "swiftc"), 0o755)
    with open(os.path.join(stubs, "codesign"), "w") as f:
        f.write("#!/bin/sh\nexit 1\n")
    os.chmod(os.path.join(stubs, "codesign"), 0o755)

    def run(more=()):
        for p in (rec, rec + ".hash"):
            if os.path.exists(p):
                os.remove(p)
        r = subprocess.run(["/bin/bash", os.path.join(root, "scripts", "build-vault.sh"), "--test",
                            os.path.join(t, "out", "mcomp-vault")], capture_output=True, text=True, timeout=180,
                           stdin=subprocess.DEVNULL, env={"PATH": f"{stubs}:/usr/bin:/bin:/usr/sbin:/sbin",
                                                          "HOME": os.path.join(t, "home"), **dict(more)})
        args = open(rec).read().split("\n") if os.path.exists(rec) else []
        h = re.search(r'buildSourceHash = "([0-9a-f]+)"', open(rec + ".hash").read()) if os.path.exists(rec + ".hash") else None
        return r, args, h.group(1) if h else None
    return root, run


def build_checks():
    print("what the vault's build compiles in, and its source hash")
    t = tempfile.mkdtemp(prefix="mcpay-build-")
    try:
        root, run = build_copy(t)
        r, args, h0 = run()
        want = [os.path.join(root, f) for f in vault.files()]
        swift = [a for a in args if a.endswith(".swift")]
        check("the build compiles every registered rail's vault/*.swift, and the registry it writes (PaymentRailList.swift)",
              want and all(f in swift for f in want) and any(a.endswith("/PaymentRailList.swift") for a in swift) and h0,
              (r.stderr[-400:], swift[-12:]))
        rail_file = os.path.join(root, "payments", "shop", "vault", "ShopRail.swift")
        with open(rail_file, "a") as f:
            f.write("// a change\n")
        _, _, h1 = run()
        check("a changed rail file is a changed source hash (what `metacomputer update` compares to rebuild the vault)",
              h0 and h1 and h1 != h0, (h0, h1))
        os.makedirs(os.path.join(root, "payments", "unlisted", "vault"))
        with open(os.path.join(root, "payments", "unlisted", "vault", "Unlisted.swift"), "w") as f:
            f.write("let unlisted = 1\n")
        _, args2, h2 = run()
        check("a folder that isn't registered is never compiled, and doesn't change the hash",
              not any("unlisted" in a.lower() for a in args2) and h2 == h1, (h1, h2))
        shutil.rmtree(os.path.join(root, "payments", "unlisted"))
        # What a Mac or an editor leaves in a rail's vault/, which git doesn't track: passed over (never compiled or hashed).
        vd = os.path.join(root, "payments", "ap2", "vault")
        strays = [".DS_Store", ".AP2Rail.swift.swp", "AP2Rail.swift~", "#AP2Rail.swift#", "disk.img"]
        for n in strays:
            with open(os.path.join(vd, n), "w") as f:
                f.write("x\n")
        r4, args4, h4 = run()
        check("the build passes over what a Mac or an editor leaves in a rail's vault/ that git doesn't track (.DS_Store, a "
              "swap file, Foo.swift~, an autosave, a file .gitignore names): never compiled, and the source hash is the same",
              args4 and h4 == h1 and not any(os.path.basename(a) in strays for a in args4), (h1, h4, r4.stderr[-400:]))
        for n in strays:
            os.remove(os.path.join(vd, n))

        def tracked(name):
            with open(os.path.join(vd, name), "w") as f:
                f.write("notes\n")
            subprocess.run(["git", "-C", root, "add", "-f", os.path.join(vd, name)], check=True, capture_output=True)
        # What's tracked is this checkout's to say, also when a git hook of another repository started the build.
        other = os.path.join(t, "another-repository")
        subprocess.run(["git", "init", "-q", other], check=True, capture_output=True)
        tracked(".DS_Store")
        r6, args6, _ = run({"GIT_DIR": os.path.join(other, ".git"), "GIT_WORK_TREE": other})
        check("a file git tracks in a rail's vault/ is refused too when the caller's environment names another repository",
              r6.returncode != 0 and not args6 and "vault/.DS_Store isn't a Swift file" in r6.stderr, (r6.returncode, r6.stderr[-400:]))
        subprocess.run(["git", "-C", root, "rm", "-q", "-f", os.path.join(vd, ".DS_Store")], check=True, capture_output=True)
        # Refusals, each before swiftc runs: a link, a core file's name, a file that isn't Swift, no declared type.
        cases = [("a rail's Swift file that's a link", lambda: os.symlink(os.path.join(root, "vault", "Util.swift"),
                                                                           os.path.join(root, "payments", "ap2", "vault", "Linked.swift")),
                  "is a link"),
                 ("a link in a rail's vault/ whatever its name (.DS_Store)", lambda: os.symlink(
                     os.path.join(root, "vault", "Util.swift"), os.path.join(vd, ".DS_Store")), "is a link"),
                 ("a file git tracks in a rail's vault/ that isn't Swift (notes.txt), or one .gitignore names (.DS_Store)",
                  lambda: (tracked("notes.txt"), tracked(".DS_Store")), "vault/notes.txt isn't a Swift file"),
                 ("a rail's Swift file named as a core file", lambda: shutil.copy(os.path.join(root, "vault", "Util.swift"),
                                                                                os.path.join(root, "payments", "ap2", "vault", "Util.swift")),
                  "vault/Util.swift"),
                 ("another file in a rail's vault/", lambda: open(os.path.join(root, "payments", "ap2", "vault", "x.sh"), "w").close(),
                  "isn't a Swift file"),
                 ("a rail whose Swift doesn't declare its manifest's type", lambda: hostile_manifests.edit_json(
                     root, "payments/ap2/manifest.json", lambda d: d.__setitem__("vault", "OtherRail")), "OtherRail"),
                 # Links on the way to a rail's files: its folder, its manifest, payments/ itself (each would bring in
                 # what's outside the repository under a registered rail's name).
                 ("a rail's folder that's a link (payments/ap2, to a copy outside with one more Swift file)",
                  lambda: moved_out("payments/ap2", extra="vault/Injected.swift"), "payments/ap2 is a link"),
                 ("a rail's manifest that's a link (payments/merchant-rules/manifest.json)",
                  lambda: moved_out("payments/merchant-rules/manifest.json"), "payments/merchant-rules/manifest.json is a link"),
                 ("payments/ that's a link (to a copy outside the repository)", lambda: moved_out("payments"),
                  "payments is a link"),
                 # a rail the core needs, taken out of the registry: a clear refusal, never a Swift compiler's error
                 ("a registry without web-bot-auth, which the core needs (Store.swift's `wba` is a WebBotAuthKey)",
                  lambda: unregistered("web-bot-auth"), "the core needs the web-bot-auth rail"),
                 ("a registry without merchant-rules, which the core needs (opPay's first step)",
                  lambda: unregistered("merchant-rules"), "the core needs the merchant-rules rail")]

        def unregistered(rail):
            reg = os.path.join(root, "lib", "paykit", "registry.py")
            with open(reg) as f:
                text = f.read()
            with open(reg, "w") as f:
                f.write(text.replace(f'    "{rail}",\n', "", 1))

        def moved_out(rel, extra=None):
            """rel moved outside the repository (with an extra Swift file in it), and a link to it in its place."""
            out = os.path.join(t, "outside", rel.replace("/", "_"))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.move(os.path.join(root, rel), out)
            if extra:
                with open(os.path.join(out, extra), "w") as f:
                    f.write("let injected = 1\n")
            os.symlink(out, os.path.join(root, rel))
        for what, make, words in cases:
            snap = os.path.join(t, "snap")
            shutil.copytree(os.path.join(root, "payments"), snap, symlinks=True)
            make()
            r, args3, _ = run()
            check(f"the build refuses {what} before it compiles anything, saying why", r.returncode != 0 and not args3
                  and words in r.stderr and (".DS_Store" not in what or "vault/.DS_Store" in r.stderr),
                  (r.returncode, r.stderr[-400:]))
            if os.path.islink(os.path.join(root, "payments")):
                os.unlink(os.path.join(root, "payments"))
            else:
                shutil.rmtree(os.path.join(root, "payments"))
            shutil.copytree(snap, os.path.join(root, "payments"), symlinks=True)
            shutil.rmtree(snap)
            shutil.rmtree(os.path.join(t, "outside"), ignore_errors=True)
            shutil.copy2(os.path.join(LAB, "lib", "paykit", "registry.py"), os.path.join(root, "lib", "paykit", "registry.py"))
            subprocess.run(["git", "-C", root, "add", "-A", "payments"], check=True, capture_output=True)
        # A rail the core doesn't need (ap2), taken out of the registry: the build goes on to swiftc without its files.
        unregistered("ap2")
        r5, args5, _ = run()
        shutil.copy2(os.path.join(LAB, "lib", "paykit", "registry.py"), os.path.join(root, "lib", "paykit", "registry.py"))
        check("a registry without ap2 (which nothing else needs) builds: swiftc gets every other rail's files and none of ap2's",
              args5 and not any("/payments/ap2/" in a for a in args5) and any("/payments/shop/" in a for a in args5),
              (r5.stderr[-400:], [a for a in args5 if "/payments/" in a]))
        # The same, asked of lib/paykit directly: a manifest is never read through a link, nor a file outside its folder.
        check("lib/paykit: a rail's paths are its own only with no link on the way and inside payments/<rail>/ "
              "(registry.path_problem)", registry.path_problem("ap2", "vault", "AP2.swift") is None
              and "isn't inside" in (registry.path_problem("ap2", "..", "shop", "manifest.json") or ""),
              registry.path_problem("ap2", "..", "shop", "manifest.json"))
    finally:
        shutil.rmtree(t, ignore_errors=True)
    src = open(os.path.join(LAB, "scripts", "build-vault.sh")).read()
    check("build-vault.sh hashes every rail file it compiles, by its path and text, with the vault's own",
          'for f in ${railsrc[@]+"${railsrc[@]}"}; do printf \'== %s\\n\' "${f#"$ROOT/"}"; cat "$f"; done' in src
          and '"$SRC"/*.swift ${railsrc[@]+"${railsrc[@]}"}' in src)


# --- generated files -------------------------------------------------------------------------------------------------
def generated_checks():
    print("what's made from the manifests is current")
    r = subprocess.run([PY, os.path.join(LAB, "scripts", "gen-payments.py"), "--check"], capture_output=True, text=True)
    check("scripts/gen-payments.py --check: docs/payments-rails.md and CODEOWNERS' rails block are current",
          r.returncode == 0, r.stdout + r.stderr)
    owners = open(os.path.join(LAB, ".github", "CODEOWNERS")).read()
    check("CODEOWNERS has a line for each rail's folder", all(f"/payments/{r}/ " in owners for r in registry.RAILS))
    # The parity harness's own checks (no build): its normalising keeps amounts, field names, durations it doesn't
    # measure, order and every hash it can't verify, and verifies what's signed before comparing it.
    r = subprocess.run([PY, os.path.join(TESTS, "test_payments_parity.py"), "--self-test"], capture_output=True, text=True,
                       timeout=300)
    check("tests/test_payments_parity.py --self-test: what differs compares different, what's signed is verified",
          r.returncode == 0 and "self-test:" in r.stdout and "FAIL" not in r.stdout, (r.stdout + r.stderr)[-1500:])


# --- a test build: help, forms, selftest, each rail's own checks ------------------------------------------------------
def build_test_vault(td):
    b = os.environ.get("MCOMP_VAULT_TEST_BIN")
    if b:
        return b
    b = os.path.join(td, "mcomp-vault-test")
    r = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--test", b], capture_output=True, text=True)
    check("build: a test binary", r.returncode == 0, r.stderr[-800:])
    return b


def rail_module(r):
    spec = importlib.util.spec_from_file_location(f"mcomp_payments_{r.replace('-', '_')}_checks",
                                                  os.path.join(LAB, "payments", r, "tests", "checks.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def vault_checks(td):
    print("a test build: every rail's commands, forms, help and selftest, and each rail's own checks")
    b = build_test_vault(td)
    if not os.path.exists(b):
        return
    nov = dict(os.environ, MCOMP_VAULT_DIR=os.path.join(td, "no-vault"))
    specs = json.loads(subprocess.run([b, "_argspecs"], capture_output=True, text=True, env=nov).stdout or "{}")
    words = {k.split(" ")[0] for k in specs}
    for r in registry.RAILS:
        m = manifests.manifest(r)
        check(f"{r}: its manifest's commands are the vault's ({', '.join(m['commands'])})",
              all(c in words for c in m["commands"]), sorted(words))
    helptext = subprocess.run([b, "help"], capture_output=True, text=True).stdout
    check("`mcomp-vault help` names every rail's commands", all(f"  {c} " in helptext or f"| {c} " in helptext
                                                                for r in registry.RAILS for c in manifests.manifest(r)["commands"]))
    st = subprocess.run([b, "selftest"], capture_output=True, text=True)
    check("the selftest passes, every rail's checks with it", st.returncode == 0 and "FAIL" not in st.stdout, st.stdout[-600:])
    for r in registry.RAILS:
        tmp = os.path.join(td, f"rail-{r}")
        os.makedirs(tmp)
        before = len(results)
        try:
            rail_module(r).run({"bin": b, "tmp": tmp, "check": check, "lab": LAB})
        except Exception as e:  # noqa: BLE001
            check(f"{r}: its own checks (payments/{r}/tests/checks.py) ran", False, f"{type(e).__name__}: {e}")
        check(f"{r}: its own checks (payments/{r}/tests/checks.py) made at least one check", len(results) > before)
    # What the rails declare, as the vault evaluates it (`_payment_rails`, test builds only), never as their source is
    # written: each rail's requests are its manifest's and its own, none is the core's, and the core's requests stay the
    # core's whatever a rail declares (a probe rail that names lock, pay and status as its own takes none of them).
    ev = json.loads(subprocess.run([b, "_payment_rails"], capture_output=True, text=True, env=nov).stdout or "{}")
    server = open(os.path.join(LAB, "vault", "Server.swift")).read()
    body = server[server.index("    func dispatch("):server.index("res = serveRail(op, req, who)")]
    switch = set(re.findall(r'^\s+case "([a-z_]+)":', body, re.M))
    core_ops = set(ev.get("core_ops", []))
    check("the core's requests (Server.swift coreOps, evaluated) are its dispatch's switch, and lib/paykit/manifests.py "
          "CORE_REQUESTS", len(core_ops) > 30 and core_ops == switch == set(manifests.CORE_REQUESTS),
          (sorted(core_ops ^ switch), sorted(core_ops ^ set(manifests.CORE_REQUESTS))))
    rails = {x["name"]: x for x in ev.get("rails", [])}
    check("the vault's rails are the registry's, in its order", [x["name"] for x in ev.get("rails", [])] == list(registry.RAILS),
          list(rails))
    for r in registry.RAILS:
        m, x = manifests.manifest(r), rails.get(r, {})
        ops, wd, se = set(x.get("ops", [])), set(x.get("withdrawable", [])), set(x.get("success_events", {}))
        lu = set(x.get("locked", ["(none printed)"]))
        check(f"{r}: its requests, as the vault evaluates them, are its manifest's ({', '.join(m['requests']) or 'none'}), "
              "none is the core's, and each is served by it", ops == set(m["requests"]) and not ops & core_ops
              and all(ev.get("served", {}).get(o) == r for o in ops), (sorted(ops), m["requests"], ev.get("served")))
        check(f"{r}: what it may have withdrawn, the refusals it records while the vault is locked and its success events are "
              "among its own requests", wd <= ops and lu <= ops and se <= ops, (sorted(wd), sorted(lu), sorted(se), sorted(ops)))
        check(f"{r}: its commands, as the vault evaluates them, are its manifest's, and none is the core's",
              set(x.get("commands", [])) == set(m["commands"]) and not set(m["commands"]) & set(ev.get("core_commands", [])),
              (x.get("commands"), m["commands"]))
    rail_wd = set().union(*[set(x.get("withdrawable", [])) for x in rails.values()]) if rails else set()
    check("the requests a requester may withdraw are the core's own list and the rails' own (Server.swift withdrawableOps)",
          set(ev.get("withdrawable", [])) == set(ev.get("core_withdrawable", [])) | rail_wd == set(ev.get("core_withdrawable", []))
          | set(ev.get("rail_withdrawable", [])) and not rail_wd & core_ops, (ev.get("withdrawable"), sorted(rail_wd)))
    rail_lu = set().union(*[set(x.get("locked", [])) for x in rails.values()]) if rails else set()
    check("the uses whose refusal a locked client may record are the core's own list and the rails' own (Sinks.swift lockedUses)",
          set(ev.get("locked", [])) == set(ev.get("core_locked", [])) | rail_lu == set(ev.get("core_locked", []))
          | set(ev.get("rail_locked", [])) and len(rail_lu) > 0 and not rail_lu & core_ops, (ev.get("locked"), sorted(rail_lu)))
    pr = ev.get("probe", {})
    check("a rail that declares core requests as its own (lock, pay, status: serve, withdraw, record while locked, a success "
          "event) takes none of them: the core serves them, they're withdrawable, and recorded while locked, only as the core "
          "says, their events are the core's; its own request (probe_op) is its",
          all(pr.get("served", {}).get(o) == "" and pr.get("success_events", {}).get(o) == ""
              and o not in pr.get("rail_withdrawable", []) and o not in pr.get("rail_locked", [o]) for o in ("lock", "pay", "status"))
          and pr.get("served", {}).get("probe_op") == "core-ops-probe" and "probe_op" in pr.get("rail_withdrawable", [])
          and "probe_op" in pr.get("rail_locked", []) and pr.get("success_events", {}).get("probe_op") == "probe.op", pr)
    # A rail's word is reached only where the core has none: the core's forms and requests are its own.
    core = subprocess.run(["git", "-C", LAB, "show", "HEAD:vault/ArgSpecs.swift"], capture_output=True, text=True).stdout
    src = open(os.path.join(LAB, "vault", "PaymentRails.swift")).read()
    check("a rail can't take a core command or form over (its forms are taken only where the core has no word: "
          "railArgSpecs, railWithCommand)", "!core.contains(String(k.split(separator: \" \")[0]))" in src
          and "if coreCommandWords().contains(cmd) { return nil }" in src and bool(core))


# --- the lint: no shared code names a rail -----------------------------------------------------------------------------
# Shared code: what runs on this Mac or goes into the VM, outside the rails' own folders (payments/<rail>/) and the
# framework's registry (lib/paykit). Not scanned, as for the other lints: tests/, docs/ and the other Markdown pages,
# config/, the skills and the distribution folders (plugin/, agent-plugin/, cursor-plugin/, made by sync-plugin.py).
SHARED = ("vault", "bin", "scripts", "lib", "install.sh", "get.sh", "bench", "providers", "coding-agents", "sinks", "tools",
          "guests", "browsers")
LINT_FILES = {
    "vault/Store.swift": "the vault's store, which this refactor leaves as it is but for one comment's pointer to where "
                         "Web Bot Auth's key type now lives (the brief's rule: the store doesn't change): its sealed "
                         "fields hold the rails' state by these names in every vault (`wba`, `ap2_key`, `shop_cli`, "
                         "`unresolved`, `spend_key`), and its comments say what each is",
    "vault/Approvals.swift": "the vault's approvals, which this refactor leaves as it is (as above): `policy` takes the "
                             "`shop` secret kind's caps, and refuses an agent policy for a card from a Shop spend request",
}
LINT_PREFIXES = {
    "bench/fixtures/": "the benchmark's invented data (a ledger of shop purchases, a store's pages): words, not code",
}
# Text printed as it is (usage): each file's printed part may name rails, since a message stays word for word.
PRINTED = {
    "bin/metacomputer": "`metacomputer help` prints its header as it is: the `secrets` payment commands and `metacomputer "
                        "shop`",
}
# Pieces allowed anywhere in shared code, each for its reason: taken out of a line before it's looked at.
LINT_WORDS = [
    ('kind == "shop"', "the vault's own secret kind `shop` (its store, `secrets set --kind shop`): the policy and caps "
                       "for purchases through the user's Shop account, which the core's caps and approval hold"),
    ("--kind shop", "as above: the kind, as people type it"),
    ('case "shop":', "as above: `set` reads the kind's options"),
    ("|card|shop", "as above: the kinds `set` takes, in its usage"),
    ('"card", "shop"]', "as above: the kinds `set` takes"),
    ("card or shop", "as above: the kinds `set` takes, in its refusals"),
    ("a card's (or shop entry's)", "as above, in `policy`'s help"),
]
# Lines allowed, by file and a piece of the line, each for its reason. The piece is all that's allowed: the line is
# looked at again with it taken out (judge), so anything else on the line that names a rail is still flagged. An entry
# that matches nothing fails, so a line that's gone doesn't keep its permission.
DECISION = ("a decision of the core's, kept where it was (the brief's rule: a move that would change even an edge of "
            "a decision stays): ")
LINT_ALLOW = [
    # vault/PaymentServer.swift: the card fill's first step reads the merchants' rules; its decision is the core's
    ("vault/PaymentServer.swift", "let rules = merchantRules(origin, wba: p.wba)",
     DECISION + "opPay's step 1 reads the merchant's rules for agents (payments/merchant-rules), signed with Web Bot "
                "Auth's key when that's on; what it decides on them (a ban refuses, an agent card refuses rules it "
                "can't tell) stays here"),
    ("vault/PaymentServer.swift", '+ (rules.shopify ? "; or check out through their own Shop account (metacomputer shop)" : "")',
     "opPay's refusal for a store whose rules forbid a card fill, word for word: it names the Shop rail as the way on"),
    # authorizePurchase: the question and the summary Touch ID signs
    ("vault/PaymentServer.swift", 'let what = s.kind == "shop" ? "through your Shop account (\\(label))" : "with \\(label) (card \\(name))"',
     DECISION + "authorizePurchase's question and the summary a passphrase or Touch ID approval signs name a Shop "
                "purchase so, word for word"),
    ("vault/PaymentServer.swift", '(s.kind == "shop" ? ": purchases through your Shop account go through `metacomputer shop complete`" : "")',
     "opPay's refusal of a shop entry as a card, word for word: it names the way a Shop purchase goes"),
    # the spending record: reservations a rail settles once its charge is known (Shop's completions, today)
    ("vault/PaymentServer.swift", 'if pu.route == "shop" {',
     DECISION + "reserveSpend writes a Shop completion's unresolved marker with its reservation, under the vault's lock: "
                "the caps then refuse the entry until what Shop charged is recorded"),
    ("vault/PaymentServer.swift", "// A Shop completion is settled only once what Shop charged is known and recorded: until then its entry",
     "as above: its comment"),
    ("vault/PaymentServer.swift", "/// Spending found after the fact (Shop charged more than approved, or in another currency): recorded too, so the caps",
     "the spending record's comment: what after-the-fact spending is"),
    ("vault/PaymentServer.swift", "/// Settles a Shop completion: what it charged beyond its reservation (extras, each positive; none when it charged what",
     DECISION + "settleCompletion records what a completion charged beyond its reservation, or keeps it MAC'd in "
                "spend-pending.jsonl (the spending record's, which every purchase's caps read); its comment"),
    ("vault/PaymentServer.swift", 'say("          WARNING: what Shop charged couldn\'t be recorded in the vault yet"',
     "settleCompletion's warning on the unlock terminal, word for word"),
    ("vault/PaymentServer.swift", 'return "a Shop completion with \\(whose) (reserved \\(formatMoney(m.amount, m.currency))) isn\'t settled yet (what Shop charged isn\'t recorded)',
     DECISION + "pendingSpendProblem refuses a purchase with an entry whose completion isn't settled (for a purchase through "
                "the user's own account, also the defaults' and a removed entry's: accountMarkers); its refusal, word for word"),
    # what a rail's purchase is held to (mandateCardProblem, accountEntry, settleAccountCompletion): decisions of the
    # core's that rails call, word for word as they were when the rails' code lived in the core
    ("vault/PaymentServer.swift", 'return "\\(name) is an agent card: it signs AP2 mandates only for a checkout whose merchant signature is verified, which this vault can\'t do yet. Use a card that asks"',
     DECISION + "mandateCardProblem: an agent card never signs a mandate for a checkout whose merchant signature the "
                "vault can't verify; its refusal, word for word"),
    ("vault/PaymentServer.swift", 'if s.single_use == true { return "\\(name) is a single-use card for a card form, not for AP2" }',
     DECISION + "mandateCardProblem: a single-use card never signs a mandate; its refusal, word for word"),
    ("vault/PaymentServer.swift", 'var s = Secret(kind: "shop", value: "", username: nil, origins: [], approval: "each", created: isoTime(), rotated: nil, last_used: nil, uses: 0,',
     DECISION + "accountEntry: with no shop entry stored, a purchase through the user's own account is held to the "
                "defaults (every purchase asks, no caps)"),
    ("vault/PaymentServer.swift", 's.card_label = "your Shop account"', "as above: the defaults' label, word for word"),
    ("vault/PaymentServer.swift", 'return (("shop", s), nil)', "as above: the defaults' name, word for word"),
    ("vault/PaymentServer.swift", 'static let accountDefaultsOwner = "your Shop account (no shop entry)"',
     DECISION + "the defaults' completions are listed and settled under their own id (accountMarkerOwner, "
                "accountMarkerSelection: `spend-resolve --shop-defaults`); what they're called there, word for word"),
    ("vault/PaymentServer.swift", 'warning = (warning.map { $0 + "; " } ?? "") + "what Shop charged isn\'t known, so \\(s.card_label ?? name) buys nothing until you settle it (`\\(UnlockServer.accountResolveCommand(entryID: s.id ?? name, name: name))`, your own terminal, after checking the order in Shop)"',
     DECISION + "settleAccountCompletion: an outcome that isn't definite settles nothing and keeps the entry blocked; "
                "its warning, word for word"),
    # vault/Payments.swift: the core's types and texts for the spending record and the cards
    ("vault/Payments.swift", "/// A Shop completion whose final spending isn't recorded yet: written into the vault with its reservation, before the",
     "the spending record's types (the vault's store holds them: `unresolved`), their comments"),
    ("vault/Payments.swift", "/// completion runs, and removed only with what Shop charged beyond it. While it's there its entry buys nothing.",
     "as above"),
    ("vault/Payments.swift", "var unaccounted: Bool? = nil // spending the caps' currency can't count (Shop charged in another): blocks the caps' period",
     "as above"),
    ("vault/Payments.swift", "Use a single-use or merchant-locked card where you can (a Shop spend request's card is both: metacomputer shop card),",
     "the reusable-card warning, word for word (SECURITY.md's claim pins it): it names the Shop rail's single-use cards"),
    ("vault/Payments.swift", "let what = s.kind == \"shop\" ? \"purchases through your Shop account\"",
     "what `set` and `policy` say about a shop entry, word for word"),
    ("vault/Payments.swift", "// value, typed by the user at their own terminal (`set NAME --kind card`) or read straight from a Shop spend request's",
     "the file's opening comment: where a card comes from"),
    ("vault/Payments.swift", "// card file (`shop-card`). It carries a label (what approvals, lists and the audit log call it), a pay policy (`ask`:",
     "as above"),
    ("vault/Payments.swift", "// policy and caps for purchases through the user's own Shop account (`metacomputer shop complete`).",
     "as above"),
    # vault/Commands.swift: the vault's help for the core's own commands, and `set --kind shop`
    ("vault/Commands.swift", "the policy and caps for purchases through your own Shop account",
     "`mcomp-vault help`'s line for `set --kind shop`, word for word"),
    ("vault/Commands.swift", "// A card pays wherever the user's agent shops unless --origin limits it to some merchants; a Shop entry has no site.",
     "cmdSet's comment on the `shop` kind"),
    ("vault/Commands.swift", 'throw usageError("--origin goes with cards; a shop entry is the policy for purchases through your Shop account")',
     "cmdSet's refusal for the `shop` kind, word for word"),
    # lib/sessionvm.py: the session guard's table of what only reads
    ("lib/sessionvm.py", 'def _shop(a):           # payments/shop/shop.py: status and login use Shop\'s CLI on the Mac; complete and card are purchases',
     DECISION + "the session guard's table (which commands act on a computer): `metacomputer shop`'s reads"),
    ("lib/sessionvm.py", "# merchant-rules reads a store's published rules from the Mac; ap2 key and wba status|directory print what's public",
     "as above: its comment"),
    ("lib/sessionvm.py", "# shop-cli show and a bare spend-resolve list what's pinned or waiting. A purchase (pay, shop-complete, shop-card, ap2",
     "as above: its comment"),
    ("lib/sessionvm.py", '"merchant-rules",', DECISION + "the session guard's table: `secrets merchant-rules` only reads"),
    ("lib/sessionvm.py", 'SECRETS_NESTED_READS = (("rule", "list"), ("audit-sink", "list"), ("audit-sink", "show"), ("ap2", "key"), ("wba", "status"),',
     DECISION + "the session guard's table: the rails' commands that only read"),
    ("lib/sessionvm.py", '("wba", "directory"), ("shop-cli", "show"), ("spend-resolve", ""), ("dest", "list"))', "as above"),
    ("lib/sessionvm.py", 'if (s, _second(a)) == ("wba", "directory") and any(x == "--headers" or x.startswith("--headers=") for x in a):',
     DECISION + "the session guard: `wba directory --headers` signs with the vault's key, so it acts"),
    ("lib/sessionvm.py", '"secrets": _secrets, "shop": _shop,', DECISION + "the session guard's table: `metacomputer shop`"),
    # bin/metacomputer: `metacomputer shop` and the `secrets` payment commands, the CLI's own parsing and dispatch
    ("bin/metacomputer", 'shop) echo "--wait --shop --instrument --account --spend-request" ;;',
     "the CLI's strict parser's table: `metacomputer shop`'s options that take a value"),
    ("bin/metacomputer", "--spend-request --stdin --tail --targets --template --timeout --to --to-profile --total-label --total-selector",
     "the CLI's strict parser's table: `metacomputer secrets`' options that take a value (the vault's, the rails' with "
     "them: the vault's forms and these are checked against each other, tests/test_help.py)"),
    ("bin/metacomputer", "--ttl --tunnel --tunnel-arg --tunnel-check-arg --tunnel-id --ucp-file --url --username --username-selector --vm",
     "as above"),
    ("bin/metacomputer", "shop)            prog=payments/shop/shop.py; margs=(${subw[@]+\"${subw[@]}\"} --help) ;;   # the Shop rail's program",
     "`metacomputer help shop`: the Shop rail's program answers"),
    ("bin/metacomputer", "shop-complete|ap2)", DECISION + "do_secrets: a Shop checkout and AP2 mandates are named for this "
                                                         "VM, like any purchase"),
    ("bin/metacomputer", "# Approvals that fill nothing (a Shop checkout, AP2 mandates): named for this VM, like any purchase. The vault runs",
     "as above: its comment"),
    ("bin/metacomputer", "# only the Shop CLI you pinned (`secrets shop-cli set`, your own terminal), never one a request names.",
     "as above"),
    ("bin/metacomputer", 'if [ "$sub" = shop-complete ] || [ "${1:-}" = sign ]; then [ "$has_vm" = 1 ] || set -- "$@" --vm "$VM_NAME"; fi',
     "as above"),
    ("bin/metacomputer", "secrets) case \"${1:-}\" in fill|login|token|session|code|relay|pay|shop-card|shop-complete) mc_guest_has secrets",
     DECISION + "the commands that need the VM's secrets feature"),
    ("bin/metacomputer", 'shop)       export_options; MCOMP_VAULT_BIN="$VAULT_BIN" MCOMP_VM_NAME="$VM_NAME" MCOMP_SELF="$0" exec "$PY" "$LAB_ROOT/payments/shop/shop.py" "$@" ;;',
     "`metacomputer shop`: bin/metacomputer runs the Shop rail's program"),
]


def rail_words():
    """{rail: a pattern for the words that name it}: its manifest's words and its route. A lowercase word matches in any
    case as a whole word, its - matching a -, an _, a space or a change of case (camelCase), so WebBotAuthKey and
    web_bot_auth name web-bot-auth; one with a capital matches in that case only, as a word or a part of a camelCase name
    (Shop, ShopProxy, runShop), and in lowercase at the start of one (shopNothingSent); a route matches quoted ("shop"),
    and its folder by its path (payments/shop/).
    Patterns read the line with \\x00 at each change of case (camel())."""
    out = {}
    for r in registry.RAILS:
        m = manifests.manifest(r)
        alts = []
        for w in sorted(m["words"], key=lambda w: (-len(w), w)):
            if manifests.CAPITAL_WORD.fullmatch(w):
                alts.append(f"(?<![A-Za-z0-9]){re.escape(w)}(?![a-z0-9])")
                alts.append(f"(?<![A-Za-z0-9]){re.escape(w[0].lower() + w[1:])}(?=\\x00)")
            else:
                body = "[-_ \\x00]".join(re.escape(p) for p in w.split("-"))
                alts.append(f"(?i:(?<![A-Za-z0-9]){body}s?(?![A-Za-z0-9]))")
        if m["route"]:
            alts.append(re.escape(f'"{m["route"]}"'))
        alts.append(re.escape(f"payments/{r}/"))           # its folder, by its path
        out[r] = re.compile("|".join(alts))
    return out


def camel(line):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "\x00", line)


def names(words, text):
    t = camel(text)
    return [r for r, p in words.items() if p.search(t)]


def shared_files():
    out = []
    for top in SHARED:
        full = os.path.join(LAB, top)
        if os.path.isfile(full):
            out.append(top)
            continue
        for d, ds, fs in os.walk(full):
            ds[:] = sorted(x for x in ds if x != "__pycache__" and os.path.relpath(os.path.join(d, x), LAB)
                           != os.path.join("lib", "paykit"))
            out += [os.path.relpath(os.path.join(d, f), LAB) for f in sorted(fs)]
    tracked = set(subprocess.run(["git", "-C", LAB, "ls-files"], capture_output=True, text=True).stdout.split("\n"))
    return [f for f in out if f in tracked]


def printed_lines(rel, text):
    """The lines of rel's text that it prints as it is: a shell script's header (line 2 up to its `set -` line) when it
    prints that with sed (as tests/test_browsers.py reads them)."""
    lines = text.split("\n")
    m = re.search(r"sed -n '2,/\^(set -[A-Za-z]+)/p' \"\$(?:0|SELF)\"", text)
    if not m:
        return set()
    end = next((i for i, ln in enumerate(lines, 1) if ln.startswith(m.group(1))), 0)
    return set(range(2, end))


def judge(words, rel, line, printed):
    """(the LINT_ALLOW index or "printed" that allows a naming line, or None; the rails it still names, unallowed). An
    allowance covers its own text only: the line is looked at again with that piece (and LINT_WORDS) taken out."""
    if printed and rel in PRINTED:
        return "printed", []

    def left(text):
        for piece, _why in LINT_WORDS:
            text = text.replace(piece, " ")
        return names(words, text)
    k = next((j for j, (f, piece, _w) in enumerate(LINT_ALLOW) if f == rel and piece in line), None)
    if k is not None:
        return k, left(line.replace(LINT_ALLOW[k][1], " "))
    return None, left(line)


def lint_checks():
    print("no shared code names a rail outside its folder")
    words = rail_words()
    probes = [("func runShop(_ args: [String]", ["shop"]), ("final class ShopProxy {", ["shop"]),
              ("shopNothingSentCodes.contains(code)", ["shop"]), ("Shop's CLI", ["shop"]), ("a Shopify store", ["shop"]),
              ('case "shop-complete": return', ["shop"]), ("var lastShopRaw", ["shop"]), ('if pu.route == "shop" {', ["shop"]),
              ("cmdShopCLI(paths, rest)", ["shop"]), ("--spend-request ID", ["shop"]), ("verifyShopPin(pin)", ["shop"]),
              ("func opAP2Sign(", ["ap2"]), ("ap2SigningKey(p)", ["ap2"]), ("AP2 mandates", ["ap2"]), ('"ap2_sign"', ["ap2"]),
              ("struct WebBotAuthKey", ["web-bot-auth"]), ("wbaSignatureHeaders(k", ["web-bot-auth"]),
              ("Web Bot Auth", ["web-bot-auth"]), ('case "wba": res', ["web-bot-auth"]),
              ("merchantRules(origin", ["merchant-rules"]), ("parseUCPProfile(b)", ["merchant-rules"]),
              ("parseAgentsMD(text)", ["merchant-rules"]), ("var agentsMD", ["merchant-rules"]),
              ("$LAB_ROOT/payments/shop/shop.py", ["shop"]), ("docs/agents.md, the agents' rules", []),
              ("the shop's site, a shop, shops, shopping, --origin https://shop, workshop", []),
              ("SHOPPING list Shopper Shops", []), ("cardmask, the purchases, the caps, merchant-locked, --merchant-max", []),
              ("rapid2 wbax awbaz", [])]
    wrong = [(t, want, names(words, t)) for t, want in probes if sorted(names(words, t)) != sorted(want)]
    check("the lint's patterns find the rails' names where they are, and only there (tried on known lines first)",
          not wrong, wrong)
    files = shared_files()
    unallowed, used, used_words, printed_used = [], set(), set(), set()
    texts = {}
    for rel in files:
        if rel in LINT_FILES or rel.startswith(tuple(LINT_PREFIXES)):
            continue
        try:
            with open(os.path.join(LAB, rel), encoding="utf-8") as f:
                text = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        texts[rel] = text
        printed = printed_lines(rel, text)
        for i, line in enumerate(text.split("\n"), 1):
            rest = line
            for k, (piece, _why) in enumerate(LINT_WORDS):
                if piece in rest:
                    rest = rest.replace(piece, " ")
                    used_words.add(k)
            if not names(words, rest):
                continue
            k, left = judge(words, rel, line, i in printed)
            if k == "printed":
                printed_used.add(rel)
            elif k is not None:
                used.add(k)
            if left:
                unallowed.append(f"{rel}:{i}: {','.join(left)}: {line.strip()[:120]}")
    check("no shared code names a rail outside its folder (allowed: LINT_FILES and LINT_PREFIXES, the printed usage of "
          "PRINTED's files, LINT_WORDS and LINT_ALLOW's lines, each for its reason)", not unallowed,
          "\n      ".join(unallowed[:40]) + (f"\n      ... {len(unallowed)} in all" if len(unallowed) > 40 else ""))

    def names_any(rel):
        try:
            text = texts.get(rel) or open(os.path.join(LAB, rel), encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            return False
        return bool(names(words, text))
    stale = ([LINT_ALLOW[j][:2] for j in range(len(LINT_ALLOW)) if j not in used]
             + [LINT_WORDS[j][0] for j in range(len(LINT_WORDS)) if j not in used_words]
             + sorted(set(PRINTED) - printed_used)
             + sorted(f for f in LINT_FILES if not os.path.isfile(os.path.join(LAB, f)) or not names_any(f))
             + sorted(p for p in LINT_PREFIXES if not any(f.startswith(p) and names_any(f) for f in files)))
    check("...and every allowance is still needed", not stale, stale)
    reasons = ([w for _f, _p, w in LINT_ALLOW] + [w for _p, w in LINT_WORDS] + list(PRINTED.values())
               + list(LINT_FILES.values()) + list(LINT_PREFIXES.values()))
    check("...and each gives its reason", all(isinstance(w, str) and len(w) >= 8 for w in reasons))
    # An allowance covers its own text only: more rail logic added to an allowed line is flagged.
    rel, piece = "vault/PaymentServer.swift", 'if pu.route == "shop" {'
    line = '                if pu.route == "shop" { runShop([]) }'
    k, left = judge(words, rel, line, False)
    check("an allowed line with rail logic added to it (`runShop` after reserveSpend's route check) is flagged: an "
          "allowance covers its own text, not the rest of the line", k is not None and left == ["shop"], (k, left))


def main():
    td = tempfile.mkdtemp(prefix="mcpay-")
    try:
        folders_checks()
        build_checks()
        generated_checks()
        lint_checks()
        hostile_manifests.payments(check)
        vault_checks(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
