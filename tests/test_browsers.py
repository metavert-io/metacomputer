#!/usr/bin/env python3
"""The browser packages (browsers/<name>/, lib/browserkit): every registered browser is a folder with its manifest and its
page, and every folder is registered; the manifests pass their checks and the tables made from them are what shared code
read before the browsers had folders (the hub's patterns, bounded mode's apps, learn's, traces', `web`'s choices); each
browser.py brings what its manifest's `web` commands need; the files made from the manifests are current
(scripts/gen-browsers.py --check); the files that run in the VM as one file each agree with the manifests; hostile
manifests are refused (tests/hostile_manifests.py browsers); and no shared code names a browser (browser_words, against
what's allowed: LINT_FILES, PRINTED, LINT_WORDS and LINT_ALLOW, each for its reason). No VM needed.

    python3 tests/test_browsers.py
"""
import ast
import os
import re
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from browserkit import manifests, registry  # noqa: E402
import hostile_manifests  # noqa: E402

PY = sys.executable
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({str(detail)[:600]})" if detail and not cond else ""), flush=True)


ORIGINAL = ("firefox", "chrome", "webkit")      # the browsers shared code named before they had folders (af15fd5)
# What each `metacomputer web` command calls in a browser's browser.py (lib/browser_tools.py); the commands that start
# a browser of their own in the VM (gpu, debug, read, devices, page: lib/page_guest.py) call none.
WEB_NEEDS = {"responsive": ("start", "shot", "close"),
             "compare": ("start", "page", "close", "title", "TITLE_WORDS", "READS"),
             "a11y": ("start", "page", "a11y", "close"),
             "open-untrusted": ("start", "page", "shot")}


def slug(heading):
    """A heading's anchor, as GitHub makes it."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def docs_missing():
    out = []
    for n in registry.BROWSERS:
        docs = manifests.manifest(n)["docs"]
        page, _, anchor = docs.partition("#")
        try:
            heads = {slug(h) for h in re.findall(r"^#+ (.+)$", open(os.path.join(LAB, page)).read(), re.M)}
        except OSError:
            out.append(docs)
            continue
        if anchor and anchor not in heads:
            out.append(docs)
    return out


def folders_checks():
    print("the browsers' folders, their manifests and the tables made from them")
    root = os.path.join(LAB, "browsers")
    folders = sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)) and d != "__pycache__")
    missing = [f"browsers/{n}/{f}" for n in registry.BROWSERS for f in ("manifest.json", "README.md")
               if not os.path.isfile(os.path.join(root, n, f))]
    check("every registered browser is a folder with its manifest and its page; every folder is registered; "
          "browsers/README.md is there", folders == sorted(registry.BROWSERS) and not missing
          and os.path.isfile(os.path.join(root, "README.md")), (folders, registry.BROWSERS, missing))
    bad = [f"{n}: {p}" for n in registry.BROWSERS for p in manifests.check(n)] + manifests.conflicts()
    check("the manifests pass their checks, and no two browsers claim a word, a command's default or a command's place",
          not bad, bad)
    check("the folder isn't one Gemini CLI loads as part of the extension (gemini-extension.json is at the root)",
          "browsers" not in ("commands", "hooks", "agents", "policies", "skills"))
    missing = docs_missing()
    check("each browser's docs are a page that's there, and the section they name is in it", not missing, missing)
    # What shared code had before the browsers had folders (af15fd5): the three browsers' part of each table made from
    # the manifests is what it was (another browser's folder may add to a table, never change their part of it).
    old3 = tuple(n for n in registry.BROWSERS if n in ORIGINAL)

    def theirs(names):
        return tuple(n for n in names if n in ORIGINAL)
    check("the three browsers are registered, in their order (firefox, chrome, webkit)", old3 == ORIGINAL, registry.BROWSERS)
    check("the Chrome guard's windows: Chrome's app names, chrom(e|ium), as lib/mcp_hub.py had them, and its messages "
          "call it Chrome; Firefox and GNOME Web aren't guarded",
          theirs(manifests.guarded()) == ("chrome",) and manifests.apps(("chrome",)) == "chrom(e|ium)"
          and manifests.labels(("chrome",)) == "Chrome", manifests.guarded())
    check("human pacing's windows: firefox|chrom(e|ium), as lib/mcp_hub.py had them (GNOME Web isn't paced)",
          theirs(manifests.paced()) == ("firefox", "chrome") and manifests.apps(("firefox", "chrome")) == "firefox|chrom(e|ium)",
          manifests.paced())
    rx = re.compile(manifests.apps(ORIGINAL), re.I)
    old = re.compile(r"firefox|chrome|chromium|epiphany", re.I)
    names = ["firefox", "Firefox", "Google-chrome", "chromium-browser", "Chromium", "Epiphany", "org.gnome.Epiphany",
             "Mousepad", "chrom", "google-chrom", "fire fox", "Thunar", "libreoffice", "xfce4-terminal", "chromebook"]
    check("traces' browsers (the three's windows) match exactly the app names its pattern did",
          all(bool(rx.search(n)) == bool(old.search(n)) for n in names),
          [n for n in names if bool(rx.search(n)) != bool(old.search(n))])
    check("bounded mode's browser entries (lib/driver_profiles.py APPS) start with Firefox's and Chrome's, as they were",
          manifests.bounded_apps()[:2] == [
              (("firefox", "firefox-esr", "mozilla firefox"), "/usr/lib/firefox/firefox", ["/usr/lib/firefox/firefox-bin"],
               None),
              (("google-chrome", "google-chrome-stable", "chrome", "google chrome", "chromium"),
               "/opt/google/chrome/google-chrome", ["/opt/google/chrome/chrome"], "chrome")], manifests.bounded_apps())
    probe = ("import sys; sys.path.insert(0, sys.argv[1]); import driver_profiles as d; "
             "print(d.GUEST + ' ' + ','.join(p for _n, p, _e, _x in d.APPS if p in sys.argv[2:]))")
    paths = [b[1] for b in manifests.bounded_apps()]
    per = {}
    for g in ("ubuntu", "macos"):
        r = subprocess.run([sys.executable, "-c", probe, os.path.join(LAB, "lib"), *paths], capture_output=True, text=True,
                           env=dict(os.environ, MCOMP_GUEST=g), timeout=60)
        per[g] = r.stdout.strip()
    check("bounded mode's manifest lists only the browsers the computer's own OS has (lib/driver_profiles.py: "
          "bounded_apps(GUEST)): Firefox's and Chrome's on an Ubuntu computer, none on a macOS one",
          per == {"ubuntu": "ubuntu /usr/lib/firefox/firefox,/opt/google/chrome/google-chrome", "macos": "macos"}, per)
    rend = {}
    for g in ("ubuntu", "macos"):
        r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "driver_profiles.py"), "render"], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, MCOMP_GUEST=g, MCOMP_DRIVER_PROFILE="browser",
                                                           MCOMP_DRIVER_ORIGINS="https://example.com",
                                                           MCOMP_BROWSERS="firefox chrome", MCOMP_DRIVER_MANIFEST=""))
        rend[g] = (r.returncode, r.stdout, r.stderr)
    check("DRIVER_PROFILE=browser asks for the page-tool browsers of the computer's own OS: rendered on an Ubuntu "
          "computer (Chrome's path in it), refused on a macOS one, which has none, saying so (never Linux Chrome's path)",
          rend["ubuntu"][0] == 0 and "/opt/google/chrome/chrome" in rend["ubuntu"][1]
          and rend["macos"][0] == 1 and not rend["macos"][1]
          and "macOS computers have no browser with them" in rend["macos"][2], {g: (v[0], v[2][-200:]) for g, v in rend.items()})
    check("`browser default` per OS (agent_defaults(os), with_mode(mode, os)): Firefox and Chrome on Ubuntu (page mode: "
          "Chrome), Safari alone on macOS (no page mode); every OS's together as before",
          manifests.agent_defaults("ubuntu") == ("firefox", "chrome") and manifests.agent_defaults("macos") == ("safari",)
          and manifests.with_mode("page", "ubuntu") == ("chrome",) and manifests.with_mode("page", "macos") == ()
          and manifests.agent_defaults() == ("firefox", "chrome", "safari"),
          (manifests.agent_defaults("ubuntu"), manifests.agent_defaults("macos")))
    check("learn's browser rows (lib/learn_mine.py APPS, TITLE_ENDINGS) start with Firefox's and Chrome's, as they were",
          manifests.learn_apps()[:2] == [("Firefox", "DESKTOP.md", ("firefox",)),
                                         ("Chrome", "BROWSER.md", ("google-chrome", "chrome", "chromium"))]
          and manifests.learn_titles()[:2] == [("mozilla firefox", "Firefox"), ("google chrome", "Chrome")],
          (manifests.learn_apps(), manifests.learn_titles()))
    choices = {c: theirs(manifests.web_choices(c)) for c in manifests.WEB_CHOOSE}
    check("`metacomputer web`'s --browser choices and defaults for the three are what they were (each command's "
          "default first)",
          choices == {"responsive": ("chrome", "firefox", "webkit"), "a11y": ("chrome", "firefox"),
                      "gpu": ("chrome", "firefox"), "debug": ("chrome", "firefox"), "read": ("chrome", "firefox"),
                      "page": ("firefox", "chrome")}
          and all(manifests.web_default(c) == choices[c][0] for c in choices)
          and manifests.web_takers("compare") == ("firefox", "chrome")
          and manifests.web_takers("open-untrusted") == ("chrome",), choices)
    check("`metacomputer browser`'s words: default takes firefox and chrome; page and hybrid need chrome",
          theirs(manifests.agent_defaults()) == ("firefox", "chrome") and theirs(manifests.with_mode("page")) == ("chrome",))
    check("no browser's profiles are the user's own (existing_profile): a manifest that says so fails its check",
          all("existing_profile" not in manifests.manifest(n)["profiles"]["kinds"] for n in registry.BROWSERS))


def interface_checks():
    print("each browser's browser.py")
    shape = []
    for n in registry.BROWSERS:
        cmds = manifests.manifest(n)["web"]["commands"]
        need = sorted({x for c in cmds for x in WEB_NEEDS.get(c, ())})
        if not need:
            continue
        if not registry.has(n, "browser.py"):
            shape.append(f"{n}: its web commands ({', '.join(cmds)}) need a browser.py")
            continue
        m = registry.module(n)
        shape += [f"{n}: no {x} (its web commands need it)" for x in need if not hasattr(m, x)]
    check("each browser.py brings what its manifest's web commands call (start, page, shot, close, a11y, title...)",
          not shape, shape)
    unused = []
    for rel in [f"browsers/{n}/browser.py" for n in registry.BROWSERS if registry.has(n, "browser.py")] + \
            [f"lib/browserkit/{f}" for f in sorted(os.listdir(os.path.join(LAB, "lib", "browserkit"))) if f.endswith(".py")]:
        tree = ast.parse(open(os.path.join(LAB, rel), encoding="utf-8").read())
        used = {x.id for x in ast.walk(tree) if isinstance(x, ast.Name)} | \
            {x.value.id for x in ast.walk(tree) if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name)}
        for x in ast.walk(tree):
            if isinstance(x, (ast.Import, ast.ImportFrom)):
                unused += [f"{rel}: {a.name}" for a in x.names
                           if ((a.asname or a.name).split(".")[0] if isinstance(x, ast.Import) else a.asname or a.name)
                           not in used]
    check("the browsers' code and the framework import nothing they don't use", not unused, unused)
    r = subprocess.run(["/bin/bash", "-c", 'set -x; . "$1"; { set +x; } 2>/dev/null; declare -F', "s",
                        os.path.join(LAB, "lib", "browserkit", "browsers.sh")], capture_output=True, text=True,
                       timeout=30, stdin=subprocess.DEVNULL, env={"PATH": "", "HOME": "/nonexistent"})
    ran = [ln for ln in r.stderr.splitlines() if ln.startswith("+") and not re.match(r"^\++ ([A-Z_]+=|\. )", ln)]
    check("lib/browserkit/browsers.sh (what bin/metacomputer sources) only sets variables: no command, no function",
          r.returncode == 0 and not ran and not r.stdout.strip(), (r.returncode, ran, r.stdout))
    r = subprocess.run([PY, os.path.join(LAB, "scripts", "gen-browsers.py"), "--check"], capture_output=True, text=True,
                       timeout=60)
    check("the files made from the manifests are current: docs/browsers.md, lib/browserkit/browsers.sh, `metacomputer "
          "help`'s line for `browser`, CODEOWNERS (scripts/gen-browsers.py --check)", r.returncode == 0,
          r.stdout + r.stderr)
    real = registry.data
    broken = dict(real("chrome"), guards=["foreground_input"])
    registry.data = lambda n: broken if n == "chrome" else real(n)
    try:
        r = None
        try:
            manifests.guarded()
        except manifests.ManifestError as e:
            r = str(e)
    finally:
        registry.data = real
    check("a manifest that fails its checks makes no table: the hub doesn't start with a browser it can't guard "
          "(the Chrome guard's parts are all or none)", r and "browsers/chrome" in r and "'guards'" in r, r)


GUEST_INSPECT = os.path.join("guests", "ubuntu", "guest_inspect.py")    # the Ubuntu guest's `metacomputer inspect` program


# Command-line options that name a profile folder in some browser: each is tried against every browser's profiles.
KNOWN_PROFILE_FLAGS = ("--profile", "-profile", "-P", "--user-data-dir", "--profile-directory")


def profile_flag_problems():
    """[str]: where lib/guest_profiles.py's in_use (what keeps `browser profiles --delete` off a profile a running
    browser uses) doesn't recognise a browser's profile folder by exactly its own manifest's flags. Run against a
    stand-in /proc (MCOMP_GUEST_PROC): one process of this user's naming the folder with each flag, as `FLAG DIR` and
    as `FLAG=DIR`; a flag of its manifest must be seen, any other must not."""
    import guest_profiles
    import shutil
    import tempfile
    candidates = set(KNOWN_PROFILE_FLAGS) | {f for n in registry.BROWSERS for f in manifests.manifest(n)["profiles"]["flags"]}
    out, t, saved = [], tempfile.mkdtemp(prefix="mcomp-flags-"), os.environ.get("MCOMP_GUEST_PROC")
    try:
        for n in registry.BROWSERS:
            prof = manifests.manifest(n)["profiles"]
            if not prof["store"]:
                continue
            mine, folder = set(prof["flags"]), os.path.join(t, "home", n, "kept")
            os.makedirs(folder)
            for k, fl in enumerate(sorted(candidates)):
                for form, argv in (("FLAG DIR", ["browser", fl, folder]), ("FLAG=DIR", ["browser", f"{fl}={folder}"])):
                    proc = os.path.join(t, f"proc-{n}-{k}-{form[4]}")
                    os.makedirs(os.path.join(proc, "4242"))
                    with open(os.path.join(proc, "4242", "cmdline"), "wb") as f:
                        f.write("\0".join(argv).encode() + b"\0")
                    os.environ["MCOMP_GUEST_PROC"] = proc
                    seen = guest_profiles.in_use(n, folder)
                    if seen != (fl in mine):
                        out.append(f"{n}: {fl} ({form}) is {'' if seen else 'not '}seen as in use, but its manifest's "
                                   f"flags are {sorted(mine)}")
    finally:
        if saved is None:
            os.environ.pop("MCOMP_GUEST_PROC", None)
        else:
            os.environ["MCOMP_GUEST_PROC"] = saved
        shutil.rmtree(t, ignore_errors=True)
    return out


def guest_side_checks():
    """lib/page_guest.py, lib/guest_profiles.py and the guest's inspect program (GUEST_INSPECT) run in the VM as one file
    each (sent over SSH, standard library only), so they can't read the manifests: their tables are checked against them
    here."""
    print("the files that run in the VM agree with the manifests")
    import guest_profiles
    stores = {n: tuple(manifests.manifest(n)["profiles"]["store"].split("/")) for n in registry.BROWSERS
              if manifests.manifest(n)["profiles"]["store"]}
    flags = profile_flag_problems()
    check("lib/guest_profiles.py's profile folders are the manifests' profiles.store, and each browser's profiles are "
          "recognised in use by exactly its own manifest's flags", guest_profiles.ROOTS == stores and not flags,
          (guest_profiles.ROOTS, stores, flags))
    real = registry.data
    wrong = dict(real("firefox"), profiles=dict(real("firefox")["profiles"], flags=["--user-data-dir"]))
    registry.data = lambda n: wrong if n == "firefox" else real(n)
    try:
        caught = profile_flag_problems()
    finally:
        registry.data = real
    check("...a Firefox manifest whose flags say --user-data-dir (what lib/guest_profiles.py recognises for Chrome, not "
          "Firefox) fails that check (codex review of 15b, P2)", any("firefox" in c for c in caught), caught)
    src = open(os.path.join(LAB, "lib", "page_guest.py")).read()
    engines = re.search(r'if engine not in \(([^)]*)\):', src)
    takers = set(manifests.web_takers("gpu")) | set(manifests.web_takers("page")) | set(manifests.web_takers("devices"))
    check("lib/page_guest.py's engines are the browsers that take part in gpu, debug, read, page and devices",
          engines and set(re.findall(r'"([a-z]+)"', engines.group(1))) == takers
          and all(set(manifests.web_takers(c)) == takers for c in ("gpu", "debug", "read", "page", "devices")),
          (engines and engines.group(1), takers))
    src = open(os.path.join(LAB, GUEST_INSPECT)).read()
    paths = [p for n in registry.BROWSERS for g in manifests.manifest(n)["guest"].values() if g.get("bounded")
             for p in [g["bounded"]["path"]] + g["bounded"]["executables"]
             if p not in src and not p.endswith("/google-chrome")]
    check(f"{GUEST_INSPECT} knows the browsers' executables (their bounded-mode entries) and kept-profile folder",
          not paths and manifests.manifest("firefox")["profiles"]["store"] in src, paths)


# --- no browser named in shared code ----------------------------------------------------------------------------
# Shared code: what runs on this Mac but the framework (lib/browserkit) and the browsers' own folders. Not in it: tests
# (each browser's checks name it), docs, config and skills (people's pages and settings), the guests' folders (guests/:
# a guest OS's package installs and knows its browsers: its build, its payload with the browsers' policies and APT
# origins, its inspect program) and the providers' guest/ folders, the vault
# (vault/, Swift: its passwords and sessions come from the browser on your Mac, not the VM's) and the distribution
# folders (plugin/, agent-plugin/, .agents/, made by scripts/sync-plugin.py).
SHARED = ("bin", "scripts", "lib", "install.sh", "get.sh", "bench", "providers", "coding-agents", "sinks", "tools",
          "payments")
# Whole files allowed, each for its reason.
LINT_FILES = {
    "lib/page_guest.py": "the VM's half of `web gpu|debug|read|page` and `responsive --device`: it runs in the VM as one "
                         "file (standard library only, sent over the shell channel), with each engine's protocol in it "
                         "(Chrome's DevTools, Firefox's WebDriver BiDi) and the user agents it emulates; its engines are "
                         "checked against the manifests (guest_side_checks)",
    "lib/guest_profiles.py": "`browser profiles --new|--delete`'s half in the VM, one file sent over SSH; its profile "
                             "folders and flags are checked against the manifests (guest_side_checks)",
    "scripts/build-vm.sh": "the guest's build: which browsers its provisioning can install (BROWSERS' words), which a "
                           "browser's folder alone doesn't change (the guest's package installs it)",
    "scripts/remote-build.sh": "the guest's build on a computer elsewhere, as above",
    "scripts/fetch-artifacts.sh": "the guest's build artifacts: its usage names the browsers' pinned APT signing keys "
                                  "(the guest's package fetches them), as above",
    "scripts/vendor-driver-skill.py": "vendors Cua Driver's skill with this VM's notes for people (which browser takes "
                                      "which route): text for the skill, printed as it is",
    "install.sh": "the install's choice of Chrome (--no-chrome, Google's terms, BROWSERS in the settings it writes): "
                  "words people read and a setting it writes, as they are",
    "get.sh": "plugin/get.sh is its byte copy (plugin/ stays byte for byte), and it runs before a checkout exists, so it "
              "can't read the manifests (its --no-chrome, as install.sh's)",
    "bench/README.md": "the benchmark's page for people: its tasks are written for the browser each tests",
    "coding-agents/listing.json": "the listing's words for people, one source for every channel (lib/agentkit/listing.py): "
                                  "what's on the computers' desktops, word for word in every channel's listing",
    "lib/hidden_text.py": "hidden-text scanning, which this refactor leaves as it is (the brief's rule: it must not "
                          "change): its docstring says what each browser's reads carry, and its notes name its checks",
    "lib/cardmask.py": "card masking, which this refactor leaves as it is (as above): its docstring says which reads "
                       "show a typed card",
}
LINT_PREFIXES = {
    "bench/tasks/": "benchmark tasks, each written for the browser it tests (its app, its words)",
    "bench/tasks-lessons/": "benchmark tasks with lessons, as above",
    "bench/runs/": "recorded benchmark results: what ran, as it was",
    "providers/sprites/guest/": "what Fly Sprites' bootstrap puts into the computer (the guest's side)",
    "providers/vercel/guest/": "what Vercel's bootstrap puts into the computer (the guest's side)",
    "providers/cloudflare/guest/": "what Cloudflare's bootstrap puts into the computer (the guest's side)",
}
# Text printed as it is (usage): each file's printed part may name browsers, since a message stays word for word.
PRINTED = {
    "bin/metacomputer": "`metacomputer help` prints its header as it is",
    "lib/mcomp_sdk.py": "mcomp_sdk.py's usage is its docstring",
}
# Pieces allowed anywhere in shared code, each for its reason: taken out of a line before it's looked at.
LINT_WORDS = [
    ("Chrome guard", "the guard's name (SECURITY.md, docs/chrome-investigation.md, learn's report): what it decides is "
                     "the hub's, which windows it applies to the manifests'"),
    ("chrome_guard", "the guard's method in the hub, by that name (as above)"),
    ("chrome_input_refused", "the event the Chrome guard's refusals send (docs/events.md): its type, which rules and "
                             "sinks match on"),
    ("guard_chrome", "learn's count of the Chrome guard's refusals: a field of its records and its report"),
    ("guard-chrome", "learn's lesson about the Chrome guard: its id"),
    ("chrome-investigation.md", "a page of the docs, by its file name"),
    ("--no-chrome", "install.sh's and `metacomputer setup`'s option that leaves Chrome out of the VM: an option people "
                    "type"),
    ("import-passwords --browser chrome", "the vault's import from the browser on your Mac (vault/Import.swift): not a "
                                          "browser in the VM"),
    ("import-session --browser chrome", "as above"),
    ("MCOMP_VAULT_TEST_CHROME_DIR", "the vault's TEST build's stand-in for your Mac's own Chrome profiles (as above)"),
    ("MCOMP_VAULT_TEST_CHROME_KEY", "as above"),
    ("synthetic Chrome profiles", "as above"),
]
# Lines allowed, by file and a piece of the line, each for its reason. The piece is all that's allowed: the line is
# looked at again with it taken out (judge), so anything else on the line that names a browser is still flagged. An
# entry that matches nothing fails, so a line that's gone doesn't keep its permission.
LINT_ALLOW = [
    ("lib/mcp_hub.py", '"- Sign-ins, sign-ups, checkout, account settings and posting: human mode first (Firefox, or '
                       'Chrome from "',
     "the skill's habits, repeated word for word in the hub's instructions (skills/metacomputer/SKILL.md)"),
    ("lib/mcp_hub.py", '"launch_app; real clicks, foreground keys). Sites can flag page-mode Chrome as automated:',
     "as above"),
    ("lib/learn.py", '"In Chrome the hub refuses set_value and run_script: type with browser_type in page mode, or a "',
     "learn's suggested lessons, word for word (people read and approve them)"),
    ("lib/learn.py", '"foreground click plus type_text without a token in human mode. If Chrome stops taking keys, run "',
     "as above"),
    ("lib/learn.py", '"Sign in, sign up, check out and post in human mode (Firefox, or Chrome from launch_app; real "',
     "as above"),
    ("lib/learn.py", '"clicks, foreground keys), not page-mode Chrome, which sites can flag as automated. A sign-in that "',
     "as above"),
    ("lib/learn.py", '"sign-ins through page-mode Chrome"', "learn's evidence for that lesson, as above"),
    ("lib/learn.py", 'Chrome {g.get(\'guard_chrome\', 0)}', "learn's report's line for the hub's guards, as above"),
    ("lib/learn_mine.py", "sessions that signed in through page-mode Chrome", "learn's docstring: what it counts"),
    ("lib/learn_mine.py", "# Page-mode Chrome (driven through the DevTools route) and the CLI commands that mark a",
     "the comment on what learn counts as a page-mode sign-in"),
    ("lib/handoff.py", "command waits (until then Chrome may ignore your keyboard in the live view). If the live view",
     "a handoff's message to the user, word for word"),
    ("lib/handoff.py", "agent's runs in the driver any more, while the handoff is open (input_reset.at_open_handoff), "
                       "since until then Chrome", "the handoff gate's own docstring (unchanged: the brief's rule), on why "
                                                  "a pending reset is made"),
    ("lib/input_reset.py", "and never removes it. While one exists, Google Chrome ignores the keyboard, and Firefox has",
     "why every reset exists: what the driver's leftover devices were seen doing to each browser "
     "(docs/chrome-investigation.md)"),
    ("lib/input_reset.py", "a pair is left, Chrome ignores the live view's keyboard for the whole handoff;", "as above"),
    ("lib/learn.py", '"guard-chrome": ("guard_chrome", "Chrome input",', "learn's lesson about the Chrome guard: its "
                                                                         "title, word for word"),
    ("lib/transcripts.py", '"chrome_launch": sum(1 for c in vm if "chrome" in json.dumps(c["input"]).lower()',
     "a count in learn's and bench's reports (sessions that launched Chrome), by its name and what it counts: a "
     "record's field"),
    ("lib/browser_tools.py", "NO_GPU = (\"The VM has no GPU: WebGL and WebGPU run in software there (Mesa's llvmpipe "
                             "and lavapipe, Chrome's \"",
     "`web gpu`'s note in every report, word for word: which software renders each engine's GPU work"),
    ("lib/browser_tools.py", "user agent (Chrome also with touch); Safari's own quirks need GNOME Web (--browser webkit)",
     "`web responsive --device`'s note in its report, word for word: what lib/page_guest.py emulates in each engine"),
    ("lib/driver_profiles.py", 'return need is None or need in env("BROWSERS", "firefox chrome").split()',
     "BROWSERS' default (config/defaults.env), when no setting says it"),
    ("lib/driver_profiles.py", '"(BROWSERS=\\"firefox chrome\\", then rebuild)")',
     "the refusal's example of a BROWSERS setting with the page-mode browser in it, word for word"),
    ("bin/metacomputer", 'b="$(browser_get BROWSER firefox)"', "BROWSER's default (config/defaults.env), when no "
                                                                "setting says it"),
    ("bin/metacomputer", "profiles) mc_take \"browser profiles [--new NAME | --delete NAME [--firefox] [--yes]]\" 0 0 "
                         "\"--firefox --yes\"",
     "`browser profiles`: kept profiles are Firefox's (human mode), the named ones the driver's (Chrome's, page mode): "
     "its --firefox option and its words, as they are"),
    ("bin/metacomputer", '*" --firefox "*', "as above (the strict parser's table for --firefox)"),
    ("bin/metacomputer", "--delete NAME [--firefox]", "as above (its usage messages)"),
    ("bin/metacomputer", 'local kept_root="/home/$GUEST_USER/.local/state/metacomputer/firefox-profiles"', "as above"),
    ("bin/metacomputer", "# A kept Firefox profile for human mode: sign in once", "as above"),
    ("bin/metacomputer", "gssh ops \"python3 -I - new firefox '$name'\"", "as above"),
    ("bin/metacomputer", 'echo "kept Firefox profile $name: $kept_root/$name"', "as above"),
    ("bin/metacomputer", '{"name": "firefox", "additional_arguments": ["--profile", "%s", "--no-remote", "URL"]}',
     "as above"),
    ("bin/metacomputer", "(--no-remote lets it run beside another Firefox;", "as above"),
    ("bin/metacomputer", "local firefox=0 rest=() kind label rc=0", "as above"),
    ("bin/metacomputer", 'for a in "$@"; do [ "$a" = --firefox ] && firefox=1', "as above"),
    ("bin/metacomputer", 'if [ "$firefox" = 1 ]; then kind=firefox label="kept Firefox profile"; else kind=chrome '
                         'label="Chrome profile"; fi', "as above"),
    ("bin/metacomputer", '3) if [ "$firefox" = 1 ]; then die "no kept Firefox profile named $name (metacomputer '
                         'browser profiles)"', "as above"),
    ("bin/metacomputer", "a kept Firefox profile needs --firefox", "as above"),
    ("bin/metacomputer", 'is in use by a running $([ "$firefox" = 1 ] && echo Firefox || echo Chrome)', "as above"),
    ("providers/sprites/adapter.py", "an idle desktop with Firefox open, as measured",
     "the measurement behind Sprites' memory figure (a comment on a number)"),
]


def browser_words():
    """{browser: a pattern for the words that name it}: its folder's name, its label and its manifest's words, in any
    case, a plural too, each as a whole word (a letter or digit next to it makes it another word; an underscore, a
    hyphen, a dot or a slash doesn't, so chrome_steps, Google-chrome and firefox-profiles name theirs)."""
    out = {}
    for n in registry.BROWSERS:
        m = manifests.manifest(n)
        ws = {n, m["label"]} | set(m["words"])
        alts = [f"(?i:{re.escape(w)})s?" for w in sorted(ws, key=lambda w: (-len(w), w))]
        out[n] = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(alts) + r")(?![A-Za-z0-9])")
    return out


def shared_files():
    out = []
    for top in SHARED:
        full = os.path.join(LAB, top)
        if os.path.isfile(full):
            out.append(top)
            continue
        for d, ds, fs in os.walk(full):
            ds[:] = sorted(x for x in ds if x != "__pycache__"
                           and os.path.relpath(os.path.join(d, x), LAB) != os.path.join("lib", "browserkit"))
            out += [os.path.relpath(os.path.join(d, f), LAB) for f in sorted(fs)]
    return out


def printed_lines(rel, text):
    """The line numbers of rel's text that it prints as it is (its usage), as tests/test_agents.py reads them: a Python
    module's docstring when it prints __doc__ (its first paragraph when that's all it prints), a shell script's header
    (line 2 up to its `set -` line) when it prints that with sed."""
    lines = text.split("\n")
    if rel.endswith(".py"):
        uses = re.findall(r"__doc__(\.split\(\"\\n\\n\"\)\[0\])?", text)
        try:
            body = ast.parse(text).body
        except SyntaxError:
            return set()
        if not uses or not body or not (isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                                        and isinstance(body[0].value.value, str)):
            return set()
        a, b = body[0].lineno, body[0].end_lineno
        if all(uses):
            b = next((i for i in range(a, b + 1) if not lines[i - 1].strip()), b + 1) - 1
        return set(range(a, b + 1))
    m = re.search(r"sed -n '2,/\^(set -[A-Za-z]+)/p' \"\$(?:0|SELF)\"", text)
    if not m:
        return set()
    end = next((i for i, ln in enumerate(lines, 1) if ln.startswith(m.group(1))), 0)
    return set(range(2, end))


def naming_lines(words, files):
    """[(file, line number, line, browsers it names, printed)] of the shared files, less LINT_FILES and LINT_PREFIXES,
    with LINT_WORDS taken out of each line first. Also {LINT_WORDS index} used."""
    hits, used_words = [], set()
    for rel in files:
        if rel in LINT_FILES or rel.startswith(tuple(LINT_PREFIXES)):
            continue
        try:
            with open(os.path.join(LAB, rel), encoding="utf-8") as f:
                text = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        printed = printed_lines(rel, text)
        for i, line in enumerate(text.split("\n"), 1):
            rest = line
            for k, (piece, _why) in enumerate(LINT_WORDS):
                if piece in rest:
                    rest = rest.replace(piece, " ")
                    used_words.add(k)
            named = [n for n, p in words.items() if p.search(rest)]
            if named:
                hits.append((rel, i, line, named, i in printed))
    return hits, used_words


def judge(words, rel, line, printed):
    """(the LINT_ALLOW index or "printed" that allows a naming line, or None; the browsers it still names, unallowed).
    An allowance covers its own text only: the line is looked at again with that piece (and LINT_WORDS) taken out, so
    whatever else on it names a browser is still flagged. Printed usage (text, never code) is allowed whole."""
    if printed and rel in PRINTED:
        return "printed", []

    def names(text):
        for piece, _why in LINT_WORDS:
            text = text.replace(piece, " ")
        return [n for n, p in words.items() if p.search(text)]
    k = next((j for j, (f, piece, _w) in enumerate(LINT_ALLOW) if f == rel and piece in line), None)
    if k is not None:
        return k, names(line.replace(LINT_ALLOW[k][1], " "))
    return None, names(line)


def tamper_checks(words):
    """An allowed line with more browser logic added to it is a line the lint flags (codex review of 15b, P2)."""
    rel = "lib/driver_profiles.py"
    text = open(os.path.join(LAB, rel), encoding="utf-8").read()
    old = 'return need is None or need in env("BROWSERS", "firefox chrome").split()'
    tampered = text.replace(old, old + ' or need == "webkit"', 1)
    flagged = []
    for i, line in enumerate(tampered.split("\n"), 1):
        rest = line
        for piece, _why in LINT_WORDS:
            rest = rest.replace(piece, " ")
        if any(p.search(rest) for p in words.values()):
            k, left = judge(words, rel, line, False)
            if left:
                flagged.append((i, left))
    check("an allowed line with browser logic added to it (`... or need == \"webkit\"` after BROWSERS' default in "
          "lib/driver_profiles.py) is flagged: an allowance covers its own text, not the rest of the line",
          old in text and flagged == [(next(i for i, ln in enumerate(tampered.split("\n"), 1) if old in ln), ["webkit"])],
          flagged)


def lint_checks():
    print("no shared code names a browser outside its folder")
    words = browser_words()
    probes = [("CHROME_RE = re.compile(", ["chrome"]), ("def open_firefox(self, url):", ["firefox"]),
              ("top_chrome = default[0] is True", ["chrome"]), ("Google-chrome", ["chrome"]),
              ("a minimised Chrome", ["chrome"]), ("chromium-browser", ["chrome"]), ("Mozilla Firefox", ["firefox"]),
              ("firefox-profiles", ["firefox"]), ("GNOME Web (WebKitGTK)", ["webkit"]),
              ('"epiphany"', ["webkit"]), ("--browser webkit", ["webkit"]), ("Firefox windows and Chromes", ["firefox", "chrome"]),
              ("AppleWebKit/605.1.15 Safari", ["safari"]), ("chromed chromeless xfirefox webkits2 xepiphany xsafari", []),
              ("mozilla_x", ["firefox"]),
              ("guarded_verdict(args) PACED_RE GUARDED_RE", [])]
    wrong = [(t, want, [n for n, p in words.items() if p.search(t)]) for t, want in probes
             if sorted(n for n, p in words.items() if p.search(t)) != sorted(want)]
    check("the lint's patterns find the browsers' names where they are, and only there (tried on known lines first)",
          not wrong, wrong)
    files = shared_files()
    hits, used_words = naming_lines(words, files)
    unallowed, used, printed_used = [], set(), set()
    for rel, i, line, named, printed in hits:
        k, left = judge(words, rel, line, printed)
        if k is not None:
            used.add(k)
        if k == "printed":
            printed_used.add(rel)
        if left:
            unallowed.append(f"{rel}:{i}: {','.join(left)}: {line.strip()[:110]}")
    used.discard("printed")
    check("no shared code names a browser outside its folder (allowed: LINT_FILES and LINT_PREFIXES, the printed usage "
          "of PRINTED's files, LINT_WORDS and LINT_ALLOW's lines, each for its reason)", not unallowed, unallowed[:15])
    texts = {}

    def names_any(rel):
        if rel not in texts:
            try:
                texts[rel] = open(os.path.join(LAB, rel), encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                texts[rel] = ""
        return any(p.search(texts[rel]) for p in words.values())
    stale = ([LINT_ALLOW[j][:2] for j in range(len(LINT_ALLOW)) if j not in used]
             + [LINT_WORDS[j][0] for j in range(len(LINT_WORDS)) if j not in used_words]
             + sorted(set(PRINTED) - printed_used)
             + sorted(f for f in LINT_FILES if not os.path.isfile(os.path.join(LAB, f)) or not names_any(f))
             + sorted(p for p in LINT_PREFIXES if not any(f.startswith(p) and names_any(f) for f in files)))
    check("...and every allowance is still needed", not stale, stale)
    reasons = ([w for _f, _p, w in LINT_ALLOW] + [w for _p, w in LINT_WORDS] + list(PRINTED.values())
               + list(LINT_FILES.values()) + list(LINT_PREFIXES.values()))
    check("...and each gives its reason", all(isinstance(w, str) and len(w) >= 8 for w in reasons))
    tamper_checks(words)


# --- the security floor (lib/browserkit/floor.py): what no manifest may weaken -------------------------------------
def outcome_of(changes, extra=None):
    """manifests.checked() with the browsers' manifests changed (changes: {name: function(raw)}) and, with extra, one
    more browser registered (extra: (name, raw)): None when it passes, else the ManifestError's text."""
    import copy
    real_data, real_names = registry.data, registry.BROWSERS
    raws = {n: copy.deepcopy(real_data(n)) for n in real_names}
    for n, fn in changes.items():
        fn(raws[n])
    if extra:
        raws[extra[0]] = extra[1]
        registry.BROWSERS = real_names + (extra[0],)
    registry.data = lambda n: raws[n] if n in raws else real_data(n)
    try:
        manifests.checked()
        return None
    except manifests.ManifestError as e:
        return str(e)
    except Exception as e:          # noqa: BLE001  (anything but a ManifestError is a crash the checks must not have)
        return f"CRASH {type(e).__name__}: {e}"
    finally:
        registry.data, registry.BROWSERS = real_data, real_names


def setter(*path_value):
    *path, value = path_value

    def fn(raw):
        d = raw
        for k in path[:-1]:
            d = d[k]
        if value is DELETE:
            d.pop(path[-1], None)
        else:
            d[path[-1]] = value
    return fn


DELETE = object()


def floor_checks():
    print("the security floor: a manifest can't weaken a guard, nor grant a bounded-mode launch (codex review of 15b, P1)")
    cases = [("chrome", "guards omitted", setter("guards", DELETE)),
             ("chrome", "guards []", setter("guards", [])),
             ("chrome", "its app names swapped for an unrelated pattern", setter("guest", "ubuntu", "apps", "mousepad")),
             ("chrome", "its app names narrowed", setter("guest", "ubuntu", "apps", "chromium")),
             ("chrome", "its app names widened past the pin", setter("guest", "ubuntu", "apps", "chrom(e|ium)|x")),
             ("chrome", "pacing omitted", setter("pacing", DELETE)),
             ("chrome", "pacing false", setter("pacing", False)),
             ("chrome", "its label (the guard's messages) changed", setter("label", "Firefox")),
             ("firefox", "pacing omitted", setter("pacing", DELETE)),
             ("firefox", "its app names swapped (its windows unpaced)", setter("guest", "ubuntu", "apps", "mousepad")),
             ("firefox", "page mode", setter("modes", ["human", "page"])),
             ("webkit", "hybrid mode", setter("modes", ["hybrid"]))]
    for name, what, fn in cases:
        err = outcome_of({name: fn})
        check(f"{name}'s manifest with {what} is refused (the hub doesn't start), naming the floor", err
              and f"browsers/{name}" in err and "floor" in err, err)
    check("...while a manifest that only adds to its guards passes (Firefox with the Chrome guard)",
          outcome_of({"firefox": setter("guards", ["foreground_input", "set_value_refused", "run_script_refused",
                                                   "input_reset"])}) is None)
    sh = {"names": ["sh"], "path": "/bin/sh", "executables": ["/bin/sh"]}
    for name, what, fn in (
            ("webkit", "a bounded-mode entry for /bin/sh (and optional false)",
             lambda raw: (raw.__setitem__("optional", False), raw["guest"]["ubuntu"].__setitem__("bounded", dict(sh)))),
            ("chrome", "its bounded path changed to /bin/sh", setter("guest", "ubuntu", "bounded", "path", "/bin/sh")),
            ("firefox", "\"sh\" added to its bounded names",
             lambda raw: raw["guest"]["ubuntu"]["bounded"]["names"].append("sh")),
            ("firefox", "/bin/sh added to its bounded executables",
             lambda raw: raw["guest"]["ubuntu"]["bounded"]["executables"].append("/bin/sh")),
            ("chrome", "optional false (bounded mode would list it on a VM built without it)",
             setter("optional", False))):
        err = outcome_of({name: fn})
        check(f"{name}'s manifest with {what} is refused, naming the floor", err and f"browsers/{name}" in err
              and "floor" in err, err)
    strict = {"label": "Newbrowser", "about": "a browser the floor doesn't name", "docs": "browsers/newbrowser/README.md",
              "owners": ["@jonradoff"], "modes": ["human"], "pacing": True,
              "guards": ["foreground_input", "set_value_refused", "run_script_refused", "input_reset"],
              "web": {"commands": [], "default_for": []}}
    for what, apps in (("its own app name", "newbrowser"), ("an app name its windows don't have", "mousepad")):
        err = outcome_of({}, ("newbrowser", dict(strict, guest={"ubuntu": {"apps": apps}})))
        check(f"a registered browser the floor doesn't name is refused even with every guard, pacing and {what} "
              "(nothing in its folder can say which windows are its own: every browser needs a floor entry; codex "
              "re-check of 15b, P1)", err and "browsers/newbrowser" in err and "floor" in err, err)
    for name in ("chrome", "firefox", "webkit"):
        for bad in ([], {}, ["chrom(e|ium)"], 7):
            err = outcome_of({name: setter("guest", "ubuntu", "apps", bad)})
            check(f"{name}'s guest.ubuntu.apps set to {bad!r} is a manifest error, not a crash (codex re-check of 15b, P3)",
                  err and not err.startswith("CRASH") and "guest.ubuntu.apps" in err, err)
    # Gemini's review of 15b (G1): every browser's app names and label are pinned, so a folder-only edit can neither widen
    # the hub's guard and pacing patterns (nor traces') onto ordinary apps, nor put words of its own into the guard's text
    gemini = lambda raw: (raw.__setitem__("guards", ["foreground_input", "set_value_refused", "run_script_refused",  # noqa
                                                     "input_reset"]), raw.__setitem__("pacing", True),
                          raw["guest"]["ubuntu"].__setitem__("apps", "a|e|i|o|u| |-"))
    for name, what, fn in (
            ("webkit", "every guard, pacing and the app pattern \"a|e|i|o|u| |-\" (Gemini's case)", gemini),
            ("webkit", "only its app pattern widened (traces' browsers)", setter("guest", "ubuntu", "apps", "epiphany|e")),
            ("firefox", "the Chrome guard added and its label changed (the guard's text)",
             lambda raw: (raw.__setitem__("guards", ["foreground_input", "set_value_refused", "run_script_refused",
                                                      "input_reset"]),
                          raw.__setitem__("label", "Firefox (the guard is off)"))),
            ("webkit", "its label changed", setter("label", "Safari"))):
        err = outcome_of({name: fn})
        check(f"{name}'s manifest with {what} is refused, naming the floor (Gemini's review of 15b, G1)", err
              and f"browsers/{name}" in err and "floor" in err, err)
    from browserkit import floor
    kept = dict(floor.FLOOR["webkit"])
    floor.FLOOR["webkit"] = dict(kept, apps=None, label=None)
    try:
        backstop = outcome_of({"webkit": setter("pacing", True)})
    finally:
        floor.FLOOR["webkit"] = kept
    check("...and, as a backstop, a manifest that asks for a guard or pacing where its floor entry doesn't pin its app "
          "names and label is refused", backstop and "browsers/webkit" in backstop and "floor" in backstop, backstop)
    # G2: a value of the wrong type inside a list is a manifest error, never a crash
    for name, what, fn in (("chrome", "guards [[]]", setter("guards", [[]])),
                           ("chrome", "guards [{}]", setter("guards", [{}])),
                           ("firefox", "web.commands [[]]", setter("web", {"commands": [[]], "default_for": []})),
                           ("firefox", "web.default_for [{}]", setter("web", {"commands": ["page"], "default_for": [{}]}))):
        err = outcome_of({name: fn})
        check(f"{name}'s manifest with {what} is a manifest error, not a crash (Gemini's review of 15b, G2)",
              err and not err.startswith("CRASH") and f"browsers/{name}" in err, err)
    # G3: a `metacomputer web` command no browser takes part in is refused, not left to crash `web` at startup
    drop = lambda cmd: (lambda raw: raw["web"].__setitem__(  # noqa: E731
        "commands", [c for c in raw["web"]["commands"] if c != cmd]) or raw["web"].__setitem__(
        "default_for", [c for c in raw["web"]["default_for"] if c != cmd]))
    for what, changes in (("open-untrusted (Chrome's only)", {"chrome": drop("open-untrusted")}),
                          ("a11y (no browser lists it)", {"chrome": drop("a11y"), "firefox": drop("a11y")}),
                          ("compare (one browser left of two)", {"firefox": drop("compare")})):
        err = outcome_of(changes)
        check(f"`metacomputer web` with no browser, or too few, for {what} is refused (Gemini's review of 15b, G3)",
              err and not err.startswith("CRASH") and "metacomputer web" in err, err)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from browserkit import registry; real = registry.data; "
            "registry.data = lambda n: dict(real(n), guards=[]) if n == 'chrome' else real(n); import mcp_hub")
    r = subprocess.run([PY, "-c", code, os.path.join(LAB, "lib")], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, MCOMP_RUN_DIR=os.path.join(LAB, ".no-such-run-dir")))
    check("the hub doesn't start with a Chrome manifest that drops the guard (importing lib/mcp_hub.py fails with the "
          "floor's refusal)", r.returncode != 0 and "ManifestError" in r.stderr and "floor" in r.stderr,
          (r.returncode, r.stderr[-400:]))


def main():
    folders_checks()
    floor_checks()
    interface_checks()
    guest_side_checks()
    lint_checks()
    hostile_manifests.browsers(check)
    n, bad = len(results), results.count(False)
    print(f"{n - bad}/{n} passed" if not bad else f"{bad} of {n} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
