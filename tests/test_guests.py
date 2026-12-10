#!/usr/bin/env python3
"""The guest operating systems' packages (guests/README.md). No VM.

- Each registered folder has what a guest's folder holds and a sound manifest (lib/guestkit/manifests.py check), the
  parts its manifest names are there, and a hostile manifest is refused, naming the field.
- What's made from the manifests is current (scripts/gen-guests.py --check: docs/guests.md, lib/guestkit/guests.sh,
  bin/metacomputer's usage lines, CODEOWNERS).
- A guest's bash (build.sh), sourced, runs nothing: it only makes functions of its own (gs_NAME_...).
- The shared code takes the guest's words and parts from it: the build checks, the status rows, the hub's
  instructions, the event watcher's health, the first-boot data a provider's VM gets, what a VM's guest is built from.
- No shared code names a guest operating system (guest_words, against what's allowed: LINT_FILES, LINT_WORDS and
  LINT_ALLOW, each for its reason).
- macOS's own steps that no VM test reaches yet (macos_checks, macos_root_checks): their order and their
  commands' shape.

  python3 tests/test_guests.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
from guestkit import manifests, registry  # noqa: E402
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[:400]})" if detail and not cond else ""), flush=True)
    if not cond:
        FAILS.append(name)


# --- the folders and their manifests -----------------------------------------------------------------------------
def problems_with(changes, name=None):
    """check()'s problems for the default guest's manifest with CHANGES ({key: value}, None deletes) for a moment."""
    name = name or registry.DEFAULT
    real = registry.data(name)
    try:
        raw = dict(real)
        for k, v in changes.items():
            if v is None:
                raw.pop(k, None)
            else:
                raw[k] = v
        registry._JSON[name] = raw
        return manifests.check(name)
    finally:
        registry._JSON[name] = real


def packages():
    print("guest packages (guests/<name>/)")
    check("the registry is an explicit list, in lib/guestkit/registry.py, of names that are folders here, and DEFAULT is "
          "one of them", isinstance(registry.GUESTS, tuple) and registry.GUESTS
          and len(set(registry.GUESTS)) == len(registry.GUESTS) and registry.DEFAULT in registry.GUESTS
          and all(os.path.isdir(os.path.join(LAB, "guests", n)) for n in registry.GUESTS), registry.GUESTS)
    folders = sorted(d for d in os.listdir(os.path.join(LAB, "guests"))
                     if os.path.isdir(os.path.join(LAB, "guests", d)) and d != "__pycache__")
    check("...and every folder in guests/ is registered (a folder isn't used by being there)",
          folders == sorted(registry.GUESTS), folders)
    check("a computer runs the guest its settings name (GUEST), else the default (registry.of_computer, of_env)",
          registry.of_computer({"VM_NAME": "x", "PLACE": "server"}) == registry.DEFAULT == registry.of_computer()
          and all(registry.of_computer({"GUEST": n}) == n for n in registry.GUESTS)
          and registry.of_env({"MCOMP_GUEST": registry.GUESTS[-1]}) == registry.GUESTS[-1]
          and registry.of_env({}) == registry.DEFAULT)
    refused = []
    for bad in ("plan9", "Ubuntu", "../ubuntu", "ubuntu "):
        try:
            registry.of_computer({"GUEST": bad})
        except ValueError:
            refused.append(bad)
    check("...and a GUEST this checkout doesn't have is refused, never taken for another guest", len(refused) == 4,
          refused)
    need = ("manifest.json", "README.md")
    missing = [f"{n}/{f}" for n in registry.GUESTS for f in need if not os.path.isfile(os.path.join(LAB, "guests", n, f))]
    check("each guest's folder has its manifest and its page", not missing, missing)
    bad = {n: manifests.check(n) for n in registry.GUESTS if manifests.check(n)}
    check("each guest's manifest is sound (lib/guestkit/manifests.py check)", not bad, bad)
    gone = {n: manifests.missing_parts(n) for n in registry.GUESTS if manifests.missing_parts(n)}
    check("...the parts it names are in its folder (its payload, setup, finalize, bootstrap, firewall, inspect), and "
          "the programs it says it provides are in its payload", not gone, gone)
    check("...two guests never claim one label or codename", not manifests.conflicts(), manifests.conflicts())
    hostile = {
        "an unknown key": {"nope": 1},
        "a missing label": {"label": None},
        "a label with a line break": {"label": "Ubuntu\n$(touch x)"},
        "a package pattern with a command": {"package_name": "^$(touch x)$"},
        "a package pattern that isn't one": {"package_name": "^[a-z$"},
        "a package pattern with a quote": {"package_name": "^a'b$"},
        "a part outside its folder": {"parts": dict(manifests.manifest(registry.DEFAULT)["parts"], inspect="../../x.py")},
        "a part with a space": {"parts": dict(manifests.manifest(registry.DEFAULT)["parts"], inspect="a b.py")},
        "a status key that isn't one": {"health": dict(manifests.manifest(registry.DEFAULT)["health"], build=["x y"])},
        "a not-ready text with a brace": {"health": dict(manifests.manifest(registry.DEFAULT)["health"],
                                                         not_ready="{vm}")},
        "an owner that isn't a GitHub name": {"owners": ["jon"]},
        "a family it doesn't know": {"family": "plan9"},
        "an architecture it doesn't know": {"arch": ["riscv"]},
        "an article that isn't one": {"article": "the"},
        "a provided part without its kind": {"provides": dict(manifests.manifest(registry.DEFAULT)["provides"],
                                                              recorder={"about": "x"})},
        "a setting that isn't a name": {"settings": ["UBUNTU IMAGE"]},
        "a word with a line break": {"words": ["x\ny"]},
        "a word of four words": {"words": ["a b c d"]},
        "a host word that isn't its name or label": {"host_words": ["linux"]},
        "a running limit that isn't a number": {"max_running": "2"},
        "a feature it doesn't know": {"features": ["teleport"]},
        "a boot command with a quote": {"boot_id": "cat '/proc/x'"},
        "a session command with a semicolon": {"session_ready": "true; touch x"},
        "a health note with a backtick": {"health_note": "run `x`"},
        "homes that aren't a folder": {"homes": "home"},
        "a command with a quote": {"arch_command": "dpkg '--print-architecture'"},
        "handoff words without the event's action": {"handoff": {"live_view": "its window"}},
        "handoff words with a brace": {"handoff": {"live_view": "{vm}'s window", "action": "open it"}},
        "handoff words on two lines": {"handoff": {"live_view": "its\nwindow", "action": "open it"}},
        "approval steps, four of them": {"handoff": {"live_view": "w", "action": "a",
                                                     "approval": {"steps": ["1", "2", "3", "4"], "action": "x"}}},
        "approval steps without their action": {"handoff": {"live_view": "w", "action": "a",
                                                            "approval": {"steps": ["1"]}}},
        "approval steps that aren't a list": {"handoff": {"live_view": "w", "action": "a",
                                                          "approval": {"steps": "1", "action": "x"}}},
        "approval words with a brace": {"handoff": {"live_view": "w", "action": "a",
                                                    "approval": {"steps": ["{cmd}"], "action": "x"}}},
    }
    got = {k: problems_with(v) for k, v in hostile.items()}
    check("...and a hostile or broken manifest is refused, each problem naming its field",
          all(got.values()), {k: v for k, v in got.items() if not v})
    r = subprocess.run([sys.executable, os.path.join(LAB, "scripts", "gen-guests.py"), "--check"],
                       capture_output=True, text=True, timeout=60)
    check("what's made from the manifests is current: docs/guests.md, lib/guestkit/guests.sh, bin/metacomputer's usage "
          "lines and CODEOWNERS (scripts/gen-guests.py --check)", r.returncode == 0, r.stdout + r.stderr)
    owners = open(os.path.join(LAB, ".github", "CODEOWNERS")).read().splitlines()
    check("CODEOWNERS has each guest's folder, with its owners", all(
        f"/guests/{n}/ {' '.join(manifests.manifest(n)['owners'])}" in owners for n in registry.GUESTS))
    sys.path.insert(0, os.path.join(LAB, "scripts"))
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_guests_for_test", os.path.join(LAB, "scripts", "gen-guests.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    real = registry.data(registry.DEFAULT)
    try:
        registry._JSON[registry.DEFAULT] = dict(real, label="Ubuntu\n$(touch x)")
        refused = False
        try:
            gen.wanted()
        except ValueError as e:
            refused = "label" in str(e)
    finally:
        registry._JSON[registry.DEFAULT] = real
    check("...and gen-guests.py writes nothing from a manifest that fails its checks (it names the field)", refused)
    # Gemini CLI loads the repository's root as its extension (gemini-extension.json): guests/ is none of its folders.
    check("guests/ isn't a folder Gemini CLI would load as the extension's own (commands, hooks, agents, policies, "
          "skills)", "guests" not in ("commands", "hooks", "agents", "policies", "skills"))


def bash_hooks():
    print("\na guest's own steps (guests/<name>/build.sh)")
    for n in registry.GUESTS:
        if not registry.has(n, "build.sh"):
            continue
        src = os.path.join(LAB, "guests", n, "build.sh")
        r = subprocess.run(["/bin/bash", "-c", '. "$1"; declare -F', "_", src], capture_output=True, text=True,
                           timeout=30, env={"PATH": "/usr/bin:/bin"})
        made = [ln.split()[-1] for ln in r.stdout.splitlines()]
        tr = subprocess.run(["/bin/bash", "-c", 'set -x; . "$1"', "_", src], capture_output=True, text=True, timeout=30,
                            env={"PATH": "/usr/bin:/bin"})
        ran = [ln for ln in tr.stderr.splitlines() if ln.strip() and not ln.startswith("+ . ")]
        check(f"{n}: sourced, it runs nothing and makes only functions of its own (gs_{n}_...)",
              r.returncode == 0 and tr.returncode == 0 and not ran and made
              and all(f.startswith(f"gs_{n}_") for f in made), (ran, made))
        lib = open(os.path.join(LAB, "scripts", "lib.sh")).read()
        used = sorted(set(re.findall(r"mc_gs_run ([a-z_]+)", "".join(
            open(os.path.join(LAB, p)).read() for p in ("scripts/build-vm.sh", "scripts/fetch-artifacts.sh")))))
        check(f"{n}: it brings every hook the build scripts run (mc_gs_run: {', '.join(used)})",
              used and all(f"gs_{n}_{h}" in made for h in used) and "mc_gs_run()" in lib, used)


def shared_parts():
    print("\nthe shared code reads the guest's words and parts")
    d = registry.DEFAULT
    m = manifests.manifest(d)
    import mcp_hub
    import mcp_lazy
    import events
    import update
    check("the hub's instructions and its off message say the guest's words (an isolated ... desktop VM; ... VM, not "
          "the user's Mac)", f"an isolated {manifests.described(d)} desktop VM on the Mac" in mcp_hub.IDENTITY
          and f"({'This is the virtual computer'}, {manifests.vm_words(d)}, not the user's Mac.)" in mcp_hub.OFF_MSG
          and manifests.vm_words(d) in mcp_lazy.NO_HUB, mcp_hub.IDENTITY[:160])
    check("the event watcher's not-ready message names the guest's parts (health.not_ready)",
          f"({m['health']['not_ready']})." in events.HEALTH_TEXT["not_ready"][1], events.HEALTH_TEXT["not_ready"])
    check("what a VM's guest is built from: its payload (parts.provision), the build and the guest's steps, and its "
          "settings among every guest's", all(k in update.GUEST_KEYS for k in m["settings"])
          and f"guests/{d}/build.sh" in update.GUEST_FILES and "scripts/build-vm.sh" in update.GUEST_FILES,
          (update.GUEST_KEYS, update.GUEST_FILES))
    src = open(os.path.join(LAB, "lib", "update.py")).read()
    check("...the digest walks the guest's payload folder and the sources its build compiles into it (the manifest's "
          "compiled part; the computer's guest: MCOMP_GUEST)",
          'for key in ("provision", "compiled"):' in src and 'root = _guest_manifests.part(_GUEST, key)' in src
          and "_GUEST = _guests.of_env()" in src)
    import importlib
    digests = {}
    for g in registry.GUESTS:
        old_env = os.environ.get("MCOMP_GUEST")
        os.environ["MCOMP_GUEST"] = g
        try:
            upd = importlib.reload(update)
            base = upd.guest_digest({})
            comp = manifests.part(g, "compiled")
            if comp:
                f = sorted(os.path.join(d, n) for d, _ds, ns in os.walk(comp) for n in ns)[0]
                real = upd.sha_file
                upd.sha_file = lambda p, _f=f, _r=real: "changed" if p == _f else _r(p)
                try:
                    digests[g] = (base, upd.guest_digest({}))
                finally:
                    upd.sha_file = real
            else:
                digests[g] = (base, None)
        finally:
            if old_env is None:
                os.environ.pop("MCOMP_GUEST", None)
            else:
                os.environ["MCOMP_GUEST"] = old_env
    importlib.reload(update)
    check("...a change to a guest's compiled sources changes its digest (update then says a rebuild would add it); a "
          "guest without them has none to walk",
          all(after is None or after != base for base, after in digests.values())
          and any(after is not None for _b, after in digests.values()), digests)
    from cloud import guest as cloud_guest
    keys = {k: "ssh-ed25519 " + "A" * 68 + f" {k}" for k in ("ops", "mcp", "view", "admin")}
    host = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----"
    ud = cloud_guest.user_data("box", host, "ssh-ed25519 " + "B" * 68, keys, "#!/bin/bash\n", "#!/bin/sh\n")
    gmod = registry.hooks(d, "guest")
    ud2 = gmod.user_data(cloud_guest, "box", host, "ssh-ed25519 " + "B" * 68, keys, "#!/bin/bash\n", "#!/bin/sh\n")
    check("a provider's VM's first-boot data is its guest's (guests/<os>/guest.py user_data, given lib/cloud/guest.py "
          "as G)", ud == ud2 and ud.startswith("#cloud-config"), ud[:80])
    real_hooks = registry.hooks
    try:
        registry.hooks = lambda n, p: None
        try:
            cloud_guest.user_data("box", host, "ssh-ed25519 " + "B" * 68, keys, "#!/bin/bash\n", "#!/bin/sh\n")
            refused = False
        except ValueError as e:
            refused = "no first-boot data" in str(e)
    finally:
        registry.hooks = real_hooks
    check("...and a guest without one is refused, never given another's", refused)
    mc = open(os.path.join(LAB, "bin", "metacomputer")).read()
    check("metacomputer status's desktop, accessibility and live-view rows are the guest's (health)",
          'gman = gm.manifest(guests.of_env())' in mc and 'rows = gman["health"]' in mc and "row('desktop')" in mc
          and "row('accessibility')" in mc and "row('live_view')" in mc)
    for script in ("scripts/build-vm.sh", "scripts/remote-build.sh"):
        s = open(os.path.join(LAB, script)).read()
        check(f"{script}: the payload, finalize and the readiness checks are the guest's (mc_guest payload, finalize, "
              "build_checks)", '"$LAB_ROOT/$(mc_guest payload)/."' in s + open(os.path.join(LAB, "guests", d, "build.sh")).read()
              and '"$LAB_ROOT/$(mc_guest finalize)"' in s and "$(mc_guest build_checks)" in s
              and "for k in sys.argv[2:]:" in s)


# --- no shared code names a guest ----------------------------------------------------------------------------------
# Where shared code is: everything that runs on this Mac but the guests' folders and their framework (lib/guestkit),
# with the event sinks', the agents' and the bench harness's code, and the host tools' sources. Not in it: the guests'
# folders (guests/<os>/), the providers' (their computers run the default guest today, and their images and bootstraps
# say which; a provider's manifest gains the guests it offers with plan item 22), tests (each guest's checks name it),
# docs and config (people's pages and settings), the vault (Swift), the distribution folders (plugin/, agent-plugin/,
# .agents/: made by scripts/sync-plugin.py and kept byte for byte), and bench's tasks, results and guest side
# (bench/tasks*, bench/runs, bench/guest: the default guest's apps and what ran on it).
SHARED = ("bin", "scripts", "lib", "install.sh", "get.sh", "sinks", "bench", "coding-agents", "tools", "payments")
NOT_SHARED = ("lib/guestkit/", "bench/guest/", "bench/tasks/", "bench/tasks-lessons/", "bench/runs/")
# Whole files allowed, each for its reason.
LINT_FILES = {
    "coding-agents/listing.json": "the listing's words for people, one source for every channel (lib/agentkit/listing.py): "
                                  "they say which systems the computers run, as a channel's listing must",
    "get.sh": "the one-line installer: it runs before any checkout exists, so it can't read a manifest, and plugin/get.sh "
              "is its byte copy (the plugin's folder is kept byte for byte)",
}
# Pieces allowed anywhere in shared code, each for its reason: taken out of a line before it's looked at.
LINT_WORDS = [
    ("ubuntu-vm", "your own server's adapter (`PROVIDER=ubuntu-vm` in a computer's settings, lib/cloud/ubuntu_vm.py): a "
                  "settings value and a provider's name, not the guest; renaming it would change the settings"),
    ("ubuntu_vm", "the module of that adapter (lib/cloud/ubuntu_vm.py), imported by the providers' packages"),
]
# Lines allowed, by file and a piece of the line, each for its reason. An entry that matches nothing fails, so a line
# that's gone doesn't keep its permission.
USAGE = "usage text (its --help prints these comment lines as they are): the steps of the default guest's build"
LINT_ALLOW = [
    ("bin/metacomputer", "# metacomputer: lifecycle for a disposable Ubuntu 24.04 ARM64 XFCE desktop (Lume VM)",
     "usage text (`metacomputer help` prints it as it is), written from the default guest's manifest by "
     "scripts/gen-guests.py (checked current)"),
    ("bin/metacomputer", "a computer elsewhere, an Ubuntu 24.04 VM reached over SSH (docs/remote.md): your",
     "usage text, written from the default guest's manifest, as above"),
    ("scripts/build-vm.sh", "#   official Ubuntu 24.04 arm64 cloud image -> raw Lume disk -> cloud-init seed", USAGE),
    ("scripts/build-vm.sh", "#   (users, SSH keys, pinned host key, payload) -> first boot provisions XFCE,", USAGE),
    ("scripts/build-vm.sh", "#   AT-SPI, apps and Cua Driver -> reboot into the desktop -> verify ->", USAGE),
    ("scripts/build-vm.sh", "#   finalize (narrow sudo, cloud-init off) -> stop -> clone the baseline.", USAGE),
    ("scripts/remote-build.sh", "# Set up a computer reached over SSH (docs/remote.md): an Ubuntu 24.04 VM that a provider makes or your own server", USAGE),
    ("scripts/remote-build.sh", "#   1. a provider's: its keys and host key made here, then its instance, whose cloud-init runs bootstrap.sh;", USAGE),
    ("scripts/remote-build.sh", "#   2. the payload (guests/ubuntu/provision, guests/ubuntu/remote, Cua Driver's build for its architecture, the APT", USAGE),
    ("scripts/remote-build.sh", "#      narrowed to metacomputer-admin, cloud-init off).", USAGE),
    ("scripts/fetch-artifacts.sh", "#   - Ubuntu 24.04 arm64 cloud image: SHA256SUMS signed by Ubuntu's cloud-image", USAGE),
    ("scripts/fetch-artifacts.sh", "#   - Mozilla (and Google) APT signing keys: fingerprints pinned in config/defaults.env;", USAGE),
    ("scripts/fetch-artifacts.sh", "#     Driver's Linux build for that architecture (pinned, cross-checked as above) and the APT keys; no Ubuntu image", USAGE),
    ("scripts/build-tools.sh", "#   qcow2raw   converts Ubuntu's qcow2 cloud image to the raw disk Lume boots",
     "usage text (its --help prints it as it is): what the host tool it builds is for"),
    ("scripts/pin-gpg-key.sh", "# Why: a vendor's key file can hold several keys, and APT trusts every key in the",
     "usage text (its --help prints it as it is): why a downloaded keyring is cut to its one pinned key"),
    ("tools/qcow2raw/main.go", "// qcow2raw converts a qcow2 disk image (Ubuntu's cloud image) into a sparse",
     "the host tool's own comment: editing its source changes the hash its build is pinned by (scripts/build-tools.sh)"),
    ("scripts/check-public.allow", "# Not emails: OpenSSH key type names (guests/ubuntu/provision/rootfs/usr/local/sbin/metacomputer-admin)",
     "the publish check's allowlist says which file its entries come from: a path in the guest's folder"),
    ("scripts/check-public.sh", '"runner", "linuxbrew", "ubuntu", "vscode", "node"]',
     "the publish check's home folders that belong to no one (the default user of cloud images), not the guest"),
    ("scripts/vendor-driver-skill.py", '"description: \\"Detailed Cua Driver {ver} guidance for operating metacomputer\'s virtual computers (Ubuntu or macOS "',
     "the vendored driver skill's description: a listing text every channel carries, which names the computers' "
     "systems as the listing's words do (lib/agentkit/listing.py KEPT)"),
    ("lib/hidden_text.py", 'NO_WEB_APP_RE = re.compile(r"libreoffice|soffice|calculator|mousepad|thunar|xfce|xfdesktop|inkscape|audacity|"',
     "the hub's hidden-text guard's apps that hold no web pages: a guard, unchanged by the guest packages"),
    ("lib/hubguards/coordinate.py", "foreground press or an AT-SPI hit, and desktop pixels aren't checked at all. So",
     "the hub's coordinate guard (its module's docstring since item 28; before, a comment in lib/mcp_hub.py): "
     "unchanged by the guest packages"),
    ("lib/browser_tools.py", 'ATSPI_ROLE = {"push button": "button", "toggle button": "button", "link": "link", "entry": "textbox",',
     "browser code (plan item 15b's): its table of the accessibility tree's roles, unchanged by the guest packages (Firefox's "
     "reading of it is in browsers/firefox/browser.py now)"),
    ("lib/liveview.py", 'if manager != "Aqua":',
     "the Mac's own screen session (launchctl managername), not the guest: Aqua is also the name of the session macOS "
     "gives the person at a Mac's screen"),
    ("lib/learn_mine.py", '("Terminal", None, ("xfce4-term",)),',
     "learn's one table of apps by the names the driver reports, for sessions on any computer: the default guest's "
     "terminal among them (apps as packages are a later item)"),
    ("lib/learn_mine.py", '("Desktop", None, ("xfdesktop", "xfce4-panel", "xfce4-pa", "xfce4-appfinder", "xfce4-session")),',
     "learn's table of apps, as above: the default guest's desktop programs"),
    ("lib/vm_claude_guest.sh", "command -v xfce4-terminal >/dev/null 2>&1 || { field viewer no-terminal; return 10; }",
     "the guest half of `metacomputer claude`, sent to the VM as it is: the terminal it opens is the default guest's "
     "(a macOS guest's viewer is plan item 16's)"),
    ("lib/vm_claude_guest.sh", 'setsid -f xfce4-terminal --disable-server --maximize --title "Claude in the metacomputer ($SESSION)"',
     "the guest half of `metacomputer claude`, as above"),
    ("lib/vm_claude_guest.sh", '(nohup xfce4-terminal --disable-server --maximize --title "Claude in the metacomputer ($SESSION)"',
     "the guest half of `metacomputer claude`, as above"),
    ("lib/vm_shell_guest.py", "- desktop: load the XFCE session's environment (DISPLAY, XAUTHORITY, the",
     "the guest half of `metacomputer sh`, sent to the VM byte for byte: its docstring says whose session it loads"),
    ("bench/bench.py", '"then mkdir -p lodeb && (cd lodeb && apt-get download libreoffice-calc libreoffice-uiconfig-calc >/dev/null); fi; "',
     "a bench task's setup, run in the default guest (bench's tasks are its apps': bench/tasks)"),
]


def guest_words():
    """{guest: a pattern for the words that name it}: its manifest's words (lib/guestkit/manifests.py words: its name,
    label, codename, desktop, display, accessibility service, first-boot program, package tool and the rest), in any
    case, each as a whole word (letters and digits around it don't count; an underscore does, so UBUNTU_IMAGE names
    ubuntu)."""
    out = {}
    for n in registry.GUESTS:
        alts = [re.escape(w) for w in sorted(manifests.words(n), key=lambda w: (-len(w), w))]
        out[n] = re.compile(r"(?<![A-Za-z0-9])(?i:" + "|".join(alts) + r")(?![A-Za-z0-9])")
    return out


def shared_files():
    out = []
    for top in SHARED:
        full = os.path.join(LAB, top)
        if os.path.isfile(full):
            out.append(top)
            continue
        for d, ds, fs in os.walk(full):
            ds[:] = sorted(x for x in ds if x != "__pycache__")
            out += [os.path.relpath(os.path.join(d, f), LAB) for f in sorted(fs)]
    return [f for f in out if not f.startswith(NOT_SHARED)]


def _read_text(rel):
    with open(os.path.join(LAB, rel), encoding="utf-8") as f:
        return f.read()


def strip_words(line):
    for w, _why in LINT_WORDS:
        line = line.replace(w, "")
    return line


def naming_lines(words, files, read=_read_text):
    """[(file, line number, line, guests it names)] of the shared files, less the allowed files. A file that isn't
    UTF-8 text is a hit of its own (never skipped: it could hide anything from a UTF-8 read); a binary one isn't text."""
    hits = []
    for rel in files:
        if rel in LINT_FILES:
            continue
        try:
            text = read(rel)
        except UnicodeDecodeError:
            hits.append((rel, 1, "", ["a shared file that isn't UTF-8 text, so the lint can't read it"]))
            continue
        except OSError:
            continue
        for i, line in enumerate(text.split("\n"), 1):
            named = [n for n, p in words.items() if p.search(strip_words(line))]
            if named:
                hits.append((rel, i, line, named))
    return hits


def allowed_index(rel, line, words):
    """The LINT_ALLOW entry that allows this line, or None: its file, its piece in the line, and nothing else on the
    line naming a guest once the piece is taken out (a piece allows only itself, never code beside it)."""
    for j, (f, piece, _why) in enumerate(LINT_ALLOW):
        if f == rel and piece in line and not any(p.search(strip_words(line.replace(piece, "", 1))) for p in words.values()):
            return j
    return None


def lint():
    print("\nno shared code names a guest operating system")
    words = guest_words()
    probes = {"UBUNTU_IMAGE=x": {"ubuntu"}, "an Ubuntu VM": {"ubuntu"}, "XFCE session ready": {"ubuntu"},
              "xfce4-terminal --maximize": {"ubuntu"}, "apt-get install -y": {"ubuntu"}, "the AT-SPI bus": {"ubuntu"},
              "dpkg --print-architecture": {"ubuntu"}, "cloud-init status": {"ubuntu"}, "LightDM autologin": {"ubuntu"},
              "noble's image": {"ubuntu"}, "Xvfb :1": {"ubuntu"},
              "the adapter's chapter": set(), "aptitude": set(), "cloud-initiative": set(), "PROVIDER=ubuntu-vm": set(),
              "from .ubuntu_vm import": set(), "class UbuntuVM": set(), "xorgs": set()}
    seen = {t: {n for n, p in words.items() if p.search(strip_words(t))} for t in probes}
    check("the lint's pattern finds a guest's words and nothing else (tried on known lines first)", seen == probes, seen)
    files = shared_files()
    check("...it reads the shared code (bin/metacomputer, scripts/build-vm.sh, scripts/remote-build.sh, scripts/lib.sh, "
          "lib/remote.py, lib/mcp_hub.py, lib/cloud/ubuntu_vm.py among them), and not the guests' folders",
          all(f in files for f in ("bin/metacomputer", "scripts/build-vm.sh", "scripts/remote-build.sh", "scripts/lib.sh",
                                   "scripts/vm-commands.sh", "scripts/fetch-artifacts.sh", "lib/remote.py",
                                   "lib/mcp_hub.py", "lib/cloud/ubuntu_vm.py", "lib/cloud/guest.py", "install.sh"))
          and len(files) > 100 and not any(f.startswith(("guests/", "lib/guestkit/")) for f in files), len(files))

    def latin1(rel):
        raise UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "invalid start byte")
    got = naming_lines(words, ["lib/latin1.py"], read=latin1)
    check("...a shared file that isn't UTF-8 is a hit, never skipped", len(got) == 1 and "isn't UTF-8" in got[0][3][0],
          got)
    f0, piece0, _w = LINT_ALLOW[0]
    sneaky = piece0 + "  # apt-get install evil"
    check("...an allowed line's piece allows only itself: a guest's word beside it on the same line isn't allowed",
          allowed_index(f0, piece0, words) is not None and allowed_index(f0, sneaky, words) is None, (piece0, sneaky))
    hits = naming_lines(words, files)
    used, unallowed = set(), []
    for rel, i, line, named in hits:
        k = allowed_index(rel, line, words)
        if k is None:
            unallowed.append(f"{rel}:{i}: {line.strip()[:140]} ({', '.join(named)})")
        else:
            used.add(k)
    check("no shared code names a guest operating system outside its folder (allowed: the framework, LINT_FILES, "
          "LINT_WORDS and LINT_ALLOW's lines, each for its reason)", not unallowed, unallowed)
    stale = [LINT_ALLOW[j][:2] for j in range(len(LINT_ALLOW)) if j not in used]
    check("...and every allowed line is still there (a permission goes with its line)", not stale, stale)
    check("...each allowed line, word and file says why", all(len(why) >= 15 for _f, _p, why in LINT_ALLOW)
          and all(len(why) >= 15 for _w, why in LINT_WORDS) and all(len(why) >= 15 for why in LINT_FILES.values()))


# --- macOS: what its steps do, in order, without a VM (guests/macos/cli.sh) ----------------------------------------
def macos_src():
    return open(os.path.join(LAB, "guests", "macos", "cli.sh")).read()


def macos_body(src, fn):
    """One function's body in guests/macos/cli.sh (from its line to its closing brace at the start of a line)."""
    i = src.index(f"\n{fn}() {{")
    return src[i:src.index("\n}\n", i)]


def macos_checks():
    print("\nmacOS: the approved mark, after the baseline")
    src = macos_src()
    mark = 'date -u +%Y-%m-%dT%H:%M:%SZ > "$(gs_macos_approved_marker "$RUN_DIR")"'
    a = macos_body(src, "gs_macos_after_setup")
    take = a.find("do_baseline --yes --override")
    check("macos approve drops an earlier approved mark before it stops the VM, and writes its own only after the "
          "baseline is taken (a failed one dies first)",
          a.count(mark) == 1 and 0 < a.find('rm -f "$(gs_macos_approved_marker "$RUN_DIR")"') < a.find("vm_stop")
          and 0 < take < a.index(mark) and "|| die" in a[take:a.index(mark)], a[:600])
    c = macos_body(src, "gs_macos_clone_from")
    check("...and a copy (vm create --from) gets its mark only after its baseline's clone",
          c.count(mark) == 1 and 0 < c.find('clone "$VM_NAME" "$BASELINE_NAME"') < c.index(mark))
    check("...whose consents are checked before its baseline is taken (a copy without them gets none), and the "
          "Mac's copy of its private host key is gone before that check",
          0 < c.find('rm -f "${SSH_DIR:?}/hostkey"') < c.find('[ "$a$r$c" = yesyesyes ] || die') < c.find("vm_stop")
          < c.find('clone "$VM_NAME" "$BASELINE_NAME"'), c[-900:])
    check("...and gets its source's build record (the same guest, built by the same version: list's OS, update), "
          "copied without following a link", 0 < c.index(mark) < c.find('cp "$s_run/vm-build.json"')
          and '[ ! -L "$s_run/vm-build.json" ]' in c, c[-700:])


def os_record_checks():
    print("\nwhat a computer runs: the build's record, and status's rows")
    with tempfile.TemporaryDirectory() as td:
        status = os.path.join(td, "gs.json")
        out = {}
        for g, said in (("macos", {"os_version": "27.2.1", "os_build": "26B131"}),
                        ("macos", {"os_version": "27.2.1; rm -rf ~", "os_build": "26B131"}),
                        ("ubuntu", {})):
            json.dump(said, open(status, "w"))
            rd = os.path.join(td, f"run-{len(out)}")
            os.makedirs(rd)
            r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "update.py"), "_record-build", rd, "d" * 64, status],
                               capture_output=True, text=True, timeout=60, env=dict(os.environ, MCOMP_GUEST=g))
            rec = json.load(open(os.path.join(rd, "vm-build.json"))) if r.returncode == 0 else {}
            from guestkit import about
            out[len(out)] = (rec, about.of(g, rd, "local"))
    (a, aa), (b, bb), (c, cc) = out[0], out[1], out[2]
    mv = manifests.manifest("macos")["version"]
    check("update.py _record-build RUN_DIR DIGEST STATUS: the record says which OS the guest runs, the version and "
          "build its status reported (os_reported), and the arch (this Mac's); lib/guestkit/about.py reads them back",
          (a.get("os"), a.get("os_version"), a.get("os_build"), a.get("os_reported"), a.get("arch")) ==
          ("macos", "27.2.1", "26B131", True, "arm64") and a.get("guest") == "d" * 64
          and (aa["os_version"], aa["os_build"], aa["os_from"]) == ("27.2.1", "26B131", "guest"), (a, aa))
    check("...a version that isn't one is left out (the release instead, never the guest's words)",
          b.get("os_version") == mv and "os_reported" not in b and "os_build" not in b
          and (bb["os_version"], bb["os_from"]) == (mv, "release"), (b, bb))
    check("...and a guest whose status says none (the default guest's) gets its release",
          (c.get("os"), c.get("os_version")) == ("ubuntu", manifests.manifest("ubuntu")["version"])
          and cc["os_from"] == "release", (c, cc))



# guests/macos/cli.sh sourced by /bin/bash with stand-ins: gssh records each call's words and standard input, and
# answers as the VM would (SUDO_FAIL: sudo refuses; ID_PRESENT: the account is there; NO_PW: no Keychain item).
MACOS_HARNESS = r"""
set -u
LOG="$1"; FN="$2"
. guests/macos/cli.sh
mc_gs_load() { :; }
gs_macos_password() { echo apple-banana-cherry-delta-42; }
gs_macos_admin_password() { [ "${NO_PW:-0}" = 1 ] && return 1; echo ADMIN-SECRET-PW; }
die() { echo "DIE: $*" >&2; exit 3; }
say() { echo "SAY: $*"; }; ok() { echo "OK: $*"; }; warn() { echo "WARN: $*"; }
term_safe() { cat; }
VM_NAME=mctest-x
gssh() {
  local input; input="$(cat)"
  printf 'ARGV %s\n' "$*" >> "$LOG"
  printf 'STDIN %s\n' "$(printf '%s' "$input" | tr '\n' '|')" >> "$LOG"
  case "$*" in
    *"sudo -S"*) if [ "${SUDO_FAIL:-0}" = 1 ]; then echo "Sorry, try again."; return 1; fi; return 0 ;;
    "admin id "*) [ "${ID_PRESENT:-1}" = 1 ]; return ;;
    *checkmember*) return 1 ;;
    *) return 0 ;;
  esac
}
"$FN" < /dev/null
"""


def macos_root_run(fn, **env):
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        e = {k: v for k, v in os.environ.items() if k not in ("SUDO_FAIL", "ID_PRESENT", "NO_PW")}
        e.update({k: str(v) for k, v in env.items()})
        r = subprocess.run(["/bin/bash", "-c", MACOS_HARNESS, "harness", log, fn], cwd=LAB, env=e,
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        lines = open(log).read().splitlines()
    calls = [(a[5:], b[6:]) for a, b in zip(lines[0::2], lines[1::2])]
    return r, calls


def macos_root_checks():
    print("\nmacOS: root after the build goes through the setup admin's sudo, with its password on stdin")
    src = macos_src()
    check("no `sudo -n` left in guests/macos/cli.sh (finalize.sh's narrowed sudo refuses it)", "sudo -n" not in src)
    r, calls = macos_root_run("gs_macos_approver_make")
    sudo = [c for c in calls if "sudo -S -p ''" in c[0]]
    check("--setup-help none: the one-time account is made as root through `sudo -S -p ''`, the admin's password the "
          "first line on stdin and the account's the second",
          r.returncode == 0 and len(sudo) == 1 and sudo[0][0].startswith("admin sudo -S -p '' /bin/sh -c 'read -r p; ")
          and "sysadminctl -addUser mcapprove" in sudo[0][0]
          and sudo[0][1] == "ADMIN-SECRET-PW|apple-banana-cherry-delta-42", (r.returncode, calls, r.stderr[-300:]))
    check("...neither password is ever in a command's words",
          not any("ADMIN-SECRET-PW" in a or "apple-banana" in a for a, _i in calls), calls)
    r, calls = macos_root_run("gs_macos_approver_make", SUDO_FAIL=1)
    check("...a refused sudo stops it, saying the VM's words (no `|| true` hiding it)",
          r.returncode == 3 and "couldn't make the one-time approval account" in r.stderr and "Sorry, try again." in r.stderr,
          (r.returncode, r.stderr[-300:]))
    r, calls = macos_root_run("gs_macos_approver_make", NO_PW=1)
    check("...without the Keychain item it stops before any SSH call, saying so",
          r.returncode == 3 and "isn't in your login Keychain" in r.stderr and not calls, (r.returncode, calls, r.stderr[-300:]))
    r, calls = macos_root_run("gs_macos_approver_remove", ID_PRESENT=1)
    sudo = [c for c in calls if "sudo -S -p ''" in c[0]]
    check("removing it: the delete, then (macOS refusing it over SSH) the disable, each through `sudo -S -p ''` with the "
          "admin's password alone on stdin",
          r.returncode == 0 and len(sudo) == 2 and "sysadminctl -deleteUser mcapprove" in sudo[0][0]
          and "dseditgroup -o edit -d mcapprove -t user admin" in sudo[1][0] and all(i == "ADMIN-SECRET-PW" for _a, i in sudo)
          and "is disabled" in r.stdout, (r.returncode, calls, r.stdout[-300:], r.stderr[-300:]))
    r, calls = macos_root_run("gs_macos_approver_remove", ID_PRESENT=1, SUDO_FAIL=1)
    check("...and a disable that fails stops before the baseline, saying the VM's words",
          r.returncode == 3 and "couldn't disable mcapprove" in r.stderr and "Sorry, try again." in r.stderr
          and "the baseline wasn't taken" in r.stderr, (r.returncode, r.stderr[-300:]))
    r, calls = macos_root_run("gs_macos_approver_remove", ID_PRESENT=0)
    check("...and when the delete worked, nothing more is run", r.returncode == 0 and "is gone" in r.stdout
          and len([c for c in calls if "sudo" in c[0]]) == 1, (r.returncode, calls))


# `macos approve` at the owner's terminal, its VM and terminal stood in for: each step logs whether the owner's sitting
# holds the computer then (lib/owners.py's own reader, as the hub and bin/metacomputer use it). SCENE: ok (approved,
# then Return), q (q at the terminal), die (the baseline fails).
MACOS_APPROVE_HARNESS = r"""
set -u
LOG="$1"; SCENE="$2"; RUN_DIR="$3"; LAB_ROOT="$4"; PY="$5"
. guests/macos/cli.sh
held() { if MCOMP_RUN_DIR="$RUN_DIR" "$PY" "$LAB_ROOT/lib/owners.py" sitting >/dev/null 2>&1; then echo held; else echo free; fi; }
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
vm_exists() { return 0; }; user_tty() { return 0; }; mc_gs_load() { :; }
gs_macos_run_display() { echo native; }
gs_macos_help_has() { case ",${HELP:-type}," in *",$1,"*) return 0 ;; esac; return 1; }
gs_macos_run_clipboard() { [ "${CLIP:-1}" = 1 ]; }
gs_macos_typing_socket() { echo "$RUN_DIR"; }; gs_macos_start_window() { echo "window $(held)" >> "$LOG"; }
gssh() { cat >/dev/null; return 1; }
hub_stop() { echo "hub_stop $(held)" >> "$LOG"; }
gs_macos_consents_now() {     # (run in $(...): its count is kept in a file)
  local n; n=$(( $(cat "$LOG.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$LOG.n"; echo "consents $(held)" >> "$LOG"
  [ "$n" -lt 50 ] || { echo "LOOPING" >> "$LOG"; exit 9; }
  if [ "$SCENE" != q ] && [ "$n" -ge 2 ]; then echo "yes yes yes"; else echo "no no no"; fi
}
gs_macos_type_password() { :; }; gs_macos_notice_done() { echo "notice $(held)" >> "$LOG"; }
gs_macos_tty_read() { if [ "$SCENE" = q ]; then line=q; else line=""; fi; return 0; }
gs_macos_after_setup() { echo "after_setup $(held)" >> "$LOG"; [ "$SCENE" != die ] || die "the baseline wasn't taken"; }
VM_NAME=mctest-x; GUEST_USER=cua; ADMIN_USER=lume; MACOS_SETUP_HELP=type
gs_macos_cli_approve < /dev/null
"""


def macos_approve_run(scene, **env):
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        run = os.path.join(td, "run")
        os.makedirs(run)
        r = subprocess.run(["/bin/bash", "-c", MACOS_APPROVE_HARNESS, "harness", log, scene, run, LAB, sys.executable],
                           cwd=LAB, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                           env={**{k: v for k, v in os.environ.items() if k not in ("MCOMP_RUN_DIR", "HELP", "CLIP")},
                                **{k: str(v) for k, v in env.items()}})
        steps = open(log).read().split("\n")
        left = os.path.exists(os.path.join(run, "owners", "sitting"))
    return r, [x for x in steps if x], left


# `macos baseline`, its computer and terminal stood in for: each step logged, in order. TTY: 1 at the user's own
# terminal; OWNED: another session holds the computer (owners_check: exit 3); HANDOFF: the user has it (exit 4);
# APPROVER: the one-time approval account is still in the VM; HOSTED: a VM on a Mac host.
MACOS_BASELINE_HARNESS = r"""
set -u
LOG="$1"; RUN_DIR="$2"; LAB_ROOT="$3"
. guests/macos/cli.sh
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
log() { echo "$*" >> "$LOG"; }
user_tty() { [ "${TTY:-0}" = 1 ]; }
handoff_hold_unless_user() { log "hold --user-ok"; }
handoff_hold() { log "hold"; [ "${HANDOFF:-0}" = 0 ] || exit 4; }
owners_check() { log "owners_check"; [ "${OWNED:-0}" = 0 ] || exit 3; }
need_running() { log "need_running"; }
gs_macos_consents_now() { echo "yes yes yes"; }
gssh() { cat >/dev/null; case "$*" in "admin id "*) [ "${APPROVER:-0}" = 1 ]; return ;; esac; return 0; }
gs_macos_approver_remove() { log "approver_remove"; }
hub_stop() { log "hub_stop"; }
do_baseline() { log "do_baseline OVERRIDE=${OVERRIDE:-0} $*"; }
gs_macos_handoff_done() { log "handoff_done"; }
PY=py_stub; py_stub() { log "py $*"; }
VM_NAME=mctest-x
if [ "${HOSTED:-0}" = 1 ]; then PROVIDER=mac-host; fi
gs_macos_cli_baseline < /dev/null
"""


def macos_baseline_run(**env):
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        run = os.path.join(td, "run")
        os.makedirs(run)
        mark = os.path.join(run, "macos-approved")
        open(mark, "w").write("2026-01-01T00:00:00Z\n")
        r = subprocess.run(["/bin/bash", "-c", MACOS_BASELINE_HARNESS, "harness", log, run, LAB], cwd=LAB,
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                           env={**{k: v for k, v in os.environ.items()
                                   if k not in ("TTY", "OWNED", "HANDOFF", "APPROVER", "HOSTED", "PROVIDER")},
                                **{k: str(v) for k, v in env.items()}})
        steps = [x for x in open(log).read().split("\n") if x]
        kept = os.path.exists(mark) and open(mark).read() == "2026-01-01T00:00:00Z\n"
    return r, steps, kept


def macos_baseline_checks():
    print("\nmacOS: macos baseline looks first (who has the computer, the one-time approval account), changes after")
    r, steps, kept = macos_baseline_run(TTY=1)
    check("at the user's own terminal: held (a handoff doesn't stop it), then the baseline taken over another session's "
          "claim (OVERRIDE=1 --override, as the approval's own baseline), then the approval handoff closed",
          r.returncode == 0 and steps == ["hold --user-ok", "need_running", "hub_stop",
                                          "do_baseline OVERRIDE=1 --yes --override", "handoff_done"] and not kept,
          (r.returncode, steps, r.stderr[-300:]))
    r, steps, kept = macos_baseline_run(TTY=0, OWNED=1)
    check("from an agent while another session holds the computer: refused (exit 3) before anything changed (the "
          "approved mark kept, the hub not stopped, no baseline)", r.returncode == 3 and steps == ["hold", "owners_check"]
          and kept, (r.returncode, steps, kept))
    r, steps, kept = macos_baseline_run(TTY=0, HANDOFF=1)
    check("...while the user has it (a handoff): exit 4, nothing changed", r.returncode == 4 and steps == ["hold"]
          and kept, (r.returncode, steps, kept))
    r, steps, kept = macos_baseline_run(TTY=0)
    check("...and when nobody does: the baseline, without --override", r.returncode == 0
          and "do_baseline OVERRIDE=0 --yes" in steps and "owners_check" in steps, (r.returncode, steps))
    r, steps, kept = macos_baseline_run(TTY=1, APPROVER=1)
    check("the one-time approval account still in the VM, at the user's terminal: removed before the baseline (never in "
          "it, nor in a copy)", r.returncode == 0 and "approver_remove" in steps
          and steps.index("approver_remove") < steps.index("do_baseline OVERRIDE=1 --yes --override"), (r.returncode, steps))
    r, steps, kept = macos_baseline_run(TTY=0, APPROVER=1)
    check("...from elsewhere: refused, naming it and where to run this, before anything changed", r.returncode == 3
          and "one-time approval account mcapprove is still in mctest-x" in r.stderr and kept
          and not any(x.startswith(("do_baseline", "hub_stop", "approver_remove")) for x in steps), (r.returncode, steps, r.stderr[-300:]))
    r, steps, kept = macos_baseline_run(TTY=0, OWNED=1, HOSTED=1)
    check("a VM on a Mac host, while another session here holds it: refused (exit 3) before the host is asked (its "
          "own check can't see this Mac's sessions)", r.returncode == 3 and not any(x.startswith("py ") for x in steps),
          (r.returncode, steps))
    r, steps, kept = macos_baseline_run(TTY=1, HOSTED=1)
    check("...at the user's terminal: the host's agent asked (approved), then the approval handoff closed",
          r.returncode == 0 and steps[-2:] == [f"py {LAB}/lib/hostkit/computer.py approved --vm mctest-x", "handoff_done"],
          (r.returncode, steps))


# The hosted typing step (gs_macos_type_password, a VM on a Mac host): what it hands lib/rfb.py, its stand-in here.
MACOS_TYPE_HARNESS = r"""
set -u
LOG="$1"
. guests/macos/cli.sh
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
vnc_password_get() { printf 'Vpass1234'; }          # a store that prints no newline after it
gs_macos_admin_password() { echo acorn-amber-anchor-arch-07; }
PY=rfb_stub; rfb_stub() { echo "ARGS $*" >> "$LOG"; cat <&3 >> "$LOG.fd3"; }
PROVIDER=mac-host; VM_NAME=hm2; VNC_PORT=5999; LAB_ROOT=/lab
gs_macos_type_password < /dev/null
"""


def macos_type_checks():
    print("\nmacOS on a Mac host: what the approval's typing hands lib/rfb.py")
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        r = subprocess.run(["/bin/bash", "-c", MACOS_TYPE_HARNESS, "harness", log], cwd=LAB, capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL)
        args = open(log).read()
        fd3 = open(log + ".fd3").read() if os.path.exists(log + ".fd3") else ""
    check("it types through its own connection to the host's agent (--vm NAME), never this Mac's VNC_PORT (which "
          "another program could hold once the viewer's relay has closed)", r.returncode == 0
          and "ARGS /lab/lib/rfb.py type --vm hm2 --input-fd 3" in args and "--port" not in args, (r.returncode, args))
    check("...and the two passwords on descriptor 3, each on its own line, even when the store prints no newline",
          fd3 == "Vpass1234\nacorn-amber-anchor-arch-07\n", repr(fd3))


def macos_hold_checks():
    print("\nmacOS: approve holds the computer for the whole sitting (the owner's sitting), and lets go on every way out")
    for scene, words, rc in (("ok", "approved, then Return", 0), ("q", "q at the terminal", 3),
                             ("die", "the baseline fails", 3)):
        r, steps, left = macos_approve_run(scene)
        during = [x for x in steps if not x.startswith(("after_setup", "notice"))] + \
                 [x for x in steps if x.startswith(("after_setup", "notice"))]
        check(f"{words}: held from the hub's stop (always, the window already open) through every step, and let go "
              "when it ends", r.returncode == rc and steps and steps[0] == "hub_stop held"
              and all(x.endswith(" held") for x in during) and not left, (r.returncode, steps, left, r.stderr[-300:]))
    r, steps, left = macos_approve_run("ok", HELP="paste", CLIP=0)
    check("paste help, the window already open without a shared clipboard (view --open): the setup run starts again",
          r.returncode == 0 and "window held" in steps, (r.returncode, steps, r.stderr[-200:]))
    r, steps, left = macos_approve_run("ok", HELP="paste", CLIP=1)
    check("...and not when the open run shares it already", r.returncode == 0 and "window held" not in steps, steps)
    src = macos_src()
    a = macos_body(src, "gs_macos_after_setup")
    check("...and on success the approval lets go before the VM starts the usual way (its hub then starts on a call)",
          0 < a.find("gs_macos_sitting_end") < a.find("do_start"), a[-500:])
    b = macos_body(src, "gs_macos_cli_approve")
    check("...taken on the owner's path only (an agent's is a handoff), first, then the hub stopped",
          b.find("if ! user_tty; then") < b.find("gs_macos_sitting_begin") < b.find("hub_stop")
          and b.count("gs_macos_sitting_begin") == 1, b[:400])


def build_seed_check():
    src = open(os.path.join(LAB, "scripts", "build-vm.sh")).read()
    check("scripts/build-vm.sh: BUILD_SEED is unset right before the guest's lume_seed, so only that hook sets it "
          "(never the caller's environment)", "unset BUILD_SEED" in src
          and src.index("unset BUILD_SEED") < src.index("mc_gs_run lume_seed")
          and src[src.index("unset BUILD_SEED"):src.index("mc_gs_run lume_seed")].count("\n") == 1)


def build_check_gate():
    """The build's check of guest-status (scripts/build-vm.sh), run on its own: every listed check must hold."""
    src = open(os.path.join(LAB, "scripts", "build-vm.sh")).read()
    i = src.index("$(mc_guest build_checks) <<'EOF'")
    code = src[src.index("\n", i) + 1:src.index("\nEOF\n", i)]
    keys = list(manifests.manifest("macos")["health"]["build"])

    def run(status):
        with tempfile.TemporaryDirectory() as td:
            f = os.path.join(td, "s.json")
            json.dump(status, open(f, "w"))
            return subprocess.run([sys.executable, "-c", code, f, *keys], capture_output=True, text=True,
                                  timeout=30).returncode
    good = {"ready": True, **{k: True for k in keys}}
    check("the build's guest check: passes when ready and every check its manifest lists (health.build) holds",
          run(good) == 0)
    check("...and fails when one doesn't, though ready (a guest firewall that didn't come up)",
          run({**good, "guest_firewall": False}) == 1 and run({**good, "mark_running": False}) == 1)
    check("...or when one is missing, or isn't a plain true", run({k: v for k, v in good.items() if k != "guest_firewall"})
          == 1 and run({**good, "guest_firewall": "applied"}) == 1)


def runs_listing_check():
    """The guest recordings' listing before reset/restore/baseline (bin/metacomputer sync_or_stop), its real command
    run here: this Mac's find is BSD's (no -printf), as a macOS guest's is, so its python3 branch writes the records."""
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    i = src.index("vm_answer 4194304 60 '") + len("vm_answer 4194304 60 '")
    cmd = src[i:src.index("' > \"$listing\"", i)]
    with tempfile.TemporaryDirectory() as home:
        root = os.path.join(home, "metacomputer-runs")
        os.makedirs(os.path.join(root, "run-1", "frames"))
        files = {"a.mp4": b"x" * 1000, "run-1/b.json": b"{}", "run-1/frames/0001.png": b"p" * 37, ".hidden": b"h",
                 "run-1/name with space.txt": b"sp", "empty": b""}
        for rel, data in files.items():
            open(os.path.join(root, rel), "wb").write(data)
        os.symlink(os.path.join(root, "a.mp4"), os.path.join(root, "link.mp4"))          # not a regular file
        os.symlink(os.path.join(root, "run-1"), os.path.join(root, "linkdir"))           # not followed
        r = subprocess.run(["/bin/bash", "-c", cmd], env=dict(os.environ, HOME=home), capture_output=True, timeout=60,
                           cwd=home, stdin=subprocess.DEVNULL)
        got = sorted(r.stdout.split(b"\0")[:-1]) if r.stdout.endswith(b"\0") else ["(no trailing NUL)", r.stdout[:200]]
        want = sorted(b"%d\t%s" % (len(d), k.encode()) for k, d in files.items())
        has_printf = subprocess.run(["find", ".", "-maxdepth", "0", "-printf", ""], capture_output=True, cwd=home).returncode == 0
        check("the recordings' listing where find has no -printf (BSD's, as on macOS): python3 writes GNU find's records "
              "(size, tab, path under the folder, NUL; regular files only, symlinks not followed)" if not has_printf else
              "the recordings' listing (this find has -printf: GNU find's own records)",
              r.returncode == 0 and got == want, (r.returncode, got, want, r.stderr[-200:]))
        shutil.rmtree(root)
        r = subprocess.run(["/bin/bash", "-c", cmd], env=dict(os.environ, HOME=home), capture_output=True, timeout=60,
                           cwd=home, stdin=subprocess.DEVNULL)
        check("...and no folder: nothing listed, exit 0", r.returncode == 0 and r.stdout == b"", (r.returncode, r.stdout))
    check("...and GNU find's command is kept as it was where it works (Ubuntu's listing unchanged)",
          'then find . -type f -printf "%s\\t%P\\0"; else python3 -c' in cmd, cmd[:200])


def feature_gate_checks():
    """Commands a guest has no part for (its manifest's features) are refused before they do anything."""
    print("\ncommands a guest has no part for, refused up front (its manifest's features)")
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    gates = {"desktop_restart": "desktop-restart)", "browser_profiles": "browser)", "desktop_shot": "shot)"}
    for feat, arm in gates.items():
        line = next((ln for ln in src.splitlines() if ln.strip().startswith(arm) and "mc_guest_has" in ln), "")
        check(f"{arm[:-1]}: refused for a guest without '{feat}' (macOS), before anything runs; Ubuntu has it",
              f"mc_guest_has {feat} || mc_no_feature" in line and feat in manifests.manifest("ubuntu")["features"]
              and feat not in manifests.manifest("macos")["features"], line)
    body = src[src.index("do_desktop_restart() {"):]
    body = body[:body.index("\n}\n")]
    check("desktop-restart says the guest helper's failure (no `|| true` after it)",
          "metacomputer-admin restart-desktop' 2>&1)\" \\\n    || die" in body and "|| true" not in body, body[-400:])


def macos_status_rows_check():
    print("\nmacOS: status's rows, only for values its guest gives")
    gs = open(os.path.join(LAB, "guests", "macos", "provision", "rootfs", "opt", "metacomputer", "bin", "guest-status")).read()
    st = open(os.path.join(LAB, "bin", "metacomputer")).read()
    check("macOS's guest-status sends no resolution, window list or driver doctor it can't fill, and `status` shows a row "
          "or part only for a value the guest gives (no 'resolution None', 'windows: 0', 'doctor rc=None')",
          not re.search(r'out\["(resolution|windows|active_window_title|driver_doctor_rc)"\]', gs)
          and '+ (f"  resolution {gs[\'resolution\']}" if gs.get("resolution") is not None else "")' in st
          and 'if isinstance(gs.get("windows"), list):' in st
          and '(f"   doctor rc={gs[\'driver_doctor_rc\']}" if gs.get("driver_doctor_rc") is not None else "")' in st)



def live_view_reset_checks():
    print("\nthe live view's restart program (parts.live_view_reset)")
    import importlib.util
    import shlex
    has = {n: manifests.part(n, "live_view_reset") for n in registry.GUESTS}
    check("a guest whose live view is a VNC server in the guest declares the program that restarts it when it falls "
          "behind (the default guest); one whose live view is another (macOS's runner) has none",
          has[registry.DEFAULT] and os.path.isfile(has[registry.DEFAULT]) and has.get("macos") is None
          and "live_view_reset" in manifests.PART_KEYS and "live_view_reset" not in manifests.PART_REQUIRED, has)
    check("...a hostile path for it is refused, naming the field", any(
        "parts.live_view_reset" in b for b in problems_with(
            {"parts": dict(manifests.manifest(registry.DEFAULT)["parts"], live_view_reset="../../x.py")})))
    check("...and bash reads it (mc_gs GUEST live_view_reset), empty for a guest with none",
          f"{registry.DEFAULT}:live_view_reset) printf '%s' 'guests/{registry.DEFAULT}/" in
          open(os.path.join(LAB, "lib", "guestkit", "guests.sh")).read()
          and "macos:live_view_reset) printf '%s' ''" in open(os.path.join(LAB, "lib", "guestkit", "guests.sh")).read())
    spec = importlib.util.spec_from_file_location("lvr_guest", has[registry.DEFAULT])
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    si = open(os.path.join(LAB, "guests", registry.DEFAULT, "provision", "rootfs", "opt", "metacomputer", "bin",
                           "session-init")).read()
    m = re.search(r"^\s*(x11vnc -display .*?-bg)\b", si.replace("\\\n", " "), re.M)
    line = m.group(1) if m else ""
    check("session-init starts the live view's server with -allinput (it reads all of a viewer's input before each "
          "update, so the server's socket never falls behind)", "-allinput" in line.split(), line)
    same = []
    for loopback in (False, True):
        listen, v6 = ("127.0.0.1", "-rfbportv6 -1") if loopback else ("0.0.0.0", "")
        words = shlex.split(line.replace('"${DISPLAY:-:0}"', ":0").replace('"$LISTEN"', listen).replace("$V6", v6)
                            .replace("$HOME", "/home/u"))
        same.append(words == g.x11vnc_argv(":0", loopback, home="/home/u"))
    check("...and the restart program starts it with exactly session-init's flags, on either listen address "
          "(/etc/metacomputer/vnc-listen's 127.0.0.1, or every address)", same == [True, True] and line, (same, line))

    class R:
        def __init__(self, out, rc=0):
            self.stdout, self.returncode = out, rc
    real = g.subprocess.run
    try:
        outs = {"two": (b"0 0 127.0.0.1:5900 127.0.0.1:41000\n4381991 0 10.213.77.1:5900 10.213.77.2:52144\n"
                        b"9999999 0 10.213.77.1:22 10.213.77.2:52000\n"),
                "state": b"ESTAB 70000 0 10.213.77.1:5900 10.213.77.2:52144\n", "none": b"", "junk": b"x y\n\x1b[2J\n"}
        got = {}
        for k, v in outs.items():
            g.subprocess.run = lambda *a, _v=v, **kw: R(_v)
            got[k] = g.backlog()
        g.subprocess.run = lambda *a, **kw: R(b"", 1)
        got["fails"] = g.backlog()
    finally:
        g.subprocess.run = real
    check("the program's backlog: the largest receive queue on the live view's port only (another port's isn't), with "
          "or without ss's State column; 0 with none or junk; unknown when ss fails",
          got == {"two": 4381991, "state": 70000, "none": 0, "junk": 0, "fails": None}, got)
    check("its command line: --check, --upgrade, --limit N, each once; anything else refused",
          g.parse_args([]) == (False, False, g.DEFAULT_LIMIT) and g.parse_args(["--check", "--upgrade", "--limit", "5"])
          == (True, True, 5) and all(g.parse_args(a) is None for a in (["--check", "--check"], ["--limit"],
                                                                       ["--limit", "-1"], ["--limit", "x"], ["word"],
                                                                       ["--limit", "1", "--limit", "2"], ["-h", "x"])))
    r = subprocess.run([sys.executable, has[registry.DEFAULT], "--bogus"], capture_output=True, text=True, timeout=30)
    check("...refused before anything is read (exit 2, the usage)", r.returncode == 2 and "usage" in r.stderr
          and not r.stdout, (r.returncode, r.stdout, r.stderr))


def main():
    packages()
    bash_hooks()
    shared_parts()
    build_seed_check()
    build_check_gate()
    runs_listing_check()
    feature_gate_checks()
    lint()
    macos_checks()
    os_record_checks()
    macos_root_checks()
    macos_hold_checks()
    macos_baseline_checks()
    macos_type_checks()
    macos_status_rows_check()
    live_view_reset_checks()
    print()
    if FAILS:
        print(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
        return 1
    print("all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
