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
- What the Ubuntu guest's scripts do as root (root_checks): run whole on this Mac, in a folder that stands in for the
  computer's root (tests/guest_root.py).

  python3 tests/test_guests.py
"""
import errno
import glob
import json
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
sys.path.insert(0, os.path.join(LAB, "tests"))
import guest_root  # noqa: E402
import macos_accounts  # noqa: E402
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



# guests/macos/cli.sh sourced by /bin/bash with stand-ins: gssh records each call's words and standard input, and runs it
# in the stand-in guest GUEST (tests/macos_accounts.py). NO_SSH: the VM doesn't answer; NO_PW: no Keychain item.
MACOS_HARNESS = r"""
set -u
LOG="$1"; FN="$2"; GUEST="$3"
. guests/macos/cli.sh
mc_gs_load() { :; }
gs_macos_password() { echo apple-banana-cherry-delta-42; }
gs_macos_admin_password() { [ "${NO_PW:-0}" = 1 ] && return 1; echo ADMIN-SECRET-PW; }
die() { echo "DIE: $*" >&2; exit 3; }
say() { echo "SAY: $*"; }; ok() { echo "OK: $*"; }; warn() { echo "WARN: $*"; }
esc_lines() { cat; }
VM_NAME=mctest-x; MC_SETTINGS_LABEL=config/vms/mctest-x.env
gssh() {
  local input; input="$(cat)"
  printf 'ARGV %s\n' "$*" >> "$LOG"
  printf 'STDIN %s\n' "$(printf '%s' "$input" | tr '\n' '|')" >> "$LOG"
  [ "${NO_SSH:-0}" = 0 ] || return 255
  shift; printf '%s\n' "$input" | /usr/bin/env PATH="$GUEST" /bin/zsh -f -c "$*"
}
"$FN" < /dev/null
"""


def macos_root_run(guest, fn, **env):
    """FN of guests/macos/cli.sh about the stand-in GUEST: its result, and what it asked of the guest, [(words, stdin)].
    (In a session of its own: no terminal to ask anything of whoever runs the tests.)"""
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        e = {k: v for k, v in os.environ.items() if k not in ("NO_SSH", "NO_PW")}
        e.update({k: str(v) for k, v in env.items()})
        r = subprocess.run(["/bin/bash", "-c", MACOS_HARNESS, "harness", log, fn, guest.bin], cwd=LAB, env=e,
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, start_new_session=True)
        lines = open(log).read().splitlines()
    calls = [(a[5:], b[6:]) for a, b in zip(lines[0::2], lines[1::2])]
    return r, calls


def macos_root_checks():
    print("\nmacOS: root after the build goes through the setup admin's sudo, with its password on stdin")
    src = macos_src()
    check("no `sudo -n` left in guests/macos/cli.sh (finalize.sh's narrowed sudo refuses it)", "sudo -n" not in src)
    td = tempfile.mkdtemp()
    g = macos_accounts.Guest(os.path.join(td, "guest"), "ADMIN-SECRET-PW")
    as_root = lambda calls: [c for c in calls if "sudo -S -p ''" in c[0]]  # noqa: E731
    try:
        r, calls = macos_root_run(g, "gs_macos_approver_make")
        sudo, made, given = as_root(calls), g.account(), g.words()
        check("--setup-help none: the one-time account is made as root through `sudo -S -p ''`, the admin's password the "
              "first line on stdin and the account's the second",
              r.returncode == 0 and len(sudo) == 1 and sudo[0][0].startswith("admin sudo -S -p '' /bin/sh -c '")
              and "sysadminctl -addUser mcapprove" in sudo[0][0]
              and sudo[0][1] == "ADMIN-SECRET-PW|apple-banana-cherry-delta-42", (r.returncode, calls, r.stderr[-300:]))
        check("...neither password is ever in a command's words",
              not any("ADMIN-SECRET-PW" in a or "apple-banana" in a for a, _i in calls), calls)
        check("...in the guest it's a hidden administrator with a login shell and that password", made and made["on"]
              and made["hidden"] and made["password"] == "apple-banana-cherry-delta-42", (made, r.stderr[-300:]))
        check("...and no program there is given either password as an argument, which ps shows to every account",
              any(w[:2] == ["sysadminctl", "-addUser"] for w in given) and not any(
                  pw in x for w in given for x in w for pw in ("ADMIN-SECRET-PW", "apple-banana")), given)

        r, calls = macos_root_run(g, "gs_macos_approver_remove")
        sudo, left = as_root(calls), g.account()
        check("removing it: the delete, then (macOS refusing it over SSH) the disable, each through `sudo -S -p ''` with the "
              "admin's password alone on stdin",
              r.returncode == 0 and len(sudo) == 2 and "sysadminctl -deleteUser mcapprove" in sudo[0][0]
              and "dseditgroup -o edit -d mcapprove -t user admin" in sudo[1][0] and all(i == "ADMIN-SECRET-PW" for _a, i in sudo)
              and not left["admin"] and left["shell"] == "/usr/bin/false" and left["auth"] == [";DisabledUser;"]
              and "is disabled" in r.stdout, (r.returncode, calls, left, r.stdout[-300:], r.stderr[-300:]))

        n = len(g.words())
        r, calls = macos_root_run(g, "gs_macos_approver_make")
        again, given = g.account(), g.words()[n:]
        check("one that an earlier approval left disabled is an administrator again, with the new password (set while it's no "
              "administrator yet, tried, and no argument either)", r.returncode == 0 and again["on"]
              and again["password"] == "apple-banana-cherry-delta-42" and [w[1] for w in given if w[0] == "sysadminctl"]
              == ["-resetPasswordFor"] and given[-2][:4] == ["dseditgroup", "-o", "edit", "-a"]
              and not any("apple-banana" in x for w in given for x in w), (r.returncode, again, given, r.stderr[-300:]))
        g.change(users={"mcapprove": {"password": "an-old-one", "admin": False, "shell": "/usr/bin/false", "hidden": True,
                                      "auth": [";DisabledUser;"]}}, keeps_passwords=True)
        r, calls = macos_root_run(g, "gs_macos_approver_make")
        left = g.account()
        check("...and when macOS doesn't take the new password (sysadminctl says so with exit 0): no administrator, and it says "
              "how to go on", r.returncode == 3 and not left["admin"] and "a new password: ### Error" in r.stderr
              and "Set MACOS_SETUP_HELP=type in config/vms/mctest-x.env" in r.stderr, (r.returncode, left, r.stderr[-500:]))

        g.reset()
        g.change(sudo_refuses=True)
        r, calls = macos_root_run(g, "gs_macos_approver_make")
        check("a refused sudo stops it, saying the VM's words (no `|| true` hiding it)",
              r.returncode == 3 and "couldn't make the one-time approval account" in r.stderr and "Sorry, try again." in r.stderr,
              (r.returncode, r.stderr[-300:]))
        r, calls = macos_root_run(g, "gs_macos_approver_make", NO_PW=1)
        check("...without the Keychain item it stops before any SSH call, saying so",
              r.returncode == 3 and "isn't in your login Keychain" in r.stderr and not calls, (r.returncode, calls, r.stderr[-300:]))
        r, calls = macos_root_run(g, "gs_macos_approver_make", NO_SSH=1)
        r2, calls2 = macos_root_run(g, "gs_macos_approver_remove", NO_SSH=1)
        check("a VM that doesn't say whether the account is there: nothing is made, and no baseline follows",
              r.returncode == 3 and "didn't say whether" in r.stderr and not as_root(calls) and r2.returncode == 3
              and "didn't say whether" in r2.stderr and "the baseline wasn't taken" in r2.stderr and "gone" not in r2.stdout,
              (r.returncode, calls, r.stderr[-300:], r2.returncode, r2.stdout, r2.stderr[-300:]))

        g.reset()
        macos_root_run(g, "gs_macos_approver_make")
        g.change(sudo_refuses=True)
        r, calls = macos_root_run(g, "gs_macos_approver_remove")
        check("a disable that fails stops before the baseline, saying the VM's words",
              r.returncode == 3 and "couldn't disable mcapprove" in r.stderr and "Sorry, try again." in r.stderr
              and "the baseline wasn't taken" in r.stderr, (r.returncode, r.stderr[-300:]))
        g.change(sudo_refuses=False, deletes=True)
        r, calls = macos_root_run(g, "gs_macos_approver_remove")
        check("...and when the delete worked, nothing more is run", r.returncode == 0 and "is gone" in r.stdout
              and g.account() is None and len(as_root(calls)) == 1, (r.returncode, calls))
        r, calls = macos_root_run(g, "gs_macos_approver_remove")
        check("...nor anything at all, or a word, when there's no such account", r.returncode == 0 and not r.stdout
              and not as_root(calls), (r.returncode, calls, r.stdout))
    finally:
        shutil.rmtree(td, ignore_errors=True)


# `macos approve` at the owner's terminal, its VM and terminal stood in for: each step logs whether the owner's sitting
# holds the computer then (lib/owners.py's own reader, as the hub and bin/metacomputer use it). SCENE: ok (approved,
# then Return), q (q at the terminal), eof (approved, then an end of input instead of Return), die (the baseline fails),
# unsure (Cua Driver can't say which switches are on until there's a one-time administrator).
MACOS_APPROVE_HARNESS = r"""
set -u
LOG="$1"; SCENE="$2"; RUN_DIR="$3"; LAB_ROOT="$4"; REAL_PY="$5"
. guests/macos/cli.sh
held() { if MCOMP_RUN_DIR="$RUN_DIR" "$REAL_PY" "$LAB_ROOT/lib/owners.py" sitting >/dev/null 2>&1; then echo held; else echo free; fi; }
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
vm_exists() { return 0; }; user_tty() { return 0; }; mc_gs_load() { :; }
vm_run_pid() { return 1; }; proc_field() { ps -o "$1=" -p "$2"; }          # (the window stood in for below has no process)
gs_macos_run_display() { echo native; }
gs_macos_help_has() { case ",${HELP:-type}," in *",$1,"*) return 0 ;; esac; return 1; }
gs_macos_run_clipboard() { [ "${CLIP:-1}" = 1 ]; }
gs_macos_typing_socket() { echo "$RUN_DIR"; }; gs_macos_start_window() { echo "window $(held)" >> "$LOG"; }
gssh() { cat >/dev/null; return 1; }
hub_stop() { echo "hub_stop $(held)" >> "$LOG"; }
gs_macos_consents_now() {     # (run in $(...): its count is kept in a file)
  local n; n=$(( $(cat "$LOG.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$LOG.n"; echo "consents $(held)" >> "$LOG"
  [ "$n" -lt 50 ] || { echo "LOOPING" >> "$LOG"; exit 9; }
  if [ "$SCENE" = unsure ]; then [ ! -e "$LOG.made" ] && echo "? ? no" || echo "yes yes yes"
  elif [ "$SCENE" != q ] && [ "$n" -ge 2 ]; then echo "yes yes yes"; else echo "no no no"; fi
}
gs_macos_type_password() { :; }; gs_macos_notice_done() { echo "notice $(held)" >> "$LOG"; }
gs_macos_tty_read() {
  if [ "$SCENE" = unsure ] && [ -n "$1" ]; then SECONDS=$(( SECONDS + $1 )); return 1; fi       # (nothing typed in $1 s)
  if [ "$SCENE" = q ]; then line=q; else line=""; fi; [ "$SCENE$1" != eof ]
}
gs_macos_approver_make() { : > "$LOG.made"; echo "account $SECONDS $(held)" >> "$LOG"; GS_MACOS_APPROVER_PW=x; }
gs_macos_approver_show() { :; }; gs_macos_approver_remove() { :; }
gs_macos_after_setup() { echo "after_setup $(held)" >> "$LOG"; [ "$SCENE" != die ] || die "the baseline wasn't taken"; }
# (a VM on a Mac host: its live view, its host)
view_open() { :; }; vm_running() { return 0; }; remote_where() { echo hosta; }; hosted_name() { echo x; }; wait_ssh() { :; }
gs_macos_admin_password() { echo pw; }; gs_macos_handoff_done() { :; }
PY=py; py() {
  case "$*" in *"liveview.py gui") return 0 ;; *"computer.py approved "*) echo "after_setup $(held)" >> "$LOG"; return 0 ;; esac
  "$REAL_PY" "$@"
}
VM_NAME=mctest-x; GUEST_USER=cua; ADMIN_USER=lume; MACOS_SETUP_HELP=type
"${APPROVE:-gs_macos_cli_approve}" < /dev/null
"""


# A piece of the macOS setup's own scripts, read from standard input as root reads finalize.sh's, with stand-ins that note
# who does what in the homes under D: root itself, or an account through sudo, which can't write outside its home and reads
# whatever standard input it's given.
MACOS_HOMES = r"""
set -Eeuo pipefail
D="$1"; PAYLOAD="$2"; PY="$3"; GUSER=cua; ADMIN=lume
note() { echo "$*" >> "$D/log"; }
stat() { echo "0 644"; }
sshd() { printf '%s\n' 'AuthorizedKeysFile /etc/ssh/metacomputer-keys/%u' 'PasswordAuthentication no'; }
dscl() { echo "NFSHomeDirectory: $D/Users/${3##*/}"; }
sudo() {
  local who="$2" a; shift 2; [ "$1" != -H ] || shift
  note "$who: $1"
  [ "$1" != rm ] || cat > /dev/null
  for a in "$@"; do
    case "$a" in "$D"/*/*) case "$(cd "$(dirname "$a")" 2>/dev/null && pwd -P)/" in ""/|"$D/Users/"|"$D/Users/$who/"*) ;; *) echo "$1: $a: Permission denied" >&2; return 1 ;; esac ;; esac
  done
  command "$@"
}
rm() { note "root: rm $*"; command rm "$@"; }
chown() { note "root: chown $*"; }
python() { note "root: python"; "$PY" "$@"; }
"""


def macos_home_checks():
    """Once something has run as the desktop user, the macOS setup works in that home as that user, as the Ubuntu one does
    (home_checks): Cua Driver's settings and the old key lists."""
    print("\nmacOS's setup: Cua Driver's settings and the old key lists, by the account whose home it is")
    here = os.path.join(LAB, "guests", "macos", "provision")
    texts = {n: open(os.path.join(here, n)).read() for n in ("provision.sh", "finalize.sh")}
    lines = texts["provision.sh"].splitlines()
    i = j = next(i for i, ln in enumerate(lines) if "driver-settings.py" in ln and not ln.startswith("#"))
    while lines[j].endswith("\\"):
        j += 1
    settings = "\n".join(lines[i:j + 1])
    loop = texts["finalize.sh"]
    loop = loop[loop.index('for u in "$GUSER" "$ADMIN"; do\n'):]
    loop = loop[:loop.index("\ndone\n") + 6]
    td = os.path.realpath(tempfile.mkdtemp())

    def run(name, piece):
        d = os.path.join(td, name)
        for u in ("cua", "lume"):
            os.makedirs(os.path.join(d, "Users", u, ".ssh"))
            os.makedirs(os.path.join(d, "keys"), exist_ok=True)
            open(os.path.join(d, "keys", u), "w").write("restrict,pty ssh-ed25519 AAAA\n")
            for n in ("authorized_keys", "authorized_keys2"):
                open(os.path.join(d, "Users", u, ".ssh", n), "w").write("ssh-ed25519 AAAA old\n")
        os.makedirs(os.path.join(d, "Users", "cua", ".cua-driver"))
        with open(os.path.join(d, "Users", "cua", ".cua-driver", "config.json"), "w") as f:
            f.write('{"telemetry_enabled": false}\n')
        if name == "linked":                 # ~/.ssh leads to a folder of root's
            os.rename(os.path.join(d, "Users", "cua", ".ssh"), os.path.join(d, "roots"))
            os.symlink(os.path.join(d, "roots"), os.path.join(d, "Users", "cua", ".ssh"))
        text = piece.replace('"/etc/ssh/metacomputer-keys/$u"', '"$D/keys/$u"').replace('"/Users/$GUSER"', '"$D/Users/$GUSER"')
        text = MACOS_HOMES + re.sub(r'(?m)^"\$PY" ', "python ", text) + "\necho the end\n"
        r = subprocess.run(["/bin/bash", "-s", d, here, sys.executable], input=text, capture_output=True, text=True, timeout=60,
                           env=dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", HOME=os.path.join(d, "Users", "cua")))
        log = open(os.path.join(d, "log")).read().splitlines() if os.path.exists(os.path.join(d, "log")) else []
        return d, r, log
    try:
        d, r, log = run("plain", loop)
        left = [f"{u}/{n}" for u in ("cua", "lume") for n in os.listdir(os.path.join(d, "Users", u, ".ssh"))]
        check("the end of the setup takes a key list out of each home as that account, and reads on after it",
              r.returncode == 0 and not left and log == ["cua: rm", "lume: rm"] and r.stdout.endswith("the end\n"),
              (r.returncode, left, log, r.stdout[-200:], r.stderr[-300:]))
        d, r, log = run("linked", loop)
        check("...so a ~/.ssh that leads elsewhere takes nothing of root's with it; it says that it couldn't, and goes on",
              r.returncode == 0 and sorted(os.listdir(os.path.join(d, "roots"))) == ["authorized_keys", "authorized_keys2"]
              and "couldn't take" in r.stdout and "out of cua's home" in r.stdout and r.stdout.endswith("the end\n"),
              (r.returncode, os.listdir(os.path.join(d, "roots")), log, r.stdout[-300:], r.stderr[-300:]))
        d, r, log = run("settings", settings)
        f = os.path.join(d, "Users", "cua", ".cua-driver", "config.json")
        check("Cua Driver's settings are written by the desktop user too, beside what the file already says",
              r.returncode == 0 and json.load(open(f)) == {"telemetry_enabled": False, "update_check_enabled": False}
              and stat.S_IMODE(os.stat(f).st_mode) == 0o600 and len(log) == 1 and log[0].startswith("cua: ")
              and r.stdout.endswith("the end\n"), (r.returncode, open(f).read(), log, r.stdout[-300:], r.stderr[-300:]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def macos_approve_run(scene, **env):
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        run = os.path.join(td, "run")
        os.makedirs(run)
        r = subprocess.run(["/bin/bash", "-c", MACOS_APPROVE_HARNESS, "harness", log, scene, run, LAB, sys.executable],
                           cwd=LAB, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                           env={**{k: v for k, v in os.environ.items() if k not in ("MCOMP_RUN_DIR", "HELP", "CLIP", "APPROVE")},
                                **{k: str(v) for k, v in env.items()}})
        steps = open(log).read().split("\n")
        left = os.path.exists(os.path.join(run, "owners", "sitting"))
    return r, [x for x in steps if x], left


# The setup run's start (gs_macos_start_window, scripts/lib.sh vm_start) with the VM stood in for by a process, and a
# signal that comes right as it's started, before anything has noted which process it is.
MACOS_OPENING_HARNESS = r"""
set -u
LOG="$1"; RUN_DIR="$2"; LAB_ROOT="$3"; REAL_PY="$4"; LOG_DIR="$2"; SOCK_DIR="$2"; LUME=mcomp-vm
. guests/macos/cli.sh
MC_RUN_DISPLAY=none; MC_RUN_ARGS=(); MC_RUN_STARTED=""; MC_RUN_VNC=(--vnc disabled); STORAGE_RUN_ARGS=(); MC_SA=()
eval "$(sed -n '/^vm_start() {/,/^}/p' scripts/lib.sh)"
PY=py; py() { case "$*" in *"liveview.py gui") return 0 ;; esac; "$REAL_PY" "$@"; }
held() { if MCOMP_RUN_DIR="$RUN_DIR" "$REAL_PY" "$LAB_ROOT/lib/owners.py" sitting >/dev/null 2>&1; then echo held; else echo free; fi; }
die() { echo "DIE: $*" >&2; exit 3; }
say() { :; }; ok() { :; }; warn() { :; }
for f in vm_lock_or_die mc_own_name netgw_start netgw_stop runner_vnc_args host_sharing_args mc_sa storage_release hub_stop; do
  eval "$f() { :; }"
done
mc_storage_need() { :; }; vm_settled_status() { echo stopped; }; vm_running_limit_ok() { return 0; }; vm_mac() { echo aa; }
vm_run_pid() { return 1; }; proc_field() { ps -o "$1=" -p "$2"; }; vm_dir() { echo "$RUN_DIR"; }
vm_known_or_die() { MC_VM_STATE="$(vm_settled_status "$1")"; }
vm_running() { [ -s "$LOG.vm" ] && kill -0 "$(cat "$LOG.vm")" 2>/dev/null; }
daemonize() { sleep 300 >/dev/null 2>&1 & echo "$!" > "$LOG.vm"; kill -"$SIGNAL" $$; }
vm_stop() { echo "stopped while $(held)" >> "$LOG"; kill "$(cat "$LOG.vm")"; wait "$(cat "$LOG.vm")" 2>/dev/null || true; }
wait_ssh() { echo "went on" >> "$LOG"; }; wait_session() { :; }
VM_NAME=mctest-x; MACOS_SETUP_HELP=type
gs_macos_sitting_begin
gs_macos_start_window setup
echo "past the signal" >> "$LOG"
"""


def macos_opening_run(sig):
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        log = os.path.join(td, "log")
        open(log, "w").close()
        # (Ctrl-C works in it even when this test was started with &, which has it ignored, and bash can't take that back.)
        r = subprocess.run(["/bin/bash", "-c", MACOS_OPENING_HARNESS, "harness", log, td, LAB, sys.executable], cwd=LAB,
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                           preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                           env={**{k: v for k, v in os.environ.items() if k != "MCOMP_RUN_DIR"}, "SIGNAL": sig})
        pid = int(open(log + ".vm").read())
        try:
            os.kill(pid, signal.SIGKILL)
            left = True
        except ProcessLookupError:
            left = False
        return r, open(log).read().split("\n")[:-1], left, os.path.exists(os.path.join(td, "owners", "sitting"))


# `macos baseline`, its computer and terminal stood in for: each step logged, in order. TTY: 1 at the user's own
# terminal; OWNED: another session holds the computer (owners_check: exit 3); HANDOFF: the user has it (exit 4);
# APPROVER: the one-time approval account is still in the VM (255: SSH gave no answer); HOSTED: a VM on a Mac host.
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
gssh() {
  cat >/dev/null
  case "$*" in "admin id "*) case "${APPROVER:-0}" in 1) return 0 ;; 0) return 1 ;; *) return "$APPROVER" ;; esac ;; esac
}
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
    r, steps, kept = macos_baseline_run(TTY=0, APPROVER=255)
    check("...and a VM that doesn't say whether it's there is no no: refused the same way, never saying that it is there",
          r.returncode == 3 and "didn't say whether the one-time approval account mcapprove is still in it" in r.stderr
          and "in Terminal on this Mac's screen" in r.stderr and kept
          and not any(x.startswith(("do_baseline", "hub_stop", "approver_remove")) for x in steps), (r.returncode, steps, r.stderr[-300:]))
    r, steps, kept = macos_baseline_run(TTY=1, APPROVER=255)
    check("...at the user's terminal: the removal looks again, before the baseline", r.returncode == 0 and "approver_remove" in steps
          and steps.index("approver_remove") < steps.index("do_baseline OVERRIDE=1 --yes --override"), (r.returncode, steps))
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
    for where, fn, how in (("a computer on this Mac", "gs_macos_cli_approve", "macos approve"),
                           ("one on a Mac host", "gs_macos_approve_hosted", "macos baseline")):
        r, steps, left = macos_approve_run("ok", APPROVE=fn)
        r2, steps2, left2 = macos_approve_run("eof", APPROVE=fn)
        check(f"...{where}: Return at the last question takes the baseline; an end of input there (Ctrl-D, a terminal that's "
              "gone) doesn't, and it says how to take it", r.returncode == 0 and "after_setup held" in steps and not left
              and r2.returncode == 3 and "after_setup held" not in steps2 and not left2
              and f"stopped before the baseline; metacomputer --vm mctest-x {how} takes it" in r2.stderr,
              (r.returncode, steps, left, r.stderr[-300:], r2.returncode, steps2, left2, r2.stderr[-300:]))
    r, steps, left = macos_approve_run("ok", HELP="paste", CLIP=0)
    check("paste help, the window already open without a shared clipboard (view --open): the setup run starts again",
          r.returncode == 0 and "window held" in steps, (r.returncode, steps, r.stderr[-200:]))
    r, steps, left = macos_approve_run("ok", HELP="paste", CLIP=1)
    check("...and not when the open run shares it already", r.returncode == 0 and "window held" not in steps, steps)
    r, steps, left = macos_approve_run("unsure", HELP="none")
    made = [int(x.split()[1]) for x in steps if x.startswith("account ")]
    check("no setup help, and Cua Driver never says which switches are on: the one-time administrator is made all the same, "
          "once, after about a minute", r.returncode == 0 and len(made) == 1 and 55 <= made[0] <= 75 and not left
          and r.stdout.count("Waiting for Cua Driver") == 1, (r.returncode, made, steps[-6:], r.stdout[-300:], r.stderr[-300:]))
    for sig, rc in (("INT", 130), ("HUP", 129), ("TERM", 143)):
        r, steps, run_left, left = macos_opening_run(sig)
        check(f"SIG{sig} right as the setup run is started, before its process is noted: it's ended too, while the computer "
              "is held, then let go", r.returncode == rc and steps == ["stopped while held"] and not run_left and not left,
              (r.returncode, steps, run_left, left, r.stderr[-300:]))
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
          'then find . -type f -printf "%s\\t%P\\0"; else python3 -I -c' in cmd, cmd[:200])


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


# --- the read-only confinement (a guest's parts.read_only_confine) ----------------------------------------------------
# The test's own constants, written from the kernel's headers apart from the program's (a typo there isn't copied here).
BPF_LD_W_ABS, BPF_ALU_AND_K, BPF_JEQ_K, BPF_JGE_K, BPF_JSET_K, BPF_RET_K = 0x20, 0x54, 0x15, 0x35, 0x45, 0x06
BPF_MISC_TAX, BPF_JEQ_X = 0x07, 0x1D
SECCOMP_DATA_SIZE = 64          # int nr; u32 arch; u64 instruction_pointer; u64 args[6]
RET_ALLOW, RET_EPERM, RET_ENOSYS, RET_KILL = 0x7FFF0000, 0x00050001, 0x00050026, 0x80000000
AUDIT = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
OTHER_AUDIT = {"i386": 0x40000003, "arm": 0x40000028, "riscv64": 0xC00000F3, "ppc64le": 0xC0000015}
# Calls every run needs, by number (x86_64: syscall_64.tbl; aarch64: asm-generic/unistd.h): never refused.
PLAIN_CALLS = {
    "x86_64": {"read": 0, "write": 1, "openat": 257, "execve": 59, "clone": 56, "exit_group": 231, "connect": 42,
               "bind": 49, "getpid": 39, "ftruncate": 77, "fchdir": 81, "flock": 73, "wait4": 61,
               "truncate": 76, "accept4": 288},
    "aarch64": {"read": 63, "write": 64, "openat": 56, "execve": 221, "clone": 220, "exit_group": 94, "connect": 203,
                "bind": 200, "getpid": 172, "ftruncate": 46, "fchdir": 50, "flock": 32, "wait4": 260,
                "truncate": 45, "accept4": 242},
}
# Refused whatever their arguments (the brief's list and what Landlock leaves open on a file it can only read).
MUST_REFUSE = ("io_uring_setup", "io_uring_enter", "io_uring_register", "ptrace", "process_vm_readv",
               "process_vm_writev", "pidfd_getfd", "bpf", "perf_event_open", "setsid", "listen", "shmget", "shmat", "msgget",
               "msgsnd", "semget", "mq_open", "add_key", "keyctl", "chmod", "fchmod", "fchmodat", "fchmodat2", "chown",
               "fchown", "lchown", "fchownat", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
               "fremovexattr", "setxattrat", "removexattrat", "file_setattr", "utime", "utimes", "futimesat", "utimensat")
# The newer calls that change a file its owner can only read, by number: the same in both tables (Linux 6.6, 6.13, 6.17).
FILE_CALLS = {"fchmodat2": 452, "setxattrat": 463, "removexattrat": 466, "file_setattr": 469}
X86_64_ONLY_CALLS = {"chmod", "chown", "lchown", "utime", "utimes", "futimesat"}
FILE_IOCTLS = (0x40086602, 0x40046602, 0x40087602, 0x40047602, 0x401C5820, 0x800C6613, 0x40806685)


def confiners():
    """[(guest, module)]: each guest whose manifest names a read-only confinement, and that program as a module."""
    out = []
    for n in registry.GUESTS:
        p = manifests.part(n, "read_only_confine")
        if p:
            out.append((n, registry.module(n, os.path.splitext(os.path.basename(p))[0])))
    return out


def bpf_decode(prog):
    """The program's instructions [(code, jt, jf, k)], checked as seccomp's checker would and more: only absolute word
    loads inside seccomp_data, AND with a constant, TAX, JEQ/JGE/JSET against a constant, JEQ against X and RET of a
    constant; jumps forward
    and inside the program; at most 4096 instructions; the last one a RET (so every path ends at one). ValueError
    otherwise."""
    if not prog or len(prog) % 8 or len(prog) // 8 > 4096:
        raise ValueError(f"size {len(prog)}")
    ins = [struct.unpack_from("<HBBI", prog, i) for i in range(0, len(prog), 8)]
    for i, (code, jt, jf, k) in enumerate(ins):
        if code == BPF_LD_W_ABS:
            if jt or jf or k % 4 or k + 4 > SECCOMP_DATA_SIZE:
                raise ValueError(f"{i}: a load outside seccomp_data ({k})")
        elif code in (BPF_ALU_AND_K, BPF_MISC_TAX):
            if jt or jf:
                raise ValueError(f"{i}: an AND or TAX with jumps")
        elif code in (BPF_JEQ_K, BPF_JGE_K, BPF_JSET_K, BPF_JEQ_X):
            if i + 1 + max(jt, jf) >= len(ins):
                raise ValueError(f"{i}: a jump past the end")
        elif code == BPF_RET_K:
            if jt or jf:
                raise ValueError(f"{i}: a return with jumps")
        else:
            raise ValueError(f"{i}: opcode {code:#x}")
    if ins[-1][0] != BPF_RET_K:
        raise ValueError("it doesn't end with a return")
    return ins


def bpf_run(ins, data):
    """What the program returns for one seccomp_data (a classic BPF interpreter: the accumulator and these opcodes)."""
    a, x, pc = 0, 0, 0
    while True:
        code, jt, jf, k = ins[pc]
        if code == BPF_RET_K:
            return k
        if code in (BPF_LD_W_ABS, BPF_ALU_AND_K, BPF_MISC_TAX):
            if code == BPF_MISC_TAX:
                x = a
            else:
                a = struct.unpack_from("<I", data, k)[0] if code == BPF_LD_W_ABS else a & k
            pc += 1
            continue
        hit = (a == k if code == BPF_JEQ_K else a == x if code == BPF_JEQ_X else a >= k if code == BPF_JGE_K
               else bool(a & k))
        pc += 1 + (jt if hit else jf)


def seccomp_data(nr, arch, *args):
    args = [x & 0xFFFFFFFFFFFFFFFF for x in args] + [0] * (6 - len(args))
    return struct.pack("<IIQ6Q", nr & 0xFFFFFFFF, arch, 0x400000, *args)


def bpf_cases():
    """(call, args, expected at ABI abi): the rules that look at arguments."""
    A, E, N = (lambda _abi: RET_ALLOW), (lambda _abi: RET_EPERM), (lambda _abi: RET_ENOSYS)
    web = lambda abi: RET_ALLOW if abi >= 4 else RET_EPERM     # noqa: E731
    scoped = lambda abi: RET_ALLOW if abi >= 6 else RET_EPERM  # noqa: E731
    nb, cx = 0o4000, 0o2000000                                  # SOCK_NONBLOCK, SOCK_CLOEXEC
    c = [("socket", (1, 1, 0), E), ("socket", (1, 2, 0), E), ("socket", (2, 1, 0), web), ("socket", (10, 2, 17), web),
         ("socket", (1 << 32 | 2, 1, 0), web), ("socket", (16, 3, 0), A), ("socket", (16, 3, 2), E),
         ("socket", (17, 3, 0), E), ("socket", (40, 1, 0), E), ("socket", (38, 5, 0), E), ("socket", (31, 1, 0), E),
         # IPv4 and IPv6: TCP (stream, 0 or 6), UDP (datagram, 0 or 17), ping (datagram, ICMP / ICMPv6), flags aside
         ("socket", (2, 1, 6), web), ("socket", (10, 1, 0), web), ("socket", (10, 1, 6), web), ("socket", (2, 2, 0), web),
         ("socket", (2, 2, 17), web), ("socket", (2, 2, 1), web), ("socket", (10, 2, 58), web),
         ("socket", (2, 1 | nb | cx, 0), web), ("socket", (10, 2 | nb, 17), web), ("socket", (2, 1 | cx, 6), web),
         ("socket", (2, 1 << 32 | 1, 0), web), ("socket", (2, 1, 1 << 32 | 6), web),
         # ...and nothing else: MPTCP, SCTP, seqpacket, raw, UDP-Lite, DCCP, packet, the wrong ICMP or protocol
         ("socket", (2, 1, 262), E), ("socket", (10, 1, 262), E), ("socket", (2, 1 | nb | cx, 262), E),
         ("socket", (2, 1, 1 << 32 | 262), E), ("socket", (2, 1, 132), E), ("socket", (10, 1, 132), E),
         ("socket", (10, 5, 132), E), ("socket", (2, 5, 0), E), ("socket", (2, 3, 1), E), ("socket", (10, 3, 58), E),
         ("socket", (2, 3, 255), E), ("socket", (2, 2, 136), E), ("socket", (10, 2, 136), E), ("socket", (2, 6, 0), E),
         ("socket", (2, 10, 0), E), ("socket", (2, 2, 58), E), ("socket", (10, 2, 1), E), ("socket", (2, 1, 17), E),
         ("socket", (2, 2, 6), E), ("socket", (2, 1 | 0x100, 0), E), ("socket", (2, 4, 0), E),
         ("socketpair", (1, 1, 0), A), ("socketpair", (1, 1 | 0x80000 | 0x800, 0), A), ("socketpair", (1, 5, 0), A),
         ("socketpair", (1, 2, 0), E), ("socketpair", (1, 2 | 0x80000, 0), E), ("socketpair", (2, 1, 0), E),
         ("socketpair", (2, 1, 262), E), ("socketpair", (10, 1, 132), E),
         ("kill", (1234, 15), E), ("kill", (1234, 0), A), ("kill", (0, 9), A), ("kill", (0, 0), A),
         ("kill", (-1, 9), E), ("kill", (-1234, 9), E), ("kill", (1 << 32 | 1234, 9), E), ("kill", (1234, 23), E),
         # never a stop or continue (SIGCONT 18, SIGSTOP 19, SIGTSTP 20, SIGTTIN 21, SIGTTOU 22), by any route
         ("kill", (0, 18), E), ("kill", (0, 19), E), ("kill", (0, 20), E), ("kill", (0, 21), E), ("kill", (0, 22), E),
         ("kill", (0, 17), A), ("kill", (0, 23), A), ("kill", (0, 1 << 32 | 18), E), ("kill", (1234, 18), E),
         ("tkill", (1234, 18), E), ("tkill", (1234, 19), E), ("tkill", (1234, 22), E), ("tkill", (1234, 17), scoped),
         ("tgkill", (1234, 1235, 18), E), ("tgkill", (1234, 1235, 20), E), ("tgkill", (1234, 1235, 24), scoped),
         ("rt_sigqueueinfo", (1234, 18, 0), E), ("rt_sigqueueinfo", (1234, 19, 0), E),
         ("rt_tgsigqueueinfo", (1234, 1235, 18, 0), E), ("rt_tgsigqueueinfo", (1234, 1235, 21, 0), E),
         ("pidfd_send_signal", (5, 18, 0, 0), E),
         ("prctl", (1, 18), E), ("prctl", (1, 19), E), ("prctl", (1, 22), E), ("prctl", (1, 1 << 32 | 18), E),
         ("prctl", (1, 9), A), ("prctl", (1, 15), A), ("prctl", (1, 0), A), ("prctl", (15, 18), A),
         ("prctl", (36, 1), A), ("prctl", (38, 1), A),
         ("clone", (0x01200011, 0, 0), A), ("clone", (0x3D0F00, 0, 0), A), ("clone", (0x4000 | 23, 0, 0), A),
         ("clone", (18, 0, 0), E), ("clone", (0x01200012, 0, 0), E), ("clone", (0x100 | 22, 0, 0), E),
         ("clone", (0x4000 | 19, 0, 0), E),
         ("fcntl", (3, 10, 18), E), ("fcntl", (3, 10, 19), E), ("fcntl", (3, 10, 1 << 32 | 20), E),
         ("fcntl", (3, 10, 0), A), ("fcntl", (3, 10, 29), A), ("fcntl", (3, 11, 0), A),
         # setpgid only makes a new group (pgid 0, or pgid == pid): never joins one
         ("setpgid", (0, 0), A), ("setpgid", (1234, 0), A), ("setpgid", (1234, 1234), A), ("setpgid", (0, 1234), E),
         ("setpgid", (1234, 1235), E), ("setpgid", (1234, 1), E), ("setpgid", (1 << 32, 0), A),
         ("setpgid", (1234, 1 << 32 | 1234), A), ("setpgid", (1 << 32 | 1234, 1234), A), ("setpgid", (0, 1 << 32), A),
         ("setpgid", (5, 1 << 32 | 6), E),
         # the two whose signal is in memory: ENOSYS, so callers take their fallback
         ("clone3", (0, 88), N), ("clone3", (0x7FFF, 88), N), ("timer_create", (1, 0, 0), N),
         ("timer_create", (0, 0x7FFF0000, 0x7FFF0010), N),
         # a thread's signal: a check or SIGURG (23) below ABI 6, any from it (Landlock keeps it inside the run)
         ("tkill", (1234, 0), A), ("tkill", (1234, 9), scoped), ("tkill", (1234, 23), A), ("tkill", (1234, 10), scoped),
         ("tgkill", (1234, 1235, 9), scoped), ("tgkill", (1234, 1235, 0), A), ("tgkill", (1234, 1235, 23), A),
         ("tgkill", (0, 0, 9), scoped), ("tgkill", (1234, 1235, 1 << 32 | 23), A),
         # a queued one: a check below ABI 6, any from it; pidfd_send_signal a check only
         ("rt_sigqueueinfo", (1234, 10, 0), scoped), ("rt_sigqueueinfo", (1234, 0, 0), A),
         ("rt_sigqueueinfo", (1234, 23, 0), scoped), ("rt_tgsigqueueinfo", (1234, 1235, 9, 0), scoped),
         ("rt_tgsigqueueinfo", (1234, 1235, 0, 0), A), ("pidfd_send_signal", (5, 9, 0, 0), E),
         ("pidfd_send_signal", (5, 23, 0, 0), E), ("pidfd_send_signal", (5, 0, 0, 0), A),
         ("fcntl", (3, 8, 1234), E), ("fcntl", (3, 15, 0), E), ("fcntl", (3, 1024, 1), E),
         ("fcntl", (3, 1 << 32 | 8, 1234), E), ("fcntl", (3, 3), A), ("fcntl", (3, 4, 0o4000), A),
         ("fcntl", (3, 6, 0), A), ("fcntl", (3, 1030, 0), A),
         ("ioctl", (0, 0x5412, 0), E), ("ioctl", (0, 1 << 32 | 0x5412, 0), E), ("ioctl", (0, 0x541C, 0), E),
         ("ioctl", (3, 0x8901, 0), E), ("ioctl", (3, 0x8902, 0), E), ("ioctl", (0, 0x5401, 0), A),
         ("ioctl", (3, 0x541B, 0), A), ("ioctl", (3, 0x80086601, 0), A)]
    c += [("ioctl", (3, v, 0), E) for v in FILE_IOCTLS]
    c += [("sendto", (3, 0, 1, 0x20000000, 0, 0), E), ("sendto", (3, 0, 1, 0x20004000, 0, 0), E),
          ("sendto", (3, 0, 1, 0, 0, 0), A), ("sendto", (3, 0, 1, 0x4000, 0, 0), A),
          ("sendmmsg", (3, 0, 1, 0x20000000), E), ("sendmmsg", (3, 0, 1, 0), A),
          ("sendmsg", (3, 0, 0x20000000), E), ("sendmsg", (3, 0, 0x4040), A),
          ("setpriority", (0, 0, 10), A), ("setpriority", (1, 0, 10), A), ("setpriority", (2, 0, 10), E),
          ("setpriority", (0, 1234, 10), E), ("setpriority", (1, 1234, 10), E),
          ("ioprio_set", (1, 0, 4), A), ("ioprio_set", (2, 0, 4), A), ("ioprio_set", (3, 0, 4), E),
          ("ioprio_set", (1, 1234, 4), E),
          ("prlimit64", (0, 7, 0x1000, 0), A), ("prlimit64", (1234, 7, 0, 0x1000), A),
          ("prlimit64", (1234, 7, 0x1000, 0), E), ("prlimit64", (1234, 7, 1 << 32, 0), E)]
    for n in ("sched_setaffinity", "sched_setscheduler", "sched_setparam", "sched_setattr"):
        c += [(n, (0, 0, 0), A), (n, (1234, 0, 0), E)]
    c += [(n, (0, 0, 0, 0), E) for n in MUST_REFUSE]
    return c


def bpf_checks(name, m):
    print(f"the read-only confinement's seccomp filter ({name})")
    t = m.SYSCALLS
    check("its tables: the same calls on both architectures but x86_64's own legacy ones, each number once, and the "
          "unified numbers (403 on) the same on both",
          set(t["x86_64"]) - set(t["aarch64"]) == X86_64_ONLY_CALLS and set(t["aarch64"]) <= set(t["x86_64"])
          and all(len(set(v.values())) == len(v) for v in t.values())
          and all(t["x86_64"][n] == v for n, v in t["aarch64"].items() if v >= 403),
          (set(t["x86_64"]) ^ set(t["aarch64"])))
    check("every call the rules name is in its tables (no rule for a call it can't find)",
          {c for c, _a, _e in bpf_cases()} <= set(t["x86_64"]) and set(m.ALWAYS_DENIED) <= set(t["x86_64"]))
    for machine in ("x86_64", "aarch64"):
        bad = []
        for abi in range(m.MIN_ABI, m.KNOWN_ABI + 1):
            try:
                ins = bpf_decode(m.seccomp_program(machine, abi))
            except ValueError as e:
                bad.append((abi, "decode", str(e)))
                continue
            arch = AUDIT[machine]
            for call, args, want in bpf_cases():
                if call not in t[machine]:
                    continue                    # (x86_64's own legacy calls)
                got = bpf_run(ins, seccomp_data(t[machine][call], arch, *args))
                if got != want(abi):
                    bad.append((abi, call, args, hex(got)))
            for call, nr in PLAIN_CALLS[machine].items():
                if bpf_run(ins, seccomp_data(nr, arch, 1, 2, 3)) != RET_ALLOW:
                    bad.append((abi, call, "not allowed"))
            for call, nr in FILE_CALLS.items():
                if bpf_run(ins, seccomp_data(nr, arch, 3, 0, 0, 24, 0x1000)) != RET_EPERM:
                    bad.append((abi, call, nr, "not refused"))
            for other in list(OTHER_AUDIT.values()) + [a for k, a in AUDIT.items() if k != machine]:
                for nr in (0, 1, 41, 59, 62, 198, 221, 425):
                    if bpf_run(ins, seccomp_data(nr, other)) != RET_KILL:
                        bad.append((abi, hex(other), nr, "not killed"))
            if machine == "x86_64":
                for nr in (0x40000000, 0x40000000 | 41, 0x40000000 | 62, 0x7FFFFFFF):
                    if bpf_run(ins, seccomp_data(nr, arch)) != RET_KILL:
                        bad.append((abi, hex(nr), "x32 not killed"))
        check(f"{machine}, Landlock ABI {m.MIN_ABI} to {m.KNOWN_ABI}: the program decodes (loads inside seccomp_data, "
              f"AND, TAX, forward jumps, a return last) and, run on a BPF interpreter, kills every other architecture"
              + (" and x32" if machine == "x86_64" else "") + f", allows the plain calls and gives each of its "
              f"{len(bpf_cases())} rules' cases the right answer (EPERM, ENOSYS or allowed)", not bad, bad[:6])
    check("an architecture it doesn't know: KeyError (the caller fails closed), never a program",
          raises(KeyError, lambda: m.seccomp_program("riscv64", 4)) and raises(KeyError, lambda: m.seccomp_program("", 4)))
    check(f"a Landlock ABI below {m.MIN_ABI} (an open with O_TRUNC isn't governed there): ValueError, never a program",
          m.MIN_ABI == 3 and all(raises(ValueError, lambda a=a: m.seccomp_program(mach, a)) for a in (0, 1, 2)
                                 for mach in ("x86_64", "aarch64")))
    a = m.Asm()
    a.jeq(1, "far")
    for _ in range(300):
        a.ret(0)
    a.label("far")
    a.ret(0)
    check("the assembler refuses a jump it can't make (over 255 ahead)", raises(ValueError, a.assemble))
    a = m.Asm()
    a.label("back")
    a.ret(0)
    a.jeq(1, "back")
    check("...and a jump backwards", raises(ValueError, a.assemble))


def raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    except Exception:       # noqa: BLE001
        return False
    return False


def landlock_checks(name, m):
    print(f"the read-only confinement's Landlock rules ({name})")
    want_fs = {1: 0x1FFF, 2: 0x3FFF, 3: 0x7FFF, 4: 0x7FFF, 5: 0xFFFF, 6: 0xFFFF, 7: 0xFFFF}
    check("every filesystem right of each ABI is handled (13 at ABI 1, REFER at 2, TRUNCATE at 3, IOCTL_DEV at 5)",
          all(m.fs_rights(abi) == v for abi, v in want_fs.items()), {a: hex(m.fs_rights(a)) for a in want_fs})
    sizes = {abi: len(m.ruleset_attr(abi)) for abi in range(1, 8)}
    attrs_ok = all(struct.unpack_from("<Q", m.ruleset_attr(abi))[0] == want_fs[abi] for abi in range(1, 8))
    net_ok = all(struct.unpack_from("<Q", m.ruleset_attr(abi), 8)[0] == 3 for abi in range(4, 8))
    scoped_ok = all(struct.unpack_from("<Q", m.ruleset_attr(abi), 16)[0] == 3 for abi in (6, 7))
    check("struct landlock_ruleset_attr by ABI: 8 bytes (1-3), 16 with handled_access_net (4-5: BIND_TCP and "
          "CONNECT_TCP), 24 with scoped (6-7: abstract Unix sockets and signals)",
          sizes == {1: 8, 2: 8, 3: 8, 4: 16, 5: 16, 6: 24, 7: 24} and attrs_ok and net_ok and scoped_ok, sizes)
    check("struct landlock_path_beneath_attr is packed (12 bytes: u64 allowed_access, s32 parent_fd) and "
          "landlock_net_port_attr is two u64s",
          m.path_beneath(0x1234, 7) == (0x1234).to_bytes(8, "little") + (7).to_bytes(4, "little")
          and m.net_port(2, 443) == (2).to_bytes(8, "little") + (443).to_bytes(8, "little"))
    top = [("bin", True), ("etc", True), ("home", True), ("proc", True), ("tmp", True), ("vmlinuz", False)]
    bad = []
    for abi in range(m.MIN_ABI, 8):
        plan = m.landlock_plan(abi, "/tmp/mcsh.ro.x", top)
        paths = {r[1]: r for r in plan if r[0] == "path"}
        ports = sorted((r[1], r[2]) for r in plan if r[0] == "port")
        write = 0x2 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000
        writers = sorted(p for p, r in paths.items() if r[2] & write)
        if writers != ["/dev/null", "/tmp/mcsh.ro.x"]:
            bad.append((abi, "write rights outside the scratch folder", writers))
        if paths["/"][2] != 0x8 or paths["/tmp/mcsh.ro.x"][2] != want_fs[abi]:
            bad.append((abi, "/ or the scratch folder", hex(paths["/"][2]), hex(paths["/tmp/mcsh.ro.x"][2])))
        if any(p == "/dev" or (p.startswith("/dev/") and p not in ("/dev/null", "/dev/zero", "/dev/full",
                                                                    "/dev/random", "/dev/urandom")) for p in paths):
            bad.append((abi, "a device it shouldn't reach", sorted(paths)))
        if paths["/dev/null"][2] != 0x2 | 0x4 | 0x4000:
            bad.append((abi, "/dev/null", hex(paths["/dev/null"][2])))
        if any(r[2] & ~m.FS_FILE_RIGHTS for r in paths.values() if not r[3]):
            bad.append((abi, "a file's rule with a folder's right"))
        if any(r[2] & ~want_fs[abi] for r in paths.values()):
            bad.append((abi, "a right the ruleset doesn't handle"))
        if paths["/bin"][2] != 0x1 | 0x4 | 0x8 or paths["/vmlinuz"][2] != 0x1 | 0x4:
            bad.append((abi, "read and run at the top", hex(paths["/bin"][2]), hex(paths["/vmlinuz"][2])))
        if ports != ([(80, 2), (443, 2)] if abi >= 4 else []):
            bad.append((abi, "ports", ports))
    check("the plan at each ABI: / listed only, read and run everywhere at its top, write only in the scratch folder "
          "(every right there) and /dev/null, no other device but zero, full, random and urandom (read), a file's rule "
          "only a file's rights, nothing the ruleset doesn't handle; TCP connect to 80 and 443 only from ABI 4 (and no "
          "bind)", not bad, bad[:4])
    check(f"...and below ABI {m.MIN_ABI}, no plan: ValueError (the caller refuses the run)",
          all(raises(ValueError, lambda a=a: m.landlock_plan(a, "/s", top)) for a in (0, 1, 2)))
    check("a name that isn't one at the top of / (dev, a/b, ., empty) is refused",
          all(raises(ValueError, lambda n=n: m.landlock_plan(4, "/s", [(n, True)])) for n in ("dev", "a/b", ".", "")))
    root = tempfile.mkdtemp(prefix="mcomp-roc-")
    try:
        for d in ("dev/pts", "bin", "home"):
            os.makedirs(os.path.join(root, d))
        open(os.path.join(root, "vmlinuz"), "w").close()
        os.symlink(os.path.join(root, "dev"), os.path.join(root, "devices"))
        os.symlink(os.path.join(root, "dev", "pts"), os.path.join(root, "ptys"))
        os.symlink(root, os.path.join(root, "self"))
        os.symlink(os.path.join(root, "nowhere"), os.path.join(root, "dangling"))
        got = m.Kernel().top_entries(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    check("the top of / it reads from: folders and files, but dev, a link into dev, a link back to / itself and a "
          "link to nothing", got == [("bin", True), ("home", True), ("vmlinuz", False)], got)


_LIBPROC = []
STUBBORN = 0x3FFFFF00      # a stand-in process that's always running in the run's session (o["stubborn"])


def libproc():
    """This Mac's libproc (the stand-in kernel's view of processes here: no /proc on a Mac)."""
    if not _LIBPROC:
        import ctypes
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        lib.proc_listallpids.restype = ctypes.c_int
        lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        _LIBPROC.append(lib)
    return _LIBPROC[0]


def mac_pids():
    import ctypes
    n = 8192
    while True:
        buf = (ctypes.c_int * n)()
        got = libproc().proc_listallpids(buf, ctypes.sizeof(buf))
        if got < 0:
            raise OSError(ctypes.get_errno(), "proc_listallpids")
        if got < n:
            return sorted((p for p in buf[:got] if p > 0), reverse=True)
        n *= 2


def mac_member(pid, sid):
    """(parent, state) of a process of session SID on this Mac (getsid; proc_pidinfo's BSD info: SSTOP 4, SZOMB 5),
    else None. A zombie isn't seen here (getsid refuses it): this Mac's orphans aren't the run's to reap anyway."""
    import ctypes
    try:
        if os.getsid(pid) != sid:
            return None
    except OSError:
        return None
    buf = ctypes.create_string_buffer(136)
    if libproc().proc_pidinfo(pid, 3, 0, buf, 136) != 136:     # PROC_PIDTBSDINFO
        return None
    _flags, status, _x, _pid, parent = struct.unpack_from("<5I", buf.raw)
    return parent, {4: "stopped", 5: "dead"}.get(status, "run")


def session_left(sid):
    """The processes still in session SID (this Mac's view, or /proc's)."""
    if sys.platform == "darwin":
        return [p for p in mac_pids() if mac_member(p, sid)]
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit() and os.path.exists(f"/proc/{p}/stat"):
            try:
                if os.getsid(int(p)) == sid:
                    out.append(int(p))
            except OSError:
                pass
    return out


def fake_kernel(m, **over):
    """A stand-in for the kernel's calls: records them; o["fail"] names the ones that fail; only o["real"] (used in a
    forked child, never this test process) makes setsid and setpgid for real. Its view of processes (the
    run's end) is this Mac's own, through libproc (on Linux, the program's own /proc and pidfds); o["stubborn"] adds one
    in the run's session that never stops or dies; o["sendlog"], a file, gets a line "PID SIGNAL" for each signal sent."""

    class K(m.Kernel):
        def __init__(self):
            super().__init__()
            self.calls, self.paths, self.nfd = [], {}, 100
            self.o = {"machine": "aarch64", "abi": 4, "nnp": 1, "fail": set(), "missing": set(), "kind": {},
                      "top": [("bin", True), ("etc", True), ("vmlinuz", False)],
                      "status": {"Seccomp": "\t2", "NoNewPrivs": "\t1"}, "real": False, "stubborn": False,
                      "sendlog": None}
            self.o.update(over)

        def _do(self, what, *info):
            self.calls.append((what,) + info)
            if what in self.o["fail"]:
                raise OSError(1, f"{what} refused (a test)")

        def setsid(self):
            self._do("setsid")
            if self.o["real"]:
                os.setsid()

        def setpgid(self):
            self._do("setpgid")
            if self.o["real"]:
                os.setpgid(0, 0)

        def getsid(self):                           # (real: its own; else as if it led its session)
            return os.getsid(0) if self.o["real"] else os.getpid()

        def prctl(self, option, arg2=0, arg3=0, arg4=0, arg5=0):
            names = {m.PR_SET_PDEATHSIG: "pdeathsig", m.PR_SET_CHILD_SUBREAPER: "subreaper",
                     m.PR_SET_NO_NEW_PRIVS: "nnp", m.PR_GET_NO_NEW_PRIVS: "get_nnp", m.PR_SET_SECCOMP: "prctl_seccomp"}
            self._do(names.get(option, f"prctl{option}"), arg2)
            return self.o["nnp"] if option == m.PR_GET_NO_NEW_PRIVS else 0

        def machine(self):
            return self.o["machine"]

        def landlock_abi(self):
            self.calls.append(("abi",))
            return self.o["abi"]

        def landlock_create_ruleset(self, attr):
            self._do("create", attr)
            return 7

        def landlock_add_rule(self, ruleset, rule_type, attr):
            self._do("add_port" if rule_type == m.LANDLOCK_RULE_NET_PORT else "add_path", rule_type, attr)

        def landlock_restrict_self(self, ruleset):
            self._do("restrict", ruleset)

        def seccomp(self, program):
            self._do("seccomp", program)

        def open_path(self, path):
            if path in self.o["missing"]:
                raise FileNotFoundError(2, "missing (a test)", path)
            self.nfd += 1
            self.paths[self.nfd] = path
            self.calls.append(("open", path))
            return self.nfd

        def is_dir(self, fd):
            p = self.paths[fd]
            return self.o["kind"].get(p, not p.startswith("/dev/") and p != "/vmlinuz")

        def close(self, fd):
            self.calls.append(("close", fd))

        def top_entries(self, root="/"):
            return self.o["top"]

        def close_from(self, low, keep):
            self._do("close_from", low, keep)

        def proc_status(self):
            self._do("proc_status")
            return self.o["status"]

        def pids(self):
            got = mac_pids() if sys.platform == "darwin" else super().pids()
            return ([STUBBORN] if self.o["stubborn"] else []) + got

        def member(self, pid, sid):
            if pid == STUBBORN:
                return (1, "run") if self.o["stubborn"] else None
            return mac_member(pid, sid) if sys.platform == "darwin" else super().member(pid, sid)

        def send(self, pid, sid, sig):
            if self.o["sendlog"]:
                with open(self.o["sendlog"], "a") as f:
                    f.write(f"{pid} {int(sig)}\n")
            if pid == STUBBORN:
                return True
            if sys.platform != "darwin":
                return super().send(pid, sid, sig)
            try:
                if os.getsid(pid) != sid:
                    return False
                os.kill(pid, sig)
                return True
            except OSError:
                return False

        def exec(self, cmd, env):
            self._do("exec", cmd)
            if self.o["real"]:
                os.execvpe(cmd[0], cmd, env)

    return K()


def confine_checks(name, m):
    print(f"the read-only confinement's steps before exec ({name})")
    r, w = os.pipe()
    environ = {"PATH": "/usr/bin:/bin", "HOME": "/home/u", "DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0",
               "XAUTHORITY": "/home/u/.Xauthority", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
               "AT_SPI_BUS_ADDRESS": "unix:path=/run/user/1000/at-spi/bus", "SSH_AUTH_SOCK": "/tmp/agent",
               "TMPDIR": "/tmp", "LANG": "C.UTF-8"}
    scratch = "/tmp/mcsh.ro.test"
    try:
        for machine in ("aarch64", "x86_64"):
            for abi in (3, 4, 6, 9):
                k = fake_kernel(m, machine=machine, abi=abi)
                env, got_abi, network = m.confine(k, w, scratch, os.getppid(), environ)
                order = [c[0] for c in k.calls if c[0] not in ("open", "close", "add_path", "add_port")]
                used = min(abi, m.KNOWN_ABI)
                ok = (order == ["setpgid", "pdeathsig", "close_from", "nnp", "get_nnp", "abi", "create", "restrict",
                                "seccomp", "proc_status"]
                      and next(c for c in k.calls if c[0] == "create")[1] == m.ruleset_attr(used)
                      and next(c for c in k.calls if c[0] == "seccomp")[1] == m.seccomp_program(machine, used)
                      and got_abi == used and network == ("web" if used >= 4 else "none")
                      and env == {"PATH": "/usr/bin:/bin", "HOME": "/home/u", "TMPDIR": scratch, "LANG": "C.UTF-8"}
                      and ("close_from", 3, w) in k.calls and not os.get_inheritable(w)
                      and ("pdeathsig", signal.SIGKILL) in k.calls
                      and sum(c[0] == "add_port" for c in k.calls) == (2 if used >= 4 else 0)
                      and all(("close", fd) in k.calls for fd in list(k.paths) + [7]))
                if not ok:
                    break
            if not ok:
                break
        check("confined, in order: its own group (in the session the parent leads), PDEATHSIG, descriptors above 2 closed (the status one kept, closed "
              "at exec), the desktop's variables out and TMPDIR the scratch folder, NO_NEW_PRIVS (read back), the "
              "Landlock ruleset at the kernel's ABI (at most the newest it knows), every rule, restrict_self, then the "
              "seccomp filter for that architecture and ABI, then the check; each descriptor it opened closed",
              ok, (machine, abi, [c[0] for c in k.calls]))

        def fails(step_want, **over):
            k = fake_kernel(m, **over)
            try:
                m.confine(k, w, scratch, os.getppid(), environ)
            except m.Fail as f:
                return f.step == step_want and not any(c[0] == "exec" for c in k.calls), (f.step, f.detail, k)
            return False, ("confined", None, k)

        cases = {
            "its own group can't be had": ("process", {"fail": {"setpgid"}}),
            "PDEATHSIG can't be set": ("process", {"fail": {"pdeathsig"}}),
            "descriptors can't be closed": ("descriptors", {"fail": {"close_from"}}),
            "NO_NEW_PRIVS can't be set": ("no_new_privs", {"fail": {"nnp"}}),
            "NO_NEW_PRIVS reads back unset": ("no_new_privs", {"nnp": 0}),
            "an architecture it doesn't know": ("arch", {"machine": "riscv64"}),
            "not Linux": ("arch", {"machine": ""}),
            "no Landlock (ABI 0)": ("landlock_abi", {"abi": 0}),
            "Landlock's ABI not a number": ("landlock_abi", {"abi": None}),
            "Landlock ABI 1 (Linux 5.13): no TRUNCATE": ("landlock_old", {"abi": 1}),
            "Landlock ABI 2 (Linux 5.19): no TRUNCATE": ("landlock_old", {"abi": 2}),
            "the ruleset can't be made": ("landlock", {"fail": {"create"}}),
            "a path rule can't be added": ("landlock", {"fail": {"add_path"}}),
            "a port rule can't be added": ("landlock", {"fail": {"add_port"}}),
            "restrict_self fails": ("landlock", {"fail": {"restrict"}}),
            "/ can't be opened": ("landlock", {"missing": {"/"}}),
            "the scratch folder can't be opened": ("landlock", {"missing": {scratch}}),
            "a path changed kind between the listing and the rule": ("landlock", {"kind": {"/etc": False}}),
            "the seccomp filter can't be installed": ("seccomp", {"fail": {"seccomp"}}),
            "/proc/self/status can't be read": ("check", {"fail": {"proc_status"}}),
            "Seccomp isn't 2": ("check", {"status": {"Seccomp": "\t0", "NoNewPrivs": "\t1"}}),
            "NoNewPrivs isn't 1": ("check", {"status": {"Seccomp": "\t2", "NoNewPrivs": "\t0"}}),
            "neither is there": ("check", {"status": {}}),
        }
        bad = {}
        for what, (step, over) in cases.items():
            ok, info = fails(step, **over)
            if not ok:
                bad[what] = info[:2]
        check(f"fail closed: each of {len(cases)} failures (every step) ends at its own step, never running the "
              "command", not bad, bad)
        ok, info = fails("landlock", fail={"restrict"})
        k = info[2]
        check("...and nothing after a failed step runs (restrict_self failed: no seccomp, no check)",
              ok and not any(c[0] in ("seccomp", "proc_status") for c in k.calls), [c[0] for c in k.calls])
        k = fake_kernel(m, missing={"/vmlinuz", "/etc"})
        m.confine(k, w, scratch, os.getppid(), environ)
        check("a path at the top that's gone by the time it's opened is left out (less to read), not refused",
              not any(c[0] == "open" and c[1] in ("/vmlinuz", "/etc") for c in k.calls))
    finally:
        os.close(r)
        os.close(w)


def fd_open(n):
    try:
        os.fstat(n)
        return True
    except OSError:
        return False


def status_lines(fd):
    out = b""
    while True:
        chunk = os.read(fd, 4096)
        if not chunk:
            return out.decode()
        out += chunk


RUNS = []      # the pid of each run() run_in_child made (it leads the run's session)


def run_in_child(m, k, cmd, tmp, before=None, stop_after=None, pidfile=None):
    """run() in a forked process (it sets signal handlers and forks itself), the way the VM's half runs the program:
    (its exit code, its status lines). STOP_AFTER: SIGTERM to it once PIDFILE says the script is up. Its pid goes in
    RUNS (the run's session is that number)."""
    r, w = os.pipe()
    pid = os.fork()
    RUNS.append(pid)
    if pid == 0:
        try:
            os.close(r)
            tempfile.tempdir = tmp
            if before:
                before()
            code = m.run(w, cmd, k)
        except BaseException:       # noqa: BLE001
            code = 120
        os._exit(code)
    os.close(w)
    if stop_after is not None:
        deadline = time.monotonic() + 20
        while not (os.path.exists(pidfile) and open(pidfile).read().strip()) and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(stop_after)
        os.kill(pid, signal.SIGTERM)
    _, status = os.waitpid(pid, 0)
    lines = status_lines(r)
    os.close(r)
    return os.waitstatus_to_exitcode(status), lines


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def lifecycle_checks(name, m):
    print(f"the read-only confinement's run: its parent's side ({name}, on this Mac with a stand-in kernel)")
    td = tempfile.mkdtemp(prefix="mcomp-roc-")
    try:
        tmp = os.path.join(td, "tmp")
        os.makedirs(tmp)
        out = os.path.join(td, "out")
        code, lines = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", f'echo "$TMPDIR|${{DISPLAY-}}" > {out}; '
                                                                  'test -d "$TMPDIR" && exit 7'], tmp,
                                   before=lambda: os.environ.update(DISPLAY=":0"))
        said = open(out).read().strip() if os.path.exists(out) else ""
        check("the script's exit code is the run's; it said ok (the ABI and network) before the script started and "
              "'end clean' after; the scratch folder was the script's TMPDIR, and is gone after; DISPLAY wasn't passed on",
              code == 7 and lines == "ok 4 web\nend clean\n" and said.startswith(os.path.join(tmp, m.SCRATCH_PREFIX))
              and said.endswith("|") and os.listdir(tmp) == [], (code, lines, said, os.listdir(tmp)))
        code, _ = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", "kill -KILL $$"], tmp)
        check("a script killed by a signal: 128 plus it", code == 137, code)
        said = os.path.join(td, "session")
        code, _ = run_in_child(m, fake_kernel(m, real=True), [sys.executable, "-c", (
            "import os, sys\nsid = os.getsid(0)\nopen(sys.argv[1], 'w').write(' '.join(str(v) for v in (sid, "
            "os.getpgrp(), os.getpid(), os.getppid(), os.getpgid(sid))))\n"), said], tmp)
        sid, pgrp, mine, parent, parent_group = (int(v) for v in open(said).read().split())
        check("the run's processes are in a session the run's parent leads (its group its own), each group of the run "
              "made by the run (the script's its own): no group of it can be orphaned while the parent lives",
              code == 0 and sid == RUNS[-1] == parent == parent_group and pgrp == mine != sid,
              (code, sid, RUNS[-1], pgrp, mine, parent, parent_group))
        pidfile = os.path.join(td, "left.pid")
        code, _ = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", f"sleep 31.7 & echo $! > {pidfile}; exit 0"],
                               tmp)
        left = int(open(pidfile).read())
        deadline = time.monotonic() + 5
        while alive(left) and time.monotonic() < deadline:
            time.sleep(0.05)
        check("what the script left running in its group is ended with it", code == 0 and not alive(left), left)
        pidfile = os.path.join(td, "stop.pid")
        t0 = time.monotonic()
        code, _ = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", f"echo $$ > {pidfile}; sleep 31.8; exit 0"],
                               tmp, stop_after=0.3, pidfile=pidfile)
        script = int(open(pidfile).read())
        check("stopped (SIGTERM: the Mac's deadline, ssh gone): 128+15, the script ended at once, its scratch folder "
              "gone", code == 143 and not alive(script) and time.monotonic() - t0 < 10 and os.listdir(tmp) == [],
              (code, alive(script), os.listdir(tmp)))
        for what, script, stop in (
                # C3's chain, each process in a group of its own (set -m), forking as fast as it can (to a depth of
                # 600 at most, kept alive there, so a failure can't fill this computer's process table)
                ("a chain that forks as fast as it can (`f(){ f & wait; }; f`), each in a group of its own (set -m), "
                 "stopped while it grows",
                 'echo $$ > "$PIDFILE"; set -m; f(){ if [ "$1" -lt 600 ]; then f $(($1 + 1)) & wait; else sleep 30; '
                 'fi; }; f 0', 0.3),
                # Codex's: 300 generations, each its own group (setpgid), the script gone once they're up
                ("a 300-generation chain, each generation in a group of its own (setpgid), left by a script that "
                 "ended", f'echo $$ > "$PIDFILE"; "{sys.executable}" "$CHAIN" "$READY" & '
                 'while [ ! -s "$READY" ]; do sleep 0.05; done; exit 0', None)):
            pidfile, ready, log = (os.path.join(td, n) for n in ("chain.pid", "chain.ready", "sends"))
            for f in (pidfile, ready, log):
                if os.path.exists(f):
                    os.remove(f)
            chain = os.path.join(td, "chain.py")
            with open(chain, "w") as f:
                f.write("import os, sys, time\nfor i in range(300):\n    if os.fork():\n        time.sleep(30)\n"
                        "        os._exit(0)\n    os.setpgid(0, 0)\nopen(sys.argv[1], 'w').write('up')\ntime.sleep(30)\n")
            t0 = time.monotonic()
            code, lines = run_in_child(m, fake_kernel(m, real=True, sendlog=log), ["bash", "-c", script], tmp,
                                       before=lambda c=chain, p=pidfile, r=ready: os.environ.update(
                                           CHAIN=c, PIDFILE=p, READY=r), stop_after=stop, pidfile=pidfile)
            leader = int(open(pidfile).read())
            left = session_left(RUNS[-1])               # (the run's session: its parent's)
            for p in left:                              # (a failure's processes, ended here)
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
            check(f"{what}: every process of the run's session ended, 'end clean', its scratch folder gone",
                  not left and lines == "ok 4 web\nend clean\n" and code == (143 if stop else 0)
                  and os.listdir(tmp) == [], (len(left), lines, code, round(time.monotonic() - t0, 1), os.listdir(tmp)))
        sends = [tuple(int(x) for x in ln.split()) for ln in open(log)] if os.path.exists(log) else []
        first = {}
        for i, (p, sig) in enumerate(sends):
            first.setdefault((p, sig), i)
        stops = {p for p, sig in sends if sig == signal.SIGSTOP}
        kills = {p for p, sig in sends if sig == signal.SIGKILL}
        first_kill = min((i for (_p, sig), i in first.items() if sig == signal.SIGKILL), default=len(sends))
        check("...each of its processes stopped before any is killed (a stopped process can't fork): SIGSTOP to every "
              "generation, all of them before the first SIGKILL, then SIGKILL to each",
              len(stops) >= 300 and kills == stops and all(first[(p, signal.SIGSTOP)] < first_kill for p in kills),
              (len(stops), len(kills), first_kill))
        out = os.path.join(td, "zombies")

        def orphans():                                  # 50 children of the run's parent that end while it waits: the
            for _ in range(50):                         # run's orphans, as its subreaper gets them
                if os.fork() == 0:
                    time.sleep(0.2)
                    os._exit(0)
        code, _ = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", f'sleep 1.5; ps -A -o ppid=,stat= | awk -v p=$PPID '
                                                                           f'\'$1 == p && $2 ~ /^Z/\' | wc -l > {out}'],
                               tmp, before=orphans)
        zombies = open(out).read().strip() if os.path.exists(out) else "?"
        check("while it waits for the script, its other children (the run's orphans) are reaped as they end: none of 50 "
              "stays a zombie", code == 0 and zombies == "0", (code, zombies))
        exited = list(range(1000, 1050)) + [999]
        reaped = []

        class Got:
            def __init__(self, pid):
                self.si_pid, self.si_code, self.si_status = pid, os.CLD_EXITED, 0

        def waitid(idtype, _id, options):
            assert idtype == os.P_ALL and options & os.WNOWAIT and options & os.WEXITED
            return Got(exited[0])

        def waitpid(pid, _options):
            reaped.append(pid)
            exited.remove(pid)
            return pid, 0
        r = m.wait_leader(999, waitid=waitid, waitpid=waitpid)
        check("...each reaped by its pid, the script's leader not (its zombie holds the session's number to the end)",
              r.si_pid == 999 and reaped == list(range(1000, 1050)) and exited == [999], (reaped[-3:], exited))
        code, lines = run_in_child(m, fake_kernel(m, real=True, stubborn=True), ["sh", "-c", "exit 3"], tmp,
                                   before=lambda: (setattr(m, "END_S", 1.0), setattr(m, "KILL_S", 0.4)))
        kept = os.listdir(tmp)
        for n in kept:
            m.remove_tree(os.path.join(tmp, n))
        check("a process of the run still there when its end runs out of time: 'end left N' (never silent), the scratch "
              "folder kept (not removed while something of the run could still change it), the script's exit code",
              code == 3 and lines == "ok 4 web\nend left 1\n" and len(kept) == 1
              and kept[0].startswith(m.SCRATCH_PREFIX), (code, lines, kept))
        flat = os.path.join(td, "flat")
        os.makedirs(flat)
        for i in range(5000):
            os.close(os.open(os.path.join(flat, f"f{i}"), os.O_CREAT | os.O_WRONLY, 0o600))
        t0 = time.monotonic()
        gone = m.remove_tree(flat, time.monotonic() + 0.005)
        took, still = time.monotonic() - t0, len(os.listdir(flat)) if os.path.isdir(flat) else 0
        m.remove_tree(flat)
        check("removing a folder of 5000 files with 5 ms left stops at its deadline inside the folder (looked at "
              "before each entry), and what's left stays", gone is False and still > 0 and took < 0.5,
              (gone, still, round(took, 3)))
        many = 'cd "$TMPDIR" && for i in $(seq 5000); do : > f$i; done; exit 4'
        code, lines = run_in_child(m, fake_kernel(m, real=True), ["bash", "-c", many], tmp,
                                   before=lambda: setattr(m, "REMOVE_S", 0.005))
        kept = os.listdir(tmp)
        for n in kept:
            m.remove_tree(os.path.join(tmp, n))
        check("...and a run whose scratch folder isn't all removed in time says so: 'end kept' (every process ended, "
              "the folder kept), the script's exit code", code == 4 and lines == "ok 4 web\nend kept\n"
              and len(kept) == 1 and kept[0].startswith(m.SCRATCH_PREFIX), (code, lines, kept))
        keep = os.path.join(td, "keep")
        os.makedirs(os.path.join(keep, "inner"))
        open(os.path.join(keep, "inner", "file"), "w").write("mine")
        script = (f'cd "$TMPDIR" && ln -s {keep} folder && ln -s {keep}/inner/file file && mkdir -p a/b/c && '
                  f'ln -s {keep} a/b/c/back && touch a/b/c/x && chmod 000 a/b/c a && mkdir deep && cd deep && '
                  'for i in $(seq 60); do mkdir d && cd d; done; touch end; exit 0')
        code, _ = run_in_child(m, fake_kernel(m, real=True), ["sh", "-c", script], tmp)
        check("the scratch folder is removed without following a link: links to folders and files outside, a folder "
              "the script made unreadable, 60 levels deep; what the links led to is still there",
              code == 0 and os.listdir(tmp) == [] and open(os.path.join(keep, "inner", "file")).read() == "mine",
              (code, os.listdir(tmp)))
        os.symlink(keep, os.path.join(td, "swapped"))   # a folder swapped for a link after it was listed
        base = os.open(td, os.O_RDONLY)
        try:
            m._open_dir("swapped", base)
            opened = "opened"
        except OSError as e:
            opened = errno.errorcode.get(e.errno, e.errno)
        finally:
            os.close(base)
        check("...and a folder it opens is opened without following a link (a link where a folder was listed is "
              "refused)", opened in ("ELOOP", "ENOTDIR"), opened)
        outside = os.path.join(td, "outside")
        os.makedirs(outside)
        os.chmod(outside, 0o500)
        swap = os.path.join(td, "swap")
        os.makedirs(os.path.join(swap, "sub"))
        real_open, done = os.open, []

        def racing_open(path, flags, mode=0o777, *, dir_fd=None):     # unreadable, then a link, as it's looked at
            if path == "sub" and not done:
                done.append(1)
                os.rmdir(os.path.join(swap, "sub"))
                os.symlink(outside, os.path.join(swap, "sub"))
                raise PermissionError(errno.EACCES, "unreadable (a test)", path)
            return real_open(path, flags, mode, dir_fd=dir_fd)
        base = os.open(swap, os.O_RDONLY)
        os.open = racing_open
        try:
            m._open_dir("sub", base)
            got = "opened"
        except OSError as e:
            got = errno.errorcode.get(e.errno, e.errno)
        finally:
            os.open = real_open
            os.close(base)
        mode = stat.S_IMODE(os.stat(outside).st_mode)
        check("...and a folder it can't read, swapped for a link before it's made readable, is never changed through "
              "the link: the folder outside keeps its mode, and the link isn't opened",
              got != "opened" and mode == 0o500, (got, oct(mode)))
        r3, w3 = os.pipe()
        pid = os.fork()
        if pid == 0:                                    # the real descriptor closer: only the status one stays
            try:
                os.close(r3)
                held = [os.dup2(w3, n) for n in (5, 9, 40, 200)] + [os.dup(w3)]
                keep_fd = os.dup2(w3, 7)
                os.close(w3)
                m.Kernel().close_from(3, keep_fd)
                left = [n for n in held if fd_open(n)]
                os.write(keep_fd, json.dumps({"left": left, "kept": fd_open(keep_fd)}).encode())
                os._exit(0)
            except BaseException:   # noqa: BLE001
                os._exit(3)
        os.close(w3)
        got = status_lines(r3)
        os.close(r3)
        os.waitpid(pid, 0)
        check("its descriptor closer closes every one from 3 up but the status descriptor", got == '{"left": [], '
              '"kept": true}', got)
        marker = os.path.join(td, "ran")
        bad = {}
        for step, over, before in (("arch", {"machine": "riscv64"}, None), ("process", {"fail": {"pdeathsig"}}, None),
                                   ("process", {"fail": {"subreaper"}}, None),
                                   ("scratch", {}, lambda: setattr(tempfile, "tempdir", os.path.join(td, "nope"))),
                                   ("landlock_abi", {"abi": 0}, None), ("landlock_old", {"abi": 2}, None),
                                   ("landlock", {"fail": {"restrict"}}, None),
                                   ("seccomp", {"fail": {"seccomp"}}, None),
                                   ("check", {"status": {"Seccomp": "\t0"}}, None)):
            code, lines = run_in_child(m, fake_kernel(m, real=True, **over), ["touch", marker], tmp, before=before)
            first, _, rest = lines.partition("\n")
            if not (code == m.CANT_CONFINE and first.startswith(f"fail {step} ") and rest in ("", "end clean\n")
                    and not os.path.exists(marker) and os.listdir(tmp) == []):
                bad[step] = (code, lines, os.path.exists(marker), os.listdir(tmp))
        check(f"refused at each step: exit {m.CANT_CONFINE}, one line saying the step (then the end's, once a child "
              "was made), the command never ran, no scratch folder left", not bad, bad)
        sr, sw = os.pipe()
        try:
            r = subprocess.run([sys.executable, "-I", m.__file__, "--status-fd", str(sw), "--", "touch", marker],
                               pass_fds=(sw,), capture_output=True, text=True, timeout=30)
            os.close(sw)
            sw = None
            said = status_lines(sr)
        finally:
            os.close(sr)
            if sw is not None:
                os.close(sw)
        check("the program itself on this Mac: refused (not Linux), exit 97, the line on its status descriptor; nothing "
              "ran", r.returncode == m.CANT_CONFINE and said == "fail arch not Linux\n" and not os.path.exists(marker),
              (r.returncode, said, r.stderr[-200:]))
        bad = {}
        for argv in ([], ["--status-fd", "3"], ["--status-fd", "2", "--", "true"], ["--status-fd", "x", "--", "true"],
                     ["--status-fd", "3", "--status-fd", "4", "--", "true"], ["--frob", "--", "true"],
                     ["--status-fd", "3", "--"]):
            r = subprocess.run([sys.executable, "-I", m.__file__, *argv], capture_output=True, text=True, timeout=30)
            if r.returncode != 2 or "usage:" not in r.stderr:
                bad[" ".join(argv) or "(none)"] = r.returncode
        r = subprocess.run([sys.executable, "-I", m.__file__, "--status-fd=5", "--", "true"], capture_output=True,
                           text=True, timeout=30, env=dict(os.environ, MCOMP_PARSE_ONLY="1"))
        check("its command line: --status-fd N (3 or more) once, then -- and the command; anything else is a usage "
              "error (exit 2)", not bad and r.returncode == 99 and "parse-only: read_only_confine.py: taken" in r.stdout,
              (bad, r.returncode))
        proc = os.path.join(td, "proc")
        stop_bit, kill_bit = 1 << 18, 1 << 8            # SIGSTOP (19), SIGKILL (9) in a pending mask
        for pid, stat_line, tasks, pending in (
                (10, "10 (sh) S 7 10 500", {10: "S"}, 0), (11, "11 (a) b) R 7 11 500", {11: "R"}, stop_bit),
                (12, "12 (x) T 10 12 500", {12: "T", 13: "T"}, 0), (14, "14 (y) Z 10 14 500", {14: "Z"}, 0),
                (15, "15 (thr) Z 10 15 500", {15: "Z", 16: "R"}, 0), (16, "16 (o) S 1 16 501", {16: "S"}, 0),
                (17, "garbage", {}, 0), (18, "18 (k) D 10 18 500", {18: "D"}, kill_bit),
                (19, "19 (m) S 10 19 500", {19: "T", 20: "S"}, 0), (21, "21 (n) t 10 21 500", {21: "t"}, 0)):
            os.makedirs(os.path.join(proc, str(pid), "task"))
            open(os.path.join(proc, str(pid), "stat"), "w").write(stat_line + " 0 0\n")
            for tid, st in tasks.items():
                os.makedirs(os.path.join(proc, str(pid), "task", str(tid)))
                open(os.path.join(proc, str(pid), "task", str(tid), "stat"), "w").write(f"{tid} (t) {st} 1 1 500 0\n")
            open(os.path.join(proc, str(pid), "status"), "w").write(f"SigPnd:\t0000000000000000\nShdPnd:\t{pending:016x}\n")
        got = {p: m.proc_member(p, 500, proc) for p in range(10, 22)}
        want = {10: (7, "run"), 11: (7, "run"), 12: (10, "stopped"), 13: None, 14: (10, "dead"), 15: (10, "run"),
                16: None, 17: None, 18: (10, "run"), 19: (10, "run"), 20: None, 21: (10, "stopped")}
        check("a process of the session, from /proc: its parent and state from every thread (a name with a parenthesis "
              "in it, a leader thread gone with another running, one thread stopped of two); a stop or kill pending "
              "for a thread still running doesn't make it stopped (it may be in the middle of a fork); another "
              "session's, a missing or garbled one, not one", got == want and m.proc_session(10, proc) == 500
              and m.proc_session(17, proc) is None, {p: g for p, g in got.items() if g != want[p]})
        stop, kill = signal.SIGSTOP, signal.SIGKILL

        class Session:
            """A stand-in kernel's view of a run's session, for end_session: PROCS {pid: [parent, state]}; a killed
            process is gone at the next look. ON_LOOK(n) runs at each look (n from 1), ON_STOP(pid) when a stop is
            sent: what the processes do meanwhile."""

            def __init__(self, procs, on_look=None, on_stop=None):
                self.procs, self.looks, self.on_look, self.on_stop = procs, 0, on_look, on_stop
                self.stopped_first, self.killed_running = set(), []

            def pids(self):
                self.looks += 1
                if self.on_look:
                    self.on_look(self)
                return sorted(self.procs, reverse=True)

            def member(self, pid, sid):
                v = self.procs.get(pid)
                return (v[0], v[1]) if v else None

            def send(self, pid, sid, sig):
                v = self.procs.get(pid)
                if v is None:
                    return False
                if sig == stop:
                    self.stopped_first.add(pid)
                    if not (self.on_stop and self.on_stop(self, pid)):
                        v[1] = "stopped"
                elif sig == kill:
                    if v[1] == "run":
                        self.killed_running.append(pid)
                    del self.procs[pid]
                return True

        def resumed(k):                             # A (100) runs again and forks a child at every look
            if k.procs.get(100, [0, ""])[1] == "run" and k.looks > 2:
                k.procs[k.looks + 1000] = [100, "run"]

        def late(k, pid):                           # B (101): its first stop is late; its second resumes A first
            if pid != 101:
                return False
            k.b = getattr(k, "b", 0) + 1
            if k.b == 1:
                return True                         # (still running)
            if k.b == 2 and 100 in k.procs:
                k.procs[100][1] = "run"             # SIGCONT to A, stopped and already looked at, from B
            return False
        k = Session({100: [1, "run"], 101: [1, "run"]}, on_look=resumed, on_stop=late)
        t0 = time.monotonic()
        left = m.end_session(k, 500, keep=0, wait_s=2.0, kill_s=0.5)
        took = time.monotonic() - t0
        check("the run's end checks the processes it stopped again: one continued by another (the re-check's "
              "two-process SIGCONT loop) is found running and stopped again, so every process is stopped before any "
              "is killed, long before the stop's deadline", left == 0 and not k.killed_running and took < 1.0,
              (left, k.killed_running[:5], round(took, 2)))

        def forked(k):                              # P (100) looked stopped, but its fork lands after the first look
            if k.looks == 2:
                k.procs[101] = [100, "run"]
        k = Session({100: [1, "stopped"]}, on_look=forked)
        left = m.end_session(k, 500, keep=0, wait_s=2.0, kill_s=0.5)
        check("...and a fork that lands between two looks: the stopping ends only after two full looks in a row find "
              "none running and none new, so the child is stopped before it's killed", left == 0
              and not k.killed_running and 101 in k.stopped_first and k.looks >= 5, (left, k.killed_running, k.looks))
        sent = []

        def stuck(k, pid):                          # 100 doesn't stop (in the kernel, say): still running at the kill
            sent.append((pid, stop, k.looks))
            return pid == 100
        k = Session({100: [1, "run"], 101: [1, "stopped"]}, on_stop=stuck)
        real_send = k.send

        def logged(pid, sid, sig):
            if sig == kill:
                sent.append((pid, kill, k.looks))
            return real_send(pid, sid, sig)
        k.send = logged
        left = m.end_session(k, 500, keep=0, wait_s=0.4, kill_s=0.2)
        kills = {p: n for p, sig, n in sent if sig == kill}
        check("...and when the killing starts with one running (it ran out the stopping), each round stops what it finds "
              "running before it sends the kills", left == 0 and 100 in kills and (100, stop, kills[100]) in sent,
              (left, sent[-3:]))
        said = []
        r2, w2 = os.pipe()
        m.say(w2, "fail landlock \x1b[2J" + "é" * 400)
        os.close(w2)
        said = status_lines(r2)
        os.close(r2)
        check("a status line is printable ASCII, at most 300 characters, one line", said.count("\n") == 1
              and len(said) <= 301 and all(" " <= ch <= "~" for ch in said.rstrip("\n")), said[:80])
    finally:
        for d, _ds, _fs in os.walk(td):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        shutil.rmtree(td, ignore_errors=True)


def read_only_confine_checks():
    found = confiners()
    check("at least one guest confines --read-only (its manifest's parts.read_only_confine), and macOS's doesn't",
          found and manifests.part("macos", "read_only_confine") is None, [n for n, _ in found])
    for name, m in found:
        bpf_checks(name, m)
        landlock_checks(name, m)
        confine_checks(name, m)
        lifecycle_checks(name, m)


def live_view_watch(g, si):
    """What looks after the live view's server in the desktop session (WATCH: session-init and the restart program start it).
    Run as they run it, with stand-ins for the desktop's programs. xprop says the size in $STUB/size, and with -spy what
    $STUB/says1 holds, and after each look (every 5 minutes) $STUB/says2 and on; the server runs while $STUB/runs is there, and
    $STUB/look1 and on hold what each look finds: its context switches, threads and viewers."""
    m = re.search(r"^WATCH='([^']*)'\n", si, re.M)
    check("session-init and the restart program look after the server with the same script", m and m[1] == g.WATCH, m and m[1])
    size = "_NET_DESKTOP_GEOMETRY(CARDINAL) = %s\n"
    big, small, no = size % "1920, 1080", size % "1280, 800", "_NET_DESKTOP_GEOMETRY:  not found.\n"
    stubs = {"id": "echo 1001", "sleep": 'echo "sleep $*" >> "$STUB/log"', "ps": 'echo "   $(cut -d" " -f2 "$STUB/look$(cat "$STUB/looked")")"',
             "ss": 'i=$(cut -d" " -f3 "$STUB/look$(cat "$STUB/looked")"); while [ $i -gt 0 ]; do echo 0; i=$((i-1)); done',
             "xprop": 'case "$*" in "-root -spy _NET_DESKTOP_GEOMETRY") cat "$STUB/says$(cat "$STUB/turn")" ;; '
                      '"-root _NET_DESKTOP_GEOMETRY") cat "$STUB/size" ;; esac',
             "timeout": 'case $1 in 2) shift; exec "$@" ;; -k) echo "try $2 $3" >> "$STUB/log"; shift 3; exec "$@" ;; esac\n'
                        '[ $1 = 300 ] || exit 9; shift; n=$(($(cat "$STUB/turn")+1)); echo $n > "$STUB/turn"; "$@"\n'
                        '[ -e "$STUB/look$n" ] || exit 1; exit 124',
             "flock": 'echo "lock $*" >> "$STUB/log"; case "$*" in *-n*) [ ! -e "$STUB/busy" ] ;; esac',
             "grep": 'n=$(($(cat "$STUB/looked")+1)); echo $n > "$STUB/looked"; echo look >> "$STUB/log"\n'
                     '[ "$*" != "ctxt /proc/77/status" ] || echo "ctxt $(cut -d" " -f1 "$STUB/look$n")"',
             "pgrep": '[ ! -e "$STUB/gone$(($(cat "$STUB/looked")+1))" ] || rm -f "$STUB/runs"\n'      # (by look 2, say)
                      '[ "$*" = "-u 1001 -x x11vnc" ] && [ -e "$STUB/runs" ] && echo 77',
             "pkill": 'echo "pkill $*" >> "$STUB/log"; [ -e "$STUB/runs" ] || exit 1; case "$*" in *KILL*) rm "$STUB/runs" ;; '
                      '*) [ -e "$STUB/stubborn" ] || rm "$STUB/runs" ;; esac',
             "x11vnc": '{ : >&9; } 2>/dev/null && with=" with the lock"; read -r x && with="$with with what xprop said"\n'
                       'echo "x11vnc $*${with:-}" >> "$STUB/log"; [ ! -s "$STUB/fails" ] || { sed -i.bak 1d "$STUB/fails"; exit 1; }\n'
                       ': > "$STUB/runs"'}
    end, start = ["pkill -u 1001 -x x11vnc"], ["try 1 8", "x11vnc -rfbport 5900 -bg"]
    again = ["lock -w 5 9"] + end + start
    slow = again[:2] + ["sleep 0.1"] * 29 + ["pkill -KILL -u 1001 -x x11vnc", "sleep 0.1"] + start
    look, looked = ["lock -n 9", "look"], ["lock -n 9", "look"] + end + start
    fine, one = "40 2 0", "50 4 1"
    got = {}

    def run(what, was, says, looks=(), files=(), first="", fails=0):
        for name in os.listdir(td):
            if name not in stubs and name != "run":
                os.remove(os.path.join(td, name))
        for name, text in [("log", ""), ("turn", "0"), ("looked", "0"), ("size", first), ("fails", "x\n" * fails)] + [(n, "") for n in files] \
                + [(f"says{n}", x) for n, x in enumerate(says, 1)] + [(f"look{n}", x + "\n") for n, x in enumerate(looks, 1)]:
            with open(os.path.join(td, name), "w") as f:
                f.write(text)
        r = subprocess.run(["/bin/sh", "-c", g.WATCH, "live-view-size", "x11vnc", "-rfbport", "5900", "-bg"], timeout=60,
                           env=dict(env, **({} if was is None else {"was": was.strip()})), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True)
        with open(os.path.join(td, "log")) as f:
            did = f.read().splitlines()
        want = wanted[what]
        if did != want or r.stderr:
            got[what] = (did, r.stderr)
    # was is None: session-init's (it starts the server first); else the restart program's.
    wanted = {"start": again, "start beside an old one": again, "start beside one that doesn't end": slow,
              "changed since the start": again * 2, "size not known at the start": again, "two failed starts":
              again + (["sleep 1"] + start) * 2, "never starts": again + (["sleep 1"] + start) * 2 + ["sleep 1"],
              "same": [], "changes": again * 2, "changed before": again, "size not known": again, "none ran": again}
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "run", "metacomputer"))
        for name, body in stubs.items():
            with open(os.path.join(td, name), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(td, name), 0o755)
        env = {"PATH": td + ":/usr/bin:/bin", "STUB": td, "XDG_RUNTIME_DIR": os.path.join(td, "run")}
        run("start", None, [big], first=big)
        run("start beside an old one", None, [big], files=["runs"], first=big)
        run("start beside one that doesn't end", None, [big], files=["runs", "stubborn"], first=big)
        run("changed since the start", None, [small], first=big)
        run("size not known at the start", None, [no + big], first=no)
        run("two failed starts", None, [big], first=big, fails=2)
        run("never starts", None, [big], first=big, fails=3)
        check("...started by session-init, it starts the server first, under the restart program's lock (which the server doesn't "
              "keep): one that's still there is ended, and killed when it hasn't ended after 3 s; a start that fails is tried "
              "three times, each with 8 s; a size that changed since is seen", got == {}, got)
        got.clear()
        run("same", big, [big * 3], files=["runs"])
        run("changes", big, [no + big * 2 + small * 2 + big], files=["runs"])
        run("changed before", big, [small], files=["runs"])
        run("size not known", "", [big + small], files=["runs"])
        run("none ran", big, [big + small])
        check("...started by the restart program, it starts the server again once for each change of size, with the same command "
              "line, also when none runs by then; not for the size it was started at, the same one again or the session's end",
              got == {}, got)
        got.clear()
        for what, looks, files, want in (
                ("fine", [fine, "41 2 0", "41 4 1"], ["runs"], look * 2 + looked),
                ("none runs", [fine], [], looked), ("gone since", [fine, fine], ["runs", "gone2"], look + looked),
                ("someone sees to it", [fine], ["busy"], look[:1]),
                ("99 ended", ["40 101 0"], ["runs"], look), ("100 ended", ["40 102 0"], ["runs"], looked),
                ("299 ended, someone connected", ["40 303 1"], ["runs"], look),
                ("300 ended, someone connected", ["40 304 1"], ["runs"], looked), ("a viewer", [one], ["runs"], look)):
            wanted[what] = want
            run(what, big, [big] * (len(looks) + 1), looks=looks, files=files)
        check("...every 5 minutes it starts the server again when none runs, when its main thread hasn't run since the last look, "
              "or when it holds 100 connections that have ended (300 while someone is connected); not while someone else has "
              "the lock", got == {}, got)
    # session-init's own part, with the same stand-ins (an earlier run's watch ends first).
    part = re.search(r"^LISTEN=.*?^fi\n", si, re.M | re.S)
    check("...session-init starts the server through it alone", part and part[0].count("x11vnc -display") == 1
          and re.findall(r'"\$@"', part[0].replace(g.WATCH, "")) == ['"$@"']
          and '  XDG_RUNTIME_DIR="${RUN%/metacomputer}" sh -c "$WATCH" live-view-size "$@" >/dev/null 2>&1 </dev/null || true\nfi\n'
          in part[0] and part[0].index("pkill -u \"$(id -u)\" -f '^xprop -root -spy _NET_DESKTOP_GEOMETRY$'")
          < part[0].index('sh -c "$WATCH"'), part and part[0])
    started, real = [], (g.subprocess.Popen, g.own, g.os.kill)
    g.subprocess.Popen = lambda argv, **kw: started.append((argv, kw.get("start_new_session")))
    g.os.kill = lambda pid, sig: started.append((pid, sig))
    line = [w.encode() for w in g.x11vnc_argv(g.session_display(), g.loopback_only())]
    runs = [b"sh", b"-c", g.WATCH.encode(), b"live-view-size"] + line + [b""]
    spy = [b"xprop", b"-root", b"-spy", b"_NET_DESKTOP_GEOMETRY", b""]
    try:
        g.own = lambda comm: [(4, spy), (5, [b"xprop", b"-root", b""])] if comm == "xprop" else []
        g.watch("= 1920, 1080")
        seen = []
        for others in ([], [(7, [b"sh", b"/opt/x", b"y", b""])], [(7, [b"sh", b"-c", b"live-view-size", b""])],
                       [(7, runs[:2] + [b"an earlier one"] + runs[3:])], [(7, [w for w in runs if w not in (b"-sb", b"0")])], [(8, runs)]):
            g.own = lambda comm, o=others: o if comm == "sh" else []
            seen.append(g.watched())
    finally:
        g.subprocess.Popen, g.own, g.os.kill = real
    check("...the restart program starts it in the desktop's session, on its own, with the size that the server was started at, "
          "after ending an earlier one, and finds one that runs, not one of another version", started == [(4, signal.SIGTERM), ([g.SESSION_RUN, "env", "was== 1920, 1080", "sh", "-c", g.WATCH, "live-view-size"]
                                              + g.x11vnc_argv(g.session_display(), g.loopback_only()), True)]
          and seen == [False] * 5 + [True], (started, seen))


def live_view_reset_checks():
    print("\nthe live view's restart program (parts.live_view_reset)")
    import contextlib
    import fcntl
    import importlib.util
    import io
    import shlex
    import threading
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
    m = re.search(r"^\s*set -- (x11vnc -display .*?-bg)\n", si.replace("\\\n", " "), re.M)
    line = m.group(1) if m else ""
    check("session-init starts the live view's server with -threads (each viewer's input goes in as it comes), -sb 0 (it "
          "doesn't rest for seconds on a still screen) and -rfbwait 20000 (a viewer that takes nothing for 20 s is dropped), "
          "not with -allinput", "-threads -sb 0 -rfbwait 20000 " in line and "-allinput" not in line, line)
    same = []
    for loopback in (False, True):
        listen, v6 = ("127.0.0.1", "-rfbportv6 -1") if loopback else ("0.0.0.0", "")
        words = shlex.split(line.replace('"${DISPLAY:-:0}"', ":0").replace('"$LISTEN"', listen).replace("$V6", v6)
                            .replace("$HOME", "/home/u"))
        same.append(words == g.x11vnc_argv(":0", loopback, home="/home/u"))
    check("...and the restart program starts it with exactly session-init's flags, on either listen address "
          "(/etc/metacomputer/vnc-listen's 127.0.0.1, or every address)", same == [True, True] and line, (same, line))
    live_view_watch(g, si)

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
            got[k] = g.queues()
        g.subprocess.run = lambda *a, **kw: R(b"", 1)
        got["fails"] = g.queues()
    finally:
        g.subprocess.run = real
    check("the program's receive queues: each viewer's on the live view's port only (another port's isn't), with or "
          "without ss's State column; none with none or junk; unknown when ss fails",
          got == {"two": [0, 4381991], "state": [70000], "none": [], "junk": [], "fails": None}, got)
    # The servers it finds: this account's x11vnc processes, how each was started and its threads.
    with tempfile.TemporaryDirectory() as td:
        flags = list(g.FLAGS)
        for pid, comm, argv, threads in ((101, "x11vnc", ["x11vnc"] + flags + ["-bg"], 7),
                                         (102, "x11vnc", ["x11vnc", "-forever", "-shared", "-quiet", "-allinput"], 1),
                                         (103, "x11vnc", ["x11vnc"] + flags[:-2], 2), (104, "x11vnc", ["x11vnc", "-allinput"] + flags, 2),
                                         (106, "x11vnc", ["x11vnc"] + [w for w in flags if w not in ("-sb", "0")], 2),
                                         (105, "firefox", ["firefox"] + flags, 90)):
            os.makedirs(os.path.join(td, str(pid)))
            os.makedirs(os.path.join(td, str(pid), "task", str(pid)))
            for name, text in (("comm", comm + "\n"), ("cmdline", "\0".join(argv) + "\0"),
                               (f"task/{pid}/status", f"Name:\t{comm}\nThreads:\t{threads}\nCpus_allowed:\tf\n"
                                "voluntary_ctxt_switches:\t40\nnonvoluntary_ctxt_switches:\t2\n")):
                with open(os.path.join(td, str(pid), name), "w") as f:
                    f.write(text)
        os.makedirs(os.path.join(td, "self"))
        kept = {n: getattr(g, n) for n in ("PROC", "STILL_S")}
        g.PROC, g.STILL_S = td, 0.3
        try:
            seen, still = sorted(g.servers()), []
            for which, moves in (([102], None), ([102], 101), ([101], 101), ([101, 102], 101), ([103, 999], 103), ([999], None), ([], None)):
                counts = os.path.join(td, str(moves), "task", str(moves), "status")
                t = threading.Timer(0.1, lambda p=counts: open(p, "a").write("nonvoluntary_ctxt_switches:\t1\n")) if moves else None
                if t:
                    t.start()
                t0 = time.monotonic()
                still.append((g.stands_still([(p, True, 2) for p in which]), time.monotonic() - t0 < 0.3))
                if t:
                    t.join()
        finally:
            for n, v in kept.items():
                setattr(g, n, v)
    check("the servers it finds: x11vnc processes only, each with whether it runs with all of session-init's settings (one "
          "with -allinput, or without -rfbwait or -sb 0, doesn't) and its threads",
          seen == [(101, True, 7), (102, False, 1), (103, False, 2), (104, False, 2), (106, False, 2)], seen)
    check("a server stands still when its main thread hasn't run for STILL_S (its context switches stay the same): so "
          "does one of two, but not one that ran meanwhile (said at once), one that's gone, or none at all",
          [s for s, _ in still] == [True, True, False, True, False, False, False] and all(soon for s, soon in still if not s), still)
    check("the ended connections a server still holds: its threads less its own two and two for each viewer; none for one "
          "without these settings; unknown when the viewers are",
          [g.held([(1, True, n)], v) for n, v in ((2, 0), (4, 1), (53, 0), (55, 1), (3, 1))] == [0, 0, 51, 51, 0]
          and g.held([(1, False, 90)], 0) == 0 and g.held([(1, True, 90)], None) is None and g.held([], 0) == 0)
    # What it does about them, with the finding, the stop and the start stood in for.
    names = ("servers", "queues", "can_start", "start", "stop", "stands_still", "watched", "size", "watch", "RUN", "LOCK_WAIT_S")
    kept = {n: getattr(g, n) for n in names}
    now, old, full, nearly = (1, True, 2), (1, False, 1), (1, True, 2 + g.HELD_LIMIT), (1, True, 1 + g.HELD_LIMIT)
    rows = []
    with tempfile.TemporaryDirectory() as td:
        try:
            for i, (procs, waiting, args, can, want) in enumerate((
                    ([now], [], ["--upgrade"], True, "backlog 0 settings current held 0 still no result ok"),
                    ([now], [70000, 5], [], True, "backlog 70000 settings current held 0 still no result restarted"),
                    ([now], [70000], ["--check"], True, "backlog 70000 settings current held 0 still no result needed"),
                    ([now], [], [], True, "backlog 0 settings current held 0 still yes result restarted"),
                    ([now], [], ["--check"], True, "backlog 0 settings current held 0 still yes result needed"),
                    ([now], [], ["--upgrade"], False, "backlog 0 settings current held 0 still yes result cannot"),
                    ([old], [], [], True, "backlog 0 settings old held 0 still no result ok"),
                    ([old], [], ["--upgrade"], True, "backlog 0 settings old held 0 still no result restarted"),
                    ([old], [], ["--upgrade"], False, "backlog 0 settings old held 0 still no result cannot"),
                    ([full], [], [], True, "backlog 0 settings current held 100 still no result ok"),
                    ([full], [], ["--upgrade"], True, "backlog 0 settings current held 100 still no result restarted"),
                    ([full], [], ["--check", "--upgrade"], True, "backlog 0 settings current held 100 still no result needed"),
                    ([nearly], [], ["--upgrade"], True, "backlog 0 settings current held 99 still no result ok"),
                    ([full], None, ["--upgrade"], True, "backlog unknown settings current held unknown still no result ok"),
                    ([], None, ["--upgrade"], True, "backlog 0 settings none held 0 still no result started"),
                    ([], None, [], True, "backlog 0 settings none held 0 still no result ok"))):
                did, g.RUN = [], os.path.join(td, str(i))     # (its lock is let go only when the program ends)
                g.servers, g.queues, g.can_start = lambda p=procs: p, lambda w=waiting: w, lambda c=can: c
                g.start, g.stop = lambda: did.append("start") or True, lambda p: did.append("stop")
                g.stands_still = lambda p, s="still yes" in want: s
                g.watched, g.watch = lambda n=i: n % 2 == 1, lambda was: did.append("watch " + was)
                g.size = lambda: did.append("size") or "S"
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = g.main(args)
                acts = {"restarted": ["stop", "start"], "started": ["start"]}.get(want.split()[-1], [])
                acts = ["size", *acts, "watch S"] if can and args == ["--upgrade"] and i % 2 == 0 else acts
                if (rc, out.getvalue(), did) != (0, f"live-view {want}\n", acts):
                    rows.append((args, want, rc, out.getvalue(), did))
            # Someone else has its lock: it goes on without it after a while.
            g.RUN, g.LOCK_WAIT_S, g.servers, g.queues = os.path.join(td, "held"), 0.3, lambda: [now], lambda: []
            os.makedirs(g.RUN)
            with open(os.path.join(g.RUN, "live-view-reset.lock"), "w") as f, contextlib.redirect_stdout(io.StringIO()) as out:
                fcntl.flock(f, fcntl.LOCK_EX)
                t0 = time.monotonic()
                held_lock = (g.main(["--check"]), 0.3 <= time.monotonic() - t0 < 5, out.getvalue())
        finally:
            for n, v in kept.items():
                setattr(g, n, v)
    check("when it restarts the server: over the limit or standing still always; with --upgrade also one without "
          "session-init's settings or with 100 ended connections (not 99, nor when that isn't known); --check stops "
          "nothing, nor does it when it couldn't start one again; with none running, --upgrade starts one; --upgrade "
          "sees to it that something looks after the server (the screen's size read before the server starts)", rows == [], rows)
    check("...its lock is waited for only so long, then it goes on",
          held_lock == (0, True, "live-view backlog 0 settings current held 0 still no result ok\n"), held_lock)
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import live_view_reset as mac_half
    worst = g.LOCK_WAIT_S + g.SS_TIMEOUT_S + g.STILL_S + g.SIZE_TIMEOUT_S + g.STOP_WAIT_S + 1 + g.START_RUN_S + g.START_WAIT_S
    check("all its waits together fit in the time that the Mac gives it", worst <= mac_half.GUEST_WORST_S, worst)
    check("...and each line is one the Mac's half takes", all(mac_half.parse(f"live-view {w}\n".encode()) for w in (
        "backlog 0 settings current held 0 still no result ok", "backlog unknown settings current held unknown still yes result "
        "needed", "backlog 0 settings none held 0 still no result started", "backlog 70000 settings old held 100 still no result "
        "restarted")))
    check("its command line: --check, --upgrade, --limit N, each once; anything else refused",
          g.parse_args([]) == (False, False, g.DEFAULT_LIMIT) and g.parse_args(["--check", "--upgrade", "--limit", "5"])
          == (True, True, 5) and all(g.parse_args(a) is None for a in (["--check", "--check"], ["--limit"],
                                                                       ["--limit", "-1"], ["--limit", "x"], ["word"],
                                                                       ["--limit", "1", "--limit", "2"], ["-h", "x"])))
    r = subprocess.run([sys.executable, has[registry.DEFAULT], "--bogus"], capture_output=True, text=True, timeout=30)
    check("...refused before anything is read (exit 2, the usage)", r.returncode == 2 and "usage" in r.stderr
          and not r.stdout, (r.returncode, r.stdout, r.stderr))


def payload_archive_checks():
    """What's sent into a new computer leaves out this Mac's compiled Python (__pycache__): it names folders here, and a
    test run in the checkout can leave some beside a guest's programs."""
    print("\nwhat goes into a new computer: no compiled Python from this checkout")
    import glob
    scripts = [os.path.relpath(p, LAB) for g in ("guests/*/build.sh", "providers/*/build.sh", "scripts/remote-build.sh")
               for p in sorted(glob.glob(os.path.join(LAB, g)))]
    made = {}
    for s in scripts:
        for m in re.finditer(r"\btar (--no-mac-metadata [^|)\n]*?) -cz?f \S+ ([^|)\n]+)\)", open(os.path.join(LAB, s)).read()):
            if {".", "rootfs"} & set(m.group(2).split()):          # a whole folder (one of named files can't bring any)
                made[s] = m.group(1)
    with tempfile.TemporaryDirectory() as td:
        for rel in ("rootfs/bin/tool", "rootfs/bin/__pycache__/tool.cpython-315.pyc", "__pycache__/x.pyc"):
            os.makedirs(os.path.join(td, os.path.dirname(rel)), exist_ok=True)
            open(os.path.join(td, rel), "w").close()
        listing = {}
        for s, opts in made.items():
            r = subprocess.run(f"COPYFILE_DISABLE=1 tar {opts} -cf - . | tar -tf -", shell=True, cwd=td, capture_output=True, text=True)
            listing[s] = r.stdout.split()
    check("each archive of a guest's files (every guest's build, the hosts', the providers') leaves __pycache__ out, and only that",
          len(made) >= 6 and all("./rootfs/bin/tool" in got and not any("__pycache__" in x for x in got) for got in listing.values()),
          listing)


# --- what a guest's own scripts do there as root (run whole on this Mac: tests/guest_root.py) -----------------------
def finished_checks(td):
    """A sandbox's bootstrap opens the maintenance account's sudo for a setup: never again once the setup has finished."""
    print("\na sandbox's bootstrap, run again on a computer that's set up")
    for name in guest_root.SANDBOXES:
        g = guest_root.GuestRoot(td, arch="amd64")
        folder = g.provider(name)
        g.write("/var/lib/metacomputer/finalized", "2026-12-28\n")
        rc, said = g.run(f"providers/{name}/guest/bootstrap.sh", folder)
        check(f"{name}: it says the computer is set up already, and changes nothing",
              rc != 0 and "set up already: nothing was changed" in said and {c.split()[1] for c in g.calls()} <= {"id", "dpkg"}
              and g.read("/etc/sudoers.d/89-metacomputer-setup") is None and not g.by_root(), (rc, said, g.calls()))


HOME = "/home/" + "cua"      # the desktop user's

# What a program leaves in its profile while it runs, and every profile metacomputer uses in the guest: the browser's own
# (its default ones), and its manifest's store (profiles.store: the kept ones, the driver's).
LEFT_BEHIND = {"firefox": (("lock", ".parentlock"), (".mozilla/firefox/k3.default-release", ".config/mozilla/firefox/x9.default")),
               "chrome": (("SingletonLock", "SingletonSocket", "SingletonCookie"), (".config/google-chrome",)),
               "webkit": ((), ())}      # GNOME Web keeps no lock on its profile


def sandbox(td, name):
    """A provider's computer whose setup has finished, stopped with its desktop running: its scripts in place, and what
    the desktop's programs left on the disk. Returns the guest and what was left."""
    from browserkit import registry as browsers
    g = guest_root.GuestRoot(td, arch="amd64")
    g.account("cua", 1001)
    g.provider(name)
    g.copy(os.path.join(LAB, "providers", name, "guest", "rootfs"), "/")
    g.copy(os.path.join(guest_root.UBUNTU, "provision", "rootfs", "opt"), "/opt")
    for f in ("opt/metacomputer/vercel/boot", "opt/metacomputer/cloudflare/boot"):
        if os.path.exists(g.p("/" + f)):
            os.chmod(g.p("/" + f), 0o755)
    word = {"sprites": "sprite"}.get(name, name)
    g.write(f"/etc/metacomputer/{word}.env", "GUEST_USER=cua\nDISPLAY_NUM=0\nSCREEN=1920x1080\n")
    g.write("/var/lib/metacomputer/provisioned", "2026-12-01\n")
    os.mkdir(g.p("/tmp/.X11-unix"))
    os.chmod(g.p("/tmp/.X11-unix"), 0o1777)
    g._socket("/tmp/.X11-unix/X0")
    left = ["/tmp/.X0-lock", "/run/user/1001/metacomputer/session-ready", "/run/user/1001/pulse/pid",
            HOME + "/.config/libreoffice/4/.lock", HOME + "/Documents/.~lock.plan.odt#"]
    for b, (locks, own) in LEFT_BEHIND.items():
        store = browsers.data(b)["profiles"].get("store")
        for prof in [*own, *([store + "/work", store + "/shop"] if store else [])]:
            left += [f"{HOME}/{prof}/{x}" for x in locks]
            g.write(f"{HOME}/{prof}/prefs", "the profile's own\n")
            g.write(f"{HOME}/{prof}/Default/lock", "a file of the profile's\n")
    for f in left:                  # a browser's are links that lead nowhere: HOST-PID, another start's
        os.makedirs(os.path.dirname(g.p(f)), exist_ok=True)
        if os.path.basename(f) in ("lock", "SingletonLock", "SingletonSocket", "SingletonCookie"):
            os.symlink("sandbox-a1b2-4711", g.p(f))
        else:
            g.write(f, "4711\n")
    g.write(HOME + "/Documents/plan.odt", "the user's\n")
    for f, uid in (("/run/user/1001", 1001), ("/tmp/.X0-lock", 1001), ("/tmp/.X11-unix", 0), ("/tmp/.X11-unix/X0", 1001)):
        g.owned(f, uid)
    g.note()
    return g, left


def start_desktop(g, name):
    """The provider's own start of the desktop: its boot script, or a Sprite's two services, which start side by side."""
    if name == "sprites":
        d = "/opt/metacomputer/sprite"
        return g.run(f"{d}/svc-desktop & {d}/svc-xvfb || exit 1\nwait $!\n")
    return g.run(f"exec /opt/metacomputer/{name}/boot\n")


def stale_lock_checks(td):
    """What a stop leaves in the profiles keeps a browser from starting again: a sandbox's next start clears it."""
    from browserkit import registry as browsers
    print("\nwhat a stop left behind, at a sandbox's next start")
    ours = {b for b in browsers.BROWSERS if "ubuntu" in browsers.data(b).get("guest", {})}
    check("each browser of the guest's is known here by the locks it leaves (or that it leaves none)", ours == set(LEFT_BEHIND),
          sorted(ours ^ set(LEFT_BEHIND)))

    def one(name):
        g, left = sandbox(td, name)
        rc, said = start_desktop(g, name)
        ready = g.read("/run/user/1001/metacomputer/session-ready") == "ready\n"
        stays = [f for f in left if os.path.lexists(g.p(f)) and g.read(f) != "ready\n" and f != "/tmp/.X0-lock"]
        kept = [f for b, (_l, own) in LEFT_BEHIND.items() for f in [p + "/prefs" for p in own] + [p + "/Default/lock" for p in own]
                if g.read(HOME + "/" + f) is None]
        check(f"{name}: the locks of every profile (the browsers' own, the kept ones, the driver's), LibreOffice's and the X "
              "server's are gone, nothing else is, and the desktop starts", rc == 0 and ready and not stays and not kept
              and g.read(HOME + "/Documents/plan.odt") == "the user's\n", (rc, stays, kept, said[-300:]))
        check(f"{name}: ...all as the desktop user: root changed nothing in the home, the runtime folder or /tmp",
              g.by_root() == [], g.by_root())
        # Something of the desktop's runs (or that can't be told): what's there is in use.
        g, left = sandbox(td, name)
        out = []
        for looks in ({"pgrep -x Xvfb": "31"}, {"pgrep -u cua -x": "32"}, {"pgrep -x Xvfb": [3, ""]}):
            g.answers.update(looks)
            out.append(g.run("exec /opt/metacomputer/bin/desktop-prepare cua 0\n")[0])
            for k in looks:
                del g.answers[k]
        gone = [f for f in left if not os.path.lexists(g.p(f))]
        check(f"{name}: nothing is cleared while a program of the desktop's runs, or when that can't be told",
              out == [0, 0, 0] and not gone, (out, gone))
        # A link the desktop user planted, to a folder that's root's.
        g, left = sandbox(td, name)
        for f in ("4/.lock", "p/lock", "SingletonLock", "metacomputer/session-ready", ".~lock.a#"):
            g.write("/srv/root/" + f, "root's\n")
        os.chmod(g.p("/srv/root"), 0o755)
        for at in (HOME + "/.config/libreoffice", HOME + "/.config/mozilla/firefox", HOME + "/.config/google-chrome",
                   "/run/user/1001/metacomputer", "/tmp/.X11-unix"):
            subprocess.run(["/bin/rm", "-rf", g.p(at)], check=True)
            os.symlink(g.p("/srv/root"), g.p(at))
        g.note()
        rc, said = start_desktop(g, name)
        lost = [f for f in ("4/.lock", "p/lock", "SingletonLock", "metacomputer/session-ready", ".~lock.a#")
                if g.read("/srv/root/" + f) != "root's\n"]
        mode = stat.S_IMODE(os.stat(g.p("/srv/root")).st_mode)
        check(f"{name}: links planted where it looks lead to nothing of root's: that's untouched, and the X server's socket folder "
              "is a new one of root's own", not lost and mode == 0o755 and g.owner("/tmp/.X11-unix") == 0
              and not os.path.islink(g.p("/tmp/.X11-unix")), (rc, lost, oct(mode), said[-300:]))

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(one, guest_root.SANDBOXES))


def resumed_checks(td):
    """A setup that was cut off after the desktop was in, by an older version, run again: what the boot script needs for
    the desktop comes with this setup (provision.sh), so the desktop waits for its end."""
    print("\na sandbox's setup, run again after one that was cut off")
    for name in guest_root.SANDBOXES:
        g = guest_root.GuestRoot(td, arch="amd64")
        folder = g.provider(name)
        g.account("cua", 1001)
        g.write("/var/lib/metacomputer/provisioned", "2026-12-01\n")
        g.write("/etc/metacomputer/%s.env" % {"sprites": "sprite"}.get(name, name), "GUEST_USER=cua\nDISPLAY_NUM=0\nSCREEN=1920x1080\n")
        rc, said = g.run(f"providers/{name}/guest/bootstrap.sh", folder)
        check(f"{name}: the bootstrap goes through and leaves the desktop for the setup's end",
              rc == 0 and "HOSTKEY ssh-ed25519 " in said and not g.calls("Xvfb"), (rc, said[-400:]))


# Each kind of computer the setup knows: provision.sh's word for it (MCOMP_TARGET), and the provider whose own bootstrap
# comes first (a sandbox). made: a computer a provider made; own: the user's own server, set up from the account jon.
KINDS = {"lume": ("lume", None), "made": ("remote", None), "own": ("remote", None), "sprites": ("sprite", "sprites"),
         "vercel": ("vercel", "vercel"), "cloudflare": ("cloudflare", "cloudflare")}


# What a computer had before its setup: snaps with their data, settings of its owner's that the setup has its own of
# (each one's path, its text), and what's left of a first boot.
SNAPS = {"/snap/nextcloud/current/meta/snap.yaml": "name: nextcloud\n",
         "/var/snap/nextcloud/common/data/letter.txt": "a letter\n", "/var/lib/snapd/state.json": "{}\n",
         "/root/snap/nextcloud/common/notes.txt": "notes\n"}
OWNERS = {"/etc/apt/sources.list.d/google-chrome.list": "deb [arch=amd64] https://dl.google.com/linux/chrome/deb/ stable main\n",
          "/etc/default/google-chrome": 'repo_add_once="true"\n', "/etc/default/locale": "LANG=de_DE.UTF-8\n",
          "/etc/firefox/policies/policies.json": '{"policies": {"Homepage": {"URL": "https://example.com/"}}}\n',
          "/etc/dconf/profile/user": "user-db:user\nsystem-db:site\n"}
UPDATES, FIRST_BOOT = "/etc/apt/apt.conf.d/20auto-upgrades", "/var/lib/cloud/instance/user-data.txt"
WAS_THERE = {**SNAPS, **OWNERS, UPDATES: 'APT::Periodic::Unattended-Upgrade "0";\n', FIRST_BOOT: "#cloud-config\n"}


class WholeSetup:
    """A computer of a kind, set up as the build does it: bootstrap, provision, finalize, each run whole; each says its
    exit status, what it printed and what root itself did on the desktop user's side. did: every call of them all."""

    def __init__(self, td, kind):
        self.kind, (self.target, self.provider) = kind, KINDS[kind]
        self.g = guest_root.GuestRoot(td, arch="amd64" if self.provider else "arm64")
        if kind == "lume":              # its first-boot program made the accounts
            self.g.account("cua", 1001)
            self.g.account("cuaadmin", 1002)
        elif kind == "own":
            self.g.account("jon", 1000)
        for f, text in WAS_THERE.items():
            self.g.write(f, text)
        self.egress, self.did = "internet", []

    def _run(self, *a):
        for f in os.listdir(self.g.p("/etc/sudoers.d")):      # root writes a file nobody may write (0440), as in a guest
            os.chmod(self.g.p("/etc/sudoers.d/" + f), 0o640)
        self.g.note()
        rc, said = self.g.run(*a)
        self.did += self.g.calls()
        return rc, said, self.g.by_root()

    def _private(self, d):
        """d as it comes from a checkout made with umask 077."""
        for dp, dns, fns in os.walk(self.g.p(d)):
            for f in [os.path.join(dp, n) for n in dns + fns]:
                os.chmod(f, os.stat(f).st_mode & 0o700)

    def bootstrap(self, private=False):
        if self.kind == "lume":
            return 0, "", []
        if self.provider:
            d = self.g.provider(self.provider)
            if private:
                self._private(d)
            return self._run(f"providers/{self.provider}/guest/bootstrap.sh", d)
        d = "/run/metacomputer-bootstrap"
        self.g.copy(os.path.join(guest_root.UBUNTU, "remote", "bootstrap.sh"), d + "/bootstrap.sh")
        for n in ("guest-firewall", *(["remote-uninstall"] if self.kind == "own" else [])):
            self.g.copy(os.path.join(guest_root.UBUNTU, "remote", "rootfs", "opt", "metacomputer", "bin", n), f"{d}/{n}")
        for n in ("keys-guest", "keys-admin"):
            self.g.write(f"{d}/{n}", f"restrict,pty ssh-ed25519 AAAA {n}\n")
        self.g.write(d + "/egress", self.egress + "\n")
        return self._run("guests/ubuntu/remote/bootstrap.sh", d, *(["jon", "22"] if self.kind == "own" else []))

    def provision(self, private=False):
        d = self.g.payload(self.target, self.provider, MCOMP_EGRESS=self.egress,
                           **({"NET_GATEWAY_IP": "192.168.64.1"} if self.kind == "lume" else {}))
        if private:
            self._private(d)
        return self._run(f"exec bash {d}/provision.sh {d}\n")

    def finalize(self):
        return self._run("guests/ubuntu/provision/finalize.sh", "cuaadmin", "cua")

    def keys_from(self, who):
        """Where sshd takes an account's keys from, by its own word."""
        out = self.g.run(f"sshd -T -C user={who},host=localhost,addr=127.0.0.1\n")[1]
        return next((ln.split(" ", 1)[1] for ln in out.splitlines() if ln.startswith("authorizedkeysfile ")), None)


def home_checks(td):
    """The desktop user's home, their runtime folder and /tmp are theirs: root makes, changes and deletes nothing there,
    in any kind of computer's setup, the first time or again."""
    print("\na whole setup: nothing root does goes along a path the desktop user controls")
    lists = "/etc/ssh/metacomputer-keys/%u"
    shipped = os.path.join(guest_root.UBUNTU, "provision", "rootfs", "home", "cua")
    files = {os.path.relpath(os.path.join(dp, f), shipped) for dp, _dns, fns in os.walk(shipped) for f in fns}
    xcu, panel = ".config/libreoffice/4/user/registrymodifications.xcu", ".config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml"

    def first(kind):
        s = WholeSetup(td, kind)
        g = s.g
        rc1, said1, root1 = s.bootstrap()
        reads = s.keys_from("cuaadmin") if kind != "lume" else lists
        homes = [f"/home/{u}/.ssh" for u in ("cua", "cuaadmin") if os.path.lexists(g.p(f"/home/{u}/.ssh"))]
        check(f"{kind}: the bootstrap leaves both homes alone: sshd takes the maintenance account's keys from root's list already",
              rc1 == 0 and not root1 and not homes and reads == lists, (rc1, root1, homes, reads, said1[-300:] if rc1 else ""))
        for u in ("cua", "cuaadmin"):   # as an older version's bootstrap (or the first-boot program) left them
            g.write(f"/home/{u}/.ssh/authorized_keys", "restrict,pty ssh-ed25519 AAAA old\n")
            g.owned(f"/home/{u}/.ssh", g_uid[u])
            g.owned(f"/home/{u}/.ssh/authorized_keys", g_uid[u])
        rc2, said2, root2 = s.provision()
        check(f"{kind}: the setup makes nothing in the home as root", rc2 == 0 and not root2, (rc2, root2, said2[-400:] if rc2 else ""))
        wrong = [f for f in files if g.read(HOME + "/" + f) != open(os.path.join(shipped, f)).read()]
        lo = g.read(HOME + "/" + xcu) or ""
        made = {d: oct(stat.S_IMODE(os.stat(g.p(HOME + "/" + d)).st_mode)) if os.path.isdir(g.p(HOME + "/" + d)) else None
                for d in (".", "metacomputer-runs", "Documents", ".config/metacomputer", ".config/libreoffice/4/user", ".config/pulse")}
        others = sorted({g.owner(os.path.join(dp, n).replace(g.d, "")) for dp, dns, fns in os.walk(g.p(HOME)) for n in dns + fns})
        there = {os.path.relpath(os.path.join(dp, n), g.p(HOME)) for dp, _d, fns in os.walk(g.p(HOME)) for n in fns}
        left = sorted(there - files - {xcu, panel, ".config/pulse/default.pa", ".ssh/authorized_keys"})
        check(f"{kind}: ...and it's all there, the desktop user's own: their settings, the panel's, LibreOffice's, the sound "
              "card's, the folders with their modes",
              len(files) >= 9 and not wrong and "24.2" in lo and "@LO_VERSION@" not in lo and g.read(HOME + "/" + panel) == "<panel/>\n"
              and "module-null-sink" in (g.read(HOME + "/.config/pulse/default.pa") or "") and others == [1001] and not left
              and made == {".": "0o750", "metacomputer-runs": "0o755", "Documents": "0o755", ".config/metacomputer": "0o700",
                           ".config/libreoffice/4/user": "0o700", ".config/pulse": "0o755"}, (wrong, lo[:80], others, made, left))
        rc3, said3, root3 = s.finalize()
        stay = [u for u in ("cua", "cuaadmin") if os.path.lexists(g.p(f"/home/{u}/.ssh/authorized_keys"))]
        conf = sorted(os.listdir(g.p("/etc/ssh/sshd_config.d")))
        check(f"{kind}: the end of the setup takes key lists out of the homes as their own accounts, and sshd reads root's",
              rc3 == 0 and not root3 and not stay and "09-metacomputer-bootstrap.conf" not in conf
              and [s.keys_from(u) for u in ("cua", "cuaadmin")] == [lists, lists], (rc3, root3, stay, conf, said3[-300:] if rc3 else ""))
        return s

    def again(s):
        """The user's own server, set up again with links in the desktop user's home that lead to what's root's."""
        g = s.g
        secret = {"keep": "root's\n", "authorized_keys": "ssh-ed25519 AAAA jon\n"}
        for n, text in secret.items():
            g.write("/root/private/" + n, text, 0o600)
        os.chmod(g.p("/root/private"), 0o700)
        kept = os.path.join(td, "kept")

        def untouched():
            d = "/root/private"
            return ({n: g.read(f"{d}/{n}") for n in sorted(os.listdir(g.p(d)))} == secret
                    and [stat.S_IMODE(os.stat(g.p(f)).st_mode) for f in (d, d + "/keep")] == [0o700, 0o600]
                    and {g.owner(f) for f in (d, d + "/keep", d + "/authorized_keys")} == {0})

        def planted(links, step):
            """step() with each link in place of what's there; then what was there is put back."""
            for i, (at, to) in enumerate(links.items()):
                at = g.p(HOME + "/" + at)
                os.makedirs(kept, exist_ok=True)
                if os.path.lexists(at):
                    os.rename(at, os.path.join(kept, str(i)))
                if to is None:              # a folder of the home that isn't the user's to write
                    os.mkdir(at, 0o555)
                else:
                    os.symlink(g.p(to), at)
            got = step()
            for i, at in enumerate(links):
                at = g.p(HOME + "/" + at)
                if os.path.islink(at):
                    os.unlink(at)
                elif os.path.isdir(at) and not os.listdir(at):
                    os.rmdir(at)
                if os.path.lexists(os.path.join(kept, str(i))) and not os.path.lexists(at):
                    os.rename(os.path.join(kept, str(i)), at)
            shutil.rmtree(kept, ignore_errors=True)
            return got

        inside = {".ssh": "/root/private", ".config/mimeapps.list": "/root/private/keep", xcu: "/root/private/keep",
                  ".config/pulse/default.pa": "/root/private/keep", panel: "/root/private/none"}
        got = planted(inside, lambda: [step() for step in (s.bootstrap, s.provision, s.finalize)])
        check("own: set up again with links to root's folder and files planted in the home (~/.ssh, a settings file): it goes "
              "through, and what's root's is as it was", [x[0] for x in got] == [0, 0, 0] and untouched()
              and not any(x[2] for x in got), ([x[0] for x in got], untouched(), [x[2] for x in got], got[-1][1][-300:]))
        for links in ({".config": "/root/private"},
                      {".config/libreoffice": "/root/private", ".config/pulse": "/root/private", ".config/metacomputer": "/root/private",
                       ".cua-driver": None, "Documents": "/root/private", "metacomputer-runs": "/root/private"}):
            rc, said, root = planted(links, s.provision)
            quiet = [at for at in links if f"{HOME}/{at} is in the way" not in said]
            pkgs = [c for c in g.calls("apt-get") if {"install", "upgrade", "full-upgrade"} & set(c.split())]
            check(f"own: {', '.join('~/' + x for x in links)} leading to what isn't the desktop user's: the setup stops before it "
                  "installs anything, names each, and what's root's is as it was",
                  rc != 0 and not quiet and untouched() and not root and not pkgs and said.count("PROVISION FAILED") == 1,
                  (rc, quiet, untouched(), root, pkgs, said[-700:]))
        # Taken off again: what went wrong can still be read as the maintenance account after a rollback; after `all`,
        # nothing of the SSH settings is left.
        def ours():
            return [f for f in sorted(os.listdir(g.p("/etc/ssh/sshd_config.d"))) if "metacomputer" in f]
        uninstall = "exec sh /opt/metacomputer/bin/remote-uninstall "
        first_step = s.bootstrap()[0]
        got = [g.run(uninstall + "rollback\n")[0], ours(), s.keys_from("cuaadmin"), s.keys_from("jon"), s.keys_from("cua")]
        homes = ".ssh/authorized_keys .ssh/authorized_keys2"
        check("own: a rollback puts the server's own SSH settings back, and keeps the maintenance account's keys (the Mac reads "
              "the setup's log as it)", [first_step, *got] == [0, 0, ["09-metacomputer-bootstrap.conf"], lists, homes, homes], got)
        rc, said = g.run(uninstall + "all\n")
        got, ended = [rc, ours(), s.keys_from("cuaadmin")], {c for c in g.calls() if c.startswith("root: usermod -L -e 1 ")}
        check("own: taken off whole, none of the setup's SSH settings stays", got == [0, [], homes], got)
        # Set up once more, after its owner changed a settings file.
        def kept_in():
            return sorted(f for f in os.listdir(g.p("/var/lib/metacomputer")) if f.startswith("replaced"))
        aside, mine = kept_in(), "LANG=fr_FR.UTF-8\n"
        copies = {f: g.read(f"/var/lib/metacomputer/{aside[0]}{f}") for f in OWNERS} if aside else {}
        check("own: ...and the copies of its owner's settings files are set aside, in a folder with the date, which it says",
              len(aside) == 1 and re.fullmatch(r"replaced-\d{8}-\d{6}", aside[0]) and f"/var/lib/metacomputer/{aside[0]}," in said
              and copies == OWNERS, (aside, copies, said[-400:]))
        g.write("/etc/default/locale", mine)
        got = [s.bootstrap()[0], s.provision()[0]]
        check("own: ...then set up once more: a settings file that its owner changed meanwhile is kept too, and the copies "
              "from before are as they were", got == [0, 0] and kept_in() == ["replaced", *aside]
              and g.read("/var/lib/metacomputer/replaced/etc/default/locale") == mine != g.read("/etc/default/locale")
              and {f: g.read(f"/var/lib/metacomputer/{aside[0]}{f}") for f in OWNERS} == OWNERS,
              (got, kept_in(), g.read("/var/lib/metacomputer/replaced/etc/default/locale"), g.read("/etc/default/locale")))
        ends = {u: [c for c in s.did if re.fullmatch(rf"root: usermod (?:-L )?-e \S* {u}", c)][-1:]
                for u in ("cua", "cuaadmin", "mcfill", "mcproxy")}
        check("own: ...and its four accounts, which the removal had ended (sshd lets in none that has expired), have no end any more",
              len(ended) == 4 and ends == {u: [f"root: usermod -e  {u}"] for u in ends}, (ended, ends))

    g_uid = {"cua": 1001, "cuaadmin": 1002}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(len(KINDS)) as pool:
        done = dict(zip(KINDS, pool.map(first, KINDS)))
    what_stays(done)
    again(done["own"])


def apt_calls(s):
    """A setup's own apt-get calls, in order, each as its words."""
    return [c.split()[2:] for c in s.did if c.startswith("root: apt-get ")]


def what_stays(done):
    """Each whole setup, by what it took off and switched off: a computer metacomputer made has no snaps after it, is
    upgraded whole and loses what its desktop doesn't need; on the user's own server, what was there stays."""
    print("\na whole setup: what was on the computer before")
    takes_off = {"purge", "remove", "autoremove", "autopurge", "full-upgrade", "dist-upgrade", "clean", "distclean", "autoclean"}
    for kind, s in done.items():
        if kind != "own":
            left = [f for f in SNAPS if s.g.read(f) is not None]
            off = [w for w in apt_calls(s) if "purge" in w and "snapd" in w]
            check(f"{kind}: a computer metacomputer made has no snaps after its setup", not left and len(off) == 1, (left, off))
    s = done["own"]
    g, apt = s.g, apt_calls(s)
    gone = [f for f, text in SNAPS.items() if g.read(f) != text]
    check("own: every snap is still there, with its data", not gone, gone)
    off = [w for w in apt if takes_off & set(w)]
    into = [w for w in apt if {"install", "upgrade"} & set(w) and "-s" not in w]
    asked = [w for w in into if "APT::Get::Remove=false" not in w]
    check("own: no package is taken off, and apt is told to refuse an install or upgrade that would take one off",
          not off and len(into) >= 4 and not asked, (off, asked))
    units = [c for c in s.did if re.match(r"root: systemctl (?:.* )?(stop|disable|mask|enable)\b", c)
             and not re.search(r"metacomputer|lightdm", c)]
    check("own: no service that isn't the setup's is stopped, switched off or switched on, nor the first boot's program "
          "or Ubuntu's own settings changed", not units and not [c for c in s.did if c.startswith("root: pro ")]
          and not [c for c in s.did if c.startswith("root: update-initramfs")], units)
    mine = {f: g.read(f) for f in (UPDATES, FIRST_BOOT)}
    pins = [f for f in ("preferences.d/metacomputer-no-snap", "../modprobe.d/metacomputer-blacklist.conf",
                        "../udev/rules.d/61-metacomputer-storage.rules") if g.read("/etc/apt/" + f) is not None]
    auto = g.read("/etc/apt/apt.conf.d/52metacomputer-unattended") or ""
    wanted = [w for w in into if "ufw" in w or "unattended-upgrades" in w]
    check("own: how the server updates itself stays as its owner has it (Firefox is added to what's updated), and nothing "
          "keeps snapd from it", mine == {f: WAS_THERE[f] for f in mine} and not pins and not wanted
          and "packages.mozilla.org" in auto and not re.search("Automatic-Reboot|Remove-Unused|Install-Recommends|-security", auto),
          (mine, pins, wanted, auto))
    copies = {f: g.read("/var/lib/metacomputer/replaced" + f) for f in OWNERS}
    changed = [f for f in OWNERS if g.read(f) != OWNERS[f]]
    check("own: a settings file of its owner's that the setup has its own of is kept beside", copies == OWNERS and len(changed) >= 4,
          (copies, changed))
    policy = [i for i, c in enumerate(s.did) if c == "root: apt-cache policy firefox"]
    puts = [i for i, c in enumerate(s.did) if c.startswith("root: apt-get ") and " install " in c and " -s " not in c
            and " firefox" in c]
    lifts = [i for i, c in enumerate(s.did) if c.startswith("root: apt-get ") and " upgrade " in c + " "]
    down = [w for w in into if "--allow-downgrades" in w]
    check("own: Firefox still comes from Mozilla's packages, checked first, and takes the place of Ubuntu's own (a snap's "
          "installer, with the higher version number) before anything is upgraded",
          policy and puts and lifts and policy[0] < puts[0] < lifts[0] and "1000" in (g.read("/etc/apt/preferences.d/mozilla") or "")
          and [w[w.index("install"):] for w in down] == [["install", "--allow-downgrades", "--no-install-recommends", "firefox"]],
          (policy, puts, lifts, down))
    made = [w for w in apt_calls(done["made"]) if "install" in w]
    check("made: a provider's computer updates itself as before (unattended-upgrades and its settings)",
          any("unattended-upgrades" in w for w in made) and '"1"' in (done["made"].g.read(UPDATES) or "")
          and "Automatic-Reboot" in (done["made"].g.read("/etc/apt/apt.conf.d/52metacomputer-unattended") or ""))


# What ss lists on a server that does nothing for anyone yet: SSH, the resolver, DHCP, the clock, the directory NFS's
# programs are found through, Tailscale, programs that only the server itself can reach, and a cloud's own program.
FRESH = """\
udp   UNCONN 0      0                    127.0.0.54:53         0.0.0.0:*    users:(("systemd-resolve",pid=601,fd=16))
udp   UNCONN 0      0                 127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=601,fd=14))
udp   UNCONN 0      0            203.0.113.5%enp0s1:68         0.0.0.0:*    users:(("systemd-network",pid=590,fd=22))
udp   UNCONN 0      0    [fe80::5054:ff:fe12:3456]%enp0s1:546     [::]:*    users:(("systemd-network",pid=590,fd=23))
udp   UNCONN 0      0                       0.0.0.0:123        0.0.0.0:*    users:(("ntpd",pid=700,fd=17))
udp   UNCONN 0      0                       0.0.0.0:45678      0.0.0.0:*    users:(("systemd-timesyn",pid=602,fd=12))
udp   UNCONN 0      0                       0.0.0.0:111        0.0.0.0:*    users:(("rpcbind",pid=500,fd=5),("systemd",pid=1,fd=90))
udp   UNCONN 0      0                       0.0.0.0:41641      0.0.0.0:*    users:(("tailscaled",pid=800,fd=17))
tcp   LISTEN 0      4096                    0.0.0.0:111        0.0.0.0:*    users:(("systemd",pid=1,fd=89))
tcp   LISTEN 0      4096              127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=601,fd=15))
tcp   LISTEN 0      4096                    0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=900,fd=3),("systemd",pid=1,fd=82))
tcp   LISTEN 0      4096                       [::]:22            [::]:*    users:(("sshd",pid=900,fd=4),("systemd",pid=1,fd=83))
tcp   LISTEN 0      244                   127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=950,fd=6))
tcp   LISTEN 0      4096                      [::1]:631           [::]:*    users:(("cupsd",pid=960,fd=7))
tcp   LISTEN 0      511          [::ffff:127.0.0.1]:3000             *:*    users:(("node",pid=970,fd=18))
udp   ESTAB     0      0          203.0.113.5:41234       10.0.0.2:53     users:(("systemd-resolve",pid=601,fd=20))
udp   ESTAB     0      0          203.0.113.5:40212       10.0.0.3:123    users:(("chronyd",pid=702,fd=7))
udp   ESTAB     0      0   203.0.113.5%enp0s1:68          10.0.0.1:67     users:(("NetworkManager",pid=703,fd=25))
tcp   ESTAB     0      0          203.0.113.5:22       192.168.1.50:51234  users:(("sshd",pid=1200,fd=4))
tcp   ESTAB     0      0          203.0.113.5:40000 169.254.169.254:80     users:(("google_guest_ag",pid=701,fd=9))
tcp   ESTAB     0      0          203.0.113.5:40002   198.51.100.7:443     users:(("tailscaled",pid=800,fd=21))
tcp   TIME-WAIT 0      0          203.0.113.5:40004       10.0.0.9:5432
"""
NGINX = 'tcp   LISTEN 0      511                          *:80               *:*    users:(("nginx",pid=812,fd=6),("nginx",pid=811,fd=6))\n' \
        'tcp   LISTEN 0      511                    0.0.0.0:443        0.0.0.0:*    users:(("nginx",pid=812,fd=7))\n' \
        'tcp   LISTEN 0      511                       [::]:443           [::]:*    users:(("nginx",pid=812,fd=8))\n'


def first_look_checks(td):
    """The user's own server, before the setup changes anything on it: what the setup would cut off is found and said,
    and then nothing is changed; a server that does nothing for anyone is set up."""
    print("\nyour own server: a look before the first change")

    def tree(g):
        """Every file of the computer's, with its mode and what's in it (but /run/sshd, which sshd -T needs)."""
        out = {}
        for dp, dns, fns in os.walk(g.d):
            if dp == g.d:
                dns.remove("standin")
            for n in dns + fns:
                f = os.path.join(dp, n)
                out[os.path.relpath(f, g.d)] = (os.lstat(f).st_mode, os.readlink(f) if os.path.islink(f) else
                                                open(f, "rb").read() if os.path.isfile(f) else None)
        out.pop("run/sshd", None)
        return out

    def server(kind="own", sockets="", files=None, accounts=(), prepare=None, egress="internet", answers=None):
        s = WholeSetup(td, kind)
        s.egress = egress
        for name, uid in accounts:
            s.g.account(name, uid)
        for f, text in (files or {}).items():
            s.g.write(f, text)
        s.g.answers.update({"ss -Hantup": FRESH + sockets, **(answers or {})})
        if prepare:
            prepare(s.g)
        was = tree(s.g)
        rc, said, _root = s.bootstrap()
        for n in ("etc", "opt", "run"):        # the bootstrap's own folder, as the build puts it there
            was.pop(n, None)
        now = {f: v for f, v in tree(s.g).items() if not f.startswith("run/metacomputer-bootstrap") and f not in ("etc", "opt", "run")}
        left = sorted(set(os.listdir(s.g.p("/run/metacomputer-bootstrap"))) - {
            "bootstrap.sh", "guest-firewall", "remote-uninstall", "keys-guest", "keys-admin", "egress"}) if kind == "own" else []
        return {"s": s, "rc": rc, "said": said, "same": now == was, "left": left, "seen": (rc, said[-900:], sorted(
            f for f in set(was) | set(now) if was.get(f) != now.get(f))[:8])}

    def link(to, at):
        def do(g):
            os.makedirs(os.path.dirname(g.p(at)), exist_ok=True)
            os.symlink(g.p(to), g.p(at))
        return do

    key, unit = "ssh-ed25519 AAAA somebody\n", "/etc/systemd/system/display-manager.service"
    private = 'tcp   ESTAB  0      0             203.0.113.5:40112       10.0.0.9:5432 users:(("worker",pid=9,fd=3))\n'
    public = 'tcp   ESTAB  0      0             203.0.113.5:40114   198.51.100.9:443  users:(("worker",pid=9,fd=4))\n'
    logs = 'udp   ESTAB  0      0             203.0.113.5:40116   192.168.7.9:514  users:(("rsyslogd",pid=8,fd=6))\n'
    asks = 'udp   ESTAB  0      0             203.0.113.5:40118   192.168.7.1:53   users:(("dnsmasq",pid=7,fd=12))\n'
    resolver = 'tcp   ESTAB  0      0             203.0.113.5:40120   192.168.7.1:53   users:(("systemd-resolve",pid=601,fd=20))\n'
    kernel = "udp   UNCONN 0      0                       0.0.0.0:51820      0.0.0.0:*\n"
    odd = 'tcp   LISTEN 0      5                       0.0.0.0:8080       0.0.0.0:*    users:(("a\x1b[2Jb",pid=9,fd=3))\n'
    nfs = "192.168.1.20:/media /mnt/media nfs4 rw,vers=4.2,clientaddr=203.0.113.5,addr=192.168.1.20 0 0\n"
    far = "//files.example.com/backup /mnt/backup cifs rw,addr=198.51.100.30 0 0\n"
    root = "/dev/vda1 / ext4 rw 0 0\n"

    def no_include(g):
        g.write("/etc/ssh/sshd_config", "".join(ln for ln in open(g.p("/etc/ssh/sshd_config")) if not ln.startswith("Include")))

    def no_pam(g):
        g.write("/etc/ssh/sshd_config", open(g.p("/etc/ssh/sshd_config")).read().replace("UsePAM yes", "UsePAM no"))

    stops = {   # what's there: (how, what the message has to say)
        "a web server": (dict(sockets=NGINX), ["nginx", "80, 443"]),
        "a database on one address of its own": (dict(
            sockets='tcp   LISTEN 0      244                   10.0.0.5:5432       0.0.0.0:*    users:(("postgres",pid=950,fd=7))\n'),
            ["postgres", "5432"]),
        "a VPN in the kernel (no program named)": (dict(sockets=kernel), ["51820/udp"]),
        "a program whose name holds a terminal's control characters": (dict(sockets=odd), ["8080"]),
        "a site only its owner's devices reach, through Tailscale": (dict(answers={"tailscale serve status --json": (
            '{\n  "TCP": {\n    "443": {\n      "HTTPS": true\n    }\n  }\n}\n')}), ["Tailscale"]),
        "a program that uses a database on the private network": (dict(sockets=private), ["worker", "10.0.0.9"]),
        "one that sends its log to another computer there": (dict(sockets=logs), ["rsyslogd", "192.168.7.9"]),
        "with EGRESS=off, a program that uses anything outside": (dict(sockets=public, egress="off"), ["worker", "198.51.100.9"]),
        "a DNS server at home that programs ask themselves, not through systemd-resolved": (dict(files={
            "/etc/resolv.conf": "# the router\nsearch lan\nnameserver 192.168.7.1\nnameserver 169.254.0.53\nnameserver 198.51.100.53\n"}),
            ["DNS", "(192.168.7.1, 169.254.0.53)", "systemd-resolved"]),
        "a resolver of its own that asks one at home": (dict(sockets=asks), ["dnsmasq", "192.168.7.1"]),
        "a folder of another machine's": (dict(files={"/proc/mounts": root + nfs}), ["/mnt/media", "192.168.1.20"]),
        "a disk over the network": (dict(files={"/sys/class/iscsi_session/session1/targetname": "iqn.2026-01.com.example:a\n"}), ["iSCSI"]),
        "a desktop of its own": (dict(prepare=link("/usr/lib/systemd/system/gdm3.service", unit)), ["gdm3"]),
        "a program that shares the clipboard with a viewer": (dict(answers={
            "dpkg-query -W -f=${db:Status-Status}": "not-installed xscreensaver\ninstalled spice-vdagent\n"}), ["spice-vdagent"]),
        "other accounts that sign in over SSH": (dict(accounts=[("git", 1003), ("deploy", 1004), ("old", 1005)], files={
            f"/home/{u}/.ssh/authorized_keys": text for u, text in (("git", "# the forge's\n" + key), ("deploy", key),
                                                                    ("old", "# none\n"))}), ["git", "deploy"]),
        "an account of its own named as one of the setup's": (dict(accounts=[("cua", 1001)]), ["cua"]),
        "sshd settings that don't read sshd_config.d": (dict(prepare=no_include), ["Include /etc/ssh/sshd_config.d/*.conf"]),
        "sshd settings that let in only the accounts and groups they name": (dict(files={
            "/etc/ssh/sshd_config.d/50-mine.conf": "AllowUsers jon deploy\nAllowGroups staff\n"}),
            ["AllowUsers (jon, deploy)", "AllowGroups (staff)"]),
        "...and an account of its own that's named much like one of metacomputer's": (dict(files={
            "/etc/ssh/sshd_config.d/50-mine.conf": "AllowUsers jon my-cuaadmin\n"}), ["AllowUsers (jon, my-cuaadmin)"]),
        "...and a group, beside the list of who signs in from a setup that was cut off": (dict(files={
            "/etc/ssh/sshd_config.d/10-metacomputer.conf": "AllowUsers cua cuaadmin mcfill mcproxy jon\n",
            "/etc/ssh/sshd_config.d/50-mine.conf": "AllowGroups staff\n"}), ["accounts out: AllowGroups (staff)."]),
        "an sshd that lets in no account without a password, as metacomputer's are": (dict(prepare=no_pam), ["UsePAM (no)"]),
        "passwords that a settings file sshd reads before the setup's keeps on": (dict(files={
            "/etc/ssh/sshd_config.d/00-mine.conf": "PasswordAuthentication yes\n"}), ["(passwordauthentication)", "10-metacomputer.conf"]),
        "...and ones that a Match block of the server's own keeps on": (dict(files={
            "/etc/ssh/sshd_config.d/50-mine.conf": "Match User jon\n\tPasswordAuthentication yes\n\tKbdInteractiveAuthentication yes\n"}),
            ["(passwordauthentication, kbdinteractiveauthentication)", "Match"]),
        "a network that something else runs": (dict(answers={f"systemctl is-enabled --quiet {u}.service": [1, ""] for u in (
            "systemd-networkd", "NetworkManager")}), ["systemd-networkd or NetworkManager"]),
        "sockets that can't be listed": (dict(answers={"ss -Hantup": [1, ""]}), ["couldn't"])}
    passes = {
        "nothing but SSH": {}, "a folder of a machine on the internet": dict(files={"/proc/mounts": root + far}),
        "a program that uses something on the internet": dict(sockets=public),
        "a DNS server on the internet that programs ask themselves": dict(files={"/etc/resolv.conf": "nameserver 198.51.100.53\n"}),
        "systemd-resolved asking the router, over TCP": dict(sockets=resolver),
        "Tailscale, serving nothing": dict(answers={"tailscale serve status --json": "{}\n"}),
        "root's own SSH keys (its SSH sign-in ends: the page says so)": dict(files={"/root/.ssh/authorized_keys": key}),
        "passwords as Ubuntu's installer turns them on (sshd reads the setup's settings before that file)": dict(files={
            "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n"}),
        "metacomputer's own list of who signs in, from a setup that was cut off": dict(files={
            "/etc/ssh/sshd_config.d/10-metacomputer.conf": "AllowUsers cua cuaadmin mcfill mcproxy jon\n"}),
        "the desktop of a setup that was taken off": dict(prepare=link("/usr/lib/systemd/system/lightdm.service", unit),
                                                          files={"/etc/lightdm/lightdm.conf.d/50-metacomputer.conf": "[Seat:*]\n"}),
        "(a provider's computer, never looked at) a web server": dict(kind="made", sockets=NGINX)}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(6) as pool:
        stopped = dict(zip(stops, pool.map(lambda k: server(**stops[k][0]), stops)))
        went = dict(zip(passes, pool.map(lambda k: server(**passes[k]), passes)))
    for what, r in stopped.items():
        silent = [w for w in stops[what][1] if w not in r["said"]]
        check(f"{what}: the setup stops, says what it found, and nothing on the server changed", r["rc"] != 0 and r["same"]
              and not silent and "\x1b" not in r["said"] and "UNCHANGED" in r["said"].splitlines() and "HOSTKEY" not in r["said"],
              (silent, r["seen"]))
    r = stopped["other accounts that sign in over SSH"]["said"]
    check("...an account with no key in its list isn't named, nor the one the setup is run for", "old" not in r.split() and
          "git, deploy" in r, r[-500:])
    for what, r in went.items():
        check(f"{what}: the setup goes on", r["rc"] == 0 and "HOSTKEY ssh-ed25519" in r["said"], r["seen"])
    left = {what: r["left"] for what, r in [*stopped.items(), *went.items()] if r["left"]}
    check("the look leaves nothing of root's in the bootstrap's folder, which the build clears as the server's owner", not left, left)
    s = went["nothing but SSH"]["s"]
    s.g.answers["ss -Hantup"] = FRESH + NGINX
    rc, said, _root = s.bootstrap()
    check("one whose setup is in force (its firewall is loaded), set up again: nothing more to cut off, so it goes on",
          rc == 0 and "HOSTKEY ssh-ed25519" in said, (rc, said[-500:]))
    late = server(answers={"sshd -t": [1, "/etc/ssh/sshd_config.d/70-mine.conf: line 3: Bad configuration option\n"]})
    check("a bootstrap that fails after its first change doesn't say that nothing was changed",
          late["rc"] != 0 and not late["same"] and "UNCHANGED" not in late["said"], late["seen"])


def owner_again_checks(td):
    """The user's own server: what apt would take off for the desktop's packages stops the setup before any goes in; and
    one that an older version set up gives back what that version kept from its owner."""
    print("\nyour own server: packages that would push others out, and an older version's setup")

    def refused():
        s = WholeSetup(td, "own")
        s.g.answers["apt-get -s"] = "Inst tmux (3.4-1)\nRemv netfilter-persistent [1.0.20]\nRemv iptables-persistent [1.0.20]\nConf tmux\n"
        return s, s.bootstrap(), s.provision()

    def older():
        s = WholeSetup(td, "own")
        old = os.path.join(guest_root.UBUNTU, "provision", "rootfs", "etc")
        for f in ("apt/preferences.d/metacomputer-no-snap", "apt/apt.conf.d/52metacomputer-unattended",
                  "modprobe.d/metacomputer-blacklist.conf", "udev/rules.d/61-metacomputer-storage.rules"):
            with open(os.path.join(old, f)) as fh:
                s.g.write("/etc/" + f, fh.read())
        s.g.write("/etc/metacomputer/remote", "2026-12-01T00:00:00+00:00\n")
        s.g.write("/etc/metacomputer/owner", "jon\n")
        os.rmdir(s.g.p("/etc/cloud"))
        return s, s.bootstrap(), s.provision()

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(2) as pool:
        (s, b, p), (s2, b2, p2) = pool.map(lambda f: f(), (refused, older))
    puts = [w for w in apt_calls(s) if {"install", "upgrade"} & set(w) and "-s" not in w]
    check("own: apt would take packages of the server's off: the setup stops, names them, and installs and upgrades nothing",
          b[0] == 0 and p[0] != 0 and "iptables-persistent netfilter-persistent" in p[1] and not puts, (b[0], p[0], puts, p[1][-600:]))
    left = [f for f in ("apt/preferences.d/metacomputer-no-snap", "modprobe.d/metacomputer-blacklist.conf",
                        "udev/rules.d/61-metacomputer-storage.rules") if s2.g.read("/etc/" + f) is not None]
    auto = s2.g.read("/etc/apt/apt.conf.d/52metacomputer-unattended") or ""
    check("own: set up again after an older version: its pin on snapd and its other settings for the whole server are gone, "
          "and what's there isn't kept as the owner's (it's that setup's)", [b2[0], p2[0]] == [0, 0] and not left
          and "Automatic-Reboot" not in auto and "packages.mozilla.org" in auto
          and not os.path.exists(s2.g.p("/var/lib/metacomputer/replaced/etc")), (b2[0], p2[0], left, auto, p2[1][-400:] if p2[0] else ""))
    check("own: a server without cloud-init is set up to the end too", p2[0] == 0 and "provisioning complete" in p2[1]
          and not os.path.exists(s2.g.p("/etc/cloud")), p2[1][-400:])


# What sshd and the network start with on a computer elsewhere: sshd's settings, the firewall the network waits for (its
# service, its program, the ports it leaves open) and what makes it wait.
SSHD_READS = re.compile(r"/etc/ssh/sshd_config\.d/[^/]*\.conf")
FIREWALL = ("/etc/systemd/system/metacomputer-firewall.service", "/opt/metacomputer/bin/guest-firewall",
            "/etc/metacomputer/ssh-ports")
WAITS = "10-metacomputer-firewall.conf"


def firewall_on(s, *more):
    """Whether the setup's firewall is loaded on a computer elsewhere, and whether a timer of the setup's is going to load it
    again; more: commands that run there first."""
    for text in more:
        s._run(text)
    timer, unit = False, "metacomputer-setup-egress-end"
    for c in s.did:
        timer = True if c.startswith("root: systemd-run ") and f" --unit={unit} " in c else \
            False if c.startswith(f"root: systemctl stop {unit}.timer") else timer
    return s.g.run("nft list table inet metacomputer\n")[0] == 0, timer


def mac_closes(kind):
    """What the build on the Mac runs on a computer to end a setup's downloads, when it fails (scripts/remote-build.sh)."""
    fn = open(os.path.join(LAB, "scripts", "remote-build.sh")).read().split("\nclose_guest_setup_egress() {", 1)[1].split("\n}\n", 1)[0]
    r = subprocess.run(["/bin/bash", "-c", "gssh_after() { printf '%s\\n' \"$1\" >&3; }; ok() { :; }; wanted_egress() { :; }\n"
                        "close_guest_setup_egress() {" + fn + "\n}\nclose_guest_setup_egress 3>&1"], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "SETUP_OPEN": "1", "ROLLED_BACK": "0", "GUEST_FIREWALL": "yes", "KIND": kind})
    return re.sub(r"\bsudo ", "", r.stdout)


def way_back_checks(td):
    """The build signs in to your own server as you right after the setup's first step, which has loaded a firewall and
    changed sshd's settings: if you can't, it takes that back, and so could you from the server's console."""
    print("\nyour own server: the way back is there from the setup's first step on")
    s = WholeSetup(td, "own")
    rc = s.bootstrap()[0]
    on, was = firewall_on(s)[0], s.g.run("exec sh /opt/metacomputer/bin/remote-uninstall rollback\n")
    ours = sorted(f for f in os.listdir(s.g.p("/etc/ssh/sshd_config.d")) if "metacomputer" in f)
    check("after its first step alone, remote-uninstall rollback is there and turns the firewall off again; the maintenance "
          "account still signs in (the Mac reads what went wrong as it)",
          rc == 0 and on and was[0] == 0 and firewall_on(s) == (False, False) and ours == ["09-metacomputer-bootstrap.conf"]
          and s.keys_from("jon") == ".ssh/authorized_keys .ssh/authorized_keys2", (rc, on, was, firewall_on(s), ours))


def taken_off_checks(td):
    """The setup taken off a server again: only what it brought goes. Its owner's SSH settings are as they have them by then,
    not as they were when the setup came; and the program that does it can come from the Mac, over the connection."""
    print("\nyour own server: the setup taken off again")
    conf = "/etc/ssh/sshd_config.d/"
    with open(os.path.join(guest_root.UBUNTU, "remote", "rootfs", "opt", "metacomputer", "bin", "remote-uninstall")) as f:
        program = f.read()

    def one(how):
        """A server that was set up; then its owner changed one of their own SSH settings files, took away one that let
        passwords in and added a third; then the setup is taken off."""
        s = WholeSetup(td, "own")
        g = s.g
        g.write(conf + "50-mine.conf", "MaxAuthTries 4\n")
        g.write(conf + "60-old.conf", "PasswordAuthentication yes\n")
        rcs = [step()[0] for step in (s.bootstrap, s.provision, s.finalize)]
        copies = "/var/lib/metacomputer/rollback/sshd_config.d/"      # an earlier version's setup kept some
        for n in ("50-mine.conf", "60-old.conf"):
            g.write(copies + n, g.read(conf + n))
        g.write(conf + "50-mine.conf", "MaxAuthTries 3\n")
        os.unlink(g.p(conf + "60-old.conf"))
        g.write(conf + "70-later.conf", "LogLevel VERBOSE\n")
        g.write(conf + ".16-metacomputer-proxy.conf.new", "Match Us")  # (one that a setup was cut off in)
        g.note()
        if how == "sent":
            os.symlink("/bin/dash" if os.path.exists("/bin/dash") else "/bin/sh", g.p("/usr/bin/dash"))      # Ubuntu's sh
            text = g.moved(program)
            cuts = [*range(200, len(text), len(text) // 9), text.rstrip().rindex("\n") + 1]
            early = []
            for n in cuts:
                g.run("exec dash -s all\n", stdin=text[:n])
                early += [(n, c) for c in g.calls() if c != "root: id -u"]
            rc, said = g.run("exec dash -s all\n", stdin=text)
        else:
            early, (rc, said) = [], g.run(f"exec sh /opt/metacomputer/bin/remote-uninstall {how}\n")
        now = {f: g.read(conf + f) for f in sorted(os.listdir(g.p("/etc/ssh/sshd_config.d")))}
        return rcs, rc, now, early, firewall_on(s), said[-400:]

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as pool:
        got = dict(zip(("rollback", "all", "sent"), pool.map(one, ("rollback", "all", "sent"))))
    theirs = {"50-mine.conf": "MaxAuthTries 3\n", "70-later.conf": "LogLevel VERBOSE\n"}
    for how, what in (("rollback", "remote-uninstall rollback"), ("all", "remote-uninstall all")):
        rcs, rc, now, _early, on, said = got[how]
        check(f"{what}: the server's own SSH settings files stay as their owner has them now (one that was taken away since the "
              "setup doesn't come back), and none of the setup's stays", rcs == [0, 0, 0] and rc == 0 and now == theirs
              and on == (False, False), (rcs, rc, now, on, said))
    rcs, rc, now, early, on, said = got["sent"]
    check("the program sent over the connection and run from there does the same", rcs == [0, 0, 0] and rc == 0 and now == theirs
          and on == (False, False), (rcs, rc, now, on, said))
    check("...and one that comes only in part, wherever it's cut off, does nothing", not early, early[:6])

    # What still runs in the desktop (whatever a page or a program left there) would have the server's whole network once
    # the firewall is off.
    lock, end = "root: usermod -L -e 1 ", "root: pkill -KILL -u "

    def set_up():
        s = WholeSetup(td, "own")
        for step in (s.bootstrap, s.provision, s.finalize):
            step()
        return s

    def off(s, how="all"):
        """The setup taken off by the server's own program: how it went, what it said, its calls and where each is first."""
        s.g.note()
        rc, said = s.g.run(f"exec sh /opt/metacomputer/bin/remote-uninstall {how}\n")
        calls = s.g.calls()
        return rc, said, calls, {c: i for i, c in reversed(list(enumerate(calls)))}
    s, table = set_up(), "root: nft delete table inet metacomputer"
    s.g.answers.update({"pkill -KILL -u cua": [0, ""], "pgrep -u cua": "4711\n",      # a program that's there again each time
                        "pkill -KILL -u cuaadmin": [1, ""], "pgrep -u cuaadmin": [1, ""]})
    os.rmdir(s.g.p("/run/sshd"))                       # (nobody has connected since the server's start: sshd made none)
    rc, said, calls, at = off(s)
    users = ("cua", "mcfill", "mcproxy", "cuaadmin")
    check("the setup's accounts are locked, and what still runs in the desktop is ended, before the firewall goes",
          rc == 0 and table in at and all(at.get(lock + u, 9999) < at[table] for u in users)
          and at[lock + "cua"] < at.get(end + "cua", 9999) < at[table], (rc, calls[:14], said[-300:]))
    check("...what runs as the others is ended after all else, the maintenance account's last: this may run over its connection",
          [c for c in calls if c.startswith(end)][-3:] == [end + u for u in users[1:]]
          and at.get("root: visudo -c", 9999) < at.get(end + "mcfill", -1) and calls[-2:] == [end + "cuaadmin", "root: pgrep -u cuaadmin"], calls[-8:])
    check("...a program that's there again is ended again, and when one stays it says so and goes on",
          3 < calls.count(end + "cua") < 40 and "still run as cua:" in said and said.count("still run as") == 1, said[-300:])
    check("...from the server's console, before anyone has connected since its start, it gets to the end too (sshd checks its "
          "settings only where its folder is)", at.get("root: install -d -m 0755 /run/sshd", 9999) < at.get("root: sshd -t", -1), calls[:14])

    # An account that can't be locked keeps the firewall on: what runs as it, or starts as it, isn't the owner's.
    def locks_after(s, fails, account="cua"):
        """usermod can't lock this account for so many tries (another program changes the accounts). Nothing really sleeps."""
        with open(s.g.p("/usr/sbin/usermod")) as f:
            real = f.read().split("\n", 1)[1].replace('"${0##*/}"', "usermod")
        left = s.g.write("/standin/usermod-busy", f"{fails}\n")
        for d in ("/usr/bin", "/usr/sbin"):
            s.g.write(d + "/usermod", f"""#!/bin/sh
read -r n < {left}
if [ "$*" = "-L -e 1 {account}" ] && [ "$n" -gt 0 ]; then
  echo "$((n - 1))" > {left}
  echo "usermod: cannot lock /etc/passwd; try again later." >&2; exit 1
fi
{real}""", 0o755)
        if os.path.islink(s.g.p("/usr/bin/sleep")):
            os.unlink(s.g.p("/usr/bin/sleep"))
        s.g.write("/usr/bin/sleep", "#!/bin/sh\n", 0o755)

    def settings(s):
        return sorted(f for f in os.listdir(s.g.p("/etc/ssh/sshd_config.d")) if "-metacomputer" in f)

    s = set_up()
    locks_after(s, 2)
    rc, said, calls, at = off(s)
    check("an account that can't be locked just then is tried again, and the setup is taken off", rc == 0 and lock + "cua" in at
          and at[lock + "cua"] < at.get(table, -1) and "accounts are locked" in said and "couldn't lock" not in said, (rc, said[-500:]))
    # (An earlier version's setup took over an account that was there: only its key list says that it's metacomputer's.)
    s = set_up()
    s.g.write("/etc/passwd", s.g.moved(re.sub(r"(?m)^(cua:x:\d+:\d+):[^:]*:", r"\1:Someone:", s.g.read("/etc/passwd"))))
    was = settings(s)
    locks_after(s, 9999)
    rc, said, calls, at = off(s)
    check("one that still can't be locked: it says which, and stops there, with the firewall and the SSH settings in force",
          rc == 1 and "couldn't lock the account cua" in said and "try again later" in said and "Run this again" in said
          and "accounts are locked" not in said and table not in at and firewall_on(s)[0] and was and settings(s) == was
          and s.g.read("/etc/ssh/metacomputer-keys/cua"), (rc, said[-500:], calls[-6:], firewall_on(s), was, settings(s)))
    rc, said, calls, at = off(s, "rollback")
    check("...a rollback gives the server's owner their access back all the same, leaves the firewall on, says so and fails",
          rc == 1 and "couldn't lock the account cua" in said and "SSH settings back" in said and "firewall is still on" in said
          and "run this again" in said and table not in at and firewall_on(s)[0] and not [f for f in settings(s) if f[0] == "1"],
          (rc, said[-500:], firewall_on(s), settings(s)))
    locks_after(s, 0)
    rc, said, calls, at = off(s)
    check("...and run again once it can be, it's still known as metacomputer's, though its comment is someone else's: it's "
          "locked, its programs end and the firewall goes", rc == 0 and "isn't metacomputer's" not in said and "accounts are locked" in said
          and at.get(lock + "cua", 9999) < at.get(end + "cua", -1) < at.get(table, -1) and firewall_on(s) == (False, False),
          (rc, said[-500:], calls[:8]))

    # An account of the server's own under one of those names: a setup stops at it before it changes anything, and the
    # program that's sent there leaves it alone. So does a server's own program with its owner's account.
    s = WholeSetup(td, "own")
    s.g.account("cua", 1010)
    stopped = s.bootstrap()
    s.g.note()
    rc, said = s.g.run("exec sh -s all\n", stdin=s.g.moved(program))
    calls = s.g.calls()
    check("an account named cua that isn't metacomputer's is left as it is, and that's said",
          stopped[0] == 1 and "accounts named cua that aren't metacomputer's" in stopped[1] and rc == 0
          and "root: visudo -c" in calls and not [c for c in calls if c.endswith(" cua") and "getent" not in c]
          and "the account cua isn't metacomputer's" in said, (stopped[0], rc, calls, said[-400:]))
    s = set_up()
    s.g.write("/etc/metacomputer/owner", "cuaadmin\n")          # (versions before 0.7.1 didn't refuse that name)
    rc, said, calls, at = off(s)
    check("...and so is the owner's account, whatever it's called", rc == 0 and lock + "cua" in at
          and not [c for c in calls if c.endswith(" cuaadmin") and "getent" not in c], (rc, calls[:14], said[-300:]))


def interrupted_checks(td):
    """The setup of a computer elsewhere can end at any moment (a full disk, a connection that drops, the power), and
    what's there then is what sshd and the network start with next. Whatever it is, the server's owner can still sign in
    (on a provider's computer, the maintenance account): sshd takes its settings, with that account on its list and its
    keys read from where they were, and a network that waits for the firewall finds it whole."""
    print("\nyour own server: the setup ends at any moment, and its owner still gets in")
    homes, lists = ".ssh/authorized_keys .ssh/authorized_keys2", "/etc/ssh/metacomputer-keys/%u"

    def shut_out(g, state, who, keys):
        """Why an account couldn't sign in once the computer starts with a state (None when it could)."""
        conf = os.path.join(state["at"], "sshd_config")
        with open(g.p("/etc/ssh/sshd_config")) as f, open(conf, "w") as out:
            out.write(f.read().replace(g.p("/etc/ssh/sshd_config.d/"), state["at"] + "/etc/ssh/sshd_config.d/"))
        r = subprocess.run(["/usr/sbin/sshd", "-T", "-f", conf, "-C", f"user={who},host=localhost,addr=127.0.0.1"],
                           capture_output=True, text=True)
        said = r.stdout.replace(g.d, "").splitlines()
        users = [ln for ln in said if ln.startswith("allowusers ")]
        if r.returncode:
            return "sshd doesn't take its settings"
        if users and f"allowusers {who}" not in users:
            return f"{who} isn't on sshd's list"
        if f"authorizedkeysfile {keys}" not in said:
            return f"sshd doesn't read {who}'s keys"
        if any(f.endswith("/" + WAITS) for f in state["files"]):
            for f in FIREWALL:
                if f not in state["files"] or open(state["at"] + f).read() != open(g.p(f)).read():
                    return f"the network waits for a firewall whose {os.path.basename(f)} isn't there, or not whole"
        return None

    def in_place(states, calls):
        """The files among those that were written under their own name, or given it before they were on the disk: cut
        short, half of one is what the next start finds."""
        out = []
        for was, now in zip(states, states[1:]):
            for f in now["files"]:
                if now["files"][f] == was["files"].get(f) or not (SSHD_READS.fullmatch(f) or f in FIREWALL or f.endswith("/" + WAITS)):
                    continue
                m = re.fullmatch(rf"mv -f (\S+) {re.escape(f)}", now["after"])
                if not m or f"root: sync {m.group(1)}" not in calls:
                    out.append((f, now["after"][:80]))
        return out

    ten = "/etc/ssh/sshd_config.d/10-metacomputer.conf"

    def run(kind, *names, files=None):
        """A computer set up once for each name: {name: (the server, how each step ended, the states of that time, the
        setup's list of who signs in as the first step left it)}."""
        s, out = WholeSetup(td, kind), {}
        for f, text in (files or {}).items():
            s.g.write(f, text)
        for name in names:
            was = len(s.g.states()) if out else 0
            if kind == "own":
                s.g.keep_states()
            got = [s.bootstrap()]
            s.g.keep_states()       # (a provider's computer has its maintenance account once its first step is over)
            list_then = s.g.read(ten)
            got += [s.provision(), s.finalize()]
            out[name] = (s, got, s.g.states()[was:], list_then)
        return out

    def cut_off():
        """A server on which an earlier version's setup ended between its list of who signs in and the owner's access."""
        s, got = WholeSetup(td, "own"), []
        s.bootstrap()
        with open(os.path.join(guest_root.UBUNTU, "provision", "rootfs", ten[1:])) as f:
            text = s.g.moved(f.read())
        for left in (text, text.replace(" mcproxy", " mcproxy jon")):
            s.g.write(ten, left)
            rc = s.bootstrap()[0]
            calls = s.g.calls()
            got.append((rc, s.g.read(ten), s.keys_from("jon"), f"root: rm -f {ten}" in calls[:calls.index("root: systemctl reload ssh")]))
        return got, s.provision()

    def refused(answer, kind="own"):
        """sshd says that the owner (the maintenance account) couldn't get in, of the new settings put together or once
        they're in place."""
        s = WholeSetup(td, kind)
        s.egress = "off"
        s.bootstrap()
        s.g.answers[answer] = f"port 22\nallowusers cuaadmin\nauthorizedkeysfile {homes}\n"
        s.g.keep_states()
        rc, said, _root = s.provision()
        went_in = [f for x in s.g.states() for f in x["files"] if re.search(r"/1\d-metacomputer[^/]*\.conf$", f)]
        left = [f for f in os.listdir(s.g.p("/etc/ssh/sshd_config.d")) if re.match("1\\d-metacomputer", f)]
        calls = s.g.calls()
        return dict(rc=rc, said=said, went_in=went_in, left=left, calls=calls, on=firewall_on(s), after=firewall_on(s, mac_closes(kind)))

    mine = "Port 2222\nAuthorizedKeysFile /etc/ssh/keys/%u\n"
    first, again = "a first setup", "one that's set up again"
    own, made = "a server with a port of its own and its keys in a folder of root's", "a provider's computer"
    who_with = {first: ("jon", homes), again: ("jon", homes), own: ("jon", "/etc/ssh/keys/%u"), made: ("cuaadmin", lists)}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(6) as pool:
        jobs = [pool.submit(run, "own", first, again), pool.submit(run, "made", made),
                pool.submit(run, "own", own, files={"/etc/ssh/sshd_config.d/50-mine.conf": mine})]
        half, no = pool.submit(cut_off), [pool.submit(refused, *x) for x in (
            ("sshd -T -f",), ("sshd -T -C user=jon",), ("sshd -T -f", "made"))]
        done = {k: v for j in jobs for k, v in j.result().items()}
        (half, after_half), (before, late, theirs) = half.result(), [x.result() for x in no]
    for what, (s, got, states, _list) in done.items():
        who, keys = who_with[what]
        bad = [(x["after"][:90], x["next"][:90], why) for x in states for why in [shut_out(s.g, x, who, keys)] if why]
        check(f"{what}: wherever it's cut off, {who} can sign in at the next start",
              [x[0] for x in got] == [0, 0, 0] and len(states) > 8 and not bad,
              ([x[0] for x in got], len(states), len(bad), bad[:4], next((x[1][-400:] for x in got if x[0]), "")))
        wrote = in_place(states, s.did)
        check(f"{what}: what sshd and the network start with is written beside its place, and is on the disk before it takes "
              "its name", not wrote, wrote[:6])
        if s.kind == "own":
            check(f"{what}: {who}'s keys are read from where they were after it too", s.keys_from(who) == keys, s.keys_from(who))
    check(f"{again}: the setup's SSH settings stay in force until the new ones take their place",
          "PasswordAuthentication no" in (done[again][3] or ""), done[again][3])
    check("one that an earlier version's setup was cut off on, without its owner on the list of who signs in, or without "
          "their keys: that list goes before sshd reads its settings again, and the setup goes through",
          half == [(0, None, homes, True)] * 2 and after_half[0] == 0, (half, after_half[0], after_half[1][-400:]))
    check("sshd says of the new settings that the owner couldn't sign in: none of them goes in, and the setup stops and says so",
          before["rc"] != 0 and not before["went_in"] and "would lock jon out" in before["said"]
          and before["said"].count("PROVISION FAILED") == 1, (before["rc"], before["went_in"], before["said"][-500:]))
    calls = late["calls"]
    out = f"root: rm -f -- {ten}"
    check("...and when it says so only once they're in place, they come out again before sshd is told to read its settings",
          late["rc"] != 0 and late["went_in"] and not late["left"] and "would lock jon out" in late["said"]
          and out in calls[:calls.index("root: systemctl reload ssh")], (late["rc"], late["left"], calls[-30:]))
    check("...either way the setup's firewall is off, and stays off: neither the setup's own end nor the build's on the Mac "
          "loads it again, nor the timer that ends the setup's downloads",
          [x[k] for x in (before, late) for k in ("on", "after")] == [(False, False)] * 4, [(x["on"], x["after"]) for x in (before, late)])
    check("...on a provider's computer, which is metacomputer's, only the SSH settings stay out: its firewall is loaded, and "
          "closed to the setup's downloads", theirs["rc"] != 0 and not theirs["went_in"] and theirs["on"][0] and theirs["after"][0]
          and "would lock cuaadmin out" in theirs["said"] and "root: systemctl disable --now metacomputer-firewall.service" not in theirs["calls"],
          (theirs["rc"], theirs["went_in"], theirs["on"], theirs["after"], theirs["said"][-300:]))


def busy_apt_checks(td):
    """Another program uses apt while a computer is set up (a server's automatic updates, say). apt says at once that it
    can't get its lock; the setup tries again until it can, a quarter of an hour at most."""
    print("\na whole setup: another program is using apt")
    held = "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4711 (apt-get)"

    def busy(kind, times):
        """A computer of this kind that has no nft yet, where apt is busy for this many tries. It doesn't really sleep."""
        s = WholeSetup(td, kind)
        g = s.g
        with open(g.p("/usr/bin/apt-get")) as f:
            real = f.read().split("\n", 1)[1].replace('"${0##*/}"', "apt-get")
        kept, places = g.p("/standin/nft"), [g.p(d + "/nft") for d in ("/usr/bin", "/usr/sbin")]
        for f in places:
            os.replace(f, kept)
        left, log = g.write("/standin/apt-busy", f"{times}\n"), g.write("/standin/waits", "")
        wrap = f"""#!/bin/sh
read -r n < {left}
case " $* " in *" -s "*) n=0 ;; esac
if [ "$n" -gt 0 ]; then
  echo "$((n - 1))" > {left}; echo tried >> {log}
  [ "${{LC_ALL:-}}" = C ] && echo "{held}" >&2 || echo "E: apt ist belegt" >&2
  exit 100
fi
case " $* " in *" install nftables "*) /bin/cp {kept} {places[0]} ;; esac
{real}"""
        for d in ("/usr/bin", "/usr/sbin"):
            g.write(d + "/apt-get", wrap, 0o755)
        os.unlink(g.p("/usr/bin/sleep"))
        g.write("/usr/bin/sleep", f'#!/bin/sh\necho "slept $*" >> {log}\n', 0o755)
        return s, lambda n: g.write("/standin/apt-busy", f"{n}\n"), lambda: (g.read("/standin/waits"), g.write("/standin/waits", ""))[0].split("\n")[:-1]

    def waits_a_while(kind):
        s, for_calls, waits = busy(kind, 2)
        got = [(s.bootstrap(), waits())]
        for_calls(3)
        got.append((s.provision(), waits()))
        for_calls(1)
        got.append((s.finalize(), waits()))
        return [(rc, said.count("nother program is using apt"), w, said[-300:]) for (rc, said, _root), w in got], os.path.exists(s.g.p("/var/lib/metacomputer/apt-said"))

    def never_free():
        s, for_calls, waits = busy("own", 0)
        s.bootstrap()
        for_calls(9999)
        waits()
        rc, said, _root = s.provision()
        return rc, waits(), said, s.g.read("/var/lib/metacomputer/failed")

    def fails_otherwise():
        s, _for_calls, waits = busy("own", 0)
        s.bootstrap()
        waits()
        before = len(apt_calls(s))
        s.g.answers["apt-get"] = [100, "E: Failed to fetch http://ports.ubuntu.com/dists/noble/InRelease"]
        rc, said, _root = s.provision()
        return rc, [c[-1] for c in apt_calls(s)[before:]], waits(), said[-400:]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as pool:
        made, own, never, other = [pool.submit(f, *a) for f, *a in ((waits_a_while, "made"), (waits_a_while, "own"), (never_free,), (fails_otherwise,))]
        made, own, never, other = made.result(), own.result(), never.result(), other.result()
    for kind, (got, left) in (("a computer that metacomputer made", made), ("your own server", own)):
        (b, p, f) = got
        wait = ["tried", "slept 10"]
        check(f"{kind}: its first step waits for apt, saying so once, and goes on",
              b[:3] == (0, 1, 2 * wait), b)
        check(f"{kind}: the setup waits for it too, saying so once, and goes on", p[:3] == (0, 1, 3 * wait) and not left, (p, left))
        check(f"{kind}: ...and its end, which only clears apt's downloads (not on your own server), doesn't fail for that",
              f[0] == 0 and f[2] == ([] if kind.startswith("your") else ["tried"]), f)
    rc, waits, said, failed = never
    check("one that never gets its turn fails after a quarter of an hour of tries, saying who uses apt",
          rc != 0 and waits.count("slept 10") == 90 and waits.count("tried") == 91 and held in said.split("=== ")[-1]
          and bool(failed), (rc, len(waits), said[-500:]))
    rc, calls, waits, said = other
    check("...and what fails for another reason isn't tried again", rc != 0 and calls == ["update"] and not waits and "Failed to fetch" in said,
          (rc, calls, waits, said))


def private_umask_checks(td):
    """The payload has the modes of the checkout on the Mac: made with a private umask (077), its files and folders are
    their owner's alone. cp gives a folder's mode to the one that's there already, / and /etc among them, where every
    account but root would be shut out, sshd's look at its owner's keys with them."""
    print("\na checkout on the Mac made with a private umask")
    for kind in ("own", "lume", "sprites", "vercel", "cloudflare"):
        s = WholeSetup(td, kind)
        g = s.g
        os.chmod(g.d, 0o755)            # the computer's /

        def modes():
            out = {}
            for dp, dns, fns in os.walk(g.d):
                dns[:] = [n for n in dns if (dp + "/" + n).replace(g.d, "") not in ("/standin", "/opt/metacomputer-payload", "/home", "/run")]
                for f in [dp] + [os.path.join(dp, n) for n in fns if dp != g.d]:
                    if not os.path.islink(f):
                        out[f.replace(g.d, "") or "/"] = stat.S_IMODE(os.stat(f).st_mode)
            return out

        def changed(was, now):
            return {f: (oct(m), oct(now.get(f, 0))) for f, m in was.items() if os.path.isdir(g.p(f)) and now.get(f) != m}
        was = modes()
        rc, said, _root = s.bootstrap(private=True)
        if s.provider:
            now, conf = modes(), f"/etc/ssh/sshd_config.d/05-metacomputer-{s.target}.conf"
            check(f"{kind}: its bootstrap leaves every folder that was there its mode, and what it brings can be read",
                  rc == 0 and not changed(was, now) and now.get(conf) == 0o644 and now.get(f"/opt/metacomputer/{s.target}") == 0o755,
                  (rc, changed(was, now), oct(now.get(conf, 0)), said[-300:] if rc else ""))
        was, rc = modes(), s.provision(private=True)[0]
        now = modes()
        folders = changed(was, now)
        shut = sorted(f for f, m in now.items() if f not in was and not m & 0o004
                      and re.match(r"/(etc/(apt|dconf|firefox|lightdm|opt|systemd|udev|X11)|opt|usr)/", f))
        check(f"{kind}: every folder that was there keeps its mode, and what the setup's tree brings can be read by every account",
              rc == 0 and len(was) > 40 and not folders and len(now) > len(was) + 40 and not shut, (rc, len(was), len(now), folders, shut[:8]))


# The image step of Ubuntu's build hooks (guests/ubuntu/build.sh), run by itself with stand-ins for what it downloads: the
# image is in the cache already, and gpg and gpgv say more after what's looked for than fits in a pipe.
IMAGE_STEP = """set -Eeuo pipefail
trap 'echo "stopped: $BASH_COMMAND"' ERR
say() { :; }; ok() { echo "ok: $1"; }; die() { echo "DIE: $1"; exit 1; }
more() { local i; for ((i = 0; i < 4000; i++)); do echo "$1 0123456789012345678901234567890123456789"; done; }
curl() { :; }
gpg() { echo "pub:-:4096"; echo "fpr:::::::::$FPR:"; more "uid:-"; }
gpgv() { echo "[GNUPG:] VALIDSIG $FPR 2026-12-28"; more "[GNUPG:] TRUST_UNDEFINED"; }
U="$1"; FPR=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81; UBUNTU_SIGNING_KEY_FPR="$FPR"; UBUNTU_RELEASE=noble
UBUNTU_BASE_URL=https://images.example.com; UBUNTU_IMAGE=image.img
UBUNTU_IMAGE_SHA256="$(shasum -a 256 "$U/image.img" | cut -d' ' -f1)"
printf '%s *image.img\n' "$UBUNTU_IMAGE_SHA256" > "$U/SHA256SUMS"
. "$2"
gs_ubuntu_fetch_image
"""


def early_reader_checks(td):
    """A program that still writes when its reader has seen enough is ended by that (SIGPIPE), and under pipefail its end
    counts as a no: so what a guest's setup and build look for, they look for in all of what a program says."""
    print("\na look at what a program says reads all of it")
    # A server whose sshd has more to say about its settings than fits in a pipe, after the list of who signs in.
    s = WholeSetup(td, "own")
    s.g.write("/etc/ssh/sshd_config.d/60-mine.conf", "".join(f"AcceptEnv MINE_{i:04d}\n" for i in range(6000)))
    b = s.bootstrap()
    s.g.answers["nft list table inet metacomputer"] = "table inet metacomputer {\n" + "\t\ttcp dport 22 accept\n" * 6000 + "}\n"
    p = s.provision()
    check("own: a server with a long list of settings of its own is set up; its owner's access isn't taken for lost",
          [b[0], p[0]] == [0, 0] and "lock jon out" not in p[1], (b[0], p[0], p[1][-500:]))
    check("...and the firewall's rules in the setup's log, their first 40 lines, don't end the setup",
          p[1].count("\t\ttcp dport 22 accept\n") == 39, p[1][-500:])
    more = "".join(f"    (root) /usr/local/bin/tool-{i:04d}\n" for i in range(6000))
    s.g.answers["sudo -l -U cua"] = "User cua may run the following commands on guest:\n    (ALL : ALL) ALL\n" + more
    f = s.finalize()
    check("own: a desktop user who can still use sudo stops the end of the setup, however much sudo says about it",
          f[0] != 0 and "cua can still use sudo" in f[1], (f[0], f[1][-300:]))
    u = os.path.join(td, "image")
    os.makedirs(u)
    for n in ("image.img", "ubuntu-signing-key.gpg"):
        with open(os.path.join(u, n), "w") as fh:
            fh.write(n)
    r = subprocess.run(["/bin/bash", "-c", IMAGE_STEP, "_", u, os.path.join(LAB, "guests", "ubuntu", "build.sh")],
                       capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    check("Ubuntu's image: the pinned key and its signature are found, however much gpg says after them",
          r.returncode == 0 and "sha256 verified" in r.stdout, (r.returncode, r.stdout[-400:], r.stderr[-200:]))
    early = [f"{os.path.relpath(f, LAB)}:{i}" for f in sorted(glob.glob(os.path.join(LAB, "guests", "**", "*.sh"), recursive=True))
             for i, ln in enumerate(open(f), 1)
             if not ln.lstrip().startswith("#") and re.search(r"\|\s*[ef]?grep\s+(?:-\S+\s+)*-[A-Za-z]*q", ln)]
    check("no script of a guest's that runs with pipefail looks with a grep that stops at the first match (-q)", not early, early)


def root_checks():
    td = tempfile.mkdtemp(prefix="mcroot-")
    try:
        finished_checks(td)
        resumed_checks(td)
        stale_lock_checks(td)
        first_look_checks(td)
        owner_again_checks(td)
        way_back_checks(td)
        taken_off_checks(td)
        interrupted_checks(td)
        busy_apt_checks(td)
        private_umask_checks(td)
        early_reader_checks(td)
        home_checks(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)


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
    macos_home_checks()
    macos_hold_checks()
    macos_baseline_checks()
    macos_type_checks()
    macos_status_rows_check()
    read_only_confine_checks()
    live_view_reset_checks()
    payload_archive_checks()
    root_checks()
    print()
    if FAILS:
        print(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
        return 1
    print("all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
