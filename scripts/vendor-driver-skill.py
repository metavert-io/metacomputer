#!/usr/bin/env python3
"""Install Cua Driver's release skill pack as this lab's .claude/skills/cua-driver.

  scripts/vendor-driver-skill.py .cache/cua-driver-<ver>/cua-driver-rs-v<ver>-skills.tar.gz

- verifies the tarball against the release SHA256SUMS saved next to it;
- keeps the Linux guide only (what `cua-driver skills install` does on a Linux
  host) and copies the other guides unchanged;
- edits SKILL.md for the lab: the description and a note point the agent at the
  computers (mcp__metacomputer tools) and at the lab's desktop notes, Linux's and
  macOS's, rows that are wrong there are replaced, links to the removed platform
  guides are dropped (Cua's macOS guide is written for a person's own Mac, with
  install and permission steps that are never an agent's here: metacomputer's
  macOS notes stand in for it);
- edits README.md and RUNTIME.md: their host-install, permission and update
  instructions become notes that the driver runs only inside the VM and is set
  up by metacomputer, and their links to the removed guides go;
- writes LICENSE, Cua's MIT notice from the same release's linux-arm64 tarball
  (checked against SHA256SUMS too), so the pack carries its license wherever
  it's copied (the plugin's GitHub install copies it).

Each edit asserts the upstream text it replaces, so an upstream rewrite fails
loudly here instead of shipping a half-edited skill, and no file may still name
a removed guide. Run after changing CUA_DRIVER_VERSION in config/defaults.env
(scripts/fetch-artifacts.sh fetches the linux-arm64 tarball and SHA256SUMS; put
the skills tarball from the same release in that folder first).
"""
import hashlib
import os
import re
import shutil
import sys
import tarfile
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEST = os.path.join(LAB, ".claude", "skills", "cua-driver")
sys.path.insert(0, os.path.join(LAB, "lib"))
import safedelete  # noqa: E402  (every recursive delete: never a folder a VM uses)
DROP = {"MACOS.md", "WINDOWS.md", "EMBEDDING.md"}
NOTES = "../../../skills/metacomputer/DESKTOP.md"   # relative to DEST: the Linux computers' desktop notes
MAC_NOTES = "../../../skills/metacomputer/MACOS-DESKTOP.md"   # ...and the macOS computers'
BROWSER_NOTES = "../../../skills/metacomputer/BROWSER.md"     # the browsers and their modes (Chrome's page mode)
APPROVE = "`metacomputer macos approve`"           # a macOS computer's privacy approvals: its owner's, at their terminal

DESCRIPTION = (   # one YAML double-quoted string: strict YAML readers (some agents') refuse a plain one with ": " in it
    "description: \"Detailed Cua Driver {ver} guidance for operating metacomputer's virtual computers (Ubuntu or macOS "
    "desktop VMs) through the metacomputer MCP tools (mcp__metacomputer__*, or mcp__plugin_metacomputer_metacomputer__* "
    "from an older copy of the plugin), i.e. Cua Driver running inside the "
    "VM: snapshot accessibility trees, act through element tokens, menu paths or pixel coordinates, batch "
    "known steps with run_steps, record, and verify from fresh state. Use for GUI work in those VMs; the "
    "metacomputer skill decides when a VM is the right tool. Never install or run cua-driver on the "
    "Mac, never approve its macOS permissions, and never use these tools for the user's own computer.\""
)
LAB_NOTE = """> **metacomputer's copy of the official Cua Driver {ver} skill pack** (its Linux guide; Cua's
> macOS guide is written for a person's own Mac, so metacomputer's macOS notes stand in for it;
> this file, README.md and RUNTIME.md are edited, the other guides are unchanged; Cua's license
> is in [LICENSE](LICENSE)). Here the driver runs **inside the lab's
> VMs** and is reached only through the `metacomputer` MCP tools (`mcp__metacomputer__*`, or
> `mcp__plugin_metacomputer_metacomputer__*` from an older copy of the plugin);
> `cua-driver` CLI examples apply inside the guest only. Read the lab's desktop
> notes first, for the computer's system (`health_report` says it): Linux,
> [DESKTOP.md]({notes}); macOS, [MACOS-DESKTOP.md]({mac_notes}) (both in
> `skills/metacomputer/` in the project folder). They take precedence over this pack
> where the VMs differ: Firefox page fields need foreground keys, Ctrl+L is fine in a
> disposable desktop, Firefox (a Linux computer's) and Safari (a macOS computer's) have no
> typed browser route while Chrome on a Linux computer has page mode
> ([BROWSER.md]({browser_notes})), a macOS app's menus need it in front, and several app
> quirks.

"""
SETUP_URL = "https://github.com/metavert-io/metacomputer#the-5-minute-install"
EDITS = [
    # SKILL.md: (regex on the upstream text, replacement)
    (r"^description: Drive a native GUI app .*$", None),  # filled with DESCRIPTION
    (r"^# cua-driver\n\n", None),                           # LAB_NOTE inserted after the heading
    (r"^\| Install, update, or grant macOS permissions \|.*$",
     "| Driver version and updates | Pinned in the VM image (`config/defaults.env`). Do not call "
     "`check_for_update`, `install_extension` or `update` from a task: an upgrade is a lab rebuild | "
     f"[Lab notes]({NOTES}) |"),
    (r"(^\| Browser tools refuse in the background +\| Not blocked:[^|]*)\|",
     r"\1**Firefox on a Linux computer ignores `set_value` and background typing in page fields: use the "
     r"foreground route in the lab notes.** |"),
    (r", by the steps and guardrails in \[MACOS\.md\]\(MACOS\.md#install-and-approve-permissions\)\.",
     " (on a person's own Mac). Never on metacomputer's computers: a macOS computer's owner gives them, with "
     f"{APPROVE} at their own terminal, and you never click those prompts, even when asked."),
    (r"^\| Web page in a browser +\|.*$",
     "| Web page in a browser | Firefox (a Linux computer's browser) and Safari (a macOS computer's) have no typed "
     "browser route: `get_browser_state` refuses `browser_route_unavailable`. Use the native tree, token clicks and "
     f"foreground keys in Firefox ([lab notes]({NOTES})), element tokens in Safari ([macOS notes]({MAC_NOTES})). "
     "Chrome on a Linux computer has the typed route, page mode (`browser_prepare`, then the typed browser tools: "
     f"[BROWSER.md]({BROWSER_NOTES})) |"),
    (r"^\| LibreOffice, Preview and other macOS editors +\|.*$",
     f"| LibreOffice, Thunar, GTK dialogs; macOS apps | [Lab notes]({NOTES}): menus by `invoke_menu`, Save As, "
     f"Thunar List View; [macOS notes]({MAC_NOTES}): menus with the app in front, element tokens, Cmd shortcuts |"),
    (r"^- Current host only: \[MACOS\.md\].*$",
     f"- Current host: [LINUX.md](LINUX.md) on a Linux computer; on a macOS computer, metacomputer's [macOS notes]"
     f"({MAC_NOTES}). Cua's macOS guide (written for a person's own Mac, with install and permission steps that are "
     "never an agent's here), and its Windows and embedding guides, are left out of this copy."),
    (r"^- \[EMBEDDING\.md\]\(EMBEDDING\.md\):.*\n", ""),
    # The frontmatter's OpenClaw block: it asks for a cua-driver command on the host's PATH (and the variables of an
    # embedding host app), and here the driver runs only in the VM, so OpenClaw would never offer the skill on the Mac.
    # Agent Plugins skills take only plain strings in metadata, too (scripts/sync-plugin.py).
    (r"^  openclaw:\n(?: {4}.*\n)+", ""),
]

# README.md and RUNTIME.md. Cua's text tells a person to install the driver on their own
# computer and grant it permissions there; in metacomputer the driver runs only inside the VM,
# so those parts point to metacomputer's setup instead. (regex, replacement); README_NOTE is
# inserted after its match instead of replacing it.
README_NOTE = (
    "> **metacomputer's copy** of Cua Driver {ver}'s skill pack, with its Linux guide (metacomputer's\n"
    "> own notes cover its macOS computers). Here Cua Driver runs only inside metacomputer's VMs,\n"
    f"> which metacomputer builds: see [the 5-minute install]({SETUP_URL}).\n"
    "> Don't install Cua Driver on your Mac or give it permissions there. The install and\n"
    "> update sections below are adapted for this; the rest is Cua's text. Cua's license:\n"
    "> [LICENSE](LICENSE).\n\n"
)
README_INSTALL = (
    "## Install Cua Driver\n\n"
    "In metacomputer, Cua Driver runs only inside the VMs. metacomputer downloads the\n"
    "pinned release (`CUA_DRIVER_VERSION` in `config/defaults.env`), checks its SHA-256\n"
    "and installs it in a VM when it builds the VM: its Linux build, or its macOS build\n"
    "in a macOS VM, whose owner approves it there once (`metacomputer macos approve`).\n"
    "Don't run Cua's installer on your Mac, and don't grant Cua Driver Accessibility or\n"
    "Screen Recording permission there. To set up metacomputer, see\n"
    f"[the 5-minute install]({SETUP_URL}).\n\n"
    "## Install the skill\n\n"
    "This pack comes with metacomputer's Claude Code plugin, as `metacomputer:cua-driver`.\n"
    "`clawhub install` and `cua-driver skills install` aren't needed.\n\n"
)
README_UPDATES = (
    "## Updates\n\n"
    "The skill is versioned with Cua Driver releases, and metacomputer pins both: when\n"
    "`CUA_DRIVER_VERSION` changes, `scripts/vendor-driver-skill.py` replaces this pack\n"
    "with that release's, and a rebuilt VM gets the new driver. Don't run `cua-driver\n"
    "skills install`, `skills update` or `update` from a task. The pack version does\n"
    "not identify the running daemon; inspect the live tool schema when versions differ.\n\n"
)
README_LICENSE = (
    "## License\n\n"
    "Cua Driver and this skill pack are MIT licensed, copyright Cua AI, Inc.; the full\n"
    "notice is in [LICENSE](LICENSE) beside this file. metacomputer's edits are under\n"
    "metacomputer's own MIT license.\n"
)
FILE_EDITS = {
    "README.md": [
        (r"^# Cua Driver agent skill\n\n", README_NOTE),
        (r"^## Install Cua Driver\n.*?(?=^## Reading order\n)", README_INSTALL),
        (r"^- `MACOS\.md`, `WINDOWS\.md`, or `LINUX\.md`: host-specific launch, capture,\n"
         r"  accessibility, input delivery, permissions, and refusal boundaries\.\n",
         "- `LINUX.md`: host-specific launch, capture, accessibility, input delivery,\n"
         "  permissions, and refusal boundaries on Linux (Cua's macOS and Windows guides\n"
         "  aren't in this copy: metacomputer's macOS notes cover its macOS computers).\n"),
        (r"^- `EMBEDDING\.md`: embedding the driver into another host application\.\n", ""),
        (r"^## Updates and source builds\n.*?(?=^## License\n)", README_UPDATES),
        (r"^## License\n.*\Z", README_LICENSE),
    ],
    "RUNTIME.md": [
        (r"^For missing software, use the installation instructions in \[README\.md\]\(README\.md\) "
         r"with user approval\.[^\n]*$",
         "In metacomputer, Cua Driver is installed only inside the VMs, at the version metacomputer pins "
         "([README.md](README.md#install-cua-driver)). Missing or mismatched driver software there is "
         "fixed by rebuilding the VM, never by installing or updating from a task: don't run "
         "`update --apply` (`check-update` is read-only). Never install Cua Driver on the Mac, and never "
         f"approve its macOS permissions yourself: on a macOS computer they're its owner's ({APPROVE})."),
        (r"^`skills update` replaces the installed pack\.[^\n]*$",
         "This pack is metacomputer's copy: `scripts/vendor-driver-skill.py` replaces it when the pinned "
         "driver version changes. Don't run `skills install` or `skills update` from a task."),
        (r" It is separate from the macOS privacy approvals \(TCC\) that the app itself needs; "
         r"see \[MACOS\.md\]\(MACOS\.md#install-and-approve-permissions\)\.",
         " It is separate from the macOS privacy approvals (TCC) that the app itself needs on macOS: on a "
         f"metacomputer macOS computer its owner gives those once ({APPROVE}), never an agent."),
        (r" See \[EMBEDDING\.md\]\(EMBEDDING\.md\)\.",
         " (The embedding guide isn't in this Linux-only copy.)"),
    ],
}


def edit_file(name, text, ver):
    """Apply FILE_EDITS[name] (multiline and dot-all: a line's own text is matched with [^\\n]*);
    each pattern must match the upstream text, and only its first match is replaced."""
    for pattern, repl in FILE_EDITS[name]:
        rx = re.compile(pattern, re.M | re.S)
        if not rx.search(text):
            sys.exit(f"upstream {name} changed: no match for {pattern!r}; update scripts/vendor-driver-skill.py")
        if repl is README_NOTE:
            text = rx.sub(lambda mo: mo.group(0) + README_NOTE.format(ver=ver), text, count=1)
        else:
            text = rx.sub(lambda _: repl, text, count=1)
    return text


def cua_license(skills_tarball, ver, sums):
    """Cua's LICENSE from the same release's linux-arm64 tarball, checked against SHA256SUMS."""
    name = f"cua-driver-rs-{ver}-linux-arm64.tar.gz"
    path = os.path.join(os.path.dirname(skills_tarball), name)
    if not os.path.isfile(path):
        sys.exit(f"{name} isn't next to the skills tarball (scripts/fetch-artifacts.sh fetches it); "
                 "its LICENSE becomes the pack's LICENSE")
    want = next((ln.split()[0] for ln in open(sums) if ln.split()[-1].lstrip("*") == name), None)
    got = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if want != got:
        sys.exit(f"{name}: sha256 {got} does not match the release SHA256SUMS ({want})")
    with tarfile.open(path) as tf:
        m = next((x for x in tf.getmembers() if x.isfile() and x.name.split("/")[-1] == "LICENSE"), None)
        if m is None:
            sys.exit(f"{name} has no LICENSE")
        text = tf.extractfile(m).read().decode("utf-8")
    if not text.startswith("MIT License") or "Cua AI, Inc." not in text:
        sys.exit(f"{name}'s LICENSE isn't the MIT notice expected: check it, then THIRD_PARTY_NOTICES.md")
    return text


def main(tarball):
    name = os.path.basename(tarball)
    m = re.match(r"cua-driver-rs-v(\d+\.\d+\.\d+)-skills\.tar\.gz$", name)
    if not m:
        sys.exit(f"unexpected tarball name: {name}")
    ver = m.group(1)
    sums = os.path.join(os.path.dirname(tarball), "SHA256SUMS")
    want = next((ln.split()[0] for ln in open(sums) if ln.split()[-1].lstrip("*") == name), None)
    got = hashlib.sha256(open(tarball, "rb").read()).hexdigest()
    if want != got:
        sys.exit(f"{name}: sha256 {got} does not match the release SHA256SUMS ({want})")
    work = tempfile.mkdtemp(prefix="cua-skill-")
    with tarfile.open(tarball) as tf:
        tf.extractall(work, filter="data")
    src = next(os.path.join(d) for d, _, fs in os.walk(work) if "SKILL.md" in fs)
    text = open(os.path.join(src, "SKILL.md")).read()
    for pattern, repl in EDITS:
        rx = re.compile(pattern, re.M)
        if not rx.search(text):
            sys.exit(f"upstream SKILL.md changed: no match for {pattern!r}; update scripts/vendor-driver-skill.py")
        if pattern.startswith("^description"):
            text = rx.sub(lambda _: DESCRIPTION.format(ver=ver), text, count=1)
        elif pattern.startswith("^# cua-driver"):
            text = rx.sub(lambda mo: mo.group(0) + LAB_NOTE.format(ver=ver, notes=NOTES, mac_notes=MAC_NOTES,
                                                                       browser_notes=BROWSER_NOTES), text,
                          count=1)
        else:
            text = rx.sub(repl, text, count=1)
    edited = {"SKILL.md": text}
    for f in FILE_EDITS:
        edited[f] = edit_file(f, open(os.path.join(src, f)).read(), ver)
    edited["LICENSE"] = cua_license(tarball, ver, sums)
    stage = DEST + ".new"
    safedelete.rmtree(stage, quiet=True)
    os.makedirs(stage)
    for f in sorted(os.listdir(src)):
        if f in DROP or f in edited:
            continue
        shutil.copy2(os.path.join(src, f), os.path.join(stage, f))
    for f, body in edited.items():
        open(os.path.join(stage, f), "w").write(body)
    named = [f"{f}: {d}" for f in sorted(os.listdir(stage)) for d in sorted(DROP)
             if d in open(os.path.join(stage, f)).read()]
    if named:
        safedelete.rmtree(stage, quiet=True)
        sys.exit("the pack still names a removed guide (" + "; ".join(named) + "); update scripts/vendor-driver-skill.py")
    try:
        safedelete.rmtree(DEST)
    except safedelete.Refused as e:
        sys.exit(f"not replacing the skill pack: {e}")
    os.replace(stage, DEST)
    safedelete.rmtree(work, quiet=True)
    print(f"installed Cua Driver {ver} skill pack -> {os.path.relpath(DEST, LAB)} ({', '.join(sorted(os.listdir(DEST)))})")


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
    import strictargs           # its command line, by metacomputer's rules, before anything is done
    strictargs.expect(sys.argv[1:], ["SOURCE"], prog="vendor-driver-skill.py", usage=__doc__)
    main(sys.argv[1])
