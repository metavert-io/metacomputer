"""Claude Code's distribution files: plugin/, the Claude Code plugin (its marketplace is the repository's
.claude-plugin/marketplace.json). Anthropic's plugin directory takes regular files only (no symbolic links), and a
plugin installed from GitHub gets the plugin folder alone, so plugin/ holds copies of the files it carries, kept by
scripts/sync-plugin.py: the metacomputer skill, Cua Driver's skill pack, get.sh (what `metacomputer setup` runs before
there's a checkout), the license and the third-party notices. They are laid out as in the repository, so the driver
pack's ../../../skills/metacomputer/ links resolve in both. Its own files are its manifest (.claude-plugin/plugin.json,
whose listing fields every channel's manifest takes), the icon, the learn skill, README.md and scripts/metacomputer.
Codex installs the same folder (coding-agents/codex/channel.py). And MCPB: the MCP Bundle (.mcpb) that
scripts/build-mcpb.py packs for the Claude desktop app and other hosts that install bundles (below)."""

COPIES = [  # (source in the repository, copy, how the copy's bytes come from the source's: None = as they are)
    ("skills/metacomputer", "plugin/skills/metacomputer", None),
    (".claude/skills/cua-driver", "plugin/.claude/skills/cua-driver", None),
    ("get.sh", "plugin/get.sh", None),
    ("LICENSE", "plugin/LICENSE", None),
    ("THIRD_PARTY_NOTICES.md", "plugin/THIRD_PARTY_NOTICES.md", None),
]
WRITTEN = []
LINK_TOPS = ("plugin",)                 # its folder holds regular files only


# The MCP Bundle (a .mcpb, scripts/build-mcpb.py; https://github.com/modelcontextprotocol/mcpb, manifest 0.3): what the
# Claude desktop app installs with one click from a GitHub release, the official MCP Registry lists as an mcpb package,
# and other apps that import bundles take. Its words are for any agent and any host. It carries a small Node entry
# (mcpb/index.cjs, as server/index.cjs) that runs the metacomputer installed on this Mac, or says how to set it up, plus
# the icon and the license. MCOMP_HOST=no-shell tells metacomputer's MCP server that the agent there has no shell on
# the Mac, so its words ask the user to run in Terminal what needs one.
MCPB_INSTALL = "curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash"


def mcpb_words():
    """(description, long description): the guest's words from its package (guests/<os>/manifest.json), as shared
    code takes them, read only when the bundle is made (the other channels' tools load this file without them)."""
    from guestkit import manifests as guest, registry as guests
    g = guest.manifest(guests.DEFAULT)
    short = (f"Your agent's own disposable computer: {g['article']} {g['label']} desktop VM on your Mac. Install "
             "metacomputer first.")
    long = (
        f"metacomputer gives your agent a computer of its own: a disposable {g['label']} {g['version']} desktop in a "
        "virtual machine on your Mac, with web browsers, LibreOffice and other apps, which it reads through the "
        "accessibility tree and operates like a person (Cua Driver's tools), without touching your own screen, apps or "
        "accounts. This extension carries no VM, settings or keys of its own: it runs the metacomputer installed on this Mac "
        "(`~/.local/bin/metacomputer`), and says how to install it when there's none.\n\n"
        "Install metacomputer first, in Terminal (macOS on Apple silicon; it says what it will do, asks first, and "
        "builds the VM):\n\n"
        "    " + MCPB_INSTALL + "\n\n"
        "Here your agent gets the desktop's tools, with every guard metacomputer has, and can start the computer when "
        "it's off (start_computer, which runs `metacomputer start` with all its checks). What needs a terminal stays in "
        "Terminal, for you to run: a CAPTCHA or a sign-in that's yours to do (in the live view, `metacomputer view "
        "--open`: there's no `metacomputer handoff` from here), signing in from your vault (`metacomputer secrets`) and "
        "the VM's shell (`metacomputer sh`). The bundle isn't signed.")
    return short, long


MCPB = {"entry": ("coding-agents/claude-code/mcpb/index.cjs", "server/index.cjs"),
        "files": [("plugin/icon.png", "icon.png"), ("LICENSE", "LICENSE")],
        "env": {"MCOMP_HOST": "no-shell"},
        "install": MCPB_INSTALL,
        "docs": "https://github.com/metavert-io/metacomputer/blob/main/docs/install.md#claude-desktop-extension"}


def mcpb_manifest(S, version):
    """The bundle's manifest.json (as a dict), from the plugin's listing fields (S.listing()) and the words above."""
    claude = S.listing()
    entry = MCPB["entry"][1]
    short, long = mcpb_words()
    return {"manifest_version": "0.3", "name": claude["name"], "display_name": claude["name"], "version": version,
            "description": short, "long_description": long, "author": claude["author"],
            "repository": {"type": "git", "url": claude["repository"]}, "homepage": claude["homepage"],
            "documentation": MCPB["docs"], "support": claude["supportUrl"], "icon": "icon.png",
            "server": {"type": "node", "entry_point": entry,
                       "mcp_config": {"command": "node", "args": ["${__dirname}/" + entry], "env": dict(MCPB["env"])}},
            "tools_generated": True, "keywords": claude["keywords"], "license": claude["license"],
            "privacy_policies": [claude["privacyPolicyUrl"]],
            "compatibility": {"platforms": ["darwin"], "runtimes": {"node": ">=18.0.0"}}}


MCPB["manifest"] = mcpb_manifest
