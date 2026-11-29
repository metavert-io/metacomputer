"""Claude Code's distribution files: plugin/, the Claude Code plugin (its marketplace is the repository's
.claude-plugin/marketplace.json). Anthropic's plugin directory takes regular files only (no symbolic links), and a
plugin installed from GitHub gets the plugin folder alone, so plugin/ holds copies of the files it carries, kept by
scripts/sync-plugin.py: the metacomputer skill, Cua Driver's skill pack, get.sh (what `metacomputer setup` runs before
there's a checkout), the license and the third-party notices. They are laid out as in the repository, so the driver
pack's ../../../skills/metacomputer/ links resolve in both. Its own files are its manifest (.claude-plugin/plugin.json,
whose listing fields every channel's manifest takes), the icon, the learn skill, README.md and scripts/metacomputer.
Codex installs the same folder (coding-agents/codex/channel.py). And MCPB: the MCP Bundle (.mcpb) that
scripts/build-mcpb.py packs for the Claude desktop app and other hosts that install bundles (below), with server.json,
its entry in the official MCP Registry.

Their words are the listing's (coding-agents/listing.json, through S.words(): lib/agentkit/listing.py); what's written
here adds only what these channels need. The plugin's manifest keeps its listing fields (every channel's manifest
takes them: S.listing()) and gets its description written; server.json keeps what scripts/release.sh and the registry
set (its version, its packages, the repository's id) and gets its description written."""
import json

COPIES = [  # (source in the repository, copy, how the copy's bytes come from the source's: None = as they are)
    ("skills/metacomputer", "plugin/skills/metacomputer", None),
    (".claude/skills/cua-driver", "plugin/.claude/skills/cua-driver", None),
    ("get.sh", "plugin/get.sh", None),
    ("LICENSE", "plugin/LICENSE", None),
    ("THIRD_PARTY_NOTICES.md", "plugin/THIRD_PARTY_NOTICES.md", None),
]
LINK_TOPS = ("plugin",)                 # its folder holds regular files only
KEPT_TEXTS = [("plugin/README.md", "opening")]      # its page in the plugin's folder: lib/agentkit/listing.py checks it


def dumps(d):
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def plugin_json(S):
    """plugin/.claude-plugin/plugin.json: its own listing fields as they are (S.listing() reads this file), with the
    listing's description."""
    w = S.listing()
    w["description"] = f"{S.words()['description']} {S.words()['needs']}"
    return dumps(w)


def marketplace_json(S):
    """.claude-plugin/marketplace.json: the repository as a Claude Code marketplace of one plugin, plugin/."""
    claude, w = S.listing(), S.words()
    return dumps({"name": claude["name"], "owner": dict(claude["author"]), "description": w["summary"],
                  "plugins": [{"name": claude["name"], "source": "./plugin",
                               "description": f"{w['description']} {w['needs']}"}]})


def server_json(S):
    """server.json, the MCP Registry's entry (the bundle below as its package): the listing's summary as its
    description; the rest as the file has it (scripts/release.sh writes the version and the package at a release)."""
    d = S.kept("server.json")
    d["description"] = S.words()["summary"]
    return dumps(d)


WRITTEN = [("plugin/.claude-plugin/plugin.json", plugin_json), (".claude-plugin/marketplace.json", marketplace_json),
           ("server.json", server_json)]
VERSIONED = ("server.json",)            # read from the release's tag by the MCP Registry's workflow


# The MCP Bundle (a .mcpb, scripts/build-mcpb.py; https://github.com/modelcontextprotocol/mcpb, manifest 0.3): what the
# Claude desktop app installs with one click from a GitHub release, the official MCP Registry lists as an mcpb package,
# and other apps that import bundles take. Its words are the listing's, for any agent and any host, with what a bundle
# adds (MCPB_LINES). It carries a small Node entry (mcpb/index.cjs, as server/index.cjs) that runs the metacomputer
# installed on this Mac, or says how to set it up, plus the icon and the license. MCOMP_HOST=no-shell tells
# metacomputer's MCP server that the agent there has no shell on the Mac, so its words ask the user to run in Terminal
# what needs one.
MCPB_INSTALL = "curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash"
MCPB_LINES = (   # the bundle's own part of its long description, after the listing's long description
    "This extension carries no VM, settings or keys of its own: it runs the metacomputer installed on this Mac "
    "(`~/.local/bin/metacomputer`), and says how to install it when there's none.\n\n"
    "Install metacomputer first, in Terminal (macOS on Apple silicon; it says what it will do, asks first, and "
    "builds the first computer):\n\n"
    "    " + MCPB_INSTALL + "\n\n"
    "Here your agent gets the desktop's tools, with every guard metacomputer has, and can start the computer when "
    "it's off (start_computer, which runs `metacomputer start` with all its checks). What needs a terminal stays in "
    "Terminal, for you to run: a CAPTCHA or a sign-in that's yours to do (in the live view, `metacomputer view "
    "--open`: there's no `metacomputer handoff` from here), signing in from your vault (`metacomputer secrets`) and "
    "the computer's shell (`metacomputer sh`). The bundle isn't signed.")


def mcpb_words(w):
    """(description, long description), from the listing's words w (S.words(), which the builder reads and hands
    over): its tagline with the bundle's "Install metacomputer first", its long description with the bundle's lines."""
    from agentkit import listing
    return w["tagline"] + listing.INSTALL_FIRST, w["long"] + "\n\n" + MCPB_LINES


MCPB = {"entry": ("coding-agents/claude-code/mcpb/index.cjs", "server/index.cjs"),
        "files": [("plugin/icon.png", "icon.png"), ("LICENSE", "LICENSE")],
        "env": {"MCOMP_HOST": "no-shell"},
        "install": MCPB_INSTALL,
        "docs": "https://github.com/metavert-io/metacomputer/blob/main/docs/install.md#claude-desktop-extension"}


def mcpb_manifest(S, version):
    """The bundle's manifest.json (as a dict), from the plugin's listing fields (S.listing()) and the listing's words
    (S.words()). The builder reads both (scripts/build-mcpb.py: no link on their way)."""
    claude = S.listing()
    entry = MCPB["entry"][1]
    short, long = mcpb_words(S.words())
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
# After a release's tag (scripts/release.sh --tag prints these: scripts/release-channels.py).
RELEASE = [
    {"channel": "The official MCP Registry (server.json, the MCP Bundle its package)",
     "when": "once the GitHub Release {TAG} is published with metacomputer-{VERSION}.mcpb attached",
     "steps": ["gh workflow run mcp-registry.yml -R {REPO} -f version={VERSION}"],
     "check": ["curl -s 'https://registry.modelcontextprotocol.io/v0.1/servers?search=metacomputer' "
               "(lists io.github.{REPO} {VERSION}, active)"]},
]
