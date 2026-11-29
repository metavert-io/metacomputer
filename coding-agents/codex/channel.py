"""Codex's distribution files. Codex installs the Claude Code plugin's folder, plugin/, from the repository's own
marketplace (`codex plugin marketplace add metavert-io/metacomputer`): .agents/plugins/marketplace.json and
plugin/.codex-plugin/plugin.json are written here (scripts/sync-plugin.py, called with S) from the plugin's listing
fields (Codex reads its own manifest first; a declared skills list replaces its default skills/ folder, so both skill
folders are named). scripts/build-openai-plugin.py packages the same files for OpenAI's plugin directory (OPENAI): skills
only, or with --mcp metacomputer's MCP server too, as a local stdio server (OPENAI's "mcp")."""
import json

COPIES = []
LINK_TOPS = (".agents",)                # its folder holds regular files only (plugin/ is the plugin's own)


# Codex's manifest and the OpenAI package (scripts/build-openai-plugin.py) take the listing's words (S.words():
# coding-agents/listing.json), with one line of their own after the long description: the plugin folder is skills only
# (no MCP server or command), so it says where metacomputer itself comes from.
SKILLS_ONLY = ("These skills tell the agent when and how to use it; metacomputer itself (the computers, their MCP tools "
               "and the command) is installed on your Mac by its install script "
               "(https://github.com/metavert-io/metacomputer), which runs locally and sends nothing to Metavert.")
# The OpenAI package with the MCP server (build-openai-plugin.py --mcp, OPENAI's "mcp" below): the listing's description
# and long description, each with that variant's own line instead of the skills-only ones (the plugin brings the
# tools; metacomputer must be installed on the Mac): never a second copy of the listing's words.
MCP_BRINGS = ("This plugin brings metacomputer's MCP tools (Cua Driver's) and those skills; it needs macOS on Apple "
              "silicon and metacomputer installed on the Mac (its install script builds the first computer).")
MCP_CONNECTS = ("This plugin connects your agent to metacomputer's MCP tools and brings the skills that tell it when and "
                "how to use them. The tools' server is metacomputer itself, installed on your Mac by its install script "
                "(https://github.com/metavert-io/metacomputer), which builds the first computer, runs locally and sends "
                "nothing to Metavert; until it's installed, the plugin starts no tools and its skills say how to install "
                "it.")


def mcp_words(S):
    """(description, long description) of the OpenAI package's MCP variant: the listing's words (S.words()), each with
    the variant's own line."""
    w = S.words()
    return f"{w['description']} {MCP_BRINGS}", f"{w['long']} {MCP_CONNECTS}"


TERMS_URL = "https://www.metavert.io/terms-of-service"


def codex_interface(claude, w, icon):
    """The listing fields Codex and OpenAI's plugin directory read (interface): names, the listing's descriptions (w),
    the icon."""
    return {"displayName": claude["name"], "shortDescription": w["short"], "longDescription": f"{w['long']} {SKILLS_ONLY}",
            "developerName": claude["author"]["name"], "category": "Developer Tools", "capabilities": [],
            "websiteURL": claude["homepage"], "supportURL": claude["supportUrl"],
            "privacyPolicyURL": claude["privacyPolicyUrl"], "termsOfServiceURL": TERMS_URL, "composerIcon": icon,
            "logo": icon}


def codex_plugin_json(S):
    """plugin/.codex-plugin/plugin.json: Codex's manifest for the same plugin folder. Codex reads it before Claude Code's;
    its skills list replaces the default skills/ folder, so it names both: skills/ (metacomputer, learn) and the driver
    pack's .claude/skills/. No version, as the Claude Code plugin has none (Codex then keeps it as "local")."""
    claude, w = S.listing(), S.words()
    d = {"name": claude["name"], "description": f"{w['description']} {w['needs']}", "author": claude["author"],
         "homepage": claude["homepage"], "repository": claude["repository"], "license": claude["license"],
         "keywords": claude["keywords"], "skills": ["./skills/", "./.claude/skills/"],
         "interface": codex_interface(claude, w, "./icon.png")}
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def codex_marketplace_json(S):
    """.agents/plugins/marketplace.json: the repository as a Codex marketplace of one plugin, plugin/ (a path from the
    repository's root). Codex reads it before .claude-plugin/marketplace.json, which Claude Code reads."""
    d = {"name": "metacomputer", "interface": {"displayName": "metacomputer"},
         "plugins": [{"name": "metacomputer", "source": {"source": "local", "path": "./plugin"},
                      "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
                      "category": "Developer Tools"}]}
    return (json.dumps(d, indent=2) + "\n").encode("utf-8")


WRITTEN = [("plugin/.codex-plugin/plugin.json", codex_plugin_json),
           (".agents/plugins/marketplace.json", codex_marketplace_json)]
# OpenAI's plugin directory's package (scripts/build-openai-plugin.py): its manifest, made from the plugin's Codex
# manifest above; the skills metacomputer and learn and Cua Driver's pack (its links pointed at ../metacomputer/, as
# agent-plugin/ has them); the icon, the license and the notices. Its sources are plugin/'s files.
OPENAI = {"manifest": ".codex-plugin/plugin.json", "from": "plugin/.codex-plugin/plugin.json",
          "skills": [("plugin/skills/metacomputer", "skills/metacomputer"), ("plugin/skills/learn", "skills/learn"),
                     ("plugin/.claude/skills/cua-driver", "skills/cua-driver")],
          "files": [("plugin/icon.png", "assets/icon.png"), ("plugin/LICENSE", "LICENSE"),
                    ("plugin/THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md")],
          # Its MCP variant (--mcp; local MCP servers are for partners OpenAI has approved): the same, plus metacomputer's
          # MCP server as a local stdio server in .mcp.json, which the manifest names ("mcpServers": "./.mcp.json", the
          # Codex format's). Its command is the package's own launcher, agent-plugin's, copied in byte for byte (as
          # sync-plugin copies it to cursor-plugin/), which runs the metacomputer installed on this Mac or says how to
          # set it up. Codex starts it in the plugin's folder: cwd "." (Codex CLI 0.167.0 leaves a ${PLUGIN_ROOT} in
          # this file's cwd as it is, and sets no PLUGIN_ROOT for the server: checked 2026-11-29). Its description and
          # long description say what it brings ("words": mcp_words, called with the writers' S).
          "mcp": {"config": ".mcp.json", "server": "metacomputer", "args": ["mcp-lazy"],
                  "launcher": ("agent-plugin/bin/metacomputer", "bin/metacomputer"), "words": mcp_words}}
# After a release's tag (scripts/release.sh --tag prints these: scripts/release-channels.py).
CODEX_ENV = 'env -i HOME="$T" CODEX_HOME="$T/.codex" PATH=/opt/homebrew/bin:/usr/bin:/bin codex'
RELEASE = [
    {"channel": "OpenAI's plugin directory (ChatGPT and Codex): the ZIP",
     "steps": ["d=$(mktemp -d) && git archive {TAG} | tar -x -C \"$d\" && "
               "python3 \"$d/scripts/build-openai-plugin.py\" --out results/openai-plugin/metacomputer-{VERSION}.zip",
               "Upload results/openai-plugin/metacomputer-{VERSION}.zip in OpenAI's plugin portal as version {VERSION} "
               "and submit it (the portal refuses a version it has).",
               "Once OpenAI approves the organization for local MCP servers, the package with the server instead: the "
               "same build with --mcp (results/openai-plugin/metacomputer-{VERSION}-mcp.zip)."]},
    {"channel": "Codex's marketplace (this repository's .agents/plugins/marketplace.json, read from GitHub)",
     "check": ["In a throwaway Codex home, no model involved:",
               'T=$(mktemp -d) && mkdir -p "$T/.codex" && cd "$T"',
               CODEX_ENV + " plugin marketplace add {REPO}",
               CODEX_ENV + " plugin add metacomputer@metacomputer",
               CODEX_ENV + " debug prompt-input hi | grep -o 'metacomputer:[a-z-]*' | sort -u",
               "It lists metacomputer:cua-driver, metacomputer:learn and metacomputer:metacomputer."]},
]
