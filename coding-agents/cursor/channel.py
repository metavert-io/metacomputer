"""Cursor's distribution files: cursor-plugin/, a Cursor Plugin (its own folder, so agent-plugin/ stays Hermes Agent's
package), listed by the repository's Cursor marketplace, .cursor-plugin/marketplace.json, which is what cursor.directory's
"submit a plugin" form reads first at the root. scripts/sync-plugin.py keeps both (called with itself as S): the
marketplace, the plugin's manifest and its mcp.json written here from the plugin's listing fields; the three skills
(metacomputer, cua-driver with its links pointed at ../metacomputer/ as agent-plugin/ has them, and learn), the
launcher agent-plugin/bin/metacomputer, the icon, the license and the notices copied. Its own file is README.md.

Two MCP configurations, each for its reader:
- the manifest's inline mcpServers (what Cursor runs for an installed plugin; it replaces the default mcp.json
  discovery): the plugin's launcher, ${CURSOR_PLUGIN_ROOT}/bin/metacomputer mcp-lazy, which runs the metacomputer
  installed on this Mac or says how to set it up;
- mcp.json (what cursor.directory's form reads, and turns into an "Add to Cursor" link that puts it, as it is, in the
  user's ~/.cursor/mcp.json): ${env:HOME}/.local/bin/metacomputer mcp-lazy, the command link once metacomputer is
  installed. ${env:HOME}, not the ${userHome} Cursor's docs list: Cursor's CLI 2026.11.22 expands the first in a
  command and not the second (checked), and setup.py reads both as metacomputer's own.
No version field: gemini-extension.json carries the one release_file."""
import json

COPIES = [  # (source in the repository, copy, how the copy's bytes come from the source's: None = as they are)
    ("skills/metacomputer", "cursor-plugin/skills/metacomputer", None),
    (".claude/skills/cua-driver", "cursor-plugin/skills/cua-driver", "relink"),
    ("plugin/skills/learn", "cursor-plugin/skills/learn", None),
    ("agent-plugin/bin/metacomputer", "cursor-plugin/bin/metacomputer", None),
    ("plugin/icon.png", "cursor-plugin/icon.png", None),
    ("LICENSE", "cursor-plugin/LICENSE", None),
    ("THIRD_PARTY_NOTICES.md", "cursor-plugin/THIRD_PARTY_NOTICES.md", None),
]
LINK_TOPS = ("cursor-plugin", ".cursor-plugin")      # its folders hold regular files only
SERVER = "metacomputer"
KEPT_TEXTS = [("cursor-plugin/README.md", "opening")]     # its page in the plugin's folder: lib/agentkit/listing.py


def description(S):
    """The plugin's description: the listing's words (S.words(): coding-agents/listing.json)."""
    w = S.words()
    return f"{w['description']} {w['needs']}"


def marketplace_json(S):
    """.cursor-plugin/marketplace.json: the repository as a Cursor marketplace of one plugin, cursor-plugin/."""
    claude = S.listing()
    d = {"name": claude["name"], "owner": {"name": claude["author"]["name"]},
         "metadata": {"description": S.words()["summary"]},
         "plugins": [{"name": claude["name"], "source": "cursor-plugin", "description": description(S)}]}
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def plugin_json(S):
    """cursor-plugin/.cursor-plugin/plugin.json: the plugin's listing fields (S.listing()), its skills folder and its
    MCP server, the plugin's launcher."""
    claude = S.listing()
    d = {"name": claude["name"], "description": description(S), "author": claude["author"], "homepage": claude["homepage"],
         "repository": claude["repository"], "license": claude["license"], "keywords": claude["keywords"],
         "logo": "icon.png", "skills": "./skills/",
         "mcpServers": {SERVER: {"command": "${CURSOR_PLUGIN_ROOT}/bin/metacomputer", "args": ["mcp-lazy"]}}}
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def mcp_json(S):
    """cursor-plugin/mcp.json: metacomputer's MCP server as a user's ~/.cursor/mcp.json holds it (cursor.directory's
    form reads it; its Add to Cursor link writes it there as it is)."""
    d = {"mcpServers": {SERVER: {"command": "${env:HOME}/.local/bin/metacomputer", "args": ["mcp-lazy"]}}}
    return (json.dumps(d, indent=2) + "\n").encode("utf-8")


WRITTEN = [(".cursor-plugin/marketplace.json", marketplace_json),
           ("cursor-plugin/.cursor-plugin/plugin.json", plugin_json),
           ("cursor-plugin/mcp.json", mcp_json)]
# After a release's tag (scripts/release.sh --tag prints these: scripts/release-channels.py).
RELEASE = [
    {"channel": "The Cursor directory (cursor.directory, read from this repository's .cursor-plugin/marketplace.json)",
     "when": "once it's listed; until then, skip it",
     "steps": ["Open metacomputer's page on cursor.directory. It should show {TAG}'s words, the listing's summary: "
               "{SUMMARY}",
               "If it doesn't, submit the repository again through cursor.directory's submit-a-plugin form."]},
]
