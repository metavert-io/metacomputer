"""Gemini CLI's distribution files. gemini-extension.json, at the repository's root (Gemini CLI installs the repository
as its extension: `gemini extensions install` of it): its MCP server runs agent-plugin/bin/metacomputer (Hermes Agent's
package's launcher) and its context file is agent-plugin/GEMINI.md. scripts/sync-plugin.py writes it (called with S),
with the listing's words (coding-agents/listing.json, through S.words()); its version is the release's, which
scripts/release.sh sets (its manifest's "release_file") and the writer keeps as the file has it."""
import json

COPIES = []
LINK_TOPS = ()
EXTENSION = "gemini-extension.json"
SERVER = "metacomputer"
KEPT_TEXTS = [("agent-plugin/GEMINI.md", "opening")]     # its context file: lib/agentkit/listing.py checks its opening
VERSIONED = (EXTENSION,)                                 # read from the repository by Gemini CLI's gallery


def extension_json(S):
    """gemini-extension.json: the plugin's name, the release's version (as the file has it), the listing's words, the
    context file and the MCP server."""
    w = S.words()
    d = {"name": S.listing()["name"], "version": S.kept(EXTENSION).get("version") or "0.0.0",
         "description": f"{w['description']} {w['needs']}", "contextFileName": "agent-plugin/GEMINI.md",
         "mcpServers": {SERVER: {"command": "${extensionPath}${/}agent-plugin${/}bin${/}metacomputer",
                                 "args": ["mcp-lazy"]}}}
    return (json.dumps(d, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


WRITTEN = [(EXTENSION, extension_json)]
# After a release's tag (scripts/release.sh --tag prints these: scripts/release-channels.py).
RELEASE = [
    {"channel": "Gemini CLI's extensions gallery (geminicli.com, read from this repository's gemini-extension.json)",
     "check": ["curl -s https://geminicli.com/extensions.json | grep -c {REPO} (1 once the gallery lists it; it shows "
               "gemini-extension.json's version)"]},
]
