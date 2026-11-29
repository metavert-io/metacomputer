# Cursor

metacomputer's code for Cursor: its desktop app and its CLI agent (`cursor-agent`). Its page for people is
[docs/cursor.md](../../docs/cursor.md); every agent is listed in [docs/agents.md](../../docs/agents.md), and
[coding-agents/README.md](../README.md) says what a folder holds.

| File | What it is |
|---|---|
| `manifest.json` | its words: its install option (`--cursor`, `--no-cursor`, `--only-cursor`), its command (`cursor-agent`), its docs |
| `recognition.json` | how its processes are told: the CLI (node running a `cursor-agent/versions/` script, or run as `cursor-agent`; its single-file build), the worker's build (`cursor-agent-worker-sea`, a kind of its own), the desktop app (its bundle's executables, its agent host's node, its remote server's node in `~/.cursor-server`); `cursor-agent acp`, `cursor-agent worker`, the worker's build and the app run several conversations in one process (the vault treats them as shared; the CLI by either word among its arguments, a prompt's too) |
| `setup.py` | its install, uninstall and status steps (lib/agent_setup.py's `Agent`): `~/.cursor/mcp.json` read as Cursor reads it (comments, trailing commas; `${env:HOME}/.local/bin/metacomputer` and `${userHome}/...` as the command link) and written by the step itself (its CLI has no add or remove command: plain JSON only, over the exact file read, read back whole); its tools' approval (`Mcp(metacomputer:*)` in the CLI's cli-config.json; `metacomputer:*` in permissions.json's MCP allowlist only when that list is there; each noted and taken out only when this install added it), else the Settings step said; the app alone counts once `~/.cursor` is there (`present`); the skills in `~/.agents/skills`; and `metacomputer agents check` (`check`: its CLI in a throwaway home with a stand-in server) |
| `check_server.py` | the stand-in MCP server that check runs in place of metacomputer's own (two tools, nothing else) |
| `setup.sh` | what install.sh reads without Python: its configuration file (`ag_cursor_config_files`), and whether it's here without its CLI (`ag_cursor_present`) |
| `channel.py` | its distribution files: `cursor-plugin/`, a Cursor plugin of its own (the three skills, the launcher, its manifest with the launcher as its MCP server, and `mcp.json` in the form a user's `~/.cursor/mcp.json` holds, which cursor.directory reads), listed by the repository's Cursor marketplace, `.cursor-plugin/marketplace.json` (scripts/sync-plugin.py writes and copies them) |
| `cli.sh` | its part of bin/metacomputer: inside Cursor's sandbox (`CURSOR_SANDBOX`), a command stops at once (exit 77) and says how to run it outside |
| `tests/recognition_cases.json` | its recognition cases, which lib/owners.py and the vault are both checked against |
| `claims.tsv` | its doc-claims rows (tests/test_doc_claims.py reads every agent's) |

It has no session reader and no bench launcher yet: both wait for a session with a signed-in Cursor (docs/cursor.md,
"Not yet"). Its tests: `tests/test_agent_setup.py` (its install steps and its check against a stand-in `cursor-agent`),
`tests/test_agents.py` (its sandbox stop), `tests/test_plugin.py` (its channel, and what cursor.directory detects), `tests/test_session_guard.py` and `tests/test_vault_ops.py` (its recognition
cases, and stand-ins for its processes).
