# Cursor

metacomputer's code for Cursor: its desktop app and its CLI agent (`cursor-agent`). Its page for people is
[docs/cursor.md](../../docs/cursor.md); every agent is listed in [docs/agents.md](../../docs/agents.md), and
[coding-agents/README.md](../README.md) says what a folder holds.

| File | What it is |
|---|---|
| `manifest.json` | its words: its install option (`--cursor`, `--no-cursor`, `--only-cursor`), its command (`cursor-agent`), its docs |
| `recognition.json` | how its processes are told: the CLI (node running a `cursor-agent/versions/` script, or run as `cursor-agent`; its single-file builds), the desktop app (its bundle's executables, its agent host's node, its remote server's node in `~/.cursor-server`); `cursor-agent acp`, `cursor-agent worker` and the app run several conversations in one process (the vault treats them as shared) |
| `setup.py` | how its MCP server metacomputer is read: `~/.cursor/mcp.json`, as JSON with comments and trailing commas |
| `setup.sh` | what install.sh's uninstall reads without Python: its configuration file (`ag_cursor_config_files`) |
| `tests/recognition_cases.json` | its recognition cases, which lib/owners.py and the vault are both checked against |
| `claims.tsv` | its doc-claims rows (tests/test_doc_claims.py reads every agent's) |

Its tests: `tests/test_session_guard.py` and `tests/test_vault_ops.py` (its recognition cases, and stand-ins for its
processes).
