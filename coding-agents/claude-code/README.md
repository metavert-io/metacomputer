# Claude Code

metacomputer's code for Anthropic's Claude Code. Its pages for people are [docs/install.md](../../docs/install.md) and
[plugin/README.md](../../plugin/README.md) (what an install sets up: the plugin and the user-scope MCP server); every
agent is listed in [docs/agents.md](../../docs/agents.md), and [coding-agents/README.md](../README.md) says what a folder
holds. `metacomputer claude` (Claude Code inside the VM: lib/vm_claude.py) is a feature of its own, not this folder's.

| File | What it is |
|---|---|
| `manifest.json` | its words: its install options (`--claude`, `--no-claude`, `--only-claude`, `--no-plugin`), its command (`claude`), how it names metacomputer's tools (`mcp__metacomputer__*`), its docs; learn reads its session files; `bench --agent claude` (the default) |
| `recognition.json` | how its processes are told: its own `claude` executable or the native installer's version file (`.../claude/versions/2.1.325`); for the vault, node running a script named `claude*` too. And the Claude desktop app, a session kind of its own ("Claude app"): its main executable and its `disclaimer` helper (which starts an extension's exec-lane server) by their path in `Claude.app` (its folder's name in any case), and each `Claude Helper` (the utility process that runs an extension's Node server) by its name in a folder of the app's own; every chat there shares one process (`shared`, always). Its Code tab's own `claude` stays Claude Code |
| `tests/recognition_cases.json` | its recognition cases (lib/owners.py and the vault are both checked against them: tests/agent_argv_cases.py): the desktop app's executables, the Code tab's `claude`, look-alikes |
| `setup.sh` | its install step and its part of --uninstall (install.sh's hooks `ag_claude_*`): the plugin from this checkout's marketplace (or a skill link with --no-plugin), the user-scope MCP server `~/.local/bin/metacomputer mcp-lazy` (only metacomputer's own entry ever changed, read again right before), the old names retired |
| `claude_mcp.py` | its user-scope MCP servers, read exactly from its configuration and checked against `claude mcp get` (setup.sh's `user_server`, `user_recheck`) |
| `setup.py` | its part of `metacomputer agents` (status, its line) |
| `sessions.py` | where its session files are for learn (`$CLAUDE_CONFIG_DIR/projects`): lib/transcripts.py reads their format itself, which is also the stream-json bench writes |
| `bench.py` | its bench launcher: `claude -p ... --output-format stream-json`, the session's own MCP config, a budget per task |
| `channel.py` | its distribution files: plugin/'s copies of the repository's skills, get.sh, the license and the notices; and `MCPB`, the MCP Bundle (`.mcpb`) that scripts/build-mcpb.py packs for the Claude desktop app and other hosts that install bundles: its words (for any agent and host), its files and the environment its server gets (`MCOMP_HOST=no-shell`) |
| `mcpb/index.cjs` | the bundle's Node entry (`server/index.cjs` in it): runs the installed metacomputer's `mcp-lazy` (only a checkout's own command, proved by its path, its mark and the checkout's files, without running it) and relays its stdin and stdout (the desktop app's own Node gives a server message streams, not descriptors), never letting it outlive the entry (a deadline, SIGTERM, SIGKILL), or, with nothing set up, in Claude's Cowork VM or on another system than macOS, answers as a small MCP server whose one read-only tool, `metacomputer_setup`, says why and what to do |
| `claims.tsv` | its doc-claims rows (tests/test_doc_claims.py reads every agent's) |

Its tests: `tests/test_plugin.py` (the plugin, the MCP server and its rule against a stand-in `claude`),
`tests/test_mcpb.py` (the bundle and its Node entry),
`tests/test_install.py` and `tests/test_agents.py` (its step and `metacomputer agents`), `tests/test_owners.py` and
`tests/test_vault_ops.py` and `tests/test_session_guard.py` (its recognition), `tests/test_learn.py` (its session files), `tests/test_bench_workdir.py`
(its launcher).
