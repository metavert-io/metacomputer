# Codex

metacomputer's code for OpenAI's Codex. Its page for people is [docs/codex.md](../../docs/codex.md) (what an install sets
up, how to use it, what's left to you); every agent is listed in [docs/agents.md](../../docs/agents.md), and
[coding-agents/README.md](../README.md) says what a folder holds.

| File | What it is |
|---|---|
| `manifest.json` | its words: its install option (`--codex`, `--no-codex`, `--only-codex`), its command (`codex`), how it names metacomputer's tools (`mcp__metacomputer__*`), its docs; learn reads its session files; `bench --agent codex` |
| `recognition.json` | how its processes are told (its native `codex`); its app server (`codex app-server`: the IDE extensions, the desktop app, the terminal app's background server) runs every conversation in one process (the vault treats it as shared) |
| `setup.sh` | its install step and its part of --uninstall (install.sh's hooks `ag_codex_step`, `ag_codex_plan`, `ag_codex_uninstall_server`, `ag_codex_uninstall_rest`): `codex mcp add` with a 600 s timeout and its tools approved (config.toml changed only in metacomputer's own table, read again and compared), the skills in ~/.agents/skills, metacomputer's rules for its sandbox (from config/codex/metacomputer.rules.in) |
| `setup.py` | its part of `metacomputer agents` (status, its line) and `metacomputer agents check` (what metacomputer relies on in this Mac's Codex, in a throwaway CODEX_HOME), and `codex-entry`, its MCP server read whole for setup.sh |
| `cli.sh` | its part of bin/metacomputer: inside Codex's sandbox, a command stops at once (exit 77) and says how to run it outside |
| `sessions.py` | learn's reader of its session files (`$CODEX_HOME/sessions/.../rollout-*.jsonl`), as a format lib/transcripts.py tries |
| `bench.py` | its bench launcher: `codex exec --json` with the work folder trusted, its trust table put back after |
| `channel.py` | its distribution files: the repository's Codex marketplace (.agents/plugins/marketplace.json) and the plugin's Codex manifest (plugin/.codex-plugin/plugin.json); scripts/build-openai-plugin.py packages the same for OpenAI's plugin directory (OPENAI), skills only or, with `--mcp`, with metacomputer's MCP server as a local stdio server (OPENAI's `mcp`) |
| `claims.tsv` | its doc-claims rows (tests/test_doc_claims.py reads every agent's) |

Its tests: `tests/test_install.py` and `tests/test_agents.py` (its install step and `metacomputer agents` against a
stand-in `codex`), `tests/test_learn.py` (its session files), `tests/test_vault_ops.py` (its app server),
`tests/test_plugin.py` (the marketplace, the manifest and the OpenAI packages), `tests/test_bench_workdir.py` (its
launcher).

## The OpenAI package with the MCP server

OpenAI's plugin directory takes a local (stdio) MCP server only from publishers it has approved for it (its page
"Submit desktop-only plugins"); without that approval the portal leaves the MCP configuration out of an upload
(`mcp_configuration_excluded`). `scripts/build-openai-plugin.py --mcp` builds the package for that case:
`results/openai-plugin/metacomputer-VERSION-mcp.zip`, the skills-only package (`metacomputer-VERSION.zip`, unchanged)
plus `.mcp.json` and the launcher `bin/metacomputer` (agent-plugin's, byte for byte, at 0755), with
`"mcpServers": "./.mcp.json"` in the manifest. The server's entry:

```json
{"type": "stdio", "command": "./bin/metacomputer", "args": ["mcp-lazy"], "cwd": "."}
```

Its cwd is `"."`, not `${PLUGIN_ROOT}`: in `.mcp.json` (the Codex format, this package's) Codex CLI 0.167.0 leaves the
placeholder as it is (`<plugin folder>/${PLUGIN_ROOT}`); it expands it in the portable format's root `mcp.json`, which
this package doesn't use. The command is a contained `./` path, the form Codex takes for a portable plugin's stdio
command (that or a bare name), and the form OpenAI's own local servers have in `.mcp.json`.

Steps, each the publisher's (nothing here uploads, signs in or submits):

1. Build from the release's tag, so the version is the release's (a new upload needs a new version):

   ```bash
   git checkout vX.Y.Z
   python3 scripts/sync-plugin.py --check && python3 scripts/build-openai-plugin.py --check --mcp
   python3 scripts/build-openai-plugin.py --mcp      # results/openai-plugin/metacomputer-X.Y.Z-mcp.zip
   ```
2. Ask for the approval: the submitting organization's ID (OpenAI Platform, organization settings) to the publisher's
   OpenAI representative, asking that it be allowlisted for local MCP submissions. Wait for the confirmation.
3. In the plugin portal: **Create plugin**, **Skills only**, **Upload ZIP** with this package. A plugin gets its MCP
   server only in its first upload: adding one to a skills-only plugin later isn't supported.
4. The review material, entered in the portal (the package carries none): five positive and three negative test cases
   (prompts and expected outcomes, each safe on a fresh install), a demo video's URL and release notes. Reviewer
   credentials never go in the package.
5. Submit, and publish from the portal once it's approved.

What `--check --mcp` can't see is the portal's: the approval, the identity and attestations, the skill scans, the
listing URLs answering, and how the ChatGPT desktop app starts the server (`--check` prints the list).

To try the package with Codex CLI by hand, in a throwaway home with a stand-in for metacomputer (no model and no
network involved; `$STANDIN` is a folder with an `install.sh` and an executable `bin/metacomputer` that answers MCP's
`initialize` and `tools/list`):

```bash
T=$(mktemp -d); mkdir -p "$T/.codex" "$T/.local/bin" "$T/m/.agents/plugins" "$T/m/plugins"
ln -s "$STANDIN/bin/metacomputer" "$T/.local/bin/metacomputer"
(cd "$T/m/plugins" && unzip -q /path/to/metacomputer-X.Y.Z-mcp.zip)
printf '%s' '{"name":"try","plugins":[{"name":"metacomputer","source":{"source":"local","path":"./plugins/metacomputer"},"policy":{"installation":"AVAILABLE","authentication":"ON_INSTALL"},"category":"Developer Tools"}]}' > "$T/m/.agents/plugins/marketplace.json"
cx() { env -i HOME="$T" CODEX_HOME="$T/.codex" PATH=/opt/homebrew/bin:/usr/bin:/bin codex "$@" </dev/null; }
cx plugin marketplace add "$T/m" && cx plugin add metacomputer@try
cx mcp list                                    # metacomputer  ./bin/metacomputer  mcp-lazy  (cwd: the plugin's cache folder)
cx debug prompt-input hi | grep -o 'metacomputer:[a-z-]*' | sort -u    # the three skills; the stand-in is started
```
