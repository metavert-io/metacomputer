# metacomputer with Cursor

metacomputer works with Cursor, its desktop app and its CLI agent (`cursor-agent`, also installed as `agent`), as well as
Claude Code, Codex, OpenClaw, Hermes Agent, Gemini CLI and Antigravity CLI. Cursor drives the virtual computer through the
same MCP tools, the same hub and the same guards; the vault, the network allowlist, handoffs and recordings work the same
way. This page covers what's set up for Cursor, what it changes, where it differs, and what isn't supported yet.

**What was checked, and how.** Cursor CLI 2026.11.22-e9042b2 (from Cursor's installer, in a throwaway home) and the
Cursor app 3.32.10 (its macOS download, read but never installed or run), with no Cursor account and no sign-in: the CLI
starting an MCP server from `~/.cursor/mcp.json` and listing its tools (a stand-in server, never metacomputer's own),
`mcp.json` with comments and trailing commas, which variables it expands in a server's command, its sandbox's marker,
its permission settings, and how its processes and the app's look to `lib/owners.py`. **Not checked**, because each
needs a signed-in Cursor: an agent session calling metacomputer's tools, the names its transcripts give them, the
plugin loaded in Cursor, the app's approvals, and which of the app's processes starts its MCP servers ("Not yet",
below).

## Set it up

Every run of `install.sh` (the `curl ... | bash` line, `metacomputer update`, the install line again) sets metacomputer
up for each coding agent installed on the Mac, Cursor included: its `cursor-agent` command on your PATH, or the app alone
once it has started once (it makes `~/.cursor`). Installed Cursor after metacomputer? `metacomputer update`, or right
away:

```bash
cd ~/metacomputer && ./install.sh --only-cursor    # or the folder `metacomputer where` shows
```

`--no-cursor` leaves Cursor alone, and later runs remember it until `--cursor` (it doesn't remove what an earlier run
added: `--uninstall` does). `get.sh` passes `--no-cursor` on. `metacomputer agents` shows what's set up for each agent.
Start a new Cursor session (a new chat in the app) afterwards.

What it adds:

| What | Where | For |
| --- | --- | --- |
| The MCP server `metacomputer` (`~/.local/bin/metacomputer mcp-lazy`) | `~/.cursor/mcp.json` | The tools, in every Cursor session: the app's and the CLI's both read this file. |
| The CLI's rule for metacomputer's tools, `Mcp(metacomputer:*)` in `permissions.allow`, when the run adds the server | `~/.cursor/cli-config.json` | Its tools without a question before each one in Cursor's CLI (below). |
| `metacomputer:*` in your MCP allowlist, only when one is already there | `~/.cursor/permissions.json` | The same in the app (below). |
| The skills `metacomputer` and `cua-driver` (links into the checkout) | `~/.agents/skills/` | When and how to use the virtual computer. Codex and Gemini CLI read that folder too: the same links. |

By hand, the same is:

```bash
# in ~/.cursor/mcp.json, under "mcpServers":
#   "metacomputer": {"command": "/Users/you/.local/bin/metacomputer", "args": ["mcp-lazy"]}
# in ~/.cursor/cli-config.json, under "permissions": "allow": [..., "Mcp(metacomputer:*)"]
ln -s ~/metacomputer/skills/metacomputer ~/.agents/skills/metacomputer
ln -s ~/metacomputer/.claude/skills/cua-driver ~/.agents/skills/cua-driver
```

### Its mcp.json

Cursor's CLI has no command that adds or removes an MCP server (`cursor-agent mcp` lists them, logs in, and turns one on
or off), so the install writes metacomputer's entry into `~/.cursor/mcp.json` itself, by the rule every agent's entry
follows: only metacomputer's own (exactly `~/.local/bin/metacomputer` or this checkout's launcher, with exactly
`mcp-lazy`) is ever changed or removed, read again right before. Anything else named `metacomputer` is left: the run
names it by its program and how many arguments it has, says how to remove it, and the step counts as unfinished.

- The file is read as Cursor reads it, comments and trailing commas included. Only plain JSON is written: a file with
  comments or trailing commas isn't rewritten (that would lose them), and the run says what to add yourself.
- The new file is written beside it and replaces it only while it's still exactly what was read; then it's read back
  whole, so every other entry parses the same. A `mcp.json` that is a link is never replaced. Removal takes out
  metacomputer's key and nothing else.
- `${env:HOME}/.local/bin/metacomputer` and `${userHome}/.local/bin/metacomputer` (with `mcp-lazy`) count as
  metacomputer's own. The plugin's `mcp.json`, and so cursor.directory's "Add to Cursor", names it with `${env:HOME}`.
  Cursor's docs list `${userHome}` too, but Cursor's CLI doesn't expand it in a command (checked with 2026.11.22), so
  the install gives such an entry of metacomputer's the command's whole path. When it can't (a file with comments, a
  link), the run says what to change by hand and the step counts as unfinished, so `metacomputer update` tries again.

A running Cursor may write its files again from what it loaded: install with it closed, or start it again afterwards.
The check that a file is still what was read is made right before it's replaced, but a program writing it in that very
instant can still lose its change ([install.md](install.md#what-goes-where)).

### Approving its tools

Cursor asks before each MCP tool call unless the tool is allowed. metacomputer's tools act only on the virtual computer,
through the hub's guards, so when this run adds the server it allows them where that's safe to do from a file.
`metacomputer` commands in Cursor's shell aren't allowed this way: Cursor asks about them as about any command.

- **The CLI:** `Mcp(metacomputer:*)` in `permissions.allow` of its `cli-config.json` (`$CURSOR_CONFIG_DIR`, else
  `$XDG_CONFIG_HOME/cursor`, else `~/.cursor`). A file that isn't there is made when the CLI is installed (the CLI fills
  in its other settings when it starts; checked). A `deny` rule of yours for metacomputer's tools (or every MCP tool)
  wins: no allow rule is added next to it.
- **The app:** `metacomputer:*` appended to `mcpAllowlist` in `~/.cursor/permissions.json`, **only when that list is
  already there**. Defining `mcpAllowlist` in that file replaces the MCP allowlist you keep in Cursor's settings, so
  the install never makes the file or the list. Otherwise the run says the one step to take: in Cursor Settings >
  Agents > Approvals & Execution, add `metacomputer:*` to the MCP allowlist.

Each one this install added is noted, with its file, in `~/.local/share/metacomputer/cursor-rules.json`, and `--uninstall`
takes out only those, from that file (also when `CURSOR_CONFIG_DIR` or `XDG_CONFIG_HOME` names another folder by then):
the same words of yours stay. When it can't take one out (a file with comments, a link), it says which line to take out
yourself, and ends with exit status 1 until that line is gone. Only a run that adds the server adds them; take one out if
you'd rather be asked before each call, and later runs leave it out. Files with comments aren't rewritten (the run says
what to add).

Without the allowlist entry, the app's Auto-review mode (its default) sends each of metacomputer's tool calls, typed
text included, to Cursor's classifier on Cursor's servers before it runs; allowlisted calls run without it.

### Through the plugin instead

`cursor-plugin/` is metacomputer as a Cursor plugin, listed by the repository's marketplace
(`.cursor-plugin/marketplace.json`): the three skills (`metacomputer`, `cua-driver` and `learn`, the lessons skill) and
the MCP server run by the plugin's launcher (`cursor-plugin/bin/metacomputer`, which runs the metacomputer installed on
your Mac and nothing else). Its `mcp.json` is the form for your own `~/.cursor/mcp.json`. install.sh's setup is the one
to use; with both, Cursor lists the tools twice. Loading the plugin in Cursor isn't checked yet.

## The 60-second limit

**Cursor ends each MCP tool call after 60 seconds**, and nothing in its settings changes that (its CLI uses the MCP
SDK's default request timeout, and progress reports don't extend it; the app's code has the same default). Every other
agent gives metacomputer's tools 600 seconds. So in Cursor, keep each call under about 45 seconds: split a long
`run_steps` into several, and type long text in parts. The skill tells the agent so. A self-hosted worker
(`cursor-agent worker --mcp-tool-timeout`) is the one place Cursor takes a longer limit. A longer per-call budget in the
hub, which would split long batches by itself, is a change for later.

## Its shell and sandbox

Cursor runs an agent's commands in its sandbox when it can (macOS Seatbelt; `CURSOR_SANDBOX=seatbelt` in the command's
environment). Its default network policy refuses a Unix socket connection and TCP to `127.0.0.1` (checked), and it can't
write metacomputer's state folders, so a `metacomputer` command there can't reach the hub's or the vault's sockets or
the virtual computer's SSH port. Rather than fail in confusing ways, **a `metacomputer` command stops at once with exit
status 77** inside Cursor's sandbox (`CURSOR_SANDBOX` set) and says how to run it outside: ask Cursor to rerun it
outside the sandbox, which it asks you to approve (`metacomputer help` still prints). A setup that grants what
metacomputer needs anyway can set `MCOMP_CURSOR_SANDBOX=allow`. The MCP tools aren't affected: Cursor doesn't sandbox the
MCP servers it starts unless a team admin turns on its MCP network controls (then metacomputer's server needs No
sandbox there).

## Commands only you run

Some commands are yours alone: setting up and unlocking the vault, widening the network allowlist, approving a lesson
with your own text, saving the live-view password, saying you're done with a handoff. They need your own terminal, and
they refuse when an agent session is above them in the process tree. Cursor's command runner can give a command a
terminal of its own, so a terminal alone doesn't tell you from Cursor: what does is that Cursor's processes count as an
agent session (below), the app's included, so these commands refuse in Cursor's own terminals as well. Run them in
Terminal, iTerm or an SSH session, not through an agent.

## Its sessions are agent sessions

A command run by a Cursor agent counts as an agent's, however Cursor runs it: the commands only you run refuse there,
and the one-controller rule, handoffs and the vault treat it as a session. What's told apart
(`coding-agents/cursor/recognition.json`, read by `lib/owners.py` and compiled into the vault):

- **The CLI** (session kind "Cursor"): node running the `index.js` of a `cursor-agent/versions/` folder, as its launcher
  starts it; a process run as `cursor-agent`; and its single-file build (`cursor-agent-sea`). A program merely named
  `agent`, the CLI's other name, isn't taken for it.
- **The worker's build** ("Cursor worker"): `cursor-agent-worker-sea`, by its executable, so whatever name it was
  started under (a link of another name) and whatever its arguments, none included.
- **The app** ("Cursor app"): its own executables in `Cursor.app`, by their names (the app's `Contents/MacOS/Cursor`
  and its four helpers, `Cursor Helper` and its Plugin, Renderer and GPU ones, the extension host among them), the node
  its agent host's daemon runs on (`Contents/Resources/app/resources/helpers/node`; the daemon runs detached from the
  app), and the node of its remote server on this Mac (`~/.cursor-server`, when Cursor on another computer works here
  over SSH: its folder as the app's `product.json` names it). An app whose name only starts with Cursor
  (`CursorTools.app`) and a helper Cursor doesn't ship aren't the Cursor app, and the CLI's own node is never taken for
  the app's. Checked against the bundle of Cursor 3.32.10 (not run).
- `cursor-agent acp` (serving an editor), `cursor-agent worker` (below), the worker's build and the app run several
  conversations in one process, so the vault answers none of their requests as a session's: no "for this session"
  answers, project rules or session tokens; each use asks.
- The vault tells the CLI's servers by the words `acp` and `worker` anywhere among the CLI's arguments, not by their
  place. So **a CLI session whose arguments contain `acp` or `worker`** (a prompt such as `cursor-agent fix worker`)
  **is treated as shared too**: the vault asks each time it's used, and nothing given "for this session" applies to it.

## Self-hosted workers

`cursor-agent worker` makes this Mac a machine for Cursor's Cloud Agents (My Machines, or a team's pool). The agent's
loop runs in Cursor's cloud, but its tool calls run here, with this Mac's `~/.cursor/mcp.json`. On a Mac with
metacomputer set up, that means **Cloud Agents started from Cursor's website, Slack, its mobile app or an automation can
use the hub and the virtual computer**, with your vault's sign-ins behind its usual questions, and a handoff goes to
whoever sits at this Mac. metacomputer counts a worker as a shared process, so the vault asks for each use. Run a worker
here only if that's what you want; otherwise run it on a Mac without metacomputer, or leave metacomputer out of that
Mac's `~/.cursor/mcp.json` (`./install.sh --no-cursor`, and remove the entry). Hosted Cloud Agents (on Cursor's own
machines) don't read `~/.cursor/mcp.json` and can't reach this Mac.

## Not yet

These wait for a check with a signed-in Cursor, and are left out rather than guessed:

- **`metacomputer learn`** doesn't read Cursor's sessions: how its transcripts name metacomputer's tools decides how a
  session that used them is found. Its report says so.
- **The benchmark** has no `--agent cursor`: its headless runs need a signed-in Cursor (`bench/bench.py` says so).
- **The app's processes:** which one starts metacomputer's MCP server (the extension host or the agent host's detached
  daemon) is read from its bundle, not seen running; both are recognized.
- **A cursor.directory listing:** the repository has what its "submit a plugin" form detects (the name `metacomputer`,
  three skills and one MCP server), but the plugin isn't listed until it has been checked in Cursor.

The checks still to make, signed in, in a throwaway home: a tool call past 60 seconds; the tools' names in the model's
list and in the transcripts; `/skills` showing the three skills and the whole `metacomputer` skill read (it's past the
size Cursor warns about); `cursor-plugin/` loading with `--plugin-dir` and `${CURSOR_PLUGIN_ROOT}`; `Mcp(metacomputer:*)`
honoured in a headless run without `--force`; whether its shell gives commands a terminal; and, with the app, which
process starts the server and how the app asks.

## When Cursor changes

Cursor ships often and turns features on and off remotely. `metacomputer agents check` checks what metacomputer relies on
in this Mac's Cursor CLI, in a throwaway home with a stand-in MCP server (never metacomputer's own server, your hub or
your Cursor settings): it starts the server from `mcp.json` as the install writes it and as Cursor reads it (comments,
trailing commas, `${env:HOME}`), its sandbox sets `CURSOR_SANDBOX`, and it reads `cli-config.json` where the install
writes it (given only metacomputer's rule, the CLI rewrites the file with its other settings) and keeps the rule. No sign-in is needed; the CLI fetches its feature flags from Cursor as it starts. Every Cursor CLI run
of metacomputer's has `AGENT_CLI_CREDENTIAL_STORE=memory` and `NO_OPEN_BROWSER=1`: the CLI's default credential store
writes a probe item into your login keychain.

## If something doesn't work

- **No metacomputer tools:** `cursor-agent mcp list` should show `metacomputer: ready`; start a new session after setting
  it up.
- **Every tool call asks:** add `metacomputer:*` to the MCP allowlist (above); in the CLI, `Mcp(metacomputer:*)` isn't in
  `permissions.allow` of `cli-config.json`.
- **A tool call ends after 60 seconds:** that's Cursor's limit (above): split it.
- **A command exits 77:** it ran inside Cursor's sandbox; let Cursor run it outside (above).
- **The install says it couldn't add the server:** `~/.cursor/mcp.json` has comments, is a link, or someone else's
  `metacomputer` entry is there; the run says what to add or remove by hand.
- **`metacomputer agents check` fails:** Cursor changed something metacomputer relies on; please report it.
