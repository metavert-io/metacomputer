# metacomputer (Cursor plugin)

metacomputer gives your agent a disposable computer of its own: an Ubuntu or macOS desktop in a virtual machine on
your Mac, or an Ubuntu one in a cloud. The agent operates it the way a person would, reading the screen through the
accessibility tree, clicking and typing in Firefox, Chrome, Safari and other desktop apps, and recording video of what
it did. The VM is kept away from your files, your accounts, your Mac and your network.

This folder is metacomputer as a [Cursor plugin](https://cursor.com/docs/plugins), listed by the repository's Cursor
marketplace (`.cursor-plugin/marketplace.json` at its root).

## What it contains

- **Skills:** `metacomputer`, which tells the agent when a task belongs on the VM and how to drive its desktop;
  `cua-driver`, the guide to Cua Driver's tools (from Cua, MIT-licensed, its Linux guide; metacomputer's own notes
  cover macOS; its license is in the skill's folder);
  and `learn`, which reviews what went wrong in your past sessions with metacomputer and proposes lessons.
- **An MCP server,** `metacomputer`: `bin/metacomputer mcp-lazy` for the installed plugin (its manifest), and
  `~/.local/bin/metacomputer mcp-lazy` in `mcp.json`, the form for your own `~/.cursor/mcp.json`. Its tools are Cua
  Driver's, which run inside the VM, with every call going through metacomputer's hub on your Mac and its guards (one
  session at a time, real input for Chrome, the limits of bounded mode).
- **`bin/metacomputer`,** a short launcher: it runs the metacomputer installed on your Mac (`$MCOMP_HOME`, else
  `~/.local/bin/metacomputer`) with the same arguments. With nothing installed it says how to install, and runs nothing.

The plugin needs metacomputer installed on the Mac, which builds the VM: see
[the 5-minute install](https://github.com/metavert-io/metacomputer#the-5-minute-install) (macOS on Apple silicon; the
installer says what it will do and asks first). The installer also sets metacomputer up for Cursor itself (the MCP
server in `~/.cursor/mcp.json` and the skills in `~/.agents/skills`), so with it you don't need this plugin; with both,
Cursor lists the tools twice.

Cursor ends each MCP tool call after 60 seconds: the skill tells the agent to keep its calls short.

## What it sends and where

metacomputer has no server, account, telemetry or analytics; Metavert receives nothing from it. The tools return
screenshots of the VM, page and accessibility text, command output and file contents from the VM, and Cursor sends
those to its model provider as part of your conversation (and, in its Auto-review mode, a tool call that isn't on your
allowlist to its classifier): don't put anything in the VM you wouldn't show your agent. What the installer downloads,
and every other connection metacomputer makes, is in
[PRIVACY.md](https://github.com/metavert-io/metacomputer/blob/main/PRIVACY.md); the privacy policy is
[Metavert's](https://www.metavert.io/privacy-policy).

Its skills, manifests and `mcp.json` are made from the repository's own files by `scripts/sync-plugin.py`; edit those
instead. More: [docs/cursor.md](https://github.com/metavert-io/metacomputer/blob/main/docs/cursor.md).
