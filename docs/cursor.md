# metacomputer with Cursor

metacomputer recognizes Cursor's agent sessions: the Cursor app's and its CLI agent's (`cursor-agent`). This page grows
as Cursor support does.

## Its sessions are agent sessions

A command run by a Cursor agent counts as an agent's, however Cursor runs it (its command runner can give a command a
terminal of its own): commands only you run (`secrets unlock`, `handoff done`, `approve` and the rest) refuse there, and
the one-controller rule, handoffs and the vault treat it as a session. What's told apart
(`coding-agents/cursor/recognition.json`):

- **The CLI** (`cursor-agent`, also installed as `agent`): node running the `index.js` of a `cursor-agent/versions/`
  folder, a process run as `cursor-agent`, and its single-file builds (`cursor-agent-sea`, `cursor-agent-worker-sea`).
  A program merely named `agent` isn't taken for it.
- **The app** (`Cursor.app`): its own executables (the app and its helpers, the extension host among them), the node it
  runs its agent host's daemon with, and the node of its remote server on this Mac (`~/.cursor-server`, when Cursor on
  another computer works here over SSH).
- `cursor-agent acp` (serving an editor), `cursor-agent worker` (a machine for Cursor's Cloud Agents) and the app run
  several conversations in one process, so the vault answers none of their requests as a session's: each use asks.
