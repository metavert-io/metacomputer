# Cursor's part of bin/metacomputer (sourced by it, before any command runs; defines functions only).
ag_cursor_cli_start() { # COMMAND: inside Cursor's sandbox, stop before a command that needs this Mac
  # Inside Cursor's sandbox (Cursor sets CURSOR_SANDBOX, "seatbelt" on macOS, for every command it sandboxes: its docs,
  # and checked with `cursor-agent sandbox run`), what metacomputer needs on this Mac is blocked: the hub's and the
  # vault's sockets and the VM's SSH port (its default network policy denies a Unix socket connect and TCP to
  # 127.0.0.1), and its state folders outside the workspace. Commands would fail in confusing ways, so they stop here
  # and say how to run outside it (docs/cursor.md). The MCP tools aren't affected: Cursor doesn't sandbox the MCP
  # servers it starts unless a team admin turns on its MCP network controls. A setup that grants all of that anyway can
  # set MCOMP_CURSOR_SANDBOX=allow.
  if [ -n "${CURSOR_SANDBOX:-}" ] && [ "${MCOMP_CURSOR_SANDBOX:-}" != allow ]; then
    case "${1:-help}" in
      help|-h|--help) ;;
      *) printf '%s\n' "metacomputer: this command is running inside Cursor's sandbox (${CURSOR_SANDBOX//[^A-Za-z0-9_-]/}), which blocks what metacomputer needs on this Mac (its state folders, the VM's SSH port, the hub's and the vault's sockets). Nothing was run." \
           "Run it outside the sandbox: ask Cursor to rerun it outside the sandbox, which it asks you to approve (docs/cursor.md). The metacomputer MCP tools aren't affected." >&2
         exit 77 ;;
    esac
  fi
}
