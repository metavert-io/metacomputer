# Cursor's part of install.sh (sourced by it; defines functions only). Its install and uninstall are lib/agent_setup.py's
# (coding-agents/cursor/setup.py); this is what an uninstall reads without Python.
ag_cursor_config_files() { # the file that holds its MCP servers (the desktop app's and the CLI's)
  AG_CONFIG_FILES=("$HOME/.cursor/mcp.json")
}
ag_cursor_step() { # until its steps come (the next change): metacomputer recognizes Cursor's sessions, and sets nothing up
  printf '%s\n' "  Cursor:" "  metacomputer tells Cursor's sessions from your own terminal, but doesn't set Cursor up yet"
}
