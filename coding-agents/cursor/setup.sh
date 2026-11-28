# Cursor's part of install.sh (sourced by it; defines functions only). Its install and uninstall are lib/agent_setup.py's
# (coding-agents/cursor/setup.py); this is what install.sh reads without Python.
ag_cursor_config_files() { # the file that holds its MCP servers (the desktop app's and the CLI's)
  AG_CONFIG_FILES=("$HOME/.cursor/mcp.json")
}
ag_cursor_present() { # Cursor is here although its CLI isn't on PATH: its own folder, which the app makes when it first
  # starts (setup.py's present says the same)
  [ -d "$HOME/.cursor" ]
}
