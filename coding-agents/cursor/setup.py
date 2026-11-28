"""Cursor's part of lib/agent_setup.py: its install, uninstall and status steps (an Agent). This change brings how
Cursor's processes are recognised (recognition.json) and how its MCP server metacomputer is read; the steps that add
and remove it come with the next change, so install.sh's step for Cursor (setup.sh's ag_cursor_step) changes nothing
yet."""
import json
import os

from agent_setup import Agent, manifest_words, NAME, SETTINGS_CAP, home, _entry_res, jsonc_loads  # the framework

# How cursor.directory's "Add to Cursor" link writes metacomputer's command into ~/.cursor/mcp.json: Cursor expands
# ${userHome} there, so exactly this is ~/.local/bin/metacomputer.
USER_HOME_LINK = "${userHome}/.local/bin/metacomputer"


class Cursor(Agent):
    """Cursor: its desktop app and its CLI agent (`cursor-agent`, also installed as `agent`) both read the MCP servers in
    ~/.cursor/mcp.json, as JSON with comments and trailing commas (checked with Cursor CLI 2026.11.22). Its CLI has no
    command that adds or removes one (`cursor-agent mcp` lists, logs in, enables and disables), so the file is read
    here as Cursor reads it."""
    name, label, prog, tools, doc = manifest_words("cursor")
    reads_files = True

    def config(self, env):
        return os.path.join(home(env), ".cursor", "mcp.json")

    def config_files(self, env):
        return [self.config(env)]

    def read(self, prog, env):
        path = self.config(env)
        try:
            with open(path, "rb") as f:
                data = f.read(SETTINGS_CAP + 1)
        except (FileNotFoundError, NotADirectoryError):
            return {"kind": "absent"}
        except OSError:
            return {"kind": "error", "why": "its mcp.json couldn't be read"}
        if len(data) > SETTINGS_CAP:          # what's past the read could be anything, metacomputer's entry included
            return {"kind": "error", "why": "its mcp.json is larger than 4 MB, so it wasn't read in full"}
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {"kind": "error", "why": "its mcp.json isn't text"}
        if not text.strip():
            return {"kind": "absent", "plain": True}
        plain = True
        try:
            d = json.loads(text)
        except ValueError:
            plain = False
            try:
                d = jsonc_loads(text, trailing_commas=True)
            except (ValueError, RecursionError):
                return {"kind": "error", "why": "its mcp.json isn't JSON this can read"}
        except RecursionError:
            return {"kind": "error", "why": "its mcp.json isn't JSON this can read"}
        servers = d.get("mcpServers") if isinstance(d, dict) else None
        if servers is None:
            return {"kind": "absent", "plain": plain}
        if not isinstance(servers, dict):
            return {"kind": "error", "why": "its mcpServers isn't a table"}
        if NAME not in servers:
            return {"kind": "absent", "plain": plain}
        res = _entry_res(servers[NAME])
        if res["kind"] == "stdio" and res["entry"]["command"] == USER_HOME_LINK:
            res["entry"]["command"] = os.path.join(home(env), ".local", "bin", "metacomputer")
        res["raw"], res["plain"] = servers[NAME], plain
        return res

    def add_argv(self, prog, link):
        return None             # its CLI has no command for it

    def remove_argv(self, prog):
        return None

    def add_line(self, link_shown):
        full = os.path.expanduser(link_shown)          # in the file, the command's whole path (no shell expands ~ there)
        return f"add \"{NAME}\": {{\"command\": \"{full}\", \"args\": [\"mcp-lazy\"]}} under mcpServers in ~/.cursor/mcp.json"

    def remove_line(self):
        return f"take the \"{NAME}\" entry out of mcpServers in ~/.cursor/mcp.json"


AGENT = Cursor()
