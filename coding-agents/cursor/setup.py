"""Cursor's part of lib/agent_setup.py: its install, uninstall and status steps (an Agent: its MCP server, written into
~/.cursor/mcp.json itself; the approval of its tools; its skills), and its part of `metacomputer agents check` (check).
install.sh runs them through lib/agent_setup.py install|uninstall|status cursor."""
import json
import os
import sys
import tempfile

from agentkit import mcp_entry   # MCP_ARGS: the arguments metacomputer's server is registered with
from agent_setup import (Agent, manifest_words, NAME, SETTINGS_CAP, home, tilde, _entry_res,  # the framework
                         jsonc_loads, classify, replace_if_unchanged, _nofollow)

HERE = os.path.dirname(os.path.abspath(__file__))
# How Cursor's docs say to name your home folder in mcp.json (${userHome}), and how cursor-plugin/mcp.json names it
# (${env:HOME}, which Cursor's CLI 2026.11.22 expands where it doesn't expand ${userHome}): either, followed by exactly
# /.local/bin/metacomputer, is ~/.local/bin/metacomputer, the command link.
USER_HOME_LINK = "${userHome}/.local/bin/metacomputer"
ENV_HOME_LINK = "${env:HOME}/.local/bin/metacomputer"
# Every Cursor CLI run of metacomputer's: its credentials in memory, never the login keychain (its default store writes
# a probe item there at startup), and no browser opened for a sign-in.
CLI_ENV = {"AGENT_CLI_CREDENTIAL_STORE": "memory", "NO_OPEN_BROWSER": "1"}
SETTINGS_STEP = ("Cursor's app asks before each of metacomputer's tools until you allow them: in Cursor Settings > "
                 "Agents > Approvals & Execution, add metacomputer:* to the MCP allowlist (docs/cursor.md)")


class Cursor(Agent):
    """Cursor: its desktop app and its CLI agent (`cursor-agent`, also installed as `agent`) both read the MCP servers in
    ~/.cursor/mcp.json, as JSON with comments and trailing commas (checked with Cursor CLI 2026.11.22). Its CLI has no
    command that adds or removes one (`cursor-agent mcp` lists, logs in, enables and disables), so add_entry and
    remove_entry change the file themselves: only as plain JSON, over the exact file read (replace_if_unchanged), and
    read back whole, so every other entry is the same; a file with comments isn't rewritten (the run says what to add).
    The app alone, without the CLI on PATH, counts once Cursor has made ~/.cursor (present).

    Its tools: the CLI asks before each MCP tool unless a rule in ~/.cursor/cli-config.json allows it, so when this run
    adds the server, added() puts metacomputer's own rule there, Mcp(metacomputer:*), and appends metacomputer:* to
    ~/.cursor/permissions.json's mcpAllowlist only when that list is already there (defining it would replace the
    allowlist you keep in Cursor's settings); otherwise it says the one step in Cursor's settings. Each one this
    install added is noted (record()), and an uninstall takes out only those (removed()). Skills: ~/.agents/skills,
    which Codex and Gemini CLI read too (the same links)."""
    name, label, prog, tools, doc = manifest_words("cursor")
    reads_files = True
    allow = f"Mcp({NAME}:*)"            # the CLI's permission rule for metacomputer's tools (cli-config.json)
    listed = f"{NAME}:*"                # the MCP allowlist's entry for them (permissions.json, the app's and the CLI's)
    note = ("Cursor ends each MCP tool call after 60 seconds, which no setting changes: keep metacomputer's calls short "
            "(split long run_steps; docs/cursor.md)")

    def env(self, env):
        return dict(env, **CLI_ENV)

    def present(self, env):
        """The app without the CLI: Cursor's own folder, which it makes when it first starts (the CLI does too)."""
        return os.path.isdir(os.path.join(home(env), ".cursor"))

    def config(self, env):
        return os.path.join(home(env), ".cursor", "mcp.json")

    def config_files(self, env):
        return [self.config(env)]

    def cli_config(self, env):
        """The CLI's settings, where it keeps them: CURSOR_CONFIG_DIR, else XDG_CONFIG_HOME/cursor, else ~/.cursor."""
        d = (env.get("CURSOR_CONFIG_DIR") or "").strip()
        if not d:
            xdg = (env.get("XDG_CONFIG_HOME") or "").strip()
            d = os.path.join(xdg, "cursor") if xdg else os.path.join(home(env), ".cursor")
        return os.path.join(d, "cli-config.json")

    def permissions(self, env):
        return os.path.join(home(env), ".cursor", "permissions.json")

    def record(self, env):
        """metacomputer's own note of what this install added to Cursor's approvals (to which files): only that is taken
        out by an uninstall; the same words of yours stay."""
        return os.path.join(home(env), ".local", "share", "metacomputer", "cursor-rules.json")

    # --- the files, as Cursor reads them -------------------------------------------------------------------------
    def _load(self, path):
        """(bytes, document, why): the file read whole (bytes None: not there; an empty file is an empty document), as
        plain JSON; why says why it can't be rewritten (it couldn't be read, is past 4 MB, isn't text, has comments or
        trailing commas, or isn't JSON at all), else None."""
        try:
            with open(path, "rb") as f:
                data = f.read(SETTINGS_CAP + 1)
        except (FileNotFoundError, NotADirectoryError):
            return None, {}, None
        except OSError:
            return None, None, "couldn't be read"
        if len(data) > SETTINGS_CAP:
            return data, None, "is larger than 4 MB"
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data, None, "isn't text"
        if not text.strip():
            return data, {}, None
        try:
            return data, json.loads(text), None
        except (ValueError, RecursionError):
            pass
        try:
            jsonc_loads(text, trailing_commas=True)
            return data, None, "has comments or trailing commas, which a rewrite would lose"
        except (ValueError, RecursionError):
            return data, None, "isn't JSON this can read"

    def _write(self, path, data, doc):
        """doc as plain JSON in path's place, only over exactly data (replace_if_unchanged), then read back whole: "ok"
        when what's there now parses to exactly doc (every other entry the same), else "changed", "link", "error" or
        "unconfirmed"."""
        got = replace_if_unchanged(path, data, (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        if got != "ok":
            return got
        try:
            with open(path, "rb", opener=_nofollow) as f:
                back = json.loads(f.read(SETTINGS_CAP + 1).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return "unconfirmed"
        return "ok" if back == doc else "unconfirmed"

    @staticmethod
    def _left(got):
        return {"changed": "changed while it was being changed", "link": "is a link (a file kept elsewhere stays linked)",
                "unconfirmed": "didn't read back as written"}.get(got, "couldn't be written")

    def _res(self, entry, env):
        """An entry as mcp_entry reads it, with ${userHome}/... and ${env:HOME}/... read as Cursor expands them into the
        command link."""
        res = _entry_res(entry)
        if res["kind"] == "stdio" and res["entry"]["command"] in (USER_HOME_LINK, ENV_HOME_LINK):
            res["entry"]["command"] = os.path.join(home(env), ".local", "bin", "metacomputer")
        return res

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
        res = self._res(servers[NAME], env)
        res["raw"], res["plain"] = servers[NAME], plain
        return res

    # --- the MCP server --------------------------------------------------------------------------------------------
    def add_argv(self, prog, link):
        return None             # its CLI has no command for it: add_entry

    def remove_argv(self, prog):
        return None             # nor this: remove_entry

    def add_line(self, link_shown):
        full = os.path.expanduser(link_shown)          # in the file, the command's whole path (no shell expands ~ there)
        return f"add \"{NAME}\": {{\"command\": \"{full}\", \"args\": [\"mcp-lazy\"]}} under mcpServers in ~/.cursor/mcp.json yourself"

    def remove_line(self):
        return f"take the \"{NAME}\" entry out of mcpServers in ~/.cursor/mcp.json"

    def add_entry(self, prog, root, link, env, out):
        path = self.config(env)
        data, doc, why = self._load(path)
        if why:
            out("say", f"Cursor's mcp.json {why}, so it was left as it is")
            return
        servers = doc.get("mcpServers", {}) if isinstance(doc, dict) else None
        if not isinstance(servers, dict):
            out("say", "Cursor's mcp.json isn't an object with an mcpServers table, so it was left as it is")
            return
        if NAME in servers:             # read missing right before: someone added one since
            out("say", f"Cursor's mcp.json has an MCP server named {NAME} now, so it was left as it is")
            return
        doc = dict(doc)
        doc["mcpServers"] = dict(servers, **{NAME: {"command": link, "args": list(mcp_entry.MCP_ARGS)}})
        got = self._write(path, data, doc)
        if got != "ok":
            out("say", f"Cursor's mcp.json {self._left(got)}, so metacomputer's MCP server may not be there")

    def remove_entry(self, prog, root, link, env, out):
        path = self.config(env)
        data, doc, why = self._load(path)
        if why:
            out("say", f"Cursor's mcp.json {why}, so it was left as it is")
            return
        servers = doc.get("mcpServers") if isinstance(doc, dict) else None
        if not isinstance(servers, dict) or NAME not in servers:
            return                      # gone already (the read-back says so)
        if classify(self._res(servers[NAME], env), root, link) != "ok":
            out("say", f"Cursor's MCP server {NAME} changed since it was read, so it was left as it is")
            return
        doc = dict(doc)
        doc["mcpServers"] = {k: v for k, v in servers.items() if k != NAME}
        got = self._write(path, data, doc)
        if got != "ok":
            out("say", f"Cursor's mcp.json {self._left(got)}, so metacomputer's MCP server may still be there")

    def settle(self, prog, root, link, env, out):
        """metacomputer's own entry named with ${userHome} (as Cursor's docs write it): Cursor's CLI doesn't expand that
        in a command, so the entry gets the command link's whole path instead, written as add_entry writes (only over the
        file read; read back whole). When that can't be done (a file with comments, a link, one that changed), it says
        what to change by hand and returns False: Cursor's CLI couldn't start the server as it stands, so the step is
        unfinished. Anything else stays as it is."""
        res = self.read(prog, env)
        if classify(res, root, link) != "ok" or (res.get("raw") or {}).get("command") != USER_HOME_LINK:
            return None
        path = self.config(env)
        by_hand = f"change its command to {os.path.expanduser(tilde(link, env))} in ~/.cursor/mcp.json yourself"
        data, doc, why = self._load(path)
        if why:
            out("warn", f"metacomputer's MCP server names its command with ${{userHome}}, which Cursor's CLI doesn't expand, "
                        f"and Cursor's mcp.json {why}: {by_hand}")
            return False
        servers = doc.get("mcpServers") if isinstance(doc, dict) else None
        if not isinstance(servers, dict) or servers.get(NAME) != res["raw"]:
            out("warn", f"Cursor's mcp.json changed while it was read: {by_hand}")
            return False
        doc = dict(doc)
        doc["mcpServers"] = dict(servers, **{NAME: dict(res["raw"], command=link)})
        got = self._write(path, data, doc)
        if got == "ok":
            out("ok", f"metacomputer's MCP server names {tilde(link, env)} in full (Cursor's CLI doesn't expand "
                      "${userHome} in a command)")
            return None
        out("warn", f"Cursor's mcp.json {self._left(got)}: {by_hand}")
        return False

    # --- the approval of its tools ---------------------------------------------------------------------------------
    def _recorded(self, env):
        try:
            with open(self.record(env), "rb", opener=_nofollow) as f:
                d = json.loads(f.read(65536).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return {}
        return d if isinstance(d, dict) else {}

    def _remember(self, env, key, value):
        """Note (value) or forget (None) one thing this install added, by key ("cli": the CLI's rule, "allowlist": the
        allowlist's entry); the note is a new file (0600, in a 0700 folder) put in its place, never through a link, and
        goes when it holds nothing. False when it couldn't be written; the new file never stays behind (one an earlier run
        left, under the same agent lock this runs under, is taken away first), so a failed note doesn't stop the next."""
        path = self.record(env)
        d = {k: v for k, v in self._recorded(env).items() if k in ("cli", "allowlist") and k != key}
        if value is not None:
            d[key] = value
        tmp, made = path + ".metacomputer-new", False
        try:
            if not d:
                if os.path.lexists(path):
                    os.unlink(path)
                return True
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            try:
                os.unlink(tmp)                  # (the name itself: a link there is removed, never followed)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            made = True
            try:
                os.write(fd, (json.dumps(d) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp, path)
            return True
        except OSError:
            if made:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return False

    @staticmethod
    def _strings(v):
        return isinstance(v, list) and all(isinstance(x, str) for x in v)

    def _cli_rule(self, env, out, add):
        """Add (add) or take out the CLI's rule for metacomputer's tools, exactly Mcp(metacomputer:*), in permissions.allow
        of cli-config.json; nothing else in the file changes. A missing file is made (the CLI fills in its other settings
        when it starts); one with comments, another shape or a link stays as it is (said). A deny rule of yours for them
        (or for every MCP tool) wins: no allow rule goes next to it. "added", "removed", "there" (already as wanted),
        "theirs" or None (left, said)."""
        path, rule = self.cli_config(env), self.allow
        by_hand = (f"{'add' if add else 'take'} \"{rule}\" {'to' if add else 'out of'} permissions.allow in "
                   f"{tilde(path, env)} yourself")
        data, doc, why = self._load(path)
        if why:
            out("say", f"Cursor's cli-config.json {why}, so it was left as it is; {by_hand}")
            return None
        perms = doc.get("permissions", {}) if isinstance(doc, dict) else None
        if (not isinstance(perms, dict) or not self._strings(perms.get("allow", []))
                or not self._strings(perms.get("deny", []))):
            out("say", f"Cursor's cli-config.json has permissions of another shape, so it was left as it is; {by_hand}")
            return None
        allow = list(perms.get("allow", []))
        if add:
            if rule in allow:
                return "there"
            theirs = [x for x in perms.get("deny", []) if x.replace(" ", "") in ("Mcp(*)", "Mcp(*:*)", f"Mcp({NAME})")
                      or x.replace(" ", "").startswith(f"Mcp({NAME}:")]
            if theirs:
                out("say", "your Cursor CLI settings deny metacomputer's tools (or every MCP tool), so no rule allowing "
                           "them was added")
                return "theirs"
            new_allow = allow + [rule]
        else:
            if data is None or rule not in allow:
                return "there"
            new_allow = [x for x in allow if x != rule]
        doc = dict(doc)
        doc["permissions"] = dict(perms, allow=new_allow)
        got = self._write(path, data, doc)
        if got != "ok":
            out("say", f"Cursor's cli-config.json {self._left(got)}, so it was left as it is; {by_hand}")
            return None
        return "added" if add else "removed"

    def _allowlist(self, env, out, add):
        """Append (add) metacomputer:* to mcpAllowlist in ~/.cursor/permissions.json, only when that list is already
        there (a list of words), or take it out. Never makes the file or the key: defining mcpAllowlist there replaces the
        allowlist kept in Cursor's settings. "added", "removed", "there" (already as wanted), "none" (no list there) or
        None (left, said)."""
        path, entry = self.permissions(env), self.listed
        by_hand = (f"{'add' if add else 'take'} \"{entry}\" {'to' if add else 'out of'} mcpAllowlist in "
                   "~/.cursor/permissions.json yourself")
        data, doc, why = self._load(path)
        if data is None and not why:
            return "none"
        if why:
            out("say", f"Cursor's permissions.json {why}, so it was left as it is; {by_hand}")
            return None
        if not isinstance(doc, dict) or "mcpAllowlist" not in doc:
            return "none"
        listed = doc["mcpAllowlist"]
        if not self._strings(listed):
            out("say", f"Cursor's permissions.json has an mcpAllowlist of another shape, so it was left as it is; "
                       f"{by_hand}")
            return None
        if add:
            if entry in listed or "*:*" in listed:
                return "there"
            new = listed + [entry]
        else:
            if entry not in listed:
                return "there"
            new = [x for x in listed if x != entry]
        got = self._write(path, data, dict(doc, mcpAllowlist=new))
        if got != "ok":
            out("say", f"Cursor's permissions.json {self._left(got)}, so it was left as it is; {by_hand}")
            return None
        return "added" if add else "removed"

    def added(self, prog, root, link, env, out):
        """This run added the server: the CLI's rule (when the CLI is installed or its settings are there), and the
        allowlist's entry when that list is there; else the one step in Cursor's settings."""
        if prog is not None or os.path.exists(self.cli_config(env)):
            got = self._cli_rule(env, out, add=True)
            if got == "added" and not self._remember(env, "cli", {"rule": self.allow, "file": self.cli_config(env)}):
                out("say", f"couldn't note that this install added \"{self.allow}\" to Cursor's cli-config.json, so "
                           "--uninstall will leave it: take it out yourself then")
            if got in ("added", "there"):
                out("ok", f"its tools allowed in Cursor's CLI without asking (\"{self.allow}\" in "
                          f"{tilde(self.cli_config(env), env)}; take it out to be asked before each call)")
        got = self._allowlist(env, out, add=True)
        if got == "added" and not self._remember(env, "allowlist", {"entry": self.listed, "file": self.permissions(env)}):
            out("say", f"couldn't note that this install added \"{self.listed}\" to Cursor's permissions.json, so "
                       "--uninstall will leave it: take it out yourself then")
        if got in ("added", "there"):
            out("ok", f"its tools allowed in Cursor without asking (\"{self.listed}\" in your MCP allowlist, "
                      "~/.cursor/permissions.json)")
        elif got == "none":
            out("say", SETTINGS_STEP)

    def removed(self, env, out):
        """What this install added to the approvals goes (each as its note says, from the file it names), and the note
        with it; the same words of yours stay."""
        rec, done = self._recorded(env), True
        for key, what, change, word, path in (
                ("cli", self.allow, self._cli_rule, "rule", self.cli_config(env)),
                ("allowlist", self.listed, self._allowlist, "entry", self.permissions(env))):
            mine = rec.get(key)
            if not (isinstance(mine, dict) and mine.get(word) == what and mine.get("file") == path):
                try:
                    with open(path, "rb") as f:
                        theirs = f'"{what}"'.encode() in f.read(SETTINGS_CAP + 1)
                except OSError:
                    theirs = False
                if theirs:
                    out("say", f"\"{what}\" in {tilde(path, env)} stays: metacomputer's install didn't add it")
                continue
            got = change(env, out, add=False)
            if got is None:
                done = False
                continue
            self._remember(env, key, None)
            if got == "removed":
                out("ok", f"took \"{what}\" out of {tilde(path, env)} (this install had added it)")
        return done


AGENT = Cursor()


# --- metacomputer agents check -------------------------------------------------------------------------------------
def _cli_env(base):
    """The environment of a check's Cursor CLI run: HOME and TMPDIR in the throwaway folder, the credentials in memory,
    nothing of yours (no CURSOR_* variable, no API key, no config folder)."""
    return {"HOME": os.path.join(base, "h"), "TMPDIR": os.path.join(base, "t"), "LANG": "en_US.UTF-8", "TERM": "dumb",
            "NO_COLOR": "1", **CLI_ENV}


def cursor_checks(prog):
    """(version, [(name, ok, detail)]): the Cursor CLI behaviour metacomputer relies on, in a throwaway home with a
    stand-in MCP server (check_server.py: two tools, nothing else), never metacomputer's own, your hub or your Cursor
    settings. No sign-in is needed for any of it; the CLI fetches its feature flags from Cursor as it starts."""
    import agents               # lib/agents.py: run (an absolute PATH), version
    out = []
    with tempfile.TemporaryDirectory(prefix="mcomp-cursor-check-") as base:     # (as Codex's check: gone afterwards)
        env = _cli_env(base)
        for d in ("h/.cursor", "h/.local/bin", "t", "w"):
            os.makedirs(os.path.join(base, d))
        work = os.path.join(base, "w")
        ver = agents.version(prog, env=env)
        server = [sys.executable, "-I", os.path.join(HERE, "check_server.py")]
        mcp = os.path.join(env["HOME"], ".cursor", "mcp.json")

        def tools(text):
            with open(mcp, "w", encoding="utf-8") as f:
                f.write(text)
            rc, o, e = agents.run([prog, "mcp", "list-tools", NAME], env=env, cwd=work)
            return rc == 0 and "check_one" in o and "check_two" in o, rc, (e or o).strip()[:200]
        # 1. the CLI starts the server in ~/.cursor/mcp.json as install.sh writes it, and lists its tools
        ok, rc, said = tools(json.dumps({"mcpServers": {NAME: {"command": server[0], "args": server[1:]}}}, indent=2))
        out.append(("mcp.json", ok, "Cursor's CLI starts the MCP server in ~/.cursor/mcp.json and lists its tools" if ok
                    else f"`cursor-agent mcp list-tools` didn't list the server's tools (exit {rc}): {said}"))
        # 2. ...read as setup.py reads it (comments, trailing commas), with the command named as cursor-plugin/mcp.json
        # names it (${env:HOME}/.local/bin/metacomputer: here a launcher of the stand-in, which takes no arguments)
        launcher = os.path.join(env["HOME"], ".local", "bin", "metacomputer")
        with open(launcher, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexec " + " ".join("'" + a.replace("'", "'\\''") + "'" for a in server) + "\n")
        os.chmod(launcher, 0o755)
        ok, rc, said = tools("{\n  // as Cursor reads it\n  \"mcpServers\": {\n    \"" + NAME + "\": {\"command\": \""
                             + ENV_HOME_LINK + "\", \"args\": [\"mcp-lazy\"],},\n  },\n}\n")
        out.append(("mcp.json as Cursor reads it", ok,
                    "comments, trailing commas and ${env:HOME} in the command read as metacomputer reads them" if ok
                    else f"a mcp.json with comments, trailing commas and ${{env:HOME}} didn't start the server (exit "
                         f"{rc}): {said}"))
        # 3. its sandbox marks the commands it runs (bin/metacomputer's exit 77 depends on it)
        rc, o, e = agents.run([prog, "sandbox", "run", "/usr/bin/env"], env=env, cwd=work)
        marked = rc == 0 and any(l.startswith("CURSOR_SANDBOX=") and len(l) > len("CURSOR_SANDBOX=") for l in o.splitlines())
        out.append(("sandbox marker", marked, "CURSOR_SANDBOX is set inside its sandbox" if marked
                    else f"no CURSOR_SANDBOX inside `cursor-agent sandbox run` (exit {rc}): {(e or o).strip()[:160]}"))
        # 4. the CLI reads cli-config.json where setup.py writes it, and keeps metacomputer's rule: given a file with only
        # that rule, `cursor-agent status` (exit 0) rewrites it with the settings it fills in (its "version" among them)
        # and its permissions as its schema has them ("deny" added), the rule still in "allow". A file it didn't touch
        # proves nothing (it may read another file now), so that fails too.
        cfg = os.path.join(env["HOME"], ".cursor", "cli-config.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"permissions": {"allow": [AGENT.allow]}}, f)
        rc, o, e = agents.run([prog, "status"], env=env, cwd=work)
        try:
            with open(cfg, encoding="utf-8") as f:
                d = json.load(f)
            perms = d.get("permissions") if isinstance(d, dict) else None
            read = isinstance(perms, dict) and "version" in d and isinstance(perms.get("deny"), list)
            kept = read and AGENT.allow in (perms.get("allow") or [])
        except (OSError, ValueError):
            read = kept = False
        ok = rc == 0 and kept
        out.append(("permission rule", ok, f"its cli-config.json read and rewritten, with \"{AGENT.allow}\" kept" if ok
                    else f"`cursor-agent status` failed (exit {rc}): {(e or o).strip()[:160]}" if rc != 0
                    else "the CLI didn't read and rewrite ~/.cursor/cli-config.json (it may keep its settings elsewhere "
                         "now)" if not read else f"its cli-config.json lost \"{AGENT.allow}\""))
    return ver, out


def check(as_json, quiet):
    """`metacomputer agents check`: what metacomputer relies on in this Mac's Cursor CLI (cursor_checks). Its exit
    status."""
    import agents
    prog, why = agents.trusted(AGENT.prog)
    if why:
        print(json.dumps({"cursor": None, "refused": why}) if as_json else f"Not checked: {why}")
        return 1
    if not prog:
        if as_json or not quiet:           # --quiet: only what failed
            print(json.dumps({"cursor": None}) if as_json else "Cursor's CLI isn't installed: nothing to check.")
        return 0
    ver, res = cursor_checks(prog)
    failed = [r for r in res if not r[1]]
    if as_json:
        print(json.dumps({"cursor": ver, "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in res]}, indent=2))
    else:
        for n, ok, d in res:
            if ok and quiet:
                continue
            print(f"  {'✓' if ok else '!'} Cursor {n}: {d}")
        if failed and not quiet:
            print(f"{ver or 'This Cursor CLI'} changed something metacomputer relies on: see docs/cursor.md "
                  "(\"If something doesn't work\"), and please report it.")
    return 1 if failed else 0
