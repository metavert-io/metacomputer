#!/usr/bin/env python3
"""The Claude Code plugin: its manifests and layout, the plugin's launcher (plugin/scripts/metacomputer) handing
over to the installed checkout, install.sh's Claude Code step (the plugin and the user-scope MCP server), and the
two tool-name prefixes. No VM;
install.sh runs against a stub `claude` that records its arguments, in a temporary HOME, so this
Mac's own Claude Code setup is never touched.

    python3 tests/test_plugin.py                 # stub claude only
    python3 tests/test_plugin.py --real-claude   # also the real `claude` CLI, with a temporary
                                                 # HOME and CLAUDE_CONFIG_DIR (no network)

- .claude-plugin/marketplace.json lists the plugin at ./plugin. plugin/ holds regular files only (Anthropic's
  plugin directory takes no links): copies of skills/metacomputer, .claude/skills/cua-driver, get.sh, LICENSE and
  THIRD_PARTY_NOTICES.md, the same as the repository's (scripts/sync-plugin.py --check), laid out as in the repo
  so the driver pack's links to ../../../skills/metacomputer/DESKTOP.md resolve in both; and its own README,
  icon and launcher. The driver pack carries its own LICENSE, Cua's MIT notice, the same text as in the notices.
- The directory's file rules: a README of 40+ words outside code blocks, a license, an icon (a PNG in the plugin)
  and https listing URLs in plugin.json, no file over 256 KiB but images, at most 512 files, only text files and
  PNG/SVG images, no system files, and no path in plugin.json or the launcher that climbs out with "..". The
  plugin declares no MCP server and no hooks (no mcpServers or hooks in plugin.json, no .mcp.json or
  hooks/hooks.json), and nothing in plugin.json runs a command or a script: the directory holds a version for a
  reviewer when a hook or MCP server runs a script it can't follow.
- `claude plugin validate` (when claude is installed): no errors; the only warning is the missing version
  (on purpose: users track commits).
- plugin/scripts/metacomputer (in scripts/, not bin/: claude.ai and Cowork don't install a plugin with a top-level
  bin/; the skill runs it by its path)
  execs $MCOMP_HOME/bin/metacomputer, else ~/.local/bin/metacomputer, never one inside Claude Code's plugin folder
  ($CLAUDE_CODE_PLUGIN_CACHE_DIR, else $CLAUDE_CONFIG_DIR/plugins or ~/.claude/plugins); with neither it prints how
  to set up and exits 1 (loaded in place from a checkout: run ./install.sh there).
- `metacomputer setup` in a plugin copy with no checkout runs only /bin/bash with the get.sh at
  that copy's root (a regular file in the plugin folder, never a link, never one named by a
  variable), always with --confirm, passing only --dir/--no-chrome/--no-build/--yes/--dry-run/--help;
  with a checkout it hands over like any command. The real get.sh with no terminal explains and exits 3.
- install.sh: by default the plugin (marketplace + plugin at user scope) and the user-scope MCP server
  metacomputer, ~/.local/bin/metacomputer mcp-lazy, read back as type, command and arguments (an earlier install's
  skill link removed only when it is this checkout's), idempotent. Only metacomputer's own registration (its exact
  entry from Claude Code's configuration: canonical command, exactly ["mcp-lazy"]) is repaired or replaced; another
  checkout's moves with --switch; any other registration is never removed or changed (the install names it without
  its arguments, variables or URL and says how to remove it yourself); a failed lookup changes nothing; once
  metacomputer's own was removed the add always runs, and a failed add or read-back says the server is missing and the
  command that adds it; a failed remove changes nothing; local and project servers are reported, never changed; any of
  these ends with exit status 1. --no-plugin: the skill link (in place of metacomputer's own only) + the same server,
  this checkout's plugin removed; no `claude plugin` falls back to the skill link + server; the project's own
  GitHub marketplace is kept, one named metacomputer from any other source is refused (its plugin isn't
  installed); another checkout's marketplace is replaced; a plugin turned off is left so, and no server is added
  for it; --no-claude changes nothing of Claude Code's; --uninstall reads the user-scope server before it removes
  anything, then removes the plugin, the skill link and the server. An update from the layout where the plugin brought the server (plugin.json's mcpServers
  and no user-scope server, as v0.4.4 and earlier installed it) ends with the user-scope server alone; an older plugin copy from
  GitHub that still brings one is updated, only after the new server is read back (and, if that fails, or the
  plugin list can't be read, the install says so and fails). The plugin updated on its own over an older checkout:
  its launcher and the skill say to run `metacomputer update`.
- The skill and the driver pack name both prefixes; bench and the skill-test analyzer count both.
- OpenAI's package with the MCP server (scripts/build-openai-plugin.py --mcp): the skills-only package's entries plus
  .mcp.json (one local stdio server: ./bin/metacomputer mcp-lazy, cwd ".") and bin/metacomputer (agent-plugin's
  launcher byte for byte, 0755 whatever the checkout's modes), the manifest naming .mcp.json; built twice to the same
  bytes; the declaration run as a host runs it (nothing set up: it says how and exits 1; set up: the checkout's
  mcp-lazy); the skills-only ZIP byte for byte what the builder before --mcp (PLAIN_BASE) makes; --check's rules
  refusing broken variants (the server's entry, the modes, the manifest's and the listing's fields, icons, hooks, apps,
  the archive's paths), warnings kept apart; and --check --mcp failing on a broken source in a copy.
- Cursor's channel (coding-agents/cursor/channel.py): .cursor-plugin/marketplace.json lists cursor-plugin/, whose
  manifest carries the listing fields, its skills and its launcher as the MCP server; a copy of cursor.directory's
  detection rules (its "submit a plugin" form) run over the tree finds the listing metacomputer, 3 skills and 1 MCP
  server, in the form a user's ~/.cursor/mcp.json holds (${env:HOME}/.local/bin/metacomputer mcp-lazy).
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(LAB, "bin", "metacomputer")
PLUGIN_CLI = os.path.join(LAB, "plugin", "scripts", "metacomputer")
FAILS = []
REAL = "--real-claude" in sys.argv
PLUGIN_PREFIX = "mcp__plugin_metacomputer_metacomputer__"   # the names an older copy of the plugin gave the tools
PREFIX = "mcp__metacomputer__"                              # Claude Code's user-scope server's, and Codex's


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def base_env(home, **extra):
    env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "MCOMP_LOCK_DIR": os.path.join(home, ".locks")}   # install.sh's lock: never the real per-user folder
    env.update(extra)
    return env


# --- manifests and layout ------------------------------------------------------------------
def test_layout():
    mkt = json.load(open(os.path.join(LAB, ".claude-plugin", "marketplace.json")))
    plug = json.load(open(os.path.join(LAB, "plugin", ".claude-plugin", "plugin.json")))
    entry = (mkt.get("plugins") or [{}])[0]
    check("marketplace: name metacomputer, one plugin metacomputer at ./plugin",
          mkt.get("name") == "metacomputer" and len(mkt["plugins"]) == 1
          and entry.get("name") == "metacomputer" and entry.get("source") == "./plugin", mkt)
    check("plugin.json: name metacomputer, no version (users track commits), license MIT",
          plug.get("name") == "metacomputer" and "version" not in plug and "version" not in entry
          and plug.get("license") == "MIT")
    check("plugin.json declares no MCP server and no hooks (install.sh registers the server)",
          "mcpServers" not in plug and "hooks" not in plug, sorted(plug))
    check("plugin/ has no .mcp.json and no hooks/hooks.json",
          not os.path.exists(os.path.join(LAB, "plugin", ".mcp.json"))
          and not os.path.exists(os.path.join(LAB, "plugin", "hooks")), os.listdir(os.path.join(LAB, "plugin")))

    def runs(v, path=""):   # every value in plugin.json that names something to run
        if isinstance(v, dict):
            return [x for k, w in v.items() for x in (([f"{path}.{k}"] if k in ("command", "args", "hooks",
                                                                                  "mcpServers", "lspServers") else [])
                                                      + runs(w, f"{path}.{k}"))]
        if isinstance(v, list):
            return [x for i, w in enumerate(v) for x in runs(w, f"{path}[{i}]")]
        return [path] if isinstance(v, str) and ("CLAUDE_PLUGIN_ROOT" in v or v.endswith(".sh") or "bin/" in v) else []
    check("nothing in plugin.json runs a command or a script", not runs(plug), runs(plug))
    check("plugin.json: skills from skills/ and ./.claude/skills", plug.get("skills") == ["./.claude/skills"])
    check("no .mcp.json at the repo root (it would become a project server for the repo)",
          not os.path.exists(os.path.join(LAB, ".mcp.json")))
    links = []
    for d, dirs, files in os.walk(os.path.join(LAB, "plugin")):
        links += [os.path.relpath(os.path.join(d, n), LAB) for n in dirs + files if os.path.islink(os.path.join(d, n))]
    check("plugin/ holds no links (the plugin directory takes regular files only)", not links, links)
    p = subprocess.run([sys.executable, os.path.join(LAB, "scripts", "sync-plugin.py"), "--check"],
                       capture_output=True, text=True, timeout=60)
    check("plugin/'s copies are the repository's files (scripts/sync-plugin.py --check)", p.returncode == 0, p.stdout + p.stderr)
    launcher = open(PLUGIN_CLI).read()
    check("plugin/scripts/metacomputer is its own small launcher (regular, executable, not bin/metacomputer)",
          os.path.isfile(PLUGIN_CLI) and os.access(PLUGIN_CLI, os.X_OK) and len(launcher) < 8192
          and "mc_in_plugins" in launcher and launcher != open(CLI).read())
    check("bin/metacomputer no longer carries the plugin's hand-over", "mc_in_plugins" not in open(CLI).read())
    test_directory_rules(plug)
    # The driver pack's links out of its folder resolve from the repo's copy and the plugin's.
    bad = []
    for base in (".claude/skills/cua-driver", "plugin/.claude/skills/cua-driver"):
        text = open(os.path.join(LAB, base, "SKILL.md")).read()
        for rel in sorted(set(x.split(")")[0] for x in text.split("](")[1:] if x.startswith("../"))):
            if not os.path.isfile(os.path.normpath(os.path.join(LAB, base, rel.split("#")[0]))):
                bad.append(f"{base}: {rel}")
    check("the driver pack's ../ links resolve (lexically) from both copies", not bad, bad)
    # License notices travel with the plugin copy and with the driver pack (Cua's MIT notice).
    notices = open(os.path.join(LAB, "THIRD_PARTY_NOTICES.md")).read()
    cua = notices.split("```text\n", 1)[-1].split("```", 1)[0] if "```text\n" in notices else ""
    pack_license = os.path.join(LAB, ".claude", "skills", "cua-driver", "LICENSE")
    check("THIRD_PARTY_NOTICES.md holds Cua's MIT notice",
          cua.startswith("MIT License") and "Copyright (c) 2025 Cua AI, Inc." in cua and "THE SOFTWARE IS PROVIDED" in cua)
    check("the driver pack carries LICENSE, the same Cua notice",
          os.path.isfile(pack_license) and open(pack_license).read() == cua)
    check("plugin/LICENSE is metacomputer's MIT license",
          open(os.path.join(LAB, "plugin", "LICENSE")).read().startswith("MIT License"))
    dropped = [f"{n}: {d}" for n in sorted(os.listdir(os.path.join(LAB, ".claude", "skills", "cua-driver")))
               for d in ("MACOS.md", "WINDOWS.md", "EMBEDDING.md", "cua.ai/driver/install")
               if d in open(os.path.join(LAB, ".claude", "skills", "cua-driver", n)).read()]
    check("the driver pack names no guide it doesn't include, and no host installer", not dropped, dropped)


def test_directory_rules(plug):
    """What Anthropic's plugin directory checks in the plugin folder (claude.com/docs/plugins/pre-submission-checklist)."""
    root = os.path.join(LAB, "plugin")
    readme = open(os.path.join(root, "README.md")).read()
    prose = readme.split("```")[::2]
    words = sum(len(part.split()) for part in prose)
    check("plugin/README.md: 40+ words outside code blocks", words >= 40, words)
    check("plugin/README.md says what it sends and links the privacy policy",
          "## What it sends and where" in readme and plug.get("privacyPolicyUrl", "") in readme)
    check("a license: plugin/LICENSE and license MIT", os.path.isfile(os.path.join(root, "LICENSE")) and plug.get("license") == "MIT")
    icon = plug.get("icon") or ""
    icon_path = os.path.normpath(os.path.join(root, icon))
    check("plugin.json icon: a PNG inside the plugin", icon.startswith("./") and icon_path.startswith(root + os.sep)
          and os.path.isfile(icon_path) and open(icon_path, "rb").read(8) == b"\x89PNG\r\n\x1a\n", icon)
    urls = {k: plug.get(k) for k in ("documentationUrl", "supportUrl", "privacyPolicyUrl")}
    check("plugin.json listing URLs: documentation, support and privacy policy, all https",
          all(isinstance(v, str) and v.startswith("https://") for v in urls.values()), urls)
    privacy = os.path.join(LAB, "PRIVACY.md")
    check("the privacy policy it names is Metavert's, and PRIVACY.md (what it keeps and sends) links to it",
          urls["privacyPolicyUrl"] == "https://www.metavert.io/privacy-policy"
          and os.path.isfile(privacy)
          and urls["privacyPolicyUrl"] in open(privacy, encoding="utf-8").read())
    files, big, odd, system = [], [], [], []
    for d, dirs, names in os.walk(root):
        for n in names:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, LAB)
            files.append(rel)
            if n in (".DS_Store", "Thumbs.db", "desktop.ini") or "__MACOSX" in p:
                system.append(rel)
            data = open(p, "rb").read()
            image = data[:8] == b"\x89PNG\r\n\x1a\n" or n.endswith(".svg")
            if not image and len(data) >= 256 * 1024:
                big.append(rel)
            if not image:
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    odd.append(rel)
    check("plugin/: at most 512 files", len(files) <= 512, len(files))
    check("plugin/: no file over 256 KiB but images", not big, big)
    check("plugin/: only text files and PNG/SVG images", not odd, odd)
    check("plugin/: no system files", not system, system)
    climbs = [k for k, v in plug.items() if ".." in json.dumps(v)]
    check("plugin.json and the launcher name no path with '..'", not climbs and ".." not in open(PLUGIN_CLI).read(), climbs)
    check("plugin/ has no top-level bin/ (claude.ai and Cowork don't install a plugin that has one; the launcher is in "
          "scripts/)", not os.path.lexists(os.path.join(root, "bin")), sorted(os.listdir(root)))
    skill = open(os.path.join(root, "skills", "metacomputer", "SKILL.md")).read()
    check("the skill's setup line runs the launcher at its place (scripts/metacomputer, two folders above the skill)",
          "`<this skill's base directory>/../../scripts/metacomputer setup --yes`" in skill and "../../bin/" not in skill
          and os.path.isfile(os.path.normpath(os.path.join(root, "skills", "metacomputer", "../../scripts/metacomputer"))))


def test_validate():
    claude = shutil.which("claude")
    if not claude:
        print("SKIP claude plugin validate (claude isn't installed)")
        return
    allowed = ("No version specified",)
    for target in (LAB, os.path.join(LAB, "plugin")):
        p = subprocess.run([claude, "plugin", "validate", target, "--json"], capture_output=True, text=True, timeout=120)
        try:
            rep = json.loads(p.stdout)
        except ValueError:
            check(f"validate {os.path.relpath(target, LAB) or '.'}: JSON report", False, p.stdout[-300:] + p.stderr[-300:])
            continue
        parts = [rep.get("manifest") or {}] + (rep.get("contents") or [])
        errors = [e for c in parts for e in c.get("errors") or []]
        warns = [w for c in parts for w in c.get("warnings") or []]
        other = [w for w in warns if not any(a in w.get("message", "") for a in allowed)]
        name = os.path.relpath(target, LAB)
        check(f"validate {name}: passes (exit 0) with no errors", p.returncode == 0 and rep.get("success") and not errors, errors)
        check(f"validate {name}: only the known warning (no version)", not other, other)


# --- the plugin copy hands over ---------------------------------------------------------------
def run(argv, env, **kw):
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, **kw)


def test_handoff():
    t = tempfile.mkdtemp(prefix="mcomp-plugin-")
    try:
        home = os.path.join(t, "home")
        cached = os.path.join(home, ".claude", "plugins", "cache", "metacomputer", "metacomputer", "abc", "scripts", "metacomputer")
        os.makedirs(os.path.dirname(cached))
        shutil.copy2(PLUGIN_CLI, cached)
        fake = os.path.join(t, "checkout", "bin", "metacomputer")
        write(fake, '#!/bin/bash\necho "CHECKOUT $*"\n', 0o755)
        other = os.path.join(t, "other", "bin", "metacomputer")
        write(other, '#!/bin/bash\necho "OTHER $*"\n', 0o755)
        env = base_env(home)
        p = run([cached, "status"], env)
        check("plugin copy, nothing set up: exit 1 and how to set up (on stderr): its own setup, or get.sh in Terminal",
              p.returncode == 1 and f"{cached} setup" in p.stderr and "get.sh | bash" in p.stderr and not p.stdout, p.stderr)
        local = os.path.join(home, ".local", "bin", "metacomputer")
        os.makedirs(os.path.dirname(local))
        os.symlink(fake, local)
        p = run([cached, "call", "list_windows", "{}"], env)
        check("plugin copy runs ~/.local/bin/metacomputer with the same arguments",
              p.returncode == 0 and p.stdout.strip() == "CHECKOUT call list_windows {}", p.stdout + p.stderr)
        p = run([cached], env)
        check("plugin copy with no arguments hands over too", p.returncode == 0 and p.stdout.strip() == "CHECKOUT", p.stdout + p.stderr)
        p = run([cached, "who"], base_env(home, MCOMP_HOME=os.path.dirname(os.path.dirname(other))))
        check("MCOMP_HOME wins over ~/.local/bin", p.stdout.strip() == "OTHER who", p.stdout + p.stderr)
        p = run([cached, "who"], base_env(home, MCOMP_HOME=os.path.join(t, "missing")))
        check("a MCOMP_HOME without bin/metacomputer falls back to ~/.local/bin", p.stdout.strip() == "CHECKOUT who", p.stdout + p.stderr)
        os.remove(local)
        os.symlink(cached, local)
        p = run([cached, "who"], env)
        check("never hands over to a copy inside the plugin folder (no loop)", p.returncode == 1 and " setup" in p.stderr,
              p.stdout + p.stderr)
        os.remove(local)
        os.symlink(fake, local)
        cfg_copy = os.path.join(t, "cfg", "plugins", "cache", "x", "scripts", "metacomputer")
        os.makedirs(os.path.dirname(cfg_copy))
        shutil.copy2(PLUGIN_CLI, cfg_copy)
        p = run([cfg_copy, "where"], base_env(home, CLAUDE_CONFIG_DIR=os.path.join(t, "cfg")))
        check("a copy under $CLAUDE_CONFIG_DIR/plugins hands over", p.stdout.strip() == "CHECKOUT where", p.stdout + p.stderr)
        alt_copy = os.path.join(t, "pc", "cache", "x", "scripts", "metacomputer")
        os.makedirs(os.path.dirname(alt_copy))
        shutil.copy2(PLUGIN_CLI, alt_copy)
        p = run([alt_copy, "where"], base_env(home, CLAUDE_CODE_PLUGIN_CACHE_DIR=os.path.join(t, "pc")))
        check("a copy under $CLAUDE_CODE_PLUGIN_CACHE_DIR hands over", p.stdout.strip() == "CHECKOUT where", p.stdout + p.stderr)
        # The checkout's command runs as always (here: help).
        p = run([CLI, "help"], base_env(home, MCOMP_CONFIG=os.path.join(t, "none.env")))
        check("bin/metacomputer help runs this checkout", p.returncode == 0 and "Usage: metacomputer [--vm NAME | --on PLACE] COMMAND" in p.stdout,
              p.stdout[-200:] + p.stderr[-200:])
        # The plugin loaded in place (install.sh's local marketplace) hands over the same way; with nothing set up,
        # it says to run ./install.sh in that checkout (no setup from a checkout's plugin folder).
        bare = os.path.join(t, "bare-home")
        os.makedirs(bare)
        p = run([PLUGIN_CLI, "setup"], base_env(bare))
        check("in place, nothing set up: exit 1, says to run ./install.sh there, runs no get.sh",
              p.returncode == 1 and "./install.sh" in p.stderr and "GET" not in p.stdout, p.stdout + p.stderr)
        p = run([PLUGIN_CLI, "who"], env)
        check("in place: hands over to ~/.local/bin/metacomputer", p.stdout.strip() == "CHECKOUT who", p.stdout + p.stderr)
        p = run([CLI, "help"], base_env(home, MCOMP_CONFIG=os.path.join(t, "none.env")))
        check("help doesn't show the hand-over block", "mc_" not in p.stdout and "plugin folder" not in p.stdout)
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- `metacomputer setup` from the plugin copy, before any checkout exists ---------------------------
def test_setup():
    """The plugin copy's only way to run something other than a checkout's bin/metacomputer: `setup` runs
    /bin/bash with the get.sh at that copy's own root (a regular file inside the plugin folder), always with
    --confirm, and passes through only --dir DIR, --no-chrome, --no-build, --yes/-y, --dry-run, --help."""
    t = tempfile.mkdtemp(prefix="mcomp-plugin-")
    try:
        home = os.path.join(t, "home")
        root = os.path.join(home, ".claude", "plugins", "cache", "metacomputer", "metacomputer", "abc")
        cached = os.path.join(root, "scripts", "metacomputer")
        os.makedirs(os.path.dirname(cached))
        shutil.copy2(PLUGIN_CLI, cached)
        get = os.path.join(root, "get.sh")
        argv_log = os.path.join(t, "get-argv")
        stub = f'#!/bin/bash\nprintf "%s\\n" "$@" > {argv_log}\necho "GET.SH RAN"\n'
        write(get, stub)    # not executable on purpose: it's run as `/bin/bash get.sh`
        env = base_env(home)

        def args():
            return open(argv_log).read().splitlines() if os.path.exists(argv_log) else None

        def fresh():
            if os.path.exists(argv_log):
                os.remove(argv_log)

        p = run([cached, "setup"], env)
        check("setup, no checkout: runs the plugin copy's own get.sh with --confirm",
              p.returncode == 0 and "GET.SH RAN" in p.stdout and args() == ["--confirm"], (p.stdout, p.stderr, args()))
        fresh()
        p = run([cached, "setup", "--yes", "--no-chrome", "--no-build", "--dir", "/tmp/x y", "--dry-run"], env)
        check("setup passes --yes --no-chrome --no-build --dir DIR --dry-run through, after --confirm",
              args() == ["--confirm", "--yes", "--no-chrome", "--no-build", "--dir", "/tmp/x y", "--dry-run"], (p.stderr, args()))
        p = run([cached, "setup", "--no-codex", "--no-openclaw", "--no-hermes", "--no-gemini"], env)
        check("...and each agent's --no-AGENT (get.sh passes them on to install.sh)",
              args() == ["--confirm", "--no-codex", "--no-openclaw", "--no-hermes", "--no-gemini"], (p.stderr, args()))
        for bad in (["--repo", "https://example.com/other.git"], ["--ref", "main"], ["--repo=x"], ["anything"]):
            fresh()
            p = run([cached, "setup", *bad], env)
            check(f"setup refuses {bad[0]} (exit 2) and runs nothing", p.returncode == 2 and args() is None, (p.returncode, p.stderr))
        fresh()
        p = run([cached, "setup", "--dir"], env)
        check("setup --dir without a folder: exit 2, nothing run", p.returncode == 2 and args() is None, p.stderr)
        # Settings and variables can't point it elsewhere.
        elsewhere = os.path.join(t, "elsewhere")
        write(os.path.join(elsewhere, "get.sh"), '#!/bin/bash\necho "WRONG GET.SH"\n', 0o755)
        fresh()
        p = run([cached, "setup"], base_env(home, MCOMP_HOME=elsewhere, PATH=f"{elsewhere}:/usr/bin:/bin"))
        check("setup ignores MCOMP_HOME and PATH: still the plugin copy's get.sh",
              "WRONG" not in p.stdout and args() == ["--confirm"], (p.stdout, p.stderr))
        # A get.sh that is a link (here: to a script outside the plugin folder) is refused.
        os.remove(get)
        os.symlink(os.path.join(elsewhere, "get.sh"), get)
        fresh()
        p = run([cached, "setup"], env)
        check("setup refuses a get.sh that's a link out of the plugin folder (exit 1, says what to do)",
              p.returncode == 1 and "WRONG" not in p.stdout and "get.sh | bash" in p.stderr, (p.stdout, p.stderr))
        os.remove(get)
        p = run([cached, "setup"], env)
        check("setup without a get.sh in the plugin copy: exit 1, says to update the plugin or use get.sh in Terminal",
              p.returncode == 1 and "claude plugin update" in p.stderr and "get.sh | bash" in p.stderr, p.stderr)
        # A get.sh in bin/ (beside the command, not at the copy's root) isn't used either.
        write(os.path.join(root, "bin", "get.sh"), stub)
        fresh()
        p = run([cached, "setup"], env)
        check("setup never runs a get.sh from bin/ or anywhere but the copy's root", p.returncode == 1 and args() is None, p.stderr)
        os.remove(os.path.join(root, "bin", "get.sh"))
        # With a checkout set up, setup is that checkout's (its install.sh), not the plugin's get.sh.
        write(get, stub)
        fake = os.path.join(t, "checkout", "bin", "metacomputer")
        write(fake, '#!/bin/bash\necho "CHECKOUT $*"\n', 0o755)
        os.makedirs(os.path.join(home, ".local", "bin"))
        os.symlink(fake, os.path.join(home, ".local", "bin", "metacomputer"))
        fresh()
        p = run([cached, "setup", "--yes"], env)
        check("with a checkout, setup hands over to it (no get.sh)", p.stdout.strip() == "CHECKOUT setup --yes" and args() is None,
              (p.stdout, p.stderr))
        os.remove(os.path.join(home, ".local", "bin", "metacomputer"))
        # The real get.sh through the plugin, with no terminal: explains, changes nothing, exit 3 (asks for --yes).
        os.remove(get)
        shutil.copy2(os.path.join(LAB, "get.sh"), get)
        p = subprocess.run([cached, "setup"], env=env, capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL, start_new_session=True)
        check("real get.sh via setup, no terminal: shows the plan, changes nothing, exit 3 with how to go ahead",
              p.returncode == 3 and "will:" in p.stdout and "--yes" in p.stdout and "Nothing was changed" in p.stdout
              and not os.path.exists(os.path.join(home, "metacomputer")), (p.returncode, p.stdout[-600:], p.stderr[-300:]))
        p = run([cached, "setup", "--help"], env)
        check("setup --help shows get.sh's options", p.returncode == 0 and "--no-build" in p.stdout and "--dry-run" in p.stdout,
              p.stdout[-300:])
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- install.sh with a stub claude --------------------------------------------------------------
STUB = r'''#!/usr/bin/env python3
"""A stand-in for the claude CLI's plugin and mcp commands: state in $STUB_STATE, argv logged to $STUB_LOG.
MCP servers live in three scopes as Claude Code keeps them: user-scope ones in the user configuration
(.claude.json in CLAUDE_CONFIG_DIR or the home folder, where install.sh reads the exact entry), local and project ones
keyed by the folder the command runs in; `mcp get` shows the one that takes precedence there (local, project, user),
with the arguments joined by spaces, as the real one does (the configuration may start with a byte-order mark, as
Claude Code allows). Failures on demand: STUB_FAIL_MCP_GET (or STUB_FAIL_MCP_GET_FOR=NAME: only that server's),
STUB_GET_LIES (`mcp get` shows another command than the configuration has), STUB_MUTATE_ON_GET (another Claude Code adds
a variable to the entry while `mcp get` runs), STUB_FAIL_GET_AFTER_REMOVE=once|always (`mcp get` fails after a removal:
the first time, or every time), STUB_FAIL_MCP_ADD (add and add-json; or STUB_FAIL_ADD_CMD=PATH: only that
command), STUB_FAIL_MCP_REMOVE, STUB_FAIL_UPDATE, STUB_FAIL_PLUGIN_UNINSTALL, STUB_PLUGIN_LIST=exit|json|shape|records|
noscope|errors|noenabled|strenabled (STUB_PLUGIN_LIST_WHEN=after-update|after-uninstall: only once a plugin update, or uninstall, has run),
STUB_MKT_LIST=exit|json|shape (STUB_MKT_LIST_WHEN=after-remove: only once a marketplace removal has run)."""
import json, os, sys
a = sys.argv[1:]
st_path = os.environ["STUB_STATE"]
st = json.load(open(st_path)) if os.path.exists(st_path) else {}
st.setdefault("mkts", {}); st.setdefault("plugins", {})
st.setdefault("mcp", {}); [st["mcp"].setdefault(k, {}) for k in ("local", "project")]
cfg_path = os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.environ["HOME"], ".claude.json")
cfg = json.load(open(cfg_path, encoding="utf-8-sig")) if os.path.exists(cfg_path) else {}
st["mcp"]["user"] = cfg.setdefault("mcpServers", {})
open(os.environ["STUB_LOG"], "a").write(json.dumps(a) + "\n")
cwd = os.path.realpath(os.getcwd())
def save():
    json.dump({k: v for k, v in st.items() if k != "mcp"} | {"mcp": {k: v for k, v in st["mcp"].items() if k != "user"}},
              open(st_path, "w"))
    json.dump(cfg, open(cfg_path, "w"))
def out(x): print(json.dumps(x))
def err(m, rc=1): print(m, file=sys.stderr); sys.exit(rc)
if a[:1] == ["plugin"] and os.environ.get("STUB_NO_PLUGIN"):
    err("error: unknown command 'plugin'")
if a[:2] == ["plugin", "--help"]:
    print("Usage: claude plugin"); sys.exit(0)
if a[:3] == ["plugin", "marketplace", "list"]:
    bad = os.environ.get("STUB_MKT_LIST")
    if bad and (os.environ.get("STUB_MKT_LIST_WHEN") != "after-remove" or st.get("mkt_removed")):
        if bad == "exit": err("stub: marketplace list failed", 3)
        print({"json": "[{not json", "shape": '{"marketplaces": []}'}[bad]); sys.exit(0)
    out([dict(name=n, **m) for n, m in st["mkts"].items()]); sys.exit(0)
if a[:3] == ["plugin", "marketplace", "add"]:
    path = a[3]; name = json.load(open(os.path.join(path, ".claude-plugin", "marketplace.json")))["name"]
    if os.environ.get("STUB_FAIL_ADD"): sys.exit(1)
    if name in st["mkts"] and st["mkts"][name].get("path") != path:
        err("already exists with another source")
    st["mkts"][name] = {"source": "directory", "path": path, "installLocation": path}; save(); sys.exit(0)
if a[:3] == ["plugin", "marketplace", "remove"]:
    st["mkt_removed"] = True; save()
    if a[3] not in st["mkts"]: sys.exit(1)
    del st["mkts"][a[3]]
    st["plugins"] = {k: v for k, v in st["plugins"].items() if not k.endswith("@" + a[3])}; save(); sys.exit(0)
if a[:3] == ["plugin", "marketplace", "update"]:
    sys.exit(0 if a[3] in st["mkts"] else 1)
if a[:2] == ["plugin", "list"]:
    bad = os.environ.get("STUB_PLUGIN_LIST")
    when = os.environ.get("STUB_PLUGIN_LIST_WHEN")
    if bad and (not when or st.get({"after-update": "updated", "after-uninstall": "uninstalled"}[when])):
        if bad == "exit": err("stub: plugin list failed", 3)
        rec = {"id": "metacomputer@metacomputer", "scope": "user", "enabled": True}
        print({"json": "[{not json", "shape": '{"plugins": []}', "records": "[{}]",
               "noscope": json.dumps([{"id": rec["id"], "enabled": True}]),
               "errors": json.dumps([dict(rec, errors=["the plugin failed to load"])]),
               "noenabled": json.dumps([{"id": rec["id"], "scope": "user", "errors": ["the plugin failed to load"]}]),
               "strenabled": json.dumps([dict(rec, enabled="false")])}[bad]); sys.exit(0)
    # As the real one: a plugin from a directory marketplace is read in place, so its mcpServers are that folder's
    # plugin.json's; one from anywhere else is the copy installed (its mcpServers kept in the state).
    rows = []
    for k, v in st["plugins"].items():
        row = dict(id=k, **v)
        m = st["mkts"].get(k.split("@")[1]) or {}
        if m.get("source") == "directory":
            row.pop("mcpServers", None)
            try:
                srv = json.load(open(os.path.join(m["path"], "plugin", ".claude-plugin", "plugin.json"))).get("mcpServers")
            except (OSError, ValueError):
                srv = None
            if srv:
                row["mcpServers"] = srv
        rows.append(row)
    out(rows); sys.exit(0)
if a[:2] == ["plugin", "install"]:
    pid = a[2]
    if pid.split("@")[1] not in st["mkts"]: sys.exit(1)
    st["plugins"][pid] = {"scope": "user", "enabled": True}; save(); sys.exit(0)
if a[:2] == ["plugin", "update"]:
    st["updated"] = True; save()
    if a[2] not in st["plugins"] or os.environ.get("STUB_FAIL_UPDATE"): sys.exit(1)
    st["plugins"][a[2]].pop("mcpServers", None); save(); sys.exit(0)
if a[:2] == ["plugin", "uninstall"]:
    st["uninstalled"] = True; save()
    if a[2] not in st["plugins"] or os.environ.get("STUB_FAIL_PLUGIN_UNINSTALL"): sys.exit(1)
    del st["plugins"][a[2]]; save(); sys.exit(0)
SCOPE_WORDS = {"local": "Local config (private to you in this project)", "project": "Project config (shared via .mcp.json)",
               "user": "User config (available in all your projects)"}
def table(scope):
    return st["mcp"]["user"] if scope == "user" else st["mcp"][scope].setdefault(cwd, {})
if a[:2] == ["mcp", "get"]:
    if os.environ.get("STUB_FAIL_MCP_GET") or os.environ.get("STUB_FAIL_MCP_GET_FOR") == a[2]:
        err("stub: couldn't read the configuration", 2)
    after = os.environ.get("STUB_FAIL_GET_AFTER_REMOVE")
    if after and st.get("removed") and (after == "always" or not st.get("failed_after_remove")):
        st["failed_after_remove"] = True; save()
        err("stub: couldn't read the configuration", 2)
    if os.environ.get("STUB_MUTATE_ON_GET") and a[2] in st["mcp"]["user"]:
        import atexit
        def changed():         # after it printed what it read: the entry now has a variable more
            st["mcp"]["user"][a[2]]["env"] = dict(st["mcp"]["user"][a[2]].get("env") or {}, ADDED_ELSEWHERE="1")
            save()
        atexit.register(changed)
    for scope in ("local", "project", "user"):
        e = table(scope).get(a[2])
        if e:
            lines = [f"{a[2]}:", f"  Scope: {SCOPE_WORDS[scope]}", "  Status: x Failed to connect", f"  Type: {e['type']}"]
            if e["type"] == "stdio":
                shown_cmd = "/stub/other/command" if os.environ.get("STUB_GET_LIES") else e["command"]
                lines += [f"  Command: {shown_cmd}", "  Args:" + "".join(" " + x for x in [" ".join(e.get("args", []))] if x),
                          "  Environment:"]
                lines += [f"    {k}={v}" for k, v in (e.get("env") or {}).items()]
            else:
                lines += [f"  URL: {e['url']}"]
            print("\n".join(lines + ["", f"To remove this server, run: claude mcp remove {a[2]} -s {scope}"])); sys.exit(0)
    err(f'No MCP server named "{a[2]}". Configured servers: none')
if a[:2] == ["mcp", "add"]:
    rest, scope, env = a[2:], "local", {}
    while rest and rest[0].startswith("-") and rest[0] != "--":
        if rest[0] in ("-s", "--scope"): scope = rest[1]; rest = rest[2:]
        elif rest[0] in ("-e", "--env"): k, _, v = rest[1].partition("="); env[k] = v; rest = rest[2:]
        else: err("stub: unknown option " + rest[0], 2)
    name, rest = rest[0], rest[1:]
    if rest[:1] == ["--"]: rest = rest[1:]
    if os.environ.get("STUB_FAIL_MCP_ADD") or os.environ.get("STUB_FAIL_ADD_CMD") == rest[0]: err("stub: couldn't write the configuration")
    if name in table(scope): err(f"MCP server {name} already exists in {scope} config")
    table(scope)[name] = {"type": "stdio", "command": rest[0], "args": rest[1:], "env": env}; save(); sys.exit(0)
if a[:2] == ["mcp", "add-json"]:
    rest, scope = a[2:], "local"
    if rest[0] in ("-s", "--scope"): scope = rest[1]; rest = rest[2:]
    name, e = rest[0], json.loads(rest[1])
    if os.environ.get("STUB_FAIL_MCP_ADD") or os.environ.get("STUB_FAIL_ADD_CMD") == e.get("command"):
        err("stub: couldn't write the configuration")
    if name in table(scope): err(f"MCP server {name} already exists in {scope} config")
    table(scope)[name] = e; save(); sys.exit(0)
if a[:2] == ["mcp", "remove"]:
    if os.environ.get("STUB_FAIL_MCP_REMOVE"): err("stub: couldn't write the configuration")
    st["removed"] = True
    scopes = [a[a.index("-s") + 1]] if "-s" in a else ["local", "project", "user"]
    for scope in scopes:
        if a[2] in table(scope):
            del table(scope)[a[2]]; save(); sys.exit(0)
    err(f'No MCP server named "{a[2]}" in {scopes[0]} scope')
err("stub: unhandled " + " ".join(a), 2)
'''


class Box:
    """A temporary HOME with a stub claude on PATH, running this checkout's install.sh."""

    def __init__(self, real=False):
        self.t = tempfile.mkdtemp(prefix="mcomp-plugin-")
        self.home = os.path.join(self.t, "home")
        self.bin = os.path.join(self.t, "bin")
        self.work = os.path.join(self.t, "work")          # where install.sh runs unless a test says otherwise
        self.neutral = os.path.join(self.t, "neutral")    # an empty folder: no project or local server applies there
        for d in (self.home, self.bin, self.work, self.neutral):
            os.makedirs(d)
        self.state = os.path.join(self.t, "state.json")
        self.log = os.path.join(self.t, "claude.log")
        self.real = real
        py = os.path.dirname(os.path.realpath(sys.executable))
        if real:
            os.symlink(shutil.which("claude"), os.path.join(self.bin, "claude"))
        else:
            write(os.path.join(self.bin, "claude"), STUB.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1), 0o755)
        self.env = base_env(self.home, PATH=f"{self.bin}:{py}:/usr/bin:/bin", STUB_STATE=self.state, STUB_LOG=self.log,
                            MCOMP_CONFIG=os.path.join(self.t, "none.env"))
        if real:
            self.env["CLAUDE_CONFIG_DIR"] = os.path.join(self.home, ".claude")

    def install(self, *args, cwd=None, script=None, **env):
        e = dict(self.env, **env)
        if os.path.exists(self.log):
            os.remove(self.log)
        p = subprocess.run([script or os.path.join(LAB, "install.sh"), *args], env=e, capture_output=True, text=True,
                           timeout=300, cwd=cwd or self.work, stdin=subprocess.DEVNULL)
        calls = [json.loads(x) for x in open(self.log)] if os.path.exists(self.log) else []
        if "install: stopped" in p.stderr:   # install.sh's ERR trap: a failure it meant to catch escaped somewhere
            check(f"install.sh {' '.join(args)}: no ERR-trap message", False, p.stderr[-600:])
        return p, calls

    def claude(self, *args, cwd=None):
        return subprocess.run(["claude", *args], env=self.env, capture_output=True, text=True, timeout=120,
                              cwd=cwd or self.neutral, stdin=subprocess.DEVNULL)

    def mkts(self):
        return {m["name"]: m.get("path") or m.get("repo") for m in json.loads(self.claude("plugin", "marketplace", "list", "--json").stdout or "[]")}

    def plugins(self):
        return {p["id"]: p for p in json.loads(self.claude("plugin", "list", "--json").stdout or "[]") if p.get("scope") == "user"}

    def entry(self, cwd=None):
        """The server named metacomputer that Claude Code uses in CWD (default: an empty folder, so the user-scope one),
        as `claude mcp get` shows it: {"scope", "type", "command", "args", "env"}, or None."""
        p = self.claude("mcp", "get", "metacomputer", cwd=cwd)
        if p.returncode != 0:
            return None
        f, env = {}, []
        for ln in p.stdout.splitlines():
            if ln.startswith("    ") and "=" in ln:
                env.append(ln.strip())
            elif ln.startswith("  ") and ":" in ln:
                k, _, v = ln.strip().partition(":")
                f.setdefault(k.lower(), v.strip())
        return {"scope": f.get("scope", "").split(" ")[0].lower(), "type": f.get("type"), "command": f.get("command"),
                "args": f.get("args", ""), "env": env}

    def server(self):
        """The user-scope server's command, or None."""
        e = self.entry()
        return e and e["scope"] == "user" and e["command"] or None

    def user_cfg(self):
        """The user-scope servers as Claude Code keeps them (the exact entries, arguments as lists)."""
        path = os.path.join(self.env.get("CLAUDE_CONFIG_DIR") or self.home, ".claude.json")
        try:
            return json.load(open(path)).get("mcpServers") or {}
        except (OSError, ValueError):
            return {}

    def registered(self):
        """Is the user-scope server exactly metacomputer's: stdio, ~/.local/bin/metacomputer, arguments ["mcp-lazy"]?"""
        e = self.user_cfg().get("metacomputer") or {}
        return e.get("type", "stdio") == "stdio" and e.get("command") == self.cmd and e.get("args") == ["mcp-lazy"]

    def add_user(self, entry, name="metacomputer"):
        """Add a user-scope server with its exact entry, through the CLI (the stub's or the real one)."""
        return self.claude("mcp", "add-json", "-s", "user", name, json.dumps(entry))

    def plugin_servers(self):
        """The MCP servers the installed plugin declares (none, from this checkout)."""
        return (self.plugins().get("metacomputer@metacomputer") or {}).get("mcpServers") or {}

    def sources(self):
        """Where Claude Code gets metacomputer's tools: "user" (the user-scope server, as it should be), "plugin" (an
        older plugin copy's own server). Two means the tools are listed twice; none, that there are none."""
        return (["user"] if self.registered() else []) + (["plugin"] if self.plugin_servers() else [])

    @property
    def cmd(self):
        return os.path.join(self.home, ".local", "bin", "metacomputer")

    def seed(self, mkts=None, plugins=None, mcp=None, local=None, project=None):
        """Stub state. mcp: user-scope servers, NAME -> [COMMAND, ARGS...] (stdio) or an entry dict; local and
        project: FOLDER -> {NAME: entry}."""
        if self.real:
            raise RuntimeError("seed is for the stub")

        def ent(v):
            return v if isinstance(v, dict) else {"type": "stdio", "command": v[0], "args": v[1:], "env": {}}
        scoped = {s: {os.path.realpath(d): {n: ent(v) for n, v in names.items()} for d, names in (m or {}).items()}
                  for s, m in (("local", local), ("project", project))}
        json.dump({"mkts": mkts or {}, "plugins": plugins or {}, "mcp": scoped}, open(self.state, "w"))
        json.dump({"mcpServers": {n: ent(v) for n, v in (mcp or {}).items()}},
                  open(os.path.join(self.home, ".claude.json"), "w"))

    def stub_state(self):
        st = json.load(open(self.state))
        st["mcp"]["user"] = self.user_cfg()
        return st

    def link(self, name):
        p = os.path.join(self.home, name)
        return os.readlink(p) if os.path.islink(p) else None

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


def ran(calls, *prefix):
    return [c for c in calls if c[:len(prefix)] == list(prefix)]


def mutations(calls):
    return [c for c in calls if c[:2] in (["mcp", "add"], ["mcp", "add-json"], ["mcp", "remove"], ["plugin", "update"],
                                          ["plugin", "uninstall"])
            or c[:3] in (["plugin", "marketplace", "update"], ["plugin", "marketplace", "remove"])]


def test_install(real=False):
    tag = "real claude: " if real else ""
    skill_link = ".claude/skills/metacomputer"
    b = Box(real)
    try:
        p, calls = b.install("--only-claude")
        check(tag + "fresh: install.sh --only-claude exits 0", p.returncode == 0, p.stdout[-400:] + p.stderr[-400:])
        check(tag + "fresh: this checkout is the marketplace metacomputer", b.mkts().get("metacomputer") == LAB, b.mkts())
        pl = b.plugins().get("metacomputer@metacomputer")
        check(tag + "fresh: plugin metacomputer@metacomputer installed at user scope and on", bool(pl and pl.get("enabled")), b.plugins())
        if real:
            check(tag + "fresh: it loads in place from plugin/", pl and pl.get("readFromFolder") == os.path.join(LAB, "plugin"), pl)
        check(tag + "fresh: the command links point at bin/metacomputer",
              b.link(".local/bin/metacomputer") == CLI and b.link(".local/bin/mcomp") == CLI)
        check(tag + "fresh: the user-scope MCP server is stdio ~/.local/bin/metacomputer mcp-lazy; no skill link",
              b.registered() and b.link(skill_link) is None, (b.entry(), b.link(skill_link)))
        check(tag + "fresh: the plugin declares no MCP server, so the tools come from one place", b.sources() == ["user"],
              b.sources())
        check(tag + "fresh: it says what it did, with the tool names and how to load them",
              "marketplace metacomputer: this checkout" in p.stdout and "plugin metacomputer@metacomputer installed" in p.stdout
              and "MCP server metacomputer registered for every project" in p.stdout and PREFIX + "*" in p.stdout
              and PLUGIN_PREFIX not in p.stdout and "/mcp" in p.stdout.splitlines()[-1], p.stdout)
        if not real:
            check("fresh: claude plugin marketplace add <checkout>, install --scope user, mcp add -s user",
                  ["plugin", "marketplace", "add", LAB] in calls
                  and ["plugin", "install", "metacomputer@metacomputer", "--scope", "user"] in calls
                  and ["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"] in calls, calls)
        p, calls = b.install("--only-claude")
        check(tag + "again: exits 0 and says it's already done", p.returncode == 0 and "(already added)" in p.stdout
              and "already installed" in p.stdout and "already registered" in p.stdout, p.stdout + p.stderr)
        check(tag + "again: nothing was added, so no /mcp note", "/mcp" not in p.stdout, p.stdout[-300:])
        if not real:
            check("again: changes nothing (no add, install, update or remove)",
                  not mutations(calls) and not ran(calls, "plugin", "install")
                  and not ran(calls, "plugin", "marketplace", "add"), calls)

        # ~/.local/bin/metacomputer with other arguments (a space more or less included) isn't "already registered"
        # (the exact argument list is compared), and is never replaced: it's no proof of whose it is. The install says
        # how to remove it yourself; after that, it registers metacomputer's.
        for args in (["status"], [], [" mcp-lazy"], ["mcp-lazy "]):
            mine = {"type": "stdio", "command": b.cmd, "args": args, "env": {}}
            b.claude("mcp", "remove", "metacomputer", "-s", "user")
            b.add_user(mine)
            p, _ = b.install("--only-claude")
            check(tag + f"~/.local/bin/metacomputer with arguments {args}: not taken as registered, left exactly as it is, "
                  "says how to remove it yourself, exit 1", p.returncode == 1 and "already registered" not in p.stdout
                  and "claude mcp remove metacomputer -s user, then ./install.sh --only-claude" in p.stdout
                  and b.user_cfg().get("metacomputer") == mine, (b.user_cfg(), p.stdout[-400:]))
            b.claude("mcp", "remove", "metacomputer", "-s", "user")
            p, _ = b.install("--only-claude")
            check(tag + "…and once you've removed it, metacomputer's is registered", p.returncode == 0 and b.registered(),
                  (b.user_cfg(), p.stdout[-400:]))

        # An earlier install without the plugin: the skill link and a user-scope server running this checkout's
        # bin/metacomputer; the plugin not there yet.
        b.claude("plugin", "uninstall", "metacomputer@metacomputer", "--scope", "user")
        b.claude("plugin", "marketplace", "remove", "metacomputer")
        b.claude("mcp", "remove", "metacomputer", "-s", "user")
        os.makedirs(os.path.join(b.home, ".claude", "skills"), exist_ok=True)
        os.symlink(os.path.join(LAB, "skills", "metacomputer"), os.path.join(b.home, skill_link))
        b.claude("mcp", "add", "-s", "user", "metacomputer", CLI, "mcp-lazy")
        p, _ = b.install("--only-claude")
        check(tag + "upgrade: plugin installed, this checkout's skill link removed, the server now ~/.local/bin's",
              "metacomputer@metacomputer" in b.plugins() and b.link(skill_link) is None and b.registered(),
              (b.plugins(), b.link(skill_link), b.entry()))
        check(tag + "upgrade: it says so, and what the server ran before", "removed the skill link" in p.stdout
              and "it replaces the registration that ran" in p.stdout, p.stdout)

        p, _ = b.install("--only-claude", "--no-plugin")
        check(tag + "--no-plugin: skill link + the same user-scope server, this checkout's plugin and marketplace removed",
              b.link(skill_link) == os.path.join(LAB, "skills", "metacomputer") and b.registered()
              and not b.plugins() and "metacomputer" not in b.mkts(), (b.link(skill_link), b.entry(), b.plugins(), b.mkts()))
        check(tag + "--no-plugin: names the mcp__metacomputer__ tools", "mcp__metacomputer__*" in p.stdout, p.stdout)
        p, _ = b.install("--only-claude", "--no-plugin")
        check(tag + "--no-plugin again: already registered", p.returncode == 0 and "already registered" in p.stdout, p.stdout)

        b.install("--only-claude")
        p, _ = b.install("--uninstall")
        check(tag + "--uninstall: plugin, marketplace, MCP server and command links removed",
              p.returncode == 0 and not b.plugins() and "metacomputer" not in b.mkts() and b.entry() is None
              and b.link(".local/bin/metacomputer") is None and b.link(".local/bin/mcomp") is None,
              p.stdout + p.stderr)
        b.install("--only-claude", "--no-plugin")
        p, _ = b.install("--uninstall")
        check(tag + "--uninstall: skill link and server removed too", b.link(skill_link) is None and b.entry() is None,
              p.stdout + p.stderr)
    finally:
        b.close()
    test_update_from_plugin_server(real)
    if real:
        return

    # --no-claude leaves everything of Claude Code's as it is: nothing added to a fresh one, nothing removed later.
    b = Box()
    try:
        p, calls = b.install("--only-agents", "--no-claude", "--no-codex")
        check("--no-claude: no plugin, no marketplace, no MCP server, no claude command run",
              p.returncode == 0 and not b.plugins() and not b.mkts() and b.entry() is None and not calls
              and "Claude Code: left alone (--no-claude" in p.stdout, (calls, p.stdout[-400:]))
        b.install("--only-claude")
        p, calls = b.install("--only-agents", "--no-claude", "--no-codex")
        check("--no-claude after a setup: the plugin and the server stay as they are",
              p.returncode == 0 and "metacomputer@metacomputer" in b.plugins() and b.registered() and not mutations(calls),
              (calls, p.stdout[-300:]))
    finally:
        b.close()

    test_ownership()
    test_skill_link_owner()
    test_registration_failures()
    test_plugin_list_failures()
    test_scopes()
    test_no_secrets_in_output()
    test_switch_marketplace()
    test_switch_reads_plugin_first()
    test_marketplace_location_unprinted()
    test_retirement_unknown()
    test_incomplete_marker()
    test_entry_changed()
    test_uninstall_server_first()
    test_owned_replace_lookup_fails()

    # The GitHub marketplace is kept; its plugin runs this checkout through ~/.local/bin.
    b = Box()
    try:
        b.seed(mkts={"metacomputer": {"source": "github", "repo": "metavert-io/metacomputer"}})
        p, calls = b.install("--only-claude")
        check("GitHub marketplace: kept, plugin installed from it, the user-scope server registered",
              ["plugin", "marketplace", "add", LAB] not in calls and b.mkts() == {"metacomputer": "metavert-io/metacomputer"}
              and "metacomputer@metacomputer" in b.plugins() and "github.com/metavert-io/metacomputer" in p.stdout
              and b.registered(), p.stdout)
        p, calls = b.install("--uninstall")
        check("GitHub marketplace: --uninstall removes the plugin and the server, keeps the marketplace and says how to "
              "remove it", not b.plugins() and b.entry() is None and "metacomputer" in b.mkts()
              and "claude plugin marketplace remove metacomputer" in p.stdout, p.stdout)
    finally:
        b.close()

    # Its git URL is the same repository: kept too.
    b = Box()
    try:
        b.seed(mkts={"metacomputer": {"source": "git", "url": "https://github.com/Metavert-io/metacomputer.git"}})
        p, calls = b.install("--only-claude")
        check("the canonical repository by git URL: kept, plugin installed from it",
              p.returncode == 0 and "metacomputer@metacomputer" in b.plugins()
              and ["plugin", "marketplace", "add", LAB] not in calls, p.stdout + p.stderr)
    finally:
        b.close()

    # A marketplace named metacomputer from anywhere else (another repository, a fork, a URL) is never used:
    # its plugin would run its own code on this Mac. Refused with a clear message; the skill link and the
    # user-scope server instead; that marketplace and its plugin are left alone.
    for src in ({"source": "github", "repo": "someone-else/metacomputer"},
                {"source": "git", "url": "https://github.com/metavert-io/metacomputer-fork.git"},
                {"source": "url", "url": "https://example.com/marketplace.json"}):
        b = Box()
        try:
            b.seed(mkts={"metacomputer": dict(src)})
            p, calls = b.install("--only-claude")
            out = p.stdout + p.stderr
            check(f"a marketplace named metacomputer from {src.get('repo') or src.get('url')}: plugin NOT installed, "
                  "says why and how to remove it, falls back to the skill link + server",
                  p.returncode == 0 and "metacomputer@metacomputer" not in b.plugins()
                  and not [c for c in calls if c[:2] in (["plugin", "install"], ["plugin", "update"])]
                  and "NOT installed" in out and "claude plugin marketplace remove metacomputer" in out
                  and b.link(".claude/skills/metacomputer") == os.path.join(LAB, "skills", "metacomputer")
                  and b.registered() and "metacomputer" in b.mkts(), out)
            b.seed(mkts={"metacomputer": dict(src)}, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
            p, _ = b.install("--uninstall")
            check("…and --uninstall leaves that marketplace's plugin alone", "metacomputer@metacomputer" in b.plugins(),
                  p.stdout)
        finally:
            b.close()

    # Another checkout's marketplace (same name) is replaced by this one.
    b = Box()
    try:
        b.seed(mkts={"metacomputer": {"source": "directory", "path": os.path.join(b.t, "old")}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        p, _ = b.install("--only-claude")
        check("another checkout's marketplace is replaced by this one, plugin reinstalled",
              b.mkts() == {"metacomputer": LAB} and "metacomputer@metacomputer" in b.plugins()
              and "removed the marketplace metacomputer, which was" in p.stdout, p.stdout)
        b.seed(mkts={"metacomputer": {"source": "directory", "path": os.path.join(b.t, "old")}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        p, _ = b.install("--uninstall")
        check("--uninstall leaves another checkout's marketplace and plugin alone",
              b.mkts() == {"metacomputer": os.path.join(b.t, "old")} and "metacomputer@metacomputer" in b.plugins(), p.stdout)
    finally:
        b.close()

    # Turned off: left so, and so is everything else (an earlier skill link and server stay; none is added).
    b = Box()
    try:
        os.makedirs(os.path.join(b.home, ".claude", "skills"))
        os.symlink(os.path.join(LAB, "skills", "metacomputer"), os.path.join(b.home, skill_link))
        b.seed(mkts={"metacomputer": {"source": "directory", "path": LAB}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": False}},
               mcp={"metacomputer": [CLI, "mcp-lazy"]})
        p, calls = b.install("--only-claude")
        check("plugin turned off: left off, skill link and server kept, says how to turn it on",
              p.returncode == 0 and not b.plugins()["metacomputer@metacomputer"]["enabled"]
              and b.link(skill_link) and b.server() == CLI and "claude plugin enable metacomputer@metacomputer" in p.stdout + p.stderr
              and not mutations(calls), p.stdout + p.stderr)
        b.seed(mkts={"metacomputer": {"source": "directory", "path": LAB}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": False}})
        p, _ = b.install("--only-claude")
        check("plugin turned off and no server: none is added, and it says what to run after turning it on",
              p.returncode == 0 and b.entry() is None and "isn't added either" in p.stdout
              and "./install.sh --only-claude" in p.stdout, p.stdout)
    finally:
        b.close()

    # No `claude plugin` (an older Claude Code), or the plugin fails: the skill link + server instead.
    for why, env in (("no 'claude plugin'", {"STUB_NO_PLUGIN": "1"}), ("marketplace add fails", {"STUB_FAIL_ADD": "1"})):
        b = Box()
        try:
            p, _ = b.install("--only-claude", **env)
            check(f"{why}: falls back to the skill link and the user-scope server, exit 0",
                  p.returncode == 0 and b.link(skill_link) == os.path.join(LAB, "skills", "metacomputer")
                  and b.registered(), p.stdout + p.stderr)
        finally:
            b.close()

    # No claude at all: the command is linked, and it says what to run later.
    b = Box()
    try:
        os.remove(os.path.join(b.bin, "claude"))
        p, _ = b.install("--only-claude")
        check("no claude: command linked, skill linked, says to run ./install.sh --only-claude later",
              p.returncode == 0 and b.link(".local/bin/metacomputer") == CLI and "--only-claude" in p.stdout + p.stderr,
              p.stdout + p.stderr)
        p, _ = b.install("--only-claude", "--no-claude")
        check("--only-claude with --no-claude is refused", p.returncode == 2)
    finally:
        b.close()


OLD_SRV = {"metacomputer": {"type": "stdio", "command": "${CLAUDE_PLUGIN_ROOT}/bin/metacomputer", "args": ["mcp-lazy"]}}
GITHUB = {"metacomputer": {"source": "github", "repo": "metavert-io/metacomputer"}}


def other_checkout(t, name="other"):
    """Another metacomputer checkout, as install.sh tells one (install.sh and bin/metacomputer)."""
    d = os.path.join(t, name)
    write(os.path.join(d, "install.sh"), "#!/bin/sh\n", 0o755)
    write(os.path.join(d, "bin", "metacomputer"), "#!/bin/sh\n", 0o755)
    return d


def test_ownership():
    """Item 1 and N1: only metacomputer's own user-scope registration, by its canonical command and exact arguments,
    is ever replaced. Another program's, an interpreter, a path that only starts with the checkout's, a launcher that
    doesn't exist, an HTTP server and a custom one stay exactly as they are (with how to remove them yourself), never
    replaced, at a terminal or not; another checkout's moves only with --switch; a failed or inconsistent lookup
    changes nothing."""
    skill_link = ".claude/skills/metacomputer"
    b = Box()
    try:
        # A program that isn't a metacomputer checkout (a bin/metacomputer and a skill, no install.sh).
        elsewhere = os.path.join(b.t, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "skills", "metacomputer"))
        write(os.path.join(elsewhere, "bin", "metacomputer"), "#!/bin/sh\n", 0o755)
        os.makedirs(os.path.join(b.home, ".claude", "skills"))
        os.symlink(os.path.join(elsewhere, "skills", "metacomputer"), os.path.join(b.home, skill_link))
        theirs = os.path.join(elsewhere, "bin", "metacomputer")
        for extra in ((), ("--yes",)):
            b.seed(mcp={"metacomputer": [theirs, "mcp-lazy"]})
            p, calls = b.install("--only-claude", *extra)
            check(f"a registration that isn't metacomputer's ({' '.join(extra) or 'no terminal'}): left alone, says how to "
                  "remove it yourself, exit 1; the plugin is installed and the other skill link stays",
                  p.returncode == 1 and b.server() == theirs and "isn't metacomputer's" in p.stdout
                  and "claude mcp remove metacomputer -s user, then ./install.sh --only-claude" in p.stdout
                  and "didn't finish" in p.stderr and "metacomputer with 1 argument (not shown)" in p.stdout
                  and theirs not in p.stdout
                  and not ran(calls, "mcp", "add") and not ran(calls, "mcp", "remove")
                  and "metacomputer@metacomputer" in b.plugins()
                  and b.link(skill_link) == os.path.join(elsewhere, "skills", "metacomputer"), (p.stdout[-600:], calls))

        # Commands that only look like the checkout's (N1): an interpreter or another file under it, a path that
        # climbs out of it, a launcher that doesn't exist, the checkout's own launcher with other arguments.
        outside = os.path.join(b.t, "outside", "bin", "server")
        write(outside, "#!/bin/sh\n", 0o755)
        climbs = os.path.join(LAB, "..", os.path.relpath(outside, os.path.dirname(LAB)))
        for why, entry in (("another file under the checkout", [os.path.join(LAB, "lib", "agents.py"), "mcp-lazy"]),
                           ("an interpreter", [sys.executable, "-m", "some_mcp"]),
                           ("a path that starts with the checkout's and climbs out of it", [climbs, "mcp-lazy"]),
                           ("a launcher that doesn't exist (a moved checkout's? no proof)",
                            [os.path.join(b.t, "gone", "bin", "metacomputer"), "mcp-lazy"]),
                           ("this checkout's launcher with other arguments", [CLI, "status"])):
            b.seed(mcp={"metacomputer": entry})
            p, calls = b.install("--only-claude", "--yes")
            check(f"{why}: not metacomputer's, left as it is (--yes), exit 1",
                  p.returncode == 1 and b.user_cfg()["metacomputer"]["command"] == entry[0]
                  and not ran(calls, "mcp", "remove") and "claude mcp remove metacomputer -s user" in p.stdout,
                  (p.stdout[-400:], calls))
        for why, cmd in (("this checkout's launcher by a path with ..", os.path.join(LAB, "bin", "..", "bin", "metacomputer")),
                         ("a legacy name earlier versions registered (gone since)", os.path.join(LAB, "bin", "claude-vc"))):
            b.seed(mcp={"metacomputer": [cmd, "mcp-lazy"]})
            p, _ = b.install("--only-claude", "--yes")
            check(f"{why}: metacomputer's own, repaired without asking", p.returncode == 0 and b.registered()
                  and "it replaces the registration that ran" in p.stdout, p.stdout[-400:])

        # Another metacomputer checkout's registration: moved here only with --switch.
        other = other_checkout(b.t)
        for extra in ((), ("--yes",)):
            b.seed(mcp={"metacomputer": [os.path.join(other, "bin", "metacomputer"), "mcp-lazy"]})
            p, calls = b.install("--only-claude", *extra)
            check(f"another checkout's registration ({' '.join(extra) or 'no terminal'}): left alone, says --switch, exit 1",
                  p.returncode == 1 and b.server() == os.path.join(other, "bin", "metacomputer")
                  and "runs another checkout" in p.stdout and "--switch" in p.stdout and not ran(calls, "mcp", "add"),
                  p.stdout[-500:])
        p, _ = b.install("--only-claude", "--switch")
        check("…and --switch points it at this one", p.returncode == 0 and b.registered(), p.stdout[-400:])
        b.seed(mcp={"metacomputer": [os.path.join(other, "bin", "metacomputer"), "serve"]})
        p, _ = b.install("--only-claude", "--switch")
        check("another checkout's bin/metacomputer with other arguments is a configuration of yours: --switch leaves it",
              p.returncode == 1 and b.server() == os.path.join(other, "bin", "metacomputer")
              and "claude mcp remove metacomputer -s user" in p.stdout,
              p.stdout[-400:])

        # Not a local command (HTTP), or one that sets variables: never replaced either.
        b.seed(mcp={"metacomputer": {"type": "http", "url": "http://127.0.0.1:9/mcp?token=secret"}})
        for extra in ((), ("--yes",)):
            p, calls = b.install("--only-claude", *extra)
            e = b.entry()
            check(f"an HTTP server named metacomputer ({' '.join(extra) or 'as is'}): left alone, says to remove it "
                  "yourself, never prints its URL, exit 1", p.returncode == 1 and e and e["type"] == "http"
                  and "not a local command" in p.stdout and "claude mcp remove metacomputer -s user" in p.stdout
                  and "secret" not in p.stdout + p.stderr and not ran(calls, "mcp", "remove"), (e, p.stdout[-500:]))
        b.seed(mcp={"metacomputer": {"type": "stdio", "command": CLI, "args": ["status"], "env": {"TOKEN": "secret"}}})
        p, calls = b.install("--only-claude", "--yes")
        check("a registration with variables of its own and other arguments: left alone, its values never printed", p.returncode == 1 and b.server() == CLI and "variables of its own" in p.stdout
              and "secret" not in p.stdout + p.stderr and not ran(calls, "mcp", "remove"), p.stdout[-400:])
        b.seed(mcp={"metacomputer": {"type": "stdio", "command": b.cmd, "args": ["mcp-lazy"], "env": {"MCOMP_VM": "x"}}})
        p, calls = b.install("--only-claude")
        check("metacomputer's own registration with variables you set: already registered, the variables kept",
              p.returncode == 0 and "already registered" in p.stdout and "your variables on it are kept" in p.stdout
              and b.user_cfg()["metacomputer"]["env"] == {"MCOMP_VM": "x"} and not ran(calls, "mcp", "add"), p.stdout[-400:])

        # A lookup that fails, or a configuration that disagrees with what `claude mcp get` shows, changes nothing.
        for why, env in (("a failed lookup (claude mcp get)", {"STUB_FAIL_MCP_GET": "1"}),
                         ("claude mcp get and the configuration disagree", {"STUB_GET_LIES": "1"})):
            b.seed(mkts=GITHUB, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True, "mcpServers": OLD_SRV}},
                   mcp={"metacomputer": [CLI, "mcp-lazy"]})
            p, calls = b.install("--only-claude", **env)
            check(f"{why}: nothing removed or added, no plugin update, says so, exit 1",
                  p.returncode == 1 and "couldn't read Claude Code's user-scope MCP server" in p.stdout and not mutations(calls)
                  and b.user_cfg()["metacomputer"]["command"] == CLI and b.plugin_servers(), (calls, p.stdout[-500:]))
        b.seed(mcp={"metacomputer": [CLI, "mcp-lazy"]})
        with open(os.path.join(b.home, ".claude.json"), "w") as f:
            f.write("{not json")
        p, calls = b.install("--only-claude")
        check("a configuration file that isn't JSON: nothing changed, exit 1", p.returncode == 1
              and "couldn't read Claude Code's user-scope MCP server" in p.stdout and not ran(calls, "mcp", "add")
              and not ran(calls, "mcp", "remove"), p.stdout[-400:])

        # A moved checkout's dangling skill link is this install's to clean up (its server isn't: see above).
        os.remove(os.path.join(b.home, skill_link))
        os.symlink(os.path.join(b.t, "gone", "skills", "metacomputer"), os.path.join(b.home, skill_link))
        b.seed(mkts={"metacomputer": {"source": "directory", "path": LAB}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        p, _ = b.install("--only-claude")
        check("a moved checkout's dangling skill link is removed", p.returncode == 0 and b.link(skill_link) is None
              and b.registered(), p.stdout[-400:])
        # --uninstall from a checkout the command no longer runs leaves the server, which serves that other one.
        os.remove(b.cmd)
        os.symlink(os.path.join(other, "bin", "metacomputer"), b.cmd)
        p, _ = b.install("--uninstall")
        check("--uninstall here, while the command runs another checkout: the server (through that link) stays, and "
              "it says so", p.returncode == 0 and b.registered() and "stays: it runs" in p.stdout, p.stdout[-400:])
        for src in (GITHUB, {}):
            b.seed(mkts=src, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}}, mcp={"metacomputer": [b.cmd, "mcp-lazy"]})
            p, calls = b.install("--uninstall")
            check(f"... and so does the plugin {'from GitHub' if src else 'whose marketplace is gone'}, which runs that one too",
                  p.returncode == 0 and "metacomputer@metacomputer" in b.plugins() and not mutations(calls), (calls, p.stdout[-400:]))
    finally:
        b.close()


def test_skill_link_owner():
    """~/.claude/skills/metacomputer is replaced (--no-plugin) or removed (with the plugin) only when it's metacomputer's:
    this checkout's, however it's written, or a checkout's that's gone (said where it led). Another checkout's moves here
    with --switch, or a yes at a terminal. A link to a copy of your own and a folder stay, said, the step unfinished; the
    MCP server is set up all the same. Wherever the link isn't this checkout's in the end, --no-plugin leaves the plugin."""
    name, ours = ".claude/skills/metacomputer", os.path.join(LAB, "skills", "metacomputer")
    b = Box()
    at, say = os.path.join(b.home, name), "~/.claude/skills/metacomputer"
    try:
        fork, other = os.path.join(b.t, "fork", "skills", "metacomputer"), other_checkout(b.t)
        os.makedirs(fork)
        os.makedirs(os.path.join(other, "skills", "metacomputer"))
        os.makedirs(os.path.dirname(at))
        for why, to in (("a link to a copy of the skill of your own", fork),
                        ("...and one written from its own folder", "../../../fork/skills/metacomputer")):
            os.symlink(to, at)
            p, _ = b.install("--only-claude", "--no-plugin")
            check(f"{why}: left as it is, said, exit 1; the MCP server registered all the same", b.link(name) == to
                  and p.returncode == 1 and f"{say} is already there and isn't metacomputer's" in p.stdout
                  and "didn't finish" in p.stderr and b.registered(), (b.link(name), p.returncode, p.stdout[-600:]))
            os.remove(at)
            os.symlink(to, at)
            p, _ = b.install("--only-claude")
            check("...and it stays where the plugin brings the skill", b.link(name) == to and p.returncode == 0,
                  (b.link(name), p.returncode, p.stdout[-600:]))
            if os.path.lexists(at):
                os.remove(at)
        os.makedirs(at)
        write(os.path.join(at, "SKILL.md"), "mine\n")
        p, _ = b.install("--only-claude", "--no-plugin")
        check("a folder of that name: left as it is, said, exit 1", os.listdir(at) == ["SKILL.md"] and p.returncode == 1
              and f"{say} is already there and isn't metacomputer's" in p.stdout, (p.returncode, p.stdout[-600:]))
        shutil.rmtree(at)
        theirs = os.path.join(other, "skills", "metacomputer")
        os.symlink(theirs, at)
        p, _ = b.install("--only-claude", "--no-plugin")
        check("another checkout's: left as it is without --switch, which it names, exit 1", b.link(name) == theirs
              and p.returncode == 1 and "another checkout's" in p.stdout
              and "./install.sh --only-claude --no-plugin --switch" in p.stdout, (b.link(name), p.returncode, p.stdout[-600:]))
        p, _ = b.install("--only-claude", "--no-plugin", "--switch")
        check("...and moved here with it", b.link(name) == ours and p.returncode == 0, (b.link(name), p.stdout[-600:]))
        for answer, left in (("n\n", theirs), ("y\n", ours)):
            os.remove(at)
            os.symlink(theirs, at)
            rc, out, _ = install_pty(b, ["--only-claude", "--no-plugin"], "Point it at this one?", lambda: None, answer)
            check(f"...at a terminal, it's asked about: {answer.strip()}", b.link(name) == left and rc == (left != ours),
                  (b.link(name), rc, out[-600:]))
        # --no-plugin takes the plugin away for the link that brings the skill instead: only when that link is here.
        os.remove(at)
        skills = os.path.dirname(at)
        for why, before in (("a link to a copy of your own there", lambda: os.symlink(fork, at)),
                            ("another checkout's link there", lambda: os.symlink(theirs, at)),
                            ("a skills folder that can't be written", lambda: os.chmod(skills, 0o500)),
                            ("a file where the skills folder goes", lambda: (os.rmdir(skills), write(skills, "")))):
            b.install("--only-claude")
            before()
            p, calls = b.install("--only-claude", "--no-plugin")
            check(f"--no-plugin over the plugin, {why}: no skill link of this checkout's, so the plugin stays, said; the MCP "
                  "server registered all the same, exit 1", b.link(name) != ours and "metacomputer@metacomputer" in b.plugins()
                  and not ran(calls, "plugin", "uninstall") and "stays until the skill link can take its place" in p.stdout
                  and b.registered() and p.returncode == 1 and "didn't finish" in p.stderr,
                  (b.link(name), sorted(b.plugins()), p.returncode, p.stdout[-600:], p.stderr[-300:]))
            if os.path.isfile(skills):
                os.remove(skills)
                os.makedirs(skills)
            os.chmod(skills, 0o755)
            if os.path.lexists(at):
                os.remove(at)
        p, _ = b.install("--only-claude", "--no-plugin")
        check("...and with nothing in the way, the link's made and the plugin goes, exit 0", b.link(name) == ours
              and not b.plugins() and p.returncode == 0, (b.link(name), sorted(b.plugins()), p.returncode, p.stdout[-600:]))
        gone = os.path.join(b.t, "moved-away", "skills", "metacomputer")
        os.remove(at)
        os.symlink(gone, at)
        p, _ = b.install("--only-claude", "--no-plugin")
        check("one into a checkout that's gone: points here, said where it led, exit 0", b.link(name) == ours
              and p.returncode == 0 and gone in p.stdout, (b.link(name), p.returncode, p.stdout[-600:]))
        os.remove(at)
        os.symlink(os.path.relpath(ours, os.path.realpath(os.path.dirname(at))), at)
        p, _ = b.install("--only-claude", "--no-plugin")
        check("one into this checkout, written another way: put right, exit 0", b.link(name) == ours and p.returncode == 0,
              (b.link(name), p.returncode, p.stdout[-600:]))
        # A command of yours by a name metacomputer's had before, linked from its own folder, isn't an old name of its.
        write(os.path.join(b.home, "tools", "bin", "vc"), "#!/bin/sh\n", 0o755)
        os.symlink("../../tools/bin/vc", os.path.join(b.home, ".local", "bin", "vc"))
        p, _ = b.install("--only-claude", "--no-plugin")
        check("a command of yours named vc, a link written from its own folder, stays", b.link(".local/bin/vc") == "../../tools/bin/vc"
              and p.returncode == 0, (b.link(".local/bin/vc"), p.stdout[-600:]))
    finally:
        b.close()


def test_registration_failures():
    """Item 2 and N2: what served the tools before (an older GitHub plugin copy's own server, the plugin itself with
    --no-plugin, an old server name) is retired only once the user-scope server is registered and read back; a failed
    add after metacomputer's own was removed says plainly that the server is missing and the exact command that adds it;
    a failed remove changes nothing; removals are checked; every one of these ends with exit status 1, and the count of
    servers is what it says."""
    old_plugin = {"metacomputer@metacomputer": {"scope": "user", "enabled": True, "mcpServers": OLD_SRV}}
    b = Box()
    try:
        b.seed(mkts=GITHUB, plugins=old_plugin)
        p, calls = b.install("--only-claude", STUB_FAIL_MCP_ADD="1")
        check("add fails, the plugin's own server is the only one: no plugin update, it stays, exit 1, and it says so",
              p.returncode == 1 and b.sources() == ["plugin"] and not ran(calls, "plugin", "update")
              and not ran(calls, "plugin", "marketplace", "update") and "could not register" in p.stdout
              and "tools are still there" in p.stdout, (b.sources(), calls, p.stdout[-500:]))
        b.seed(mkts=GITHUB, plugins=old_plugin, mcp={"metacomputer": [CLI, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_ADD_CMD=b.cmd)
        check("add fails after metacomputer's own registration was removed: it says the server is missing and the exact "
              "command that adds it; no plugin update (its own server stays), exit 1",
              p.returncode == 1 and "metacomputer" not in b.user_cfg() and "has no MCP server metacomputer now" in p.stdout
              and "claude mcp add -s user metacomputer ~/.local/bin/metacomputer mcp-lazy" in p.stdout
              and not ran(calls, "mcp", "add-json") and not ran(calls, "plugin", "update") and b.sources() == ["plugin"],
              (b.user_cfg(), calls, p.stdout[-500:]))
        b.seed(mkts=GITHUB, plugins=old_plugin, mcp={"metacomputer": [CLI, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_MCP_REMOVE="1")
        check("remove fails: nothing changed (no add, no plugin update), exit 1",
              p.returncode == 1 and b.server() == CLI and not ran(calls, "mcp", "add") and not ran(calls, "plugin", "update"),
              (calls, p.stdout[-400:]))
        for fail in (False, True):
            b.seed(mkts=GITHUB, plugins=old_plugin)
            p, calls = b.install("--only-claude", **({"STUB_FAIL_UPDATE": "1"} if fail else {}))
            updated = (["plugin", "marketplace", "update", "metacomputer"] in calls
                       and ["plugin", "update", "metacomputer@metacomputer", "--scope", "user"] in calls)
            if not fail:
                check("an older GitHub copy with its own server: updated once the user-scope server is checked; one server, "
                      "exit 0", p.returncode == 0 and updated and b.sources() == ["user"]
                      and "updated: it no longer brings" in p.stdout
                      and calls.index(["plugin", "update", "metacomputer@metacomputer", "--scope", "user"])
                      > calls.index(["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"]), (calls, p.stdout[-500:]))
            else:
                check("…and when that update fails: both servers, it says the tools are listed twice and how to fix it, "
                      "exit 1", p.returncode == 1 and updated and b.sources() == ["user", "plugin"]
                      and "lists the tools twice" in p.stdout and "claude plugin update metacomputer@metacomputer" in p.stdout,
                      p.stdout[-500:])

        # --no-plugin (N2): the plugin, possibly what serves the tools now, is removed only after the server is checked.
        here = {"metacomputer": {"source": "directory", "path": LAB}}
        b.seed(mkts=GITHUB, plugins=old_plugin)
        p, calls = b.install("--only-claude", "--no-plugin", STUB_FAIL_MCP_ADD="1")
        check("--no-plugin whose add fails: the plugin (an older copy, the only server) stays, nothing uninstalled, exit 1",
              p.returncode == 1 and b.sources() == ["plugin"] and not ran(calls, "plugin", "uninstall")
              and "stays until the MCP server is registered" in p.stdout, (calls, p.stdout[-400:]))
        b.seed(mkts=GITHUB, plugins=old_plugin)
        p, calls = b.install("--only-claude", "--no-plugin")
        check("--no-plugin: the server is registered and checked first, then the plugin is uninstalled; one server",
              p.returncode == 0 and b.sources() == ["user"] and not b.plugins()
              and calls.index(["plugin", "uninstall", "metacomputer@metacomputer", "--scope", "user"])
              > calls.index(["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"]), (calls, p.stdout[-400:]))
        b.seed(mkts=here, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        p, calls = b.install("--only-claude", "--no-plugin", STUB_FAIL_PLUGIN_UNINSTALL="1")
        check("--no-plugin whose plugin uninstall fails: said (checked, not assumed), exit 1",
              p.returncode == 1 and "couldn't uninstall the plugin" in p.stdout and "metacomputer@metacomputer" in b.plugins()
              and b.registered(), p.stdout[-400:])
        b.install("--only-claude")
        p, _ = b.install("--uninstall", STUB_FAIL_PLUGIN_UNINSTALL="1")
        check("--uninstall whose plugin uninstall fails: said, exit 1", p.returncode == 1
              and "couldn't uninstall the plugin" in p.stdout and "Not everything was removed" in p.stderr, p.stdout[-400:])

        # An old server name (cua-linux, this checkout's legacy launcher) is retired only after the server is checked.
        legacy = {"cua-linux": [os.path.join(LAB, "bin", "claude-vc"), "mcp-lazy"]}
        b.seed(mkts=here, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}}, mcp=dict(legacy))
        p, calls = b.install("--only-claude", STUB_FAIL_MCP_ADD="1")
        check("an old server name while the add fails: kept (it may be what serves the tools), exit 1",
              p.returncode == 1 and "cua-linux" in b.user_cfg() and not ran(calls, "mcp", "remove"), (calls, p.stdout[-300:]))
        p, calls = b.install("--only-claude")
        check("…and once the server is registered and checked: removed, after it", p.returncode == 0
              and "cua-linux" not in b.user_cfg() and b.registered()
              and calls.index(["mcp", "remove", "cua-linux", "-s", "user"])
              > calls.index(["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"]), (calls, p.stdout[-300:]))
        b.seed(mkts=here, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}},
               mcp={"cua-linux": ["/opt/someone/else", "mcp-lazy"]})
        p, calls = b.install("--only-claude")
        check("an old server name that isn't this checkout's stays", p.returncode == 0 and "cua-linux" in b.user_cfg()
              and not ran(calls, "mcp", "remove"), calls)
    finally:
        b.close()


def test_plugin_list_failures():
    """Item 5, N4 and F3: `claude plugin list --json` that fails, isn't JSON, has another shape, a record without its id
    or scope, reports errors loading this plugin, or has an "enabled" that isn't true or false, is never read as "no
    server", nor as on or off: before the update (nothing updated, registered or installed, exit 1) or after it (no
    claim that it worked, exit 1)."""
    old_plugin = {"metacomputer@metacomputer": {"scope": "user", "enabled": True, "mcpServers": OLD_SRV}}
    b = Box()
    try:
        for bad in ("exit", "json", "shape", "records", "noscope", "errors", "noenabled", "strenabled"):
            b.seed(mkts=GITHUB, plugins=old_plugin)
            p, calls = b.install("--only-claude", STUB_PLUGIN_LIST=bad)
            check(f"plugin list {bad} before the update: no update, no claim the plugin brings no server, exit 1",
                  p.returncode == 1 and not ran(calls, "plugin", "update") and "no longer brings" not in p.stdout
                  and "couldn't read the installed plugins" in p.stdout, (calls, p.stdout[-400:]))
            if bad in ("errors", "noenabled", "strenabled"):     # F3: a record this can't read is an error, never on or off
                check(f"…{bad}: not taken for on or off: nothing installed, registered or changed", b.entry() is None
                      and not mutations(calls) and not ran(calls, "plugin", "install") and "turned off" not in p.stdout,
                      (calls, p.stdout[-300:]))
            for upd in ({}, {"STUB_FAIL_UPDATE": "1"}):
                b.seed(mkts=GITHUB, plugins=old_plugin)
                p, calls = b.install("--only-claude", STUB_PLUGIN_LIST=bad, STUB_PLUGIN_LIST_WHEN="after-update", **upd)
                check(f"plugin list {bad} after the update{' (which failed)' if upd else ''}: never reported as done, "
                      "exit 1", p.returncode == 1 and ran(calls, "plugin", "update") and "no longer brings" not in p.stdout
                      and "after updating" in p.stdout, p.stdout[-400:])
    finally:
        b.close()


def test_scopes():
    """Item 4: the user-scope server is read and changed as such. A local or project server named metacomputer in the
    folder install.sh runs in doesn't count as registered; it is reported and never changed, at install and uninstall."""
    b = Box()
    try:
        proj = os.path.join(b.t, "proj")
        os.makedirs(proj)
        mine = {"type": "stdio", "command": b.cmd, "args": ["mcp-lazy"], "env": {}}
        b.seed(local={proj: {"metacomputer": dict(mine)}}, project={proj: {"metacomputer": dict(mine)}})
        p, calls = b.install("--only-claude", cwd=proj)
        st = b.stub_state()["mcp"]
        rp = os.path.realpath(proj)
        check("a local and a project server with the same command don't count: the user-scope one is registered, "
              "the others are reported and left as they are",
              p.returncode == 0 and b.registered() and "already registered" not in p.stdout
              and "from its Local config" in p.stdout and st["local"][rp]["metacomputer"] == mine
              and st["project"][rp]["metacomputer"] == mine
              and all(c[:5] == ["mcp", "add", "-s", "user", "metacomputer"] for c in ran(calls, "mcp", "add"))
              and all("-s" in c and c[c.index("-s") + 1] == "user" for c in ran(calls, "mcp", "remove")),
              (p.stdout[-500:], st, calls))
        theirs = {"type": "stdio", "command": "/opt/elsewhere/bin/thing", "args": [], "env": {}}
        b.seed(mkts={"metacomputer": {"source": "directory", "path": LAB}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}},
               mcp={"metacomputer": [b.cmd, "mcp-lazy"]}, project={proj: {"metacomputer": dict(theirs)}})
        os.makedirs(os.path.dirname(b.cmd), exist_ok=True)
        if not os.path.islink(b.cmd):
            os.symlink(CLI, b.cmd)
        p, calls = b.install("--uninstall", cwd=proj)
        st = b.stub_state()["mcp"]
        check("uninstall where a project server shadows it: the user-scope one is removed, the project one stays and is "
              "reported", p.returncode == 0 and "metacomputer" not in st["user"]
              and st["project"][rp]["metacomputer"] == theirs and "from its Project config" in p.stdout
              and ["mcp", "remove", "metacomputer", "-s", "user"] in calls, (p.stdout[-500:], st))
        b.install("--only-claude")
        p, calls = b.install("--uninstall", STUB_FAIL_MCP_GET="1")
        check("uninstall whose lookup fails: stops before removing anything (links, plugin, server), exit 1",
              p.returncode == 1 and b.link(".local/bin/metacomputer") == CLI and "metacomputer@metacomputer" in b.plugins()
              and not mutations(calls) and "nothing was removed" in p.stdout + p.stderr, (p.stdout[-300:], p.stderr[-300:]))
    finally:
        b.close()


def old_layout_checkout(t):
    """A checkout as v0.4.4 had it for Claude Code: its plugin declares the MCP server (plugin.json's mcpServers).
    Only what install.sh's Claude Code step reads: install.sh, the agents' folders (Claude Code's claude_mcp.py), the
    command, the skill and the plugin."""
    co = os.path.join(t, "checkout")
    os.makedirs(co)
    shutil.copy2(os.path.join(LAB, "install.sh"), co)
    write(os.path.join(co, "bin", "metacomputer"), "#!/bin/sh\nexit 0\n", 0o755)
    os.makedirs(os.path.join(co, "lib"))
    shutil.copy2(os.path.join(LAB, "lib", "strictargs.py"), os.path.join(co, "lib"))       # the rules of its command lines
    os.makedirs(os.path.join(co, "scripts"), exist_ok=True)
    shutil.copy2(os.path.join(LAB, "scripts", "strictargs.sh"), os.path.join(co, "scripts"))
    for d in ("coding-agents", os.path.join("lib", "agentkit"),     # the agents' data and steps, which install.sh reads
              "guests", os.path.join("lib", "guestkit")):            # and the guests' (the default one's steps)
        shutil.copytree(os.path.join(LAB, d), os.path.join(co, d), ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(LAB, "skills", "metacomputer"), os.path.join(co, "skills", "metacomputer"))
    shutil.copytree(os.path.join(LAB, ".claude-plugin"), os.path.join(co, ".claude-plugin"))
    shutil.copytree(os.path.join(LAB, "plugin"), os.path.join(co, "plugin"))
    pj = os.path.join(co, "plugin", ".claude-plugin", "plugin.json")
    d = json.load(open(pj))
    d["mcpServers"] = OLD_SRV
    json.dump(d, open(pj, "w"), indent=2)
    return co


def test_update_from_plugin_server(real=False):
    """`metacomputer update` from an install whose plugin brought the MCP server: the checkout moves to this version
    (its plugin.json no longer declares one) and install.sh runs; afterwards the user-scope server is the only one."""
    tag = "real claude: " if real else ""
    b = Box(real)
    try:
        co = old_layout_checkout(b.t)
        if real:
            b.claude("plugin", "marketplace", "add", co)
            b.claude("plugin", "install", "metacomputer@metacomputer", "--scope", "user")
        else:
            b.seed(mkts={"metacomputer": {"source": "directory", "path": co}},
                   plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        os.makedirs(os.path.join(b.home, ".local", "bin"))
        os.symlink(os.path.join(co, "bin", "metacomputer"), b.cmd)
        check(tag + "before the update: the plugin's MCP server, no user-scope one", b.sources() == ["plugin"]
              and b.entry() is None, (b.plugin_servers(), b.entry()))
        # The update: the checkout moves to this version, then install.sh's agents step runs (update runs install.sh).
        shutil.copy2(os.path.join(LAB, "plugin", ".claude-plugin", "plugin.json"),
                     os.path.join(co, "plugin", ".claude-plugin", "plugin.json"))
        stamp = os.path.join(b.home, ".local", "share", "metacomputer", "installed.json")
        write(stamp, json.dumps({"version": "v0.4.4", "tag": "v0.4.4", "commit": "0" * 40, "checkout": co}))
        if not real:
            # F9: the registration fails (the update moved the checkout first, so the plugin's declaration is gone):
            # said plainly, with the line that fixes it and that update tries again; unfinished; nothing else removed.
            p, calls = b.install("--only-agents", "--no-codex", script=os.path.join(co, "install.sh"), STUB_FAIL_MCP_ADD="1")
            out = p.stdout + p.stderr
            check("the update whose registration fails: it says plainly that new Claude Code sessions have no "
                  "metacomputer tools until it's fixed, the exact line that fixes it, and that `metacomputer update` tries "
                  "again; recorded as unfinished (exit 1)", p.returncode == 1
                  and "metacomputer's tools are missing in new Claude Code sessions until this is fixed" in out
                  and "claude mcp add -s user metacomputer ~/.local/bin/metacomputer mcp-lazy" in out
                  and "metacomputer update tries this step again" in out
                  and json.load(open(stamp)).get("incomplete") == ["claude"], (out[-700:], json.load(open(stamp))))
            check("…and nothing else was removed: the marketplace, the plugin and the command stay; the add was the only "
                  "change tried", b.mkts() == {"metacomputer": co} and "metacomputer@metacomputer" in b.plugins()
                  and os.path.islink(b.cmd) and b.entry() is None
                  and all(c[:2] == ["mcp", "add"] for c in mutations(calls)) and ran(calls, "mcp", "add"),
                  (mutations(calls), b.mkts(), b.plugins()))
        p, _ = b.install("--only-agents", "--no-codex", script=os.path.join(co, "install.sh"))
        check(tag + "after: the plugin still installed, declaring no server; the user-scope server is "
              "~/.local/bin/metacomputer mcp-lazy: exactly one", p.returncode == 0 and "metacomputer@metacomputer" in b.plugins()
              and b.sources() == ["user"], (p.stdout[-600:], p.stderr[-300:], b.sources(), b.entry()))
        check(tag + "after: it says to restart Claude Code (or /mcp) to load the tools, and the record is cleared",
              "/mcp" in p.stdout and "added in this run" in p.stdout and "incomplete" not in json.load(open(stamp)),
              p.stdout[-300:])
        p, _ = b.install("--only-agents", "--no-codex", script=os.path.join(co, "install.sh"))
        check(tag + "a second run: already registered, still one server", p.returncode == 0
              and "already registered" in p.stdout and b.sources() == ["user"], p.stdout[-400:])
    finally:
        b.close()


def test_plugin_only_update():
    """Item 3: an install from v0.4.4 or earlier whose plugin was updated on its own (from GitHub) while the checkout
    kept its old installer, which relied on the plugin for the MCP server: no tools anywhere. The plugin's launcher
    says so and names `metacomputer update`, never the old checkout's install.sh; the skill says the same; and the
    install step of the update (the checkout's new install.sh) brings the tools back."""
    b = Box()
    try:
        co = old_layout_checkout(b.t)
        legacy = '#!/bin/bash\n# metacomputer install.sh from v0.4.4: the plugin brings the MCP server\necho "OLD INSTALL $*"\n'
        write(os.path.join(co, "install.sh"), legacy, 0o755)
        write(os.path.join(co, "bin", "metacomputer"), '#!/bin/sh\necho "CHECKOUT $*"\n', 0o755)
        os.makedirs(os.path.join(b.home, ".local", "bin"))
        os.symlink(os.path.join(co, "bin", "metacomputer"), b.cmd)
        # The plugin updated from GitHub: this version's copy, no mcpServers; no user-scope server.
        b.seed(mkts=GITHUB, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        cache = os.path.join(b.home, ".claude", "plugins", "cache", "metacomputer", "metacomputer", "new")
        shutil.copytree(os.path.join(LAB, "plugin"), cache)
        launcher = os.path.join(cache, "scripts", "metacomputer")
        check("plugin-only update: no tools anywhere (no plugin server, no user-scope one)", b.sources() == [], b.sources())
        for cmd in (["status"], ["agents"], []):
            p = run([launcher, *cmd], base_env(b.home))
            check(f"…the launcher's `metacomputer {' '.join(cmd)}` runs the checkout and says to run `metacomputer update`",
                  p.stdout.startswith("CHECKOUT") and "metacomputer update" in p.stderr and "install.sh" not in p.stderr
                  and "restart Claude Code" in p.stderr, p.stderr)
        p = run([launcher, "call", "list_windows", "{}"], base_env(b.home))
        check("…other commands just run, without the notice", p.stdout.strip() == "CHECKOUT call list_windows {}"
              and not p.stderr, p.stderr)
        skill = open(os.path.join(LAB, "skills", "metacomputer", "SKILL.md")).read()
        para = next((ln for ln in skill.splitlines() if "**No `mcp__metacomputer__*` tools?**" in ln), "")
        check("…the skill's no-tools step names `metacomputer update` for an older metacomputer, and no install.sh",
              "`metacomputer update`" in para and "install.sh" not in para and "metacomputer agents" in para, para)
        # The update moves the checkout to this version and runs its install.sh, which registers the server.
        shutil.copy2(os.path.join(LAB, "install.sh"), os.path.join(co, "install.sh"))
        p, _ = b.install("--yes", "--only-agents", "--no-codex", script=os.path.join(co, "install.sh"))
        check("…and the update's install step brings the tools back: the user-scope server, once",
              p.returncode == 0 and b.sources() == ["user"], (p.stdout[-500:], b.sources()))
        p = run([launcher, "status"], base_env(b.home))
        check("…after which the launcher says nothing more", p.stdout.startswith("CHECKOUT") and not p.stderr, p.stderr)
    finally:
        b.close()


TOKEN = "SYNTHETIC-TOKEN-4f9c2e71d0"      # a stand-in credential: must never reach the install's output


def test_no_secrets_in_output():
    """R2: a server that isn't metacomputer's is left exactly as it is, byte for byte, and described by its program's
    name and how many arguments it has, or its transport: a credential in an argument, a variable or a URL never
    reaches the output (at install, with --yes, at uninstall, and for a project server that shadows it)."""
    remote = {"type": "stdio", "command": "npx", "args": ["-y", "mcp-remote", f"https://mcp.example.invalid/mcp?token={TOKEN}"],
              "env": {}}
    b = Box()
    try:
        def clean(p, why):
            out = p.stdout + p.stderr
            check(f"{why}: the token in its arguments isn't in the output", TOKEN not in out, out[-600:])
            return out
        for extra in ((), ("--yes",)):
            b.seed(mcp={"metacomputer": dict(remote)})
            before = open(os.path.join(b.home, ".claude.json"), "rb").read()
            p, calls = b.install("--only-claude", *extra)
            out = clean(p, f"a server running npx mcp-remote URL?token=… ({' '.join(extra) or 'no terminal'})")
            check("…it's left exactly as it is (nothing removed or added), named by its program and how many arguments it "
                  "has, with the command to remove it yourself; exit 1", p.returncode == 1
                  and "npx with 3 arguments (not shown)" in out and "claude mcp remove metacomputer -s user" in out
                  and open(os.path.join(b.home, ".claude.json"), "rb").read() == before
                  and not ran(calls, "mcp", "remove") and not ran(calls, "mcp", "add") and not ran(calls, "mcp", "add-json"),
                  (calls, out[-500:]))
        b.seed(mkts={"metacomputer": {"source": "directory", "path": LAB}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}}, mcp={"metacomputer": dict(remote)})
        os.makedirs(os.path.dirname(b.cmd), exist_ok=True)
        if not os.path.islink(b.cmd):
            os.symlink(CLI, b.cmd)
        p, _ = b.install("--uninstall")
        out = clean(p, "--uninstall, with that server there")
        check("…it stays, said by its program's name", "stays: it runs npx with 3 arguments (not shown)" in out
              and b.user_cfg()["metacomputer"] == remote, out[-400:])
        keyed = {"type": "stdio", "command": "/opt/vendor/bin/server", "args": ["--key", TOKEN], "env": {"API_KEY": TOKEN}}
        b.seed(mcp={"metacomputer": dict(keyed)})
        for extra in ((), ("--yes",)):
            p, _ = b.install("--only-claude", *extra)
            out = clean(p, f"a server with the token in an argument and a variable ({' '.join(extra) or 'as is'})")
            check("…left as it is, named as server with variables of its own", p.returncode == 1
                  and "server with 2 arguments (not shown), with variables of its own" in out
                  and "/opt/vendor" not in out, out[-400:])
        proj = os.path.join(b.t, "proj")
        os.makedirs(proj)
        b.seed(project={proj: {"metacomputer": dict(remote)}})
        p, _ = b.install("--only-claude", cwd=proj)
        out = clean(p, "a project server with the token, shadowing the user-scope one")
        check("…reported by its scope and program, never changed", p.returncode == 0 and "from its Project config" in out
              and "it runs npx" in out and b.registered(), out[-400:])
    finally:
        b.close()


def test_switch_marketplace():
    """R1: another checkout's marketplace, whose older plugin is what serves the tools, is replaced only once the
    user-scope server is registered and read back. When the registration fails it stays, with its plugin and server."""
    b = Box()
    try:
        co = old_layout_checkout(b.t)
        b.seed(mkts={"metacomputer": {"source": "directory", "path": co}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        os.makedirs(os.path.dirname(b.cmd))
        os.symlink(os.path.join(co, "bin", "metacomputer"), b.cmd)
        check("another checkout's plugin brings the only server", b.sources() == ["plugin"], b.sources())
        p, calls = b.install("--only-claude", "--switch", STUB_FAIL_MCP_ADD="1")
        check("--only-claude --switch whose add fails: that checkout's marketplace and plugin stay (its server too), no "
              "marketplace removed or added, exit 1", p.returncode == 1 and b.mkts() == {"metacomputer": co}
              and "metacomputer@metacomputer" in b.plugins() and b.sources() == ["plugin"]
              and not ran(calls, "plugin", "marketplace", "remove") and not ran(calls, "plugin", "marketplace", "add")
              and "left in place until the MCP" in p.stdout, (b.sources(), calls, p.stdout[-500:]))
        p, calls = b.install("--only-claude", "--switch")
        check("…and when it can be registered: the server first, then that marketplace replaced by this one; one server",
              p.returncode == 0 and b.mkts() == {"metacomputer": LAB} and "metacomputer@metacomputer" in b.plugins()
              and b.sources() == ["user"]
              and calls.index(["plugin", "marketplace", "remove", "metacomputer"])
              > calls.index(["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"]), (calls, p.stdout[-500:]))
        b.seed(mkts={"metacomputer": {"source": "directory", "path": co}},
               plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}}, mcp={"metacomputer": [b.cmd, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_MKT_LIST="exit", STUB_MKT_LIST_WHEN="after-remove")
        check("…and when the marketplaces can't be read after removing that one: not reported as removed, exit 1",
              p.returncode == 1 and "removed the marketplace" not in p.stdout and "whether it's" in p.stdout
              and not ran(calls, "plugin", "marketplace", "add"), (calls, p.stdout[-400:]))
    finally:
        b.close()


def test_switch_reads_plugin_first():
    """F2 and F8: before another checkout's marketplace is switched, its plugin is read. One turned off stays off: no
    server is registered over it and the marketplace stays. One whose state can't be read stops the switch (nothing
    changed, exit 1). No message names that checkout's folder."""
    b = Box()
    try:
        co = old_layout_checkout(b.t)
        mkt = {"metacomputer": {"source": "directory", "path": co}}
        b.seed(mkts=mkt, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": False}})
        p, calls = b.install("--only-claude")
        out = p.stdout + p.stderr
        check("another checkout's plugin, turned off: left off, its marketplace stays, no server registered over it",
              p.returncode == 0 and b.mkts() == {"metacomputer": co}
              and b.plugins()["metacomputer@metacomputer"]["enabled"] is False and b.entry() is None
              and not mutations(calls) and not ran(calls, "plugin", "install") and "turned off; left so" in out
              and "isn't added either" in out and co not in out, (calls, out[-500:]))
        for bad in ("exit", "errors", "noenabled"):
            b.seed(mkts=mkt, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
            p, calls = b.install("--only-claude", STUB_PLUGIN_LIST=bad)
            out = p.stdout + p.stderr
            check(f"another checkout's marketplace, plugin list {bad}: no switch and no server (nothing changed), said, "
                  "exit 1", p.returncode == 1 and b.mkts() == {"metacomputer": co} and b.entry() is None
                  and not mutations(calls) and not ran(calls, "plugin", "marketplace", "add")
                  and "couldn't read the installed plugins" in out and co not in out, (calls, out[-500:]))
        b.seed(mkts=mkt, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
        p, calls = b.install("--only-claude")
        out = p.stdout + p.stderr
        check("…and switched (on): the messages say another checkout's, never its folder", p.returncode == 0
              and "which was another checkout's" in out and co not in out, out[-500:])
    finally:
        b.close()


def test_marketplace_location_unprinted():
    """F8: a marketplace named metacomputer from another source is refused by its name alone: its location (a "repo" or
    URL with a credential in it, whatever its source label says) never reaches the output, at install or uninstall."""
    for src in ({"source": "github", "repo": f"https://someone:{TOKEN}@git.example.invalid/x/metacomputer.git"},
                {"source": "git", "url": f"https://someone:{TOKEN}@git.example.invalid/x/metacomputer.git"},
                {"source": "url", "url": f"https://example.invalid/marketplace.json?token={TOKEN}"}):
        b = Box()
        try:
            b.seed(mkts={"metacomputer": dict(src)})
            p, _ = b.install("--only-claude")
            out = p.stdout + p.stderr
            check(f"a {src['source']}-labelled marketplace with a credential in its location: refused by name, the "
                  "credential isn't in the output", p.returncode == 0 and "NOT installed" in out and "from another source" in out
                  and TOKEN not in out and "example.invalid" not in out, out[-500:])
            b.seed(mkts={"metacomputer": dict(src)}, plugins={"metacomputer@metacomputer": {"scope": "user", "enabled": True}})
            p, _ = b.install("--uninstall")
            check("…nor at --uninstall", TOKEN not in p.stdout + p.stderr, (p.stdout + p.stderr)[-400:])
        finally:
            b.close()


def test_retirement_unknown():
    """R6: retirement goes by explicit present/absent/error answers. A plugin or marketplace list that can't be read,
    before or after an uninstall, is never taken for "gone": the plugin and marketplace stay, the run ends with exit
    status 1 (incomplete). An old server name whose owner can't be read isn't skipped as if it weren't there."""
    here = {"metacomputer": {"source": "directory", "path": LAB}}
    mine = {"metacomputer@metacomputer": {"scope": "user", "enabled": True}}
    b = Box()
    try:
        b.seed(mkts=here, plugins=mine)
        p, calls = b.install("--only-claude", "--no-plugin", STUB_PLUGIN_LIST="exit")
        check("--no-plugin whose plugin list fails from the start: no uninstall, the marketplace stays, said, exit 1",
              p.returncode == 1 and not ran(calls, "plugin", "uninstall") and not ran(calls, "plugin", "marketplace", "remove")
              and "metacomputer@metacomputer" in b.plugins() and "couldn't read" in p.stdout, (calls, p.stdout[-400:]))
        b.seed(mkts=here, plugins=mine)
        p, calls = b.install("--only-claude", "--no-plugin", STUB_FAIL_PLUGIN_UNINSTALL="1", STUB_PLUGIN_LIST="exit",
                             STUB_PLUGIN_LIST_WHEN="after-uninstall")
        check("--no-plugin whose uninstall fails and whose check after it can't be read: no claim it's gone, the "
              "marketplace stays, exit 1", p.returncode == 1 and "uninstalled the plugin" not in p.stdout
              and "whether it's gone is unknown" in p.stdout and not ran(calls, "plugin", "marketplace", "remove")
              and "metacomputer@metacomputer" in b.plugins() and b.mkts() == {"metacomputer": LAB}, p.stdout[-400:])
        for env in ({"STUB_PLUGIN_LIST": "exit"}, {"STUB_MKT_LIST": "exit"}, {"STUB_MKT_LIST": "shape"}):
            b.seed(mkts=here, plugins=mine)
            p, calls = b.install("--uninstall", **env)
            check(f"--uninstall with {env}: the plugin and marketplace stay, said, exit 1", p.returncode == 1
                  and not ran(calls, "plugin", "uninstall") and not ran(calls, "plugin", "marketplace", "remove")
                  and "metacomputer@metacomputer" in b.plugins() and "Not everything was removed" in p.stderr, p.stdout[-400:])
        b.seed(mkts=here, plugins=mine)
        p, calls = b.install("--uninstall", STUB_MKT_LIST="exit", STUB_MKT_LIST_WHEN="after-remove")
        check("--uninstall whose marketplace check after the removal can't be read: no claim it's gone, exit 1",
              p.returncode == 1 and "removed the marketplace" not in p.stdout and "whether it's gone is unknown" in p.stdout,
              p.stdout[-400:])
        b.seed(mkts=here, plugins=mine, mcp={"cua-linux": [os.path.join(LAB, "bin", "claude-vc"), "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_MCP_GET_FOR="cua-linux")
        check("an old server name whose lookup fails: kept, said, not counted as done (exit 1)", p.returncode == 1
              and "cua-linux" in b.user_cfg() and b.registered() and not ran(calls, "mcp", "remove")
              and "couldn't read the old MCP server name cua-linux" in p.stdout, (calls, p.stdout[-400:]))
    finally:
        b.close()


def test_incomplete_marker():
    """R7, F4 and F5: --only-claude and --only-agents record a Claude Code step that didn't finish in installed.json's
    "incomplete" (so `metacomputer update` runs the install again: test_update), and a run whose step finishes clears it;
    the rest of the record stays as it was. Without a record, none is made (update installs then anyway). It's recorded
    right after Claude Code's step, before Codex's (which could stop the run). A run that doesn't set Claude Code up (no
    claude command on PATH, --no-claude) leaves an unfinished one recorded, and a full install's last step goes by the
    same rule."""
    b = Box()
    try:
        stamp = os.path.join(b.home, ".local", "share", "metacomputer", "installed.json")
        p, _ = b.install("--only-claude", STUB_FAIL_MCP_ADD="1")
        check("no installed.json: a failed --only-claude makes none", p.returncode == 1 and not os.path.exists(stamp))
        base = {"version": "v0.4.4", "tag": "v0.4.4", "commit": "0" * 40, "checkout": LAB, "incomplete": ["codex"]}
        write(stamp, json.dumps(base))
        p, _ = b.install("--only-claude", STUB_FAIL_MCP_ADD="1")
        got = json.load(open(stamp))
        check("--only-claude that fails: recorded as incomplete, the rest kept", p.returncode == 1
              and got == dict(base, incomplete=["codex", "claude"]), got)
        p, _ = b.install("--only-claude")
        got = json.load(open(stamp))
        check("…and the next run that finishes clears it", p.returncode == 0 and got == base, got)
        for args in (("--only-agents", "--no-codex"), ("--only-claude",)):
            write(stamp, json.dumps(dict(base, incomplete=[])))
            p, _ = b.install(*args, STUB_FAIL_MCP_GET="1")
            got = json.load(open(stamp))
            check(f"{' '.join(args)} whose lookup fails: recorded as incomplete", p.returncode == 1
                  and got.get("incomplete") == ["claude"], (got, p.stdout[-300:]))
            p, _ = b.install(*args)
            got = json.load(open(stamp))
            check("…cleared once it finishes", p.returncode == 0 and "incomplete" not in got, got)

        # F4: Claude Code's step fails, then Codex's stops the run (a file where its skills folder goes): already recorded.
        write(stamp, json.dumps(dict(base, incomplete=[])))
        codex = os.path.join(b.bin, "codex")
        write(codex, '#!/bin/sh\ncase "$1 $2" in "mcp get") echo "No MCP server named \'metacomputer\'" >&2; exit 1 ;; esac\nexit 0\n', 0o755)
        write(os.path.join(b.home, ".agents"), "a file where Codex's skills folder goes\n")
        try:
            r = subprocess.run([os.path.join(LAB, "install.sh"), "--only-agents", "--codex"], env=dict(b.env, STUB_FAIL_MCP_GET="1"),
                               capture_output=True, text=True, timeout=300, cwd=b.work, stdin=subprocess.DEVNULL)
        finally:
            os.remove(codex)
            os.remove(os.path.join(b.home, ".agents"))
        got = json.load(open(stamp))
        check("a Claude Code step that fails, then a Codex step that stops the run: recorded before Codex's step ran",
              r.returncode != 0 and "install: stopped" in r.stderr and got.get("incomplete") == ["claude"], (got, r.stderr[-400:]))

        # F5: not set up this run (no claude command on PATH, --no-claude): an unfinished one stays recorded.
        noclaude = {"PATH": f"{os.path.dirname(os.path.realpath(sys.executable))}:/usr/bin:/bin"}
        for args, env in ((("--only-agents", "--no-codex"), noclaude), (("--only-claude",), noclaude),
                          (("--only-agents", "--no-claude", "--no-codex"), {})):
            write(stamp, json.dumps(dict(base, incomplete=["claude"])))
            p, _ = b.install(*args, **env)
            got = json.load(open(stamp))
            check(f"{' '.join(args)}{' with no claude command on PATH' if env else ''}: Claude Code isn't set up, so its "
                  "unfinished step stays recorded", got.get("incomplete") == ["claude"], (got, p.stdout[-300:]))
        # A full install's last step (install_incomplete, run here on its own): the same rule.
        src = open(os.path.join(LAB, "install.sh")).read()

        def fn(name):
            i = src.index(f"\n{name}() {{")
            return src[i:src.index("\n}\n", i) + 3]
        more = next(ln for ln in open(os.path.join(LAB, "lib", "agentkit", "agents.sh")).read().splitlines()
                    if ln.startswith("MC_AGENT_FLAGS=")) + "\n"     # the agents' flags (lib/agentkit/agents.sh)
        script = ("set -Eeuo pipefail\ntrap 'echo ERR-TRAP >&2' ERR\n" + more + fn("agent_upper") + fn("agent_var")
                  + fn("stamp_incomplete") + fn("install_incomplete") + 'printf "[%s]" "$(install_incomplete)"\n')
        # (CLAUDE_FAILED, CLAUDE_TRIED, CODEX_FAILED, CODEX_TRIED), and the other agents' (FAILED, TRIED): each agent by
        # the same rule
        for recorded, state, others, want in (
                (["claude"], (0, 0, 0, 1), {}, "claude"), (["claude"], (0, 1, 0, 1), {}, ""),
                ([], (1, 1, 0, 1), {}, "claude"), ([], (0, 0, 0, 0), {}, ""), (["codex"], (0, 1, 0, 0), {}, "codex"),
                (["codex"], (0, 1, 0, 1), {}, ""), ([], (1, 1, 1, 1), {}, "claude,codex"),
                (["claude", "codex"], (0, 0, 0, 0), {}, "claude,codex"),
                (["gemini"], (0, 1, 0, 1), {}, "gemini"), (["gemini"], (0, 1, 0, 1), {"GEMINI": (0, 1)}, ""),
                ([], (0, 1, 0, 1), {"OPENCLAW": (1, 1), "HERMES": (0, 1)}, "openclaw"),
                (["hermes", "codex"], (0, 1, 0, 0), {"GEMINI": (1, 1)}, "codex,hermes,gemini")):
            write(stamp, json.dumps(dict(base, incomplete=recorded)))
            env = dict({"HOME": b.home, "PATH": noclaude["PATH"]},
                       **dict(zip(("CLAUDE_FAILED", "CLAUDE_TRIED", "CODEX_FAILED", "CODEX_TRIED"), map(str, state))))
            for a in ("OPENCLAW", "HERMES", "GEMINI"):
                f, t = others.get(a, (0, 0))
                env.update({f"{a}_FAILED": str(f), f"{a}_TRIED": str(t)})
            r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, env=env)
            check(f"full install's record: earlier {recorded}, this run {state} {others} -> {want or 'nothing'}",
                  r.stdout == f"[{want}]" and "ERR-TRAP" not in r.stderr, (r.stdout, r.stderr))
        check("…and the full install records what install_incomplete says", 'incomplete="$(install_incomplete)"' in src
              and 'MCOMP_INSTALL_INCOMPLETE="$incomplete"' in src)
    finally:
        b.close()


def install_pty(b, args, prompt, before_answer, answer, timeout=120):
    """install.sh at a terminal (a pty): when PROMPT appears, BEFORE_ANSWER() runs, then ANSWER is typed."""
    import fcntl, pty, select, termios, time
    master, slave = pty.openpty()

    def pre():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    if os.path.exists(b.log):
        os.remove(b.log)
    p = subprocess.Popen([os.path.join(LAB, "install.sh"), *args], env=b.env, cwd=b.work, stdin=slave, stdout=slave,
                         stderr=slave, preexec_fn=pre, close_fds=True)
    os.close(slave)
    out, done, end = b"", False, time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.5)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if not done and prompt.encode() in out:
                done = True
                before_answer()
                os.write(master, answer.encode())
        elif p.poll() is not None:
            break
    if p.poll() is None:
        p.kill()
    p.wait()
    os.close(master)
    calls = [json.loads(x) for x in open(b.log)] if os.path.exists(b.log) else []
    return p.returncode, out.decode(errors="replace"), calls


def test_entry_changed():
    """R3: metacomputer's own entry is classified from two reads of the configuration around `claude mcp get`, and read
    again right before it's removed: a change in between (another Claude Code adding a variable, while it was read or
    while you answered) leaves it as it is, exit 1."""
    b = Box()
    try:
        b.seed(mcp={"metacomputer": [CLI, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_MUTATE_ON_GET="1")
        check("a variable added while `claude mcp get` reads it: not classified (\"changed while it was being read\"), "
              "nothing removed or added, exit 1", p.returncode == 1 and "changed while it was being read" in p.stdout
              and not ran(calls, "mcp", "remove") and not ran(calls, "mcp", "add")
              and b.user_cfg()["metacomputer"].get("env") == {"ADDED_ELSEWHERE": "1"}, (calls, p.stdout[-400:]))
        other = other_checkout(b.t)
        theirs = {"type": "stdio", "command": os.path.join(other, "bin", "metacomputer"), "args": ["mcp-lazy"], "env": {}}
        b.seed(mcp={"metacomputer": dict(theirs)})

        def another_claude():
            cfg_path = os.path.join(b.home, ".claude.json")
            cfg = json.load(open(cfg_path))
            cfg["mcpServers"]["metacomputer"]["env"] = {"ADDED_ELSEWHERE": "1"}
            json.dump(cfg, open(cfg_path, "w"))
        rc, out, calls = install_pty(b, ["--only-claude"], "Point it at this one?", another_claude, "y\n")
        check("a yes to moving another checkout's registration here, but the entry changed while you answered: left as it "
              "is (the change kept), nothing removed, exit 1", rc == 1 and "changed since it was read" in out
              and not ran(calls, "mcp", "remove")
              and b.user_cfg()["metacomputer"] == dict(theirs, env={"ADDED_ELSEWHERE": "1"}), (calls, out[-500:]))
        b.seed(mcp={"metacomputer": dict(theirs)})
        rc, out, calls = install_pty(b, ["--only-claude"], "Point it at this one?", lambda: None, "y\n")
        check("…and unchanged: moved here", rc == 0 and b.registered() and ran(calls, "mcp", "remove"), out[-400:])
    finally:
        b.close()


def changing_python(b):
    """A python3 first on PATH that, when install.sh reads an entry again right before removing it (user-recheck), first
    plays another Claude Code adding a variable to the user-scope entry metacomputer; anything else it just runs."""
    shim = os.path.join(b.bin, "python3")
    write(shim, "#!/bin/sh\n"
                'case " $* " in *" user-recheck "*) "%s" -c \'import json, os; p = os.path.join(os.environ["HOME"], ".claude.json"); '
                'c = json.load(open(p)); c["mcpServers"]["metacomputer"]["env"] = {"ADDED_ELSEWHERE": "1"}; '
                'json.dump(c, open(p, "w"))\' ;; esac\nexec "%s" "$@"\n' % (sys.executable, sys.executable), 0o755)
    return shim


def test_uninstall_server_first():
    """F6 and F11: --uninstall removes metacomputer's own server, read again and checked, before the command it runs.
    When the entry changed since it was read, or its removal can't be confirmed, the server stays and so does the
    command (~/.local/bin/metacomputer and mcomp), so it never runs a program that's gone; exit 1. A registration that
    stays because it isn't metacomputer's keeps the command too when it runs it."""
    b = Box()
    try:
        b.install("--only-claude")
        shim = changing_python(b)
        try:
            p, calls = b.install("--uninstall")
        finally:
            os.remove(shim)
        check("--uninstall where the entry changes right before its removal: the server stays (the change kept), and so "
              "does the command it runs; said, exit 1", p.returncode == 1 and "changed since it was read" in p.stdout
              and not ran(calls, "mcp", "remove") and b.user_cfg()["metacomputer"].get("env") == {"ADDED_ELSEWHERE": "1"}
              and b.link(".local/bin/metacomputer") == CLI and b.link(".local/bin/mcomp") == CLI
              and "kept" in p.stdout, (calls, p.stdout[-500:]))
        p, calls = b.install("--uninstall", STUB_FAIL_MCP_REMOVE="1")
        check("--uninstall whose removal doesn't take: the server and the command stay, exit 1", p.returncode == 1
              and "metacomputer" in b.user_cfg() and b.link(".local/bin/metacomputer") == CLI, p.stdout[-400:])
        p, calls = b.install("--uninstall")
        check("…and when it can be removed: the server, then the command", p.returncode == 0 and not b.user_cfg()
              and b.link(".local/bin/metacomputer") is None and b.link(".local/bin/mcomp") is None, p.stdout[-400:])
        # F11: an entry that stays because it isn't metacomputer's own, and runs the command link: the links stay too.
        b.install("--only-claude")
        custom = {"type": "stdio", "command": b.cmd, "args": ["--vm", "other", "mcp-lazy"], "env": {}}
        b.claude("mcp", "remove", "metacomputer", "-s", "user")
        b.add_user(custom)
        p, calls = b.install("--uninstall")
        check("--uninstall with a registration of yours that runs ~/.local/bin/metacomputer --vm other mcp-lazy: it stays, "
              "and so do the command links it runs (said); exit 0", p.returncode == 0
              and b.user_cfg()["metacomputer"] == custom and b.link(".local/bin/metacomputer") == CLI
              and b.link(".local/bin/mcomp") == CLI and "kept" in p.stdout and not ran(calls, "mcp", "remove"),
              (calls, p.stdout[-500:]))
    finally:
        b.close()


def test_owned_replace_lookup_fails():
    """F1: once metacomputer's own registration (here an older path of this checkout's) is removed, the add always
    runs, also when the lookup after the removal fails; it's then read back. When that read can't confirm it, the run
    says so with the exact command that adds it, and the step counts as unfinished."""
    legacy = os.path.join(LAB, "bin", "claude-vc")
    b = Box()
    try:
        b.seed(mcp={"metacomputer": [legacy, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_GET_AFTER_REMOVE="once")
        check("an older path of this checkout's, the lookup after its removal failing once: the add still runs, and the "
              "read-back confirms it (exit 0)", p.returncode == 0 and b.registered()
              and calls.index(["mcp", "add", "-s", "user", "metacomputer", b.cmd, "mcp-lazy"])
              > calls.index(["mcp", "remove", "metacomputer", "-s", "user"]), (calls, p.stdout[-500:]))
        b.seed(mcp={"metacomputer": [legacy, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_GET_AFTER_REMOVE="always")
        check("…every lookup after it failing: the add still runs; the run says whether it's there is unknown, gives the "
              "exact command that adds it, and fails (exit 1)", p.returncode == 1 and b.registered()
              and ran(calls, "mcp", "add") and "whether it's there is unknown" in p.stdout
              and "claude mcp add -s user metacomputer ~/.local/bin/metacomputer mcp-lazy" in p.stdout
              and "was left as it is" not in p.stdout, (calls, p.stdout[-500:]))
        b.seed(mcp={"metacomputer": [legacy, "mcp-lazy"]})
        p, calls = b.install("--only-claude", STUB_FAIL_MCP_ADD="1")
        check("…an add that fails after the removal: the server is missing, said plainly, with the command; exit 1",
              p.returncode == 1 and "metacomputer" not in b.user_cfg() and "has no MCP server metacomputer now" in p.stdout
              and "claude mcp add -s user metacomputer ~/.local/bin/metacomputer mcp-lazy" in p.stdout, p.stdout[-500:])
    finally:
        b.close()


def test_claude_mcp_unit():
    """coding-agents/claude-code/claude_mcp.py on its own: the configuration file Claude Code picks (R4), a byte-order mark (R5), the read
    right before a removal (R3) and the words for a server that isn't metacomputer's (R2)."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import registry as agent_registry
    claude_mcp = agent_registry.module("claude-code", "claude_mcp")
    t = tempfile.mkdtemp(prefix="mcomp-cmcp-")
    try:
        def fresh(name):
            home = os.path.join(t, name)
            os.makedirs(os.path.join(home, ".claude"))
            return home, os.path.join(home, ".claude", ".config.json"), os.path.join(home, ".claude.json")
        full = json.dumps({"mcpServers": {"probe": {"type": "stdio", "command": "/bin/echo", "args": [], "env": {}}}})
        cases = (("only .claude.json", None, full, "modern"),
                 ("a populated legacy .config.json and no .claude.json", full, None, "legacy"),
                 ("an empty legacy file beside a populated .claude.json", "", full, "modern"),
                 ("a folder named .config.json beside a populated .claude.json", "dir", full, "modern"),
                 ("both populated", full, full, "legacy"),
                 ("a populated legacy file and an empty .claude.json", full, "", "legacy"),
                 ("an empty read-only legacy file and no .claude.json", "ro", None, "modern"),
                 ("an empty writable legacy file and no .claude.json", "", None, "legacy"),
                 ("a dangling link named .config.json", "dangling", full, "modern"))
        for i, (why, legacy, modern, want) in enumerate(cases):
            home, lp, mp = fresh(f"h{i}")
            if legacy == "dir":
                os.makedirs(lp)
            elif legacy == "dangling":
                os.symlink(os.path.join(t, "nowhere.json"), lp)
            elif legacy == "ro":
                write(lp, "", 0o444)
            elif legacy is not None:
                write(lp, legacy)
            if modern is not None:
                write(mp, modern)
            got = claude_mcp.config_path({"HOME": home})
            check(f"config file: {why} -> {want}", got == (lp if want == "legacy" else mp), got)
            if want == "modern" and modern:
                servers, why_not = claude_mcp.read_servers({"HOME": home})
                check(f"…and it's read from there ({why})", servers is not None and "probe" in servers, why_not)
        home, lp, mp = fresh("cfgdir")
        cfg = os.path.join(t, "cfg")
        check("CLAUDE_CONFIG_DIR: its .claude.json", claude_mcp.config_path({"HOME": home, "CLAUDE_CONFIG_DIR": cfg})
              == os.path.join(cfg, ".claude.json"))
        write(os.path.join(cfg, ".config.json"), full)
        check("…or its .config.json, when that's the legacy file in use",
              claude_mcp.config_path({"HOME": home, "CLAUDE_CONFIG_DIR": cfg}) == os.path.join(cfg, ".config.json"))
        check("CLAUDE_CODE_CUSTOM_OAUTH_URL: .claude-custom-oauth.json, as Claude Code names it",
              claude_mcp.config_path({"HOME": home, "CLAUDE_CODE_CUSTOM_OAUTH_URL": "https://x.invalid"})
              == os.path.join(home, ".claude-custom-oauth.json"))

        home, lp, mp = fresh("bom")
        with open(mp, "w", encoding="utf-8-sig") as f:
            f.write(full)
        servers, why_not = claude_mcp.read_servers({"HOME": home})
        check("a configuration that starts with a UTF-8 byte-order mark is read (Claude Code reads it)",
              servers is not None and "probe" in servers, why_not)

        home, lp, mp = fresh("recheck")
        e = {"type": "stdio", "command": "/bin/echo", "args": ["a b"], "env": {}}
        write(mp, json.dumps({"mcpServers": {"probe": e}}))
        env = {"HOME": home}
        d = claude_mcp.digest(e)
        got = claude_mcp.recheck("probe", d, env)
        check("the read before a removal: the same entry -> same (and nothing of the entry in its answer)", got == "same", got)
        write(mp, json.dumps({"mcpServers": {"probe": dict(e, env={"K": "v"})}}))
        check("…a variable added since -> changed", claude_mcp.recheck("probe", d, env) == "changed")
        write(mp, json.dumps({"mcpServers": {}}))
        check("…gone -> changed", claude_mcp.recheck("probe", d, env) == "changed")
        write(mp, "{not json")
        check("…unreadable -> error", claude_mcp.recheck("probe", d, env).startswith("error" + claude_mcp.US))

        res = {"kind": "stdio", "entry": {"command": "/opt/x/bin/npx", "args": ["mcp-remote", f"https://h.invalid/?t={TOKEN}"],
                                          "env": {"K": TOKEN}}}
        w = claude_mcp.words(res, env, "foreign")
        check("words for someone else's server: its program, how many arguments, that it has variables; no value",
              w == "npx with 2 arguments (not shown), with variables of its own" and TOKEN not in w, w)
        res = {"kind": "stdio", "entry": {"command": f"/opt/{TOKEN}/bin/{TOKEN}-{TOKEN}", "args": []}}
        w = claude_mcp.words(res, env, "foreign")
        check("…a program name that's more than a plain word isn't printed either", TOKEN not in w
              and w == "a local command, without arguments", w)
        w = claude_mcp.words({"kind": "http", "entry": {"type": "http", "url": f"https://h.invalid/?t={TOKEN}"}}, env, "foreign")
        check("…an HTTP server: its transport only", w == "an MCP server of type http, not a local command", w)
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_config_choice_real():
    """R4 and R5 against the real `claude` (a throwaway HOME and CLAUDE_CONFIG_DIR): for each arrangement of the legacy
    `.config.json` and `.claude.json`, the file claude_mcp reads is the one Claude Code uses (`claude mcp get` shows that
    file's server), and a byte-order mark doesn't stop either of them."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import registry as agent_registry
    claude_mcp = agent_registry.module("claude-code", "claude_mcp")
    entry = lambda c: {"type": "stdio", "command": c, "args": ["probe"], "env": {}}
    for why, legacy, modern, want in (
            ("an empty legacy file beside a populated .claude.json", "", entry("/bin/echo"), "/bin/echo"),
            ("a folder named .config.json beside a populated .claude.json", "dir", entry("/bin/echo"), "/bin/echo"),
            ("both populated", entry("/bin/cat"), entry("/bin/echo"), "/bin/cat"),
            (".claude.json with a byte-order mark", None, entry("/bin/echo"), "/bin/echo")):
        b = Box(real=True)
        try:
            cfg = b.env["CLAUDE_CONFIG_DIR"]
            os.makedirs(cfg, exist_ok=True)
            lp, mp = os.path.join(cfg, ".config.json"), os.path.join(cfg, ".claude.json")
            if legacy == "dir":
                os.makedirs(lp)
            elif legacy == "":
                write(lp, "")
            elif legacy is not None:
                write(lp, json.dumps({"mcpServers": {"probe": legacy}}))
            with open(mp, "w", encoding="utf-8-sig" if legacy is None else "utf-8") as f:
                f.write(json.dumps({"mcpServers": {"probe": modern}}))
            p = b.claude("mcp", "get", "probe")
            shown_cmd = next((ln.split(":", 1)[1].strip() for ln in p.stdout.splitlines() if ln.startswith("  Command:")), None)
            res = claude_mcp.user_entry(os.path.join(b.bin, "claude"), "probe", dict(b.env, PATH=b.env["PATH"]))
            check(f"real claude: {why}: Claude Code and claude_mcp read the same file",
                  shown_cmd == want and res["kind"] == "stdio" and res["entry"]["command"] == want,
                  (shown_cmd, res.get("why"), p.stderr[-200:]))
        finally:
            b.close()


# --- the two tool-name prefixes -----------------------------------------------------------------
def test_prefixes():
    skill = open(os.path.join(LAB, "skills", "metacomputer", "SKILL.md")).read()
    pack = open(os.path.join(LAB, ".claude", "skills", "cua-driver", "SKILL.md")).read()
    check("the skill names both prefixes and says to use the one the tool list shows",
          "`mcp__metacomputer__*`" in skill and f"`{PLUGIN_PREFIX}*`" in skill and "prefix your tool list shows" in skill)
    check("the driver pack names both prefixes (description and note)", pack.count(PLUGIN_PREFIX + "*") >= 2)
    sys.path.insert(0, os.path.join(LAB, "bench"))
    import metrics  # noqa: E402
    import bench  # noqa: E402
    check("bench metrics: both prefixes count as metacomputer tools",
          metrics.mcp_tool("mcp__metacomputer__click") == "click" and metrics.mcp_tool(PLUGIN_PREFIX + "zoom") == "zoom"
          and metrics.mcp_tool("mcp__other__click") is None)
    args, _ = bench.hooks("claude").args(bench, {"prompt": "x"}, {"shell": "allow", "budget": 1, "model": "m", "effort": ""}, "cfg.json")
    allowed = args[args.index("--allowedTools") + 1:]
    check("bench sessions allow both servers' tools",
          "mcp__metacomputer" in allowed and "mcp__plugin_metacomputer_metacomputer" in allowed, allowed)
    t = tempfile.mkdtemp(prefix="mcomp-plugin-")
    try:
        run_file = os.path.join(t, "run.jsonl")
        evs = [{"type": "assistant", "message": {"content": [
                   {"type": "tool_use", "id": "1", "name": PLUGIN_PREFIX + "run_steps", "input": {"steps": [{"click": {}}]}},
                   {"type": "tool_use", "id": "2", "name": "mcp__metacomputer__get_window_state", "input": {"include_screenshot": False}}]}},
               {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "1", "content": "ok"},
                                                         {"type": "tool_result", "tool_use_id": "2", "content": "ok"}]}},
               {"type": "result", "result": "done", "num_turns": 2}]
        with open(run_file, "w") as f:
            f.write("\n".join(json.dumps(e) for e in evs) + "\n")
        subprocess.run([sys.executable, os.path.join(LAB, "tests", "skill", "analyze.py"), run_file],
                       capture_output=True, text=True, timeout=60)
        summ = json.load(open(os.path.join(t, "run.summary.json")))
        st = summ.get("structural") or {}
        check("skill-test analyzer: counts the plugin's calls with the others",
              summ.get("mcp_tools") == ["run_steps", "get_window_state"] and st.get("run_steps") == 1
              and st.get("reads_tree_only") == 1 and st.get("steps_by_name") == 1, json.dumps(summ)[:400])
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- Codex's marketplace and OpenAI's plugin directory ---------------------------------------------------------------
def openai_sources_copy(lab):
    """A copy, at lab, of the files the OpenAI package and the plugins are made from (with the builders, their command
    lines' rules, the agents' channel files and the registry), its links kept as links: lab."""
    for rel in ("scripts/build-openai-plugin.py", "scripts/sync-plugin.py", "get.sh", "LICENSE",
                "THIRD_PARTY_NOTICES.md", "gemini-extension.json", "server.json",   # (channel files sync-plugin writes)
                "lib/strictargs.py"):   # (their command lines' rules)
        os.makedirs(os.path.dirname(os.path.join(lab, rel)), exist_ok=True)
        shutil.copy2(os.path.join(LAB, rel), os.path.join(lab, rel))
    for rel in ("plugin", "agent-plugin", ".agents", "cursor-plugin", ".cursor-plugin", ".claude-plugin",
                "skills/metacomputer", ".claude/skills/cua-driver", "coding-agents",
                "lib/agentkit"):   # (the agents' channel files, the listing's words, the registry)
        shutil.copytree(os.path.join(LAB, rel), os.path.join(lab, rel), symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    return lab


def test_codex_openai():
    """The same plugin/ folder for Codex (.agents/plugins/marketplace.json and plugin/.codex-plugin/plugin.json, which
    scripts/sync-plugin.py writes: the --check above covers them) and its package for OpenAI's plugin directory
    (scripts/build-openai-plugin.py): skills only, Desktop only; the learn skill in place of the old command; the
    launcher in Codex's plugin cache."""
    mkt = json.load(open(os.path.join(LAB, ".agents", "plugins", "marketplace.json")))
    codex = json.load(open(os.path.join(LAB, "plugin", ".codex-plugin", "plugin.json")))
    claude = json.load(open(os.path.join(LAB, "plugin", ".claude-plugin", "plugin.json")))
    entry = (mkt.get("plugins") or [{}])[0]
    check("Codex marketplace: metacomputer, one plugin at ./plugin (a local source from the repository's root), "
          "available, authenticated on install", mkt.get("name") == "metacomputer" and len(mkt["plugins"]) == 1
          and entry.get("name") == codex.get("name") == claude.get("name") == "metacomputer"
          and entry.get("source") == {"source": "local", "path": "./plugin"}
          and entry.get("policy") == {"installation": "AVAILABLE", "authentication": "ON_INSTALL"}, mkt)
    paths = [codex["skills"]] if isinstance(codex.get("skills"), str) else list(codex.get("skills") or [])
    paths += [codex["interface"].get("composerIcon"), codex["interface"].get("logo")]
    check("Codex's manifest names both skill folders (its list replaces the default skills/), and its paths start with "
          "./ and are in plugin/", codex.get("skills") == ["./skills/", "./.claude/skills/"]
          and all(isinstance(x, str) and x.startswith("./") and ".." not in x
                  and os.path.exists(os.path.join(LAB, "plugin", x[2:])) for x in paths), paths)
    check("Codex's manifest declares no MCP server, hooks, apps or commands, and no version (as Claude Code's)",
          not {"mcpServers", "hooks", "apps", "commands", "version"} & set(codex), sorted(codex))
    check("Codex's manifest speaks of the agent, not Claude", "Claude" not in json.dumps(codex), codex.get("description"))
    learn_md = os.path.join(LAB, "plugin", "skills", "learn", "SKILL.md")
    text = open(learn_md).read() if os.path.isfile(learn_md) else ""
    fm = text.split("---")[1] if text.startswith("---") else ""
    check("/metacomputer:learn is a skill (plugin/skills/learn): named learn, a quoted one-line description, the old "
          "command gone", re.search(r"^name: learn$", fm, re.M) and re.search(r'^description: ".+"$', fm, re.M)
          and not os.path.exists(os.path.join(LAB, "plugin", "commands")), fm[:300])
    allowed = re.search(r"^allowed-tools: (.*)$", fm, re.M)
    check("...it may run only learn report, list and review without asking (in Claude Code), and has no $ARGUMENTS "
          "(Codex doesn't fill it)", allowed and set(re.findall(r"Bash\(([^)]*)\)", allowed.group(1))) == {
              "~/.local/bin/metacomputer learn report:*", "~/.local/bin/metacomputer learn list:*",
              "~/.local/bin/metacomputer learn review:*"} and "$ARGUMENTS" not in text, allowed and allowed.group(1))
    check("...and approves only the IDs the user names", "with exactly the IDs the user named" in text)
    skills_text = "".join(open(os.path.join(LAB, "skills", "metacomputer", f)).read()
                          for f in os.listdir(os.path.join(LAB, "skills", "metacomputer")))
    check("the skills speak of the agent where they meant any agent ('this file says Claude' is gone)",
          "this file says Claude" not in skills_text and "What Claude does" not in skills_text
          and "tell Claude to carry on" not in skills_text, None)
    # The OpenAI package
    build = os.path.join(LAB, "scripts", "build-openai-plugin.py")
    p = subprocess.run([sys.executable, build, "--check"], capture_output=True, text=True, timeout=120)
    check("build-openai-plugin.py --check: the package builds and passes its checks", p.returncode == 0,
          p.stdout + p.stderr)
    # Their sources are regular files only: a linked skill folder, a linked icon (or license, or notices) would bring
    # in what it points to, so the package build and sync-plugin's check refuse each (in a copy of the files they read).
    t = tempfile.mkdtemp(prefix="mcomp-openai-links-")
    try:
        lab = openai_sources_copy(os.path.join(t, "lab"))
        outside = os.path.join(t, "outside")
        os.makedirs(outside)

        def both():
            return [subprocess.run([sys.executable, os.path.join(lab, "scripts", x), "--check"], capture_output=True,
                                   text=True, timeout=120) for x in ("build-openai-plugin.py", "sync-plugin.py")]
        ok = both()
        check("(a copy of the files the package and the plugins are made from builds and checks clean)",
              [r.returncode for r in ok] == [0, 0], [r.stdout[-300:] + r.stderr[-300:] for r in ok])
        for what, rel in (("a linked icon", "plugin/icon.png"), ("a linked skills folder", "plugin/skills/learn"),
                          ("a linked license", "plugin/LICENSE")):
            src, away = os.path.join(lab, rel), os.path.join(outside, os.path.basename(rel))
            os.rename(src, away)
            os.symlink(away, src)
            code = ("import importlib.util, sys\nspec = importlib.util.spec_from_file_location('b', sys.argv[1])\n"
                    "b = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(b)\n"
                    "try:\n    b.contents('1.0.0')\n    print('PACKAGED')\nexcept SystemExit as e:\n    print(e)\n")
            try:
                got = both()
                own = subprocess.run([sys.executable, "-c", code, os.path.join(lab, "scripts", "build-openai-plugin.py")],
                                     capture_output=True, text=True, timeout=120)
            finally:
                os.remove(src)
                os.rename(away, src)
            check(f"{what} ({rel}) is refused by build-openai-plugin.py --check and by sync-plugin.py --check, and by "
                  "the package's own reading of its sources (nothing is packaged from it)",
                  [r.returncode for r in got] == [1, 1] and "is a link" in got[0].stdout + got[0].stderr
                  and "is a link" in got[1].stdout + got[1].stderr and "is a link" in own.stdout
                  and "PACKAGED" not in own.stdout,
                  [(r.returncode, (r.stdout + r.stderr)[-300:]) for r in got] + [own.stdout[-200:] + own.stderr[-200:]])
    finally:
        shutil.rmtree(t, ignore_errors=True)
    t = tempfile.mkdtemp(prefix="mcomp-openai-")
    try:
        a, b = os.path.join(t, "a.zip"), os.path.join(t, "b.zip")
        for out in (a, b):
            r = subprocess.run([sys.executable, build, "--out", out, "--version", "9.8.7"], capture_output=True, text=True,
                               timeout=120)
            check(f"(the build of {os.path.basename(out)} succeeds, with only warnings on stderr)", built_cleanly(r),
                  (r.returncode, r.stderr[-400:]))
        z = zipfile.ZipFile(a)
        names = z.namelist()
        m = json.loads(z.read("metacomputer/.codex-plugin/plugin.json"))
        check("the same sources make the same ZIP", os.path.isfile(a) and open(a, "rb").read() == open(b, "rb").read())
        check("one folder, metacomputer/, with the manifest, the skills metacomputer, learn and cua-driver, the icon, the "
              "license and the notices, and nothing else (no launcher, get.sh or commands)",
              {n.split("/", 1)[0] for n in names} == {"metacomputer"}
              and {n.split("/")[2] for n in names if n.startswith("metacomputer/skills/")} == {"metacomputer", "learn",
                                                                                               "cua-driver"}
              and {n.split("/")[1] for n in names} == {".codex-plugin", "skills", "assets", "LICENSE",
                                                       "THIRD_PARTY_NOTICES.md"}, sorted(set(n.split("/")[1] for n in names)))
        check("its manifest: the version given, skills ./skills/, requires_local_executor true (Desktop only), the icon "
              "under assets/, no MCP server", m.get("version") == "9.8.7" and m.get("skills") == "./skills/"
              and m.get("requires_local_executor") is True and m["interface"]["logo"] == "./assets/icon.png"
              and "mcpServers" not in m, m)
        urls = {k: m["interface"].get(k) for k in ("websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL")}
        check("...and all four listing URLs, https: the website, support, Metavert's privacy policy and terms of service",
              urls["privacyPolicyURL"] == "https://www.metavert.io/privacy-policy"
              and urls["termsOfServiceURL"] == "https://www.metavert.io/terms-of-service"
              and all(isinstance(v, str) and v.startswith("https://") for v in urls.values()), urls)
        check("every entry a regular file", all(((i.external_attr >> 16) & 0o170000) == 0o100000 for i in z.infolist()))
        pack = z.read("metacomputer/skills/cua-driver/SKILL.md").decode()
        check("the driver pack's links point at ../metacomputer/ in the package", "../../../skills/metacomputer/" not in pack
              and "../metacomputer/" in pack)
        same = all(z.read(f"metacomputer/skills/metacomputer/{f}") == open(os.path.join(LAB, "skills", "metacomputer", f), "rb").read()
                   for f in os.listdir(os.path.join(LAB, "skills", "metacomputer")))
        check("the metacomputer skill in it is the repository's, byte for byte", same)
        # What its checks refuse: a link to nothing, a skill named otherwise, a long description, no
        # requires_local_executor, a link entry
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_openai", build)
        bo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bo)

        def broken(change):
            buf = io.BytesIO()
            with zipfile.ZipFile(a) as src, zipfile.ZipFile(buf, "w") as dst:
                for i in src.infolist():
                    data = change(i, src.read(i))
                    if data is not None:
                        dst.writestr(i, data)
            return bo.problems(buf.getvalue())

        def edit(name, f):
            return lambda i, d: f(d) if i.filename == name else d
        sk = "metacomputer/skills/learn/SKILL.md"
        cases = {
            "a link to nothing": edit(sk, lambda d: d + b"\nSee [this](NOWHERE.md).\n"),
            "a skill named otherwise": edit(sk, lambda d: d.replace(b"name: learn", b"name: other")),
            "a description over 1,024 characters": edit(sk, lambda d: d.replace(b'description: "', b'description: "' + b"x" * 1100)),
            "no requires_local_executor": edit("metacomputer/.codex-plugin/plugin.json",
                                               lambda d: d.replace(b'"requires_local_executor": true', b'"requires_local_executor": false')),
        }
        for what, change in cases.items():
            check(f"its checks refuse {what}", broken(change), what)
        link = zipfile.ZipInfo("metacomputer/skills/learn/evil.md")
        link.external_attr = (0o120777) << 16
        buf = io.BytesIO()
        with zipfile.ZipFile(a) as src, zipfile.ZipFile(buf, "w") as dst:
            for i in src.infolist():
                dst.writestr(i, src.read(i))
            dst.writestr(link, "/etc/passwd")
        check("...and a link entry", any("not a regular file" in x for x in bo.problems(buf.getvalue())))
        # The launcher in Codex's plugin cache: it hands over, and with nothing set up runs only its own get.sh
        home = os.path.join(t, "home")
        root = os.path.join(home, ".codex", "plugins", "cache", "metacomputer", "metacomputer", "local")
        cached = os.path.join(root, "scripts", "metacomputer")
        os.makedirs(os.path.dirname(cached))
        shutil.copy2(PLUGIN_CLI, cached)
        write(os.path.join(root, "get.sh"), '#!/bin/bash\necho "GET.SH RAN $*"\n')
        p = run([cached, "setup", "--no-antigravity"], base_env(home))
        check("a copy in Codex's plugin cache (~/.codex/plugins/cache), nothing set up: setup runs its own get.sh with "
              "--confirm, --no-antigravity passed on", p.returncode == 0 and "GET.SH RAN --confirm --no-antigravity" in p.stdout,
              p.stdout + p.stderr)
        alt = os.path.join(t, "cx", "plugins", "cache", "m", "local", "scripts", "metacomputer")
        os.makedirs(os.path.dirname(alt))
        shutil.copy2(PLUGIN_CLI, alt)
        fake = os.path.join(t, "checkout", "bin", "metacomputer")
        write(fake, '#!/bin/bash\necho "CHECKOUT $*"\n', 0o755)
        local = os.path.join(home, ".local", "bin", "metacomputer")
        os.makedirs(os.path.dirname(local))
        os.symlink(fake, local)
        p = run([alt, "where"], base_env(home, CODEX_HOME=os.path.join(t, "cx")))
        check("a copy under $CODEX_HOME/plugins/cache hands over to ~/.local/bin/metacomputer", p.stdout.strip() == "CHECKOUT where",
              p.stdout + p.stderr)
        os.remove(local)
        os.symlink(alt, local)
        p = run([cached, "who"], base_env(home, CODEX_HOME=os.path.join(t, "cx")))
        check("...and never to a copy inside Codex's plugin cache (no loop)", p.returncode == 1 and " setup" in p.stderr,
              p.stdout + p.stderr)
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- OpenAI's plugin directory: the package with the MCP server (build-openai-plugin.py --mcp) -----------------------
# The builder whose skills-only ZIP the current one must still make, byte for byte (the --mcp variant came after it):
# move it on only with a change meant to change that ZIP.
PLAIN_BASE = "27ebc4ac44c7fac63f36b001f4a22df3ef96311b"
MCP_ENTRY = {"type": "stdio", "command": "./bin/metacomputer", "args": ["mcp-lazy"], "cwd": "."}


def built_cleanly(r):
    """Whether a build-openai-plugin.py run (a CompletedProcess) succeeded with nothing on stderr but its warnings."""
    return r.returncode == 0 and all(line.startswith("build-openai-plugin: warning") for line in r.stderr.splitlines())


def zip_variant(zbytes, edit=None, drop=(), add=(), mode=None):
    """A copy of the ZIP zbytes: entries in drop left out, edit[name](bytes) for an entry's new bytes, mode[name] its
    new mode bits (0o100644...), and add's (name, bytes) appended as regular files (0644)."""
    import warnings
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zbytes)) as src, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst, \
            warnings.catch_warnings():
        warnings.simplefilter("ignore")                 # (a duplicate name, on purpose)
        for i in src.infolist():
            if i.filename in drop:
                continue
            data = src.read(i)
            if edit and i.filename in edit:
                data = edit[i.filename](data)
            if mode and i.filename in mode:
                i.external_attr = mode[i.filename] << 16
            dst.writestr(i, data)
        for name, data in add:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.external_attr, info.create_system = 0o100644 << 16, 3
            dst.writestr(info, data)
    return buf.getvalue()


def json_edit(f):
    """An edit (for zip_variant) of a JSON entry: f changes the loaded value in place."""
    def edit(data):
        d = json.loads(data)
        f(d)
        return (json.dumps(d, indent=2) + "\n").encode()
    return edit


def test_openai_mcp():
    """The MCP variant of the OpenAI package: the skills-only package's entries plus .mcp.json (one local stdio server,
    the package's launcher running mcp-lazy in the plugin's folder) and bin/metacomputer (agent-plugin's launcher, byte
    for byte, 0755 whatever the checkout's modes), the manifest naming .mcp.json; the skills-only ZIP unchanged, byte
    for byte, from the builder before it; the launcher run as the host runs the declaration; and --check's rules on
    broken variants."""
    print("OpenAI's package with the MCP server (scripts/build-openai-plugin.py --mcp)")
    build = os.path.join(LAB, "scripts", "build-openai-plugin.py")
    p = subprocess.run([sys.executable, build, "--check", "--mcp"], capture_output=True, text=True, timeout=120)
    check("build-openai-plugin.py --check --mcp: the MCP package builds and passes its checks, and says what it can't "
          "check", p.returncode == 0 and "the OpenAI MCP package" in p.stdout and "not checked here:" in p.stdout,
          p.stdout + p.stderr)
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_openai_mcp", build)
    bo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bo)
    launcher_src = open(os.path.join(LAB, "agent-plugin", "bin", "metacomputer"), "rb").read()
    t = tempfile.mkdtemp(prefix="mcomp-openai-mcp-")
    try:
        a, b, plain = (os.path.join(t, x) for x in ("a.zip", "b.zip", "plain.zip"))
        for out, extra in ((a, ["--mcp"]), (b, ["--mcp"]), (plain, [])):
            r = subprocess.run([sys.executable, build, *extra, "--out", out, "--version", "9.8.7"], capture_output=True,
                               text=True, timeout=120)
            check(f"(the build {' '.join(extra + ['--out', os.path.basename(out)])} succeeds, with only warnings on "
                  "stderr)", built_cleanly(r), (r.returncode, r.stderr[-400:]))
        data, pdata = open(a, "rb").read(), open(plain, "rb").read()
        check("the same sources make the same MCP ZIP", data == open(b, "rb").read())
        z, zp = zipfile.ZipFile(a), zipfile.ZipFile(plain)
        names, pnames = z.namelist(), zp.namelist()
        check("its entries: the skills-only package's, in their order, with .mcp.json after the manifest and "
              "bin/metacomputer last, and nothing else", names == [pnames[0], "metacomputer/.mcp.json"] + pnames[1:]
              + ["metacomputer/bin/metacomputer"], names)
        check("...each of the skills-only package's but the manifest byte for byte the same",
              all(z.read(n) == zp.read(n) for n in pnames[1:]))
        info = z.getinfo("metacomputer/bin/metacomputer")
        check("the launcher is agent-plugin's bin/metacomputer byte for byte (cursor-plugin's copy is the same), a "
              "regular file at 0755; every other entry a regular file at 0644, from a Unix system",
              z.read(info) == launcher_src == open(os.path.join(LAB, "cursor-plugin", "bin", "metacomputer"), "rb").read()
              and info.external_attr >> 16 == 0o100755
              and all(i.external_attr >> 16 == 0o100644 for i in z.infolist() if i is not info)
              and all(i.create_system == 3 for i in z.infolist()), [(i.filename, oct(i.external_attr >> 16))
                                                                     for i in z.infolist()][-3:])
        m = json.loads(z.read("metacomputer/.codex-plugin/plugin.json"))
        mp = json.loads(zp.read("metacomputer/.codex-plugin/plugin.json"))
        rest = json.loads(json.dumps(m))
        rest.pop("mcpServers", None)
        rest["description"] = mp["description"]
        rest["interface"]["longDescription"] = mp["interface"]["longDescription"]
        check("its manifest: the skills-only one with \"mcpServers\": \"./.mcp.json\" right after skills, and the "
              "version given, requires_local_executor true (Desktop only)", m.get("mcpServers") == "./.mcp.json"
              and list(m).index("mcpServers") == list(m).index("skills") + 1 and rest == mp and list(rest) == list(mp)
              and m["version"] == "9.8.7" and m["requires_local_executor"] is True, list(m))
        check("...its own description: the plugin brings metacomputer's MCP tools, and metacomputer must be installed "
              "(not the skills-only one's \"adds the MCP tools to your agent\"), at most 1,024 characters",
              "This plugin brings metacomputer's MCP tools" in m["description"] and "metacomputer installed" in m["description"]
              and "adds the MCP tools" not in m["description"] and "adds the MCP tools" in mp["description"]
              and len(m["description"]) <= 1024, m["description"])
        long = m["interface"]["longDescription"]
        check("...and a long description that says it connects metacomputer's MCP tools (the skills-only one says "
              "\"These skills\")", "connects your agent to metacomputer's MCP tools" in long and "These skills" not in long
              and "These skills" in mp["interface"]["longDescription"] and len(long) <= 4000, long[-300:])
        cfg = json.loads(z.read("metacomputer/.mcp.json"))
        check("the server declaration (.mcp.json): one server, metacomputer, a local stdio entry: the package's "
              "./bin/metacomputer with mcp-lazy, in the plugin's folder (cwd \".\")",
              cfg == {"mcpServers": {"metacomputer": MCP_ENTRY}}, cfg)
        # The declaration run as a host runs it: the package unpacked where Codex installs a plugin, the command
        # started in its cwd (the plugin's folder) with its arguments
        root = os.path.join(t, "home", ".codex", "plugins", "cache", "openai", "metacomputer", "9.8.7")
        for i in z.infolist():
            dest = os.path.join(root, i.filename.split("/", 1)[1])
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(z.read(i))
            os.chmod(dest, (i.external_attr >> 16) & 0o777)
        entry = cfg["mcpServers"]["metacomputer"]
        argv = [os.path.normpath(os.path.join(root, entry["cwd"], entry["command"]))] + entry["args"]
        home = os.path.join(t, "home")
        p = subprocess.run(argv, cwd=os.path.join(root, entry["cwd"]), env=base_env(home), capture_output=True,
                           text=True, timeout=30)
        check("...run as declared with nothing set up on the Mac: it says how to set metacomputer up and exits 1, "
              "running nothing", p.returncode == 1 and "isn't set up on this Mac" in p.stderr and "get.sh" in p.stderr
              and not p.stdout, (p.returncode, p.stdout, p.stderr))
        co = os.path.join(t, "checkout")
        write(os.path.join(co, "install.sh"), "")
        write(os.path.join(co, "bin", "metacomputer"), '#!/bin/bash\necho "CHECKOUT $* in $PWD"\n', 0o755)
        os.makedirs(os.path.join(home, ".local", "bin"))
        os.symlink(os.path.join(co, "bin", "metacomputer"), os.path.join(home, ".local", "bin", "metacomputer"))
        p = subprocess.run(argv, cwd=os.path.join(root, entry["cwd"]), env=base_env(home), capture_output=True,
                           text=True, timeout=30)
        check("...and with metacomputer installed (~/.local/bin/metacomputer, a checkout's): it runs that one's "
              "mcp-lazy", p.returncode == 0 and p.stdout.startswith("CHECKOUT mcp-lazy in "), (p.returncode, p.stdout,
                                                                                                 p.stderr))
        # The skills-only ZIP: what the builder before the MCP variant made, byte for byte, from the same sources
        src = subprocess.run(["git", "-C", LAB, "show", f"{PLAIN_BASE}:scripts/build-openai-plugin.py"],
                             capture_output=True, text=True)
        shallow = subprocess.run(["git", "-C", LAB, "rev-parse", "--is-shallow-repository"], capture_output=True,
                                 text=True).stdout.strip() == "true"
        if src.returncode != 0 and shallow:
            print(f"SKIP the skills-only ZIP against the builder at {PLAIN_BASE[:8]} (a shallow clone without it)")
        elif src.returncode != 0:
            check(f"the builder at {PLAIN_BASE[:8]} (before --mcp) is in this clone's history, to compare the skills-only "
                  "ZIP with (only a shallow clone may lack it)", False, src.stderr.strip()[-300:])
        else:
            import types
            base = types.ModuleType("build_openai_base")
            base.__file__ = build                       # (it finds the checkout from its own path)
            exec(compile(src.stdout, build, "exec"), base.__dict__)
            check(f"the skills-only ZIP is unchanged: byte for byte what the builder at {PLAIN_BASE[:8]} (before --mcp) "
                  "makes from the same sources", base.build("9.8.7") == pdata == bo.build("9.8.7")
                  and bo.build("9.8.7", mcp=False) == pdata)
        # --check's rules, on broken variants of the MCP ZIP
        check("(its checks find nothing in the MCP ZIP, as it's built)", bo.problems(data, mcp=True) == [],
              bo.problems(data, mcp=True))
        man, mcpj, sk = "metacomputer/.codex-plugin/plugin.json", "metacomputer/.mcp.json", "metacomputer/skills/learn/SKILL.md"
        server = lambda f: {mcpj: json_edit(lambda d: f(d["mcpServers"]["metacomputer"]))}    # noqa: E731
        listing = lambda f: {man: json_edit(lambda d: f(d["interface"]))}                     # noqa: E731
        png = z.read("metacomputer/assets/icon.png")
        cases = [
            ("no .mcp.json", dict(drop={mcpj}), "no .mcp.json"),
            ("a manifest that doesn't name it", dict(edit={man: json_edit(lambda d: d.pop("mcpServers"))}),
             "mcpServers isn't ./.mcp.json"),
            ("a second server", dict(edit={mcpj: json_edit(lambda d: d["mcpServers"].update(other=dict(MCP_ENTRY)))}),
             "declares 2 servers"),
            ("a remote server's URL", dict(edit=server(lambda e: e.update(url="https://example.com/mcp"))), "has url"),
            ("headers", dict(edit=server(lambda e: e.update(headers={"Authorization": "Bearer x"}))), "has headers"),
            ("an environment", dict(edit=server(lambda e: e.update(env={"K": "v"}))), "has env"),
            ("a type other than stdio", dict(edit=server(lambda e: e.update(type="streamable-http"))),
             "isn't a stdio server"),
            ("a command outside the package", dict(edit=server(lambda e: e.update(command="../bin/metacomputer"))),
             "isn't a ./ path inside the package"),
            ("an absolute command", dict(edit=server(lambda e: e.update(command="/bin/sh"))),
             "isn't a ./ path inside the package"),
            ("a command that isn't in the package", dict(edit=server(lambda e: e.update(command="./bin/nothing"))),
             "isn't a file in the package"),
            ("a ${PLUGIN_ROOT} placeholder (not expanded in .mcp.json)",
             dict(edit=server(lambda e: e.update(cwd="${PLUGIN_ROOT}"))), "placeholder"),
            ("another cwd", dict(edit=server(lambda e: e.update(cwd="./skills"))), "cwd isn't"),
            ("args that aren't strings", dict(edit=server(lambda e: e.update(args=[1]))), "args isn't a list of strings"),
            ("a client secret", dict(edit=server(lambda e: e.update(clientSecret="s"))), "holds mcpServers.metacomputer"
                                                                                        ".clientSecret"),
            ("a launcher that isn't executable", dict(mode={"metacomputer/bin/metacomputer": 0o100644}),
             "bin/metacomputer: its mode is 644, not 755"),
            ("an executable skill file", dict(mode={sk: 0o100755}), "skills/learn/SKILL.md: its mode is 755, not 644"),
            ("a launcher that isn't a script", dict(edit={"metacomputer/bin/metacomputer": lambda d: b"echo hi\n"}),
             "isn't a script"),
            ("hooks", dict(add=[("metacomputer/hooks/hooks.json", b"{}")]), "a hooks/ folder"),
            ("an .app.json", dict(add=[("metacomputer/.app.json", b"{}")]), "an .app.json"),
            ("apps in the manifest", dict(edit={man: json_edit(lambda d: d.update(apps="./.app.json"))}), "declares apps"),
            ("a second manifest", dict(add=[("metacomputer/plugin.json", b"{}")]), "a second manifest, plugin.json"),
            ("a portable mcp.json beside it", dict(add=[("metacomputer/mcp.json", b"{}")]), "a root mcp.json"),
            ("no requires_local_executor", dict(edit={man: json_edit(lambda d: d.pop("requires_local_executor"))}),
             "requires_local_executor isn't true"),
            ("a listing URL missing", dict(edit=listing(lambda i: i.pop("supportURL"))), "supportURL is missing"),
            ("an http listing URL", dict(edit=listing(lambda i: i.update(websiteURL="http://example.com"))),
             "websiteURL isn't an https URL"),
            ("a URL with credentials", dict(edit=listing(lambda i: i.update(supportURL="https://u:p@example.com/"))),
             "supportURL has credentials"),
            ("a display name over 30 characters", dict(edit=listing(lambda i: i.update(displayName="m" * 31))),
             "displayName is longer than 30"),
            ("a short description on two lines", dict(edit=listing(lambda i: i.update(shortDescription="a\nb"))),
             "shortDescription isn't one line"),
            ("an unknown category", dict(edit=listing(lambda i: i.update(category="Tools"))), "category isn't one of"),
            ("too many capabilities", dict(edit=listing(lambda i: i.update(capabilities=["x"] * 21))),
             "capabilities isn't a list of at most 20"),
            ("a starter prompt with an @mention", dict(edit=listing(lambda i: i.update(defaultPrompt=["Ask @metacomputer"]))),
             "@mention"),
            ("a brand color without contrast", dict(edit=listing(lambda i: i.update(brandColor="#FFFFFE"))),
             "brandColor has less than 2:1 contrast"),
            ("an icon that isn't square", dict(edit={"metacomputer/assets/icon.png": lambda d: d[:16] + struct_pack_wh(d, 1)}),
             "interface.logo isn't square"),
            ("an icon path outside", dict(edit=listing(lambda i: i.update(logo="../icon.png"))), "logo doesn't start with ./"),
            ("an icon of another format than its name", dict(edit={"metacomputer/assets/icon.png": lambda d: b"GIF89a" + d}),
             "isn't the format its extension names"),
            ("an uppercase plugin name", dict(edit={man: json_edit(lambda d: d.update(name="Metacomputer"))}),
             "isn't lowercase letters"),
            ("a version that isn't semantic", dict(edit={man: json_edit(lambda d: d.update(version="1.0"))}),
             "no semantic version"),
            ("a description over 1,024 characters", dict(edit={man: json_edit(lambda d: d.update(description="x" * 1025))}),
             "the plugin's description is longer than 1,024"),
            ("over 25 keywords", dict(edit={man: json_edit(lambda d: d.update(keywords=["k"] * 26))}),
             "keywords isn't a list of at most 25"),
            ("reviewer credentials in the manifest",
             dict(edit={man: json_edit(lambda d: d.update(extensions={"com.openai": {"review": {"test_credentials": "x"}}}))}),
             "holds extensions.com.openai.review.test_credentials"),
            ("a review case without its prompt",
             dict(edit={man: json_edit(lambda d: d.update(extensions={"com.openai": {"review": {"test_cases": {
                 "negative": [{"description": "x"}]}}}}))}), "review test case negative[0] lacks"),
            ("an onboarding skill that isn't in the package",
             dict(edit={man: json_edit(lambda d: d.update(extensions={"com.openai": {
                 "onboardingSkill": "./skills/setup/SKILL.md"}}))}), "onboardingSkill isn't"),
            ("a country code that isn't one",
             dict(edit={man: json_edit(lambda d: d.update(extensions={"com.openai": {"publication": {"countries": ["us"]}}}))}),
             "publication.countries isn't"),
            ("a translated subtitle over 30 characters",
             dict(edit={man: json_edit(lambda d: d.update(extensions={"com.openai": {"publication": {"translations": {
                 "fr-FR": {"subtitle": "x" * 31}}}}}))}), "publication.translations.fr-FR"),
        ] + [   # the OpenAI extension's fields of the wrong shape: each a problem, never a crash or a pass
            (f"a com.openai {what}", dict(edit={man: json_edit(lambda d, x=ext: d.update(extensions={"com.openai": x}))}),
             want) for what, ext, want in (
                ("review that isn't an object", {"review": "x"}, "review isn't an object"),
                ("review.test_cases that isn't an object", {"review": {"test_cases": []}},
                 "review.test_cases isn't an object"),
                ("test-case side that's a number", {"review": {"test_cases": {"positive": 5}}},
                 "review.test_cases.positive isn't a list"),
                ("test-case side that's an object", {"review": {"test_cases": {"negative": {"prompt": "p"}}}},
                 "review.test_cases.negative isn't a list"),
                ("publication that isn't an object", {"publication": []}, "publication isn't an object"),
                ("translations that aren't an object", {"publication": {"translations": ["fr-FR"]}},
                 "publication.translations isn't an object"),
                ("translation that's an empty list", {"publication": {"translations": {"fr-FR": []}}},
                 "publication.translations.'fr-FR' isn't a locale with an object"),
                ("translation that's an empty string", {"publication": {"translations": {"de-DE": ""}}},
                 "publication.translations.'de-DE' isn't a locale with an object"))
        ] + [
            ("two entries that fold to one", dict(add=[("metacomputer/skills/learn/skill.md", b"x")]),
             "one after case and Unicode folding"),
            ("an entry twice", dict(add=[("metacomputer/LICENSE", b"x")]), "an entry twice"),
            ("an empty path segment", dict(add=[("metacomputer/skills//x.md", b"x")]), "malformed"),
            ("a file that is also a folder", dict(add=[("metacomputer/LICENSE/x", b"x")]), "a file and a folder"),
            ("a skill nested in another", dict(add=[("metacomputer/skills/learn/sub/SKILL.md", b"---\nname: sub\n---\nx")]),
             "a skill nested below another"),
            ("a skill named as another", dict(edit={sk: lambda d: d.replace(b"name: learn", b"name: metacomputer")}),
             "named 'metacomputer', not its folder's name"),
        ]
        for what, how, want in cases:
            got = bo.problems(zip_variant(data, **how), mcp=True)
            check(f"--check --mcp's rules refuse {what}", any(want in x for x in got), (want, got))
        nulls = {"review": {"test_cases": None}, "publication": {"translations": None, "countries": ["US", "GB"]}}
        got = bo.problems(zip_variant(data, edit={man: json_edit(lambda d: d.update(extensions={"com.openai": nulls}))}),
                          mcp=True)
        check("...and take what the docs allow: test_cases and translations null, countries in uppercase", got == [], got)
        # The icons' headers: an SVG's size is its width and height when it gives both, else its viewBox's, held to
        # 48-4096 px as a raster is; JPEG fill bytes before a marker; a PNG header cut short
        svg = lambda attrs: f'<svg xmlns="http://www.w3.org/2000/svg" {attrs}><rect/></svg>'.encode()  # noqa: E731
        svgs = {
            'viewBox="0 0 24 24" width="64" height="64"': None,         # drawn at 64 px: its viewBox is only its units
            'viewBox="0 0 512 512"': None,
            'viewBox="0 0 24 24"': "is smaller than 48 px",
            'width="5000" height="5000"': "is larger than 4096 px",
            'viewBox="0 0 8192 8192"': "is larger than 4096 px",
            'viewBox="0 0 64 64" width="64px" height="64px"': "aren't plain numbers",
            'width="64" height="48"': "isn't square",
        }
        got = {a: bo.image_problem("icon.svg", svg(a)) for a in svgs}
        check("an SVG icon's size: width and height when both are given (a 24-unit viewBox drawn at 64 px is taken), else "
              "the viewBox; under 48 or over 4096 px refused, as for a raster; units refused",
              all((got[a] is None) if want is None else (got[a] and want in got[a]) for a, want in svgs.items()), got)
        sof = b"\xc0\x00\x11\x08" + struct_pack_hw(48, 64) + b"\x03" + b"\x00" * 9
        check("a JPEG's size is read past 0xFF fill bytes before its frame marker", bo.jpeg_size(b"\xff\xd8\xff" + sof)
              == (64, 48) and bo.jpeg_size(b"\xff\xd8\xff\xff\xff" + sof) == (64, 48)
              and bo.jpeg_size(b"\xff\xd8" + b"\xff" * 40) is None, bo.jpeg_size(b"\xff\xd8\xff\xff\xff" + sof))
        # The launcher's mode is the builder's contract: still 0755 when .mcp.json is missing or can't be read (only that
        # is reported), and a declared command must be 0755 too
        for what, how in (("missing", dict(drop={mcpj})), ("unreadable", dict(edit={mcpj: lambda d: b"{"}))):
            got = bo.problems(zip_variant(data, **how), mcp=True)
            check(f"a .mcp.json that's {what} is reported, and the launcher's 0755 isn't (the spec names it)",
                  any(".mcp.json" in x for x in got) and not any("its mode is" in x for x in got), got)
        got = bo.problems(zip_variant(data, edit=server(lambda e: e.update(command="./LICENSE"))), mcp=True)
        check("...a command declared in it is held to 0755 (and must be a script)", any("LICENSE: its mode is 644, not 755"
              in x for x in got) and any("isn't a script" in x for x in got), got)
        # Members over the limits aren't decompressed: one over 100 MiB (here, the limit made small) is reported and
        # never read; an archive over 512 MiB unpacked is reported with nothing in it read
        reads, real_read = [], zipfile.ZipFile.read

        def counting_read(self, name, pwd=None):
            reads.append(getattr(name, "filename", name))
            return real_read(self, name, pwd)
        limits = bo.MAX_MEMBER, bo.MAX_UNPACKED
        zipfile.ZipFile.read = counting_read
        try:
            bo.MAX_MEMBER = 30000
            got_member, read_member = bo.problems(data, mcp=True), list(reads)
            bo.MAX_MEMBER, bo.MAX_UNPACKED = limits[0], 300000
            del reads[:]
            got_total, read_total = bo.problems(data, mcp=True), list(reads)
        finally:
            zipfile.ZipFile.read = real_read
            bo.MAX_MEMBER, bo.MAX_UNPACKED = limits
        big = [i.filename for i in z.infolist() if i.file_size > 30000]
        check("an entry over the member limit is reported and not read; an archive over the unpacked limit is reported "
              "and nothing in it is read", big and all(any(f"over 100 MiB: {n}" in x for x in got_member) for n in big)
              and not set(big) & set(read_member) and read_member and any("512 MiB unpacked" in x for x in got_total)
              and read_total == [], (big, read_member[:3], got_total, read_total[:3]))
        short = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x30"
        check("a PNG header cut short (16-23 bytes) is unreadable, not a crash",
              all(bo.png_size(short[:n]) is None for n in range(16, 24))
              and "can't be read" in (bo.image_problem("icon.png", short) or ""), bo.image_problem("icon.png", short))
        got = bo.problems(data)
        check("...the skills-only rules refuse the MCP ZIP (mcpServers, .mcp.json, an executable entry), and the MCP "
              "rules the skills-only ZIP (no .mcp.json)", any("declares mcpServers" in x for x in got)
              and any("an .mcp.json in a skills-only package" in x for x in got) and any("its mode is 755" in x for x in got)
              and any("no .mcp.json" in x for x in bo.problems(pdata, mcp=True)), got)
        warned = bo.findings(zip_variant(data, add=[("metacomputer/skills/stray.md", b"x")]), mcp=True)[1]
        check("...and what the portal only ignores or adjusts is a warning, not a problem (a file directly under "
              "skills/; the driver pack's metadata)", any("directly under skills/" in w for w in warned)
              and any("metadata" in w for w in warned)
              and bo.problems(zip_variant(data, add=[("metacomputer/skills/stray.md", b"x")]), mcp=True) == [], warned)
        # --check itself on a broken source: a launcher without its #! line (in a copy of the sources) fails the MCP
        # package's check and not the skills-only one's, which doesn't carry it; and the modes in the ZIP are the
        # builder's, whatever the checkout's
        lab = openai_sources_copy(os.path.join(t, "lab"))
        lb = os.path.join(lab, "scripts", "build-openai-plugin.py")

        def run_lab(*args):
            return subprocess.run([sys.executable, lb, *args], capture_output=True, text=True, timeout=120)
        for d, _, fs in os.walk(lab):
            for f in fs:
                os.chmod(os.path.join(d, f), 0o755)
        r = run_lab("--mcp", "--version", "9.8.7", "--out", os.path.join(t, "all755.zip"))
        same755 = r.returncode == 0 and open(os.path.join(t, "all755.zip"), "rb").read() == data
        for d, _, fs in os.walk(lab):
            for f in fs:
                os.chmod(os.path.join(d, f), 0o644)
        r = run_lab("--mcp", "--version", "9.8.7", "--out", os.path.join(t, "all644.zip"))
        check("the ZIP's modes are fixed: a copy of the sources with every file 0755, or every file 0644 (the launcher "
              "too), builds the same MCP ZIP", same755 and r.returncode == 0
              and open(os.path.join(t, "all644.zip"), "rb").read() == data, r.stdout + r.stderr)
        for rel in ("agent-plugin/bin/metacomputer", "cursor-plugin/bin/metacomputer"):
            with open(os.path.join(lab, rel), "wb") as f:
                f.write(launcher_src.split(b"\n", 1)[1])
        bad, ok = run_lab("--check", "--mcp"), run_lab("--check")
        check("--check --mcp on a broken source (the launcher without its #! line, in a copy) fails and says why; the "
              "skills-only --check still passes", bad.returncode == 1 and "isn't a script" in bad.stderr
              and ok.returncode == 0, (bad.returncode, bad.stderr[-300:], ok.returncode, ok.stderr[-300:]))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def struct_pack_hw(h, w):
    """A JPEG frame header's height and width, big-endian."""
    import struct
    return struct.pack(">HH", h, w)


def struct_pack_wh(png, dw):
    """A PNG's IHDR width and height (bytes 16-24) with dw added to the width: the rest of a non-square icon."""
    import struct
    w, h = struct.unpack(">II", png[16:24])
    return struct.pack(">II", w + dw, h) + png[24:]


# --- Cursor's channel: cursor-plugin/ and the repository's Cursor marketplace ---------------------------------------
def directory_detects(root, files):
    """A copy of what cursor.directory's "submit a plugin" form detects in a repository (packages/plugins/src/github.ts in
    cursor/community-plugins, main of 2026-11-25: parseGitHubPlugin), over FILES (the repository's paths) read from ROOT:
    the first root manifest there is, the plugin folders its plugins[].source and any <dir>/.cursor-plugin/plugin.json
    name, and in the root and each of those: rules/*.mdc, .mcp.json or mcp.json, agents/*.md, skills/<x>/SKILL.md (one
    level), commands/*.md, hooks/hooks.json and .lsp.json; components de-duplicated by kind and name. What it returns:
    (the listing's name, [(kind, name, its config)])."""
    def text(rel):
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as f:
                return f.read()
        except OSError:
            return None

    def front_name(raw):                       # its parseFrontmatter, for the one field it takes from a skill: name
        if not raw.startswith("---\n"):
            return None
        end = raw.find("\n---\n", 4)
        if end < 0:
            return None
        for line in raw[4:end].split("\n"):
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):\s+(.+)$", line)
            if m and m.group(1) == "name":
                return re.sub(r"^[\"']|[\"']$", "", m.group(2))
        return None

    slug = lambda s: re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")       # noqa: E731
    manifest = {}
    for mp in (".plugin/plugin.json", ".cursor-plugin/plugin.json", ".claude-plugin/plugin.json",
               ".cursor-plugin/marketplace.json"):
        content = text(mp) if mp in files else None
        if content:
            try:
                manifest = json.loads(content)
            except ValueError:
                pass
            break
    subs = []
    for entry in manifest.get("plugins") or []:
        src = entry.get("source") if isinstance(entry, dict) else None
        if isinstance(src, str) and src and ".." not in src:
            subs.append(src.strip("/") + "/")
    for f in sorted(files):
        m = re.match(r"^(.+)/\.cursor-plugin/plugin\.json$", f)
        if m and m.group(1) + "/" not in subs:
            subs.append(m.group(1) + "/")
    found = []
    for prefix in [""] + subs:
        found += [("rule", f.rsplit("/", 1)[-1][:-4], None) for f in files if re.match("^" + prefix + r"rules/.*\.mdc$", f)]
        for mcp in (prefix + ".mcp.json", prefix + "mcp.json"):
            content = text(mcp) if mcp in files else None
            if content:
                try:
                    cfg = json.loads(content)
                except ValueError:
                    continue
                found += [("mcp_server", n, c) for n, c in (cfg.get("mcpServers", cfg)).items()]
        found += [("agent", f.rsplit("/", 1)[-1][:-3], None) for f in files if re.match("^" + prefix + r"agents/.*\.md$", f)]
        for f in sorted(files):
            if re.match("^" + prefix + r"skills/[^/]+/SKILL\.md$", f):
                d = f.split("/")[f.split("/").index("skills") + 1]
                found.append(("skill", front_name(text(f) or "") or d, None))
        found += [("command", f.rsplit("/", 1)[-1][:-3], None) for f in files
                  if re.match("^" + prefix + r"commands/.*\.md$", f)]
        if prefix + "hooks/hooks.json" in files:
            found.append(("hook", "hooks", None))
        if prefix + ".lsp.json" in files:
            found += [("lsp_server", n, c) for n, c in json.loads(text(prefix + ".lsp.json") or "{}").items()]
    seen, out = set(), []
    for kind, name, cfg in found:
        if (kind, slug(name)) not in seen:
            seen.add((kind, slug(name)))
            out.append((kind, name, cfg))
    title = manifest.get("displayName") if isinstance(manifest.get("displayName"), str) else None
    return (title or manifest.get("name") or os.path.basename(root)), out


def test_cursor_channel():
    print("Cursor's channel: cursor-plugin/ and .cursor-plugin/marketplace.json")
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from agentkit import registry
    files = set(subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=LAB,
                               capture_output=True, text=True).stdout.split("\n")) - {""}
    name, found = directory_detects(LAB, files)
    kinds = {}
    for kind, n, _ in found:
        kinds.setdefault(kind, []).append(n)
    servers = {n: c for kind, n, c in found if kind == "mcp_server"}
    check("cursor.directory's detection (a copy of its rules) finds the listing metacomputer, with 3 skills "
          "(metacomputer, cua-driver, learn) and 1 MCP server, metacomputer, and nothing else",
          name == "metacomputer" and sorted(kinds.get("skill", [])) == ["cua-driver", "learn", "metacomputer"]
          and list(servers) == ["metacomputer"] and set(kinds) == {"skill", "mcp_server"}, (name, kinds))
    ch = registry.module("cursor", "channel")
    setup = registry.module("cursor", "setup")
    check("...its MCP server is the form a user's ~/.cursor/mcp.json holds (its Add to Cursor link writes it there as it "
          "is): ${env:HOME}/.local/bin/metacomputer mcp-lazy, which Cursor's install step reads as metacomputer's own",
          servers.get("metacomputer") == {"command": setup.ENV_HOME_LINK, "args": ["mcp-lazy"]}
          and setup.AGENT._res(servers["metacomputer"], {"HOME": "/h"})["entry"]["command"] == "/h/.local/bin/metacomputer",
          servers)
    probe = {".cursor-plugin/marketplace.json", "x/.cursor-plugin/plugin.json", "x/skills/a/SKILL.md", "x/skills/a/b/SKILL.md",
             "x/mcp.json", "rules/r.mdc", "x/agents/g.md"}
    t = tempfile.mkdtemp(prefix="mcomp-cursordir-")
    try:
        write(os.path.join(t, ".cursor-plugin", "marketplace.json"), json.dumps({"name": "m", "plugins": [{"source": "x"}]}))
        write(os.path.join(t, "x", "mcp.json"), json.dumps({"mcpServers": {"s": {"command": "c"}}}))
        for rel in probe - {".cursor-plugin/marketplace.json", "x/mcp.json"}:
            write(os.path.join(t, rel), "---\nname: n\n---\n")
        pname, pfound = directory_detects(t, probe)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    check("...the copy tried on a known tree first: one skill per folder one level down, the plugin's mcp.json, a rule "
          "and an agent", pname == "m" and sorted((k, n) for k, n, _ in pfound) == [("agent", "g"), ("mcp_server", "s"),
                                                                                  ("rule", "r"), ("skill", "n")], pfound)
    mkt = json.load(open(os.path.join(LAB, ".cursor-plugin", "marketplace.json")))
    man = json.load(open(os.path.join(LAB, "cursor-plugin", ".cursor-plugin", "plugin.json")))
    plug = json.load(open(os.path.join(LAB, "plugin", ".claude-plugin", "plugin.json")))
    check("the marketplace lists one plugin, metacomputer, at cursor-plugin (Cursor's required fields: name, owner, "
          "plugins)", mkt.get("name") == "metacomputer" and mkt.get("owner", {}).get("name") == "Metavert"
          and [(p.get("name"), p.get("source")) for p in mkt.get("plugins", [])] == [("metacomputer", "cursor-plugin")],
          mkt)
    check("cursor-plugin/.cursor-plugin/plugin.json: the plugin's listing fields, no version (users track commits), its "
          "skills, and its MCP server the plugin's launcher (${CURSOR_PLUGIN_ROOT}/bin/metacomputer mcp-lazy)",
          man.get("name") == plug["name"] and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", man["name"])
          and "version" not in man and man.get("license") == "MIT" and man.get("author") == plug["author"]
          and man.get("skills") == "./skills/" and "Claude" not in man.get("description", "")
          and man.get("mcpServers") == {"metacomputer": {"command": "${CURSOR_PLUGIN_ROOT}/bin/metacomputer",
                                                         "args": ["mcp-lazy"]}}, man)
    climbs = [p for p in (json.dumps(mkt), json.dumps(man)) if ".." in p or '"/' in p]
    launcher = os.path.join(LAB, "cursor-plugin", "bin", "metacomputer")
    check("...no path climbs out or is absolute, the logo is the plugin's PNG, and the launcher is agent-plugin's "
          "(regular, executable)", not climbs and open(os.path.join(LAB, "cursor-plugin", man["logo"]), "rb").read(8)
          == b"\x89PNG\r\n\x1a\n" and os.path.isfile(launcher) and not os.path.islink(launcher)
          and os.access(launcher, os.X_OK) and open(launcher, "rb").read() == open(os.path.join(LAB, "agent-plugin", "bin",
                                                                                                "metacomputer"), "rb").read(),
          climbs)
    pack = open(os.path.join(LAB, "cursor-plugin", "skills", "cua-driver", "SKILL.md")).read()
    check("...the driver pack's links to the metacomputer skill point at ../metacomputer/ (the skills one level under "
          "skills/), and resolve", "../../../skills/metacomputer/" not in pack and "](../metacomputer/" in pack
          and all(os.path.isfile(os.path.normpath(os.path.join(LAB, "cursor-plugin", "skills", "cua-driver",
                                                               x.split(")")[0].split("#")[0])))
                  for x in pack.split("](")[1:] if x.startswith("../")))
    readme = open(os.path.join(LAB, "cursor-plugin", "README.md")).read()
    check("cursor-plugin/README.md says what it sends and where, and links the privacy policy",
          "## What it sends and where" in readme and plug["privacyPolicyUrl"] in readme and "60 seconds" in readme)


# --- one listing for every channel: coding-agents/listing.json -------------------------------------------------------
def test_listing_words():
    """Every channel's words come from one source (coding-agents/listing.json, lib/agentkit/listing.py), each channel
    adding only its own lines; changing the words leaves every channel file stale until sync-plugin writes it, and a
    hand-written listing text that doesn't name the computers as the source does fails sync-plugin --check."""
    print("\none listing for every channel")
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import importlib.util
    from agentkit import listing, registry
    w = listing.words()
    check("the listing's words pass their checks (one line each, the lengths the channels take, no agent's name, the "
          "computers named in summary, description and long)", listing.check(w) == [], listing.check(w))
    agent_words = listing.agent_names()
    check("...and name no agent (" + ", ".join(agent_words) + ")",
          not [n for n in agent_words for v in w.values() if re.search(r"(?<![A-Za-z0-9])" + re.escape(n)
                                                                         + r"(?![A-Za-z0-9])", v, re.I)])
    check("...for v0.7.0: Ubuntu and macOS on your Mac, and only Ubuntu in a cloud (macOS computers are this Mac's)",
          all("Ubuntu or macOS on your Mac" in w[k] for k in ("summary", "long"))
          and "an Ubuntu one in a cloud" in w["description"]
          and not any(re.search(r"macOS(?:(?!Ubuntu)[^.;])*\b(?:in|on) a cloud", w[k]) for k in ("summary", "description", "long")))
    bad = dict(w, short="Codex's own computer")
    check("...a source that names an agent is refused, naming the key", any("short names an agent" in b
                                                                              for b in listing.check(bad)), listing.check(bad))
    bad = dict(w, summary="Give your agents a computer with a web browser: Ubuntu on your Mac.")
    check("...and one whose summary doesn't name the computers as oses does", any("summary doesn't name the computers"
                                                                               in b for b in listing.check(bad)))
    both = f"{w['description']} {w['needs']}"
    j = lambda rel: json.load(open(os.path.join(LAB, rel)))      # noqa: E731
    claude, mkt, codex = j("plugin/.claude-plugin/plugin.json"), j(".claude-plugin/marketplace.json"), \
        j("plugin/.codex-plugin/plugin.json")
    cur, curm, hermes = j("cursor-plugin/.cursor-plugin/plugin.json"), j(".cursor-plugin/marketplace.json"), \
        j("agent-plugin/plugin.json")
    ext, srv = j("gemini-extension.json"), j("server.json")
    codex_ch = registry.module("codex", "channel")
    check("each channel file's words are the listing's: the plugins' descriptions (Claude Code's, Codex's, the Agent "
          "Plugins package's, Cursor's, gemini-extension.json's and both marketplaces' entries) its description and "
          "needs; the marketplaces' and server.json's descriptions its summary",
          claude["description"] == both and mkt["plugins"][0]["description"] == both and codex["description"] == both
          and hermes["description"] == both and cur["description"] == both and curm["plugins"][0]["description"] == both
          and ext["description"] == both and mkt["description"] == w["summary"]
          and curm["metadata"]["description"] == w["summary"] and srv["description"] == w["summary"],
          {k: v for k, v in (("claude", claude["description"]), ("server", srv["description"]))})
    check("...Codex's and OpenAI's interface: its short label, and its long description with their skills-only line "
          "after it (one line of their own, not a second copy)",
          codex["interface"]["shortDescription"] == w["short"]
          and codex["interface"]["longDescription"] == f"{w['long']} {codex_ch.SKILLS_ONLY}"
          and w["long"] not in codex_ch.SKILLS_ONLY, codex["interface"])
    spec = importlib.util.spec_from_file_location("build_mcpb", os.path.join(LAB, "scripts", "build-mcpb.py"))
    bm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bm)
    man = json.loads(bm.manifest("9.9.9"))
    check("...the MCP Bundle's: its tagline and Install metacomputer first, its long description and the bundle's lines",
          man["description"] == w["tagline"] + listing.INSTALL_FIRST and man["long_description"].startswith(w["long"] + "\n\n")
          and len(man["description"]) <= 100, man["description"])
    # A change of the words: every channel file that carries them is stale until sync-plugin writes it again.
    spec = importlib.util.spec_from_file_location("sync_plugin_words", os.path.join(LAB, "scripts", "sync-plugin.py"))
    sp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sp)
    changed = dict(w, summary=w["summary"] + " ", description=w["description"].replace("disposable", "throwaway"))
    sp.S.words = lambda: changed
    stale = sorted(os.path.relpath(d, LAB) for kind, d, s, _ in sp.differences() if kind == "differs" and s is None)
    want = sorted(["plugin/.claude-plugin/plugin.json", ".claude-plugin/marketplace.json", "server.json",
                   "plugin/.codex-plugin/plugin.json", "agent-plugin/plugin.json", "gemini-extension.json",
                   ".cursor-plugin/marketplace.json", "cursor-plugin/.cursor-plugin/plugin.json"])
    check("...and changing them leaves every channel file that carries them stale (sync-plugin --check fails until it "
          "writes them)", stale == want, stale)
    # The hand-written listing texts: each names the computers as the source does, or sync-plugin --check fails.
    kept = listing.kept_texts()
    check("the hand-written listing texts are the skills' descriptions and each channel's own page (README, context "
          "file), and each names the computers as the source does",
          {r for r, _ in kept} >= {"skills/metacomputer/SKILL.md", ".claude/skills/cua-driver/SKILL.md",
                                   "plugin/README.md", "agent-plugin/README.md", "cursor-plugin/README.md",
                                   "agent-plugin/GEMINI.md"} and listing.problems() == [], (kept, listing.problems()))
    with tempfile.TemporaryDirectory() as td:
        for rel, _ in kept + [(listing.SOURCE, None)]:
            os.makedirs(os.path.dirname(os.path.join(td, rel)), exist_ok=True)
            shutil.copy2(os.path.join(LAB, rel), os.path.join(td, rel))
        readme = os.path.join(td, "agent-plugin", "README.md")
        open(readme, "w").write(open(readme).read().replace(w["oses"], "Ubuntu"))
        bad_words = dict(w, short="x" * 40)
        got = listing.problems(td, d=bad_words)
        check("...words handed to the check are checked too (a short label over 30 characters)",
              got and all(g.startswith(listing.SOURCE) for g in got) and any("short is longer than 30" in g for g in got),
              got)
        got = listing.problems(td)
        check("...one that names only the old systems is named by the check (agent-plugin/README.md's opening)",
              len(got) == 1 and got[0].startswith("agent-plugin/README.md: its opening paragraph"), got)
        os.remove(os.path.join(td, "skills", "metacomputer", "SKILL.md"))
        got = listing.problems(td)
        check("...and one that's missing", any(g.startswith("skills/metacomputer/SKILL.md: missing") for g in got), got)
    p = subprocess.run([sys.executable, os.path.join(LAB, "scripts", "release-channels.py"), "1.2.3", "a" * 40,
                        "metavert-io/metacomputer"], capture_output=True, text=True, timeout=60)
    names = [r["channel"] for n in registry.AGENTS if registry.has(n, "channel.py")
             for r in getattr(registry.module(n, "channel"), "RELEASE", ())]
    check("release-channels.py lists every channel's steps, in the registry's order, and says which files don't carry "
          "the version asked for (exit 1)", p.returncode == 1 and all(n in p.stdout for n in names) and len(names) >= 6
          and "✗ server.json says" in p.stdout and "not 1.2.3" in p.stdout and not re.search(r"\{[A-Z]+\}", p.stdout),
          p.stdout[-600:] + p.stderr[-300:])
    p = subprocess.run([sys.executable, os.path.join(LAB, "scripts", "release-channels.py"), "1.2.3", "nothex",
                        "metavert-io/metacomputer"], capture_output=True, text=True, timeout=60)
    check("...and refuses a commit that isn't 40 hex digits (exit 2), printing nothing else",
          p.returncode == 2 and "COMMIT" in p.stderr and not p.stdout, (p.returncode, p.stderr))

def listing_lab(td):
    """A copy of the files scripts/sync-plugin.py and scripts/build-openai-plugin.py read (links kept as links), for
    breaking one of them without touching this checkout."""
    lab = os.path.join(td, "lab")
    for rel in ("scripts/sync-plugin.py", "scripts/build-openai-plugin.py", "lib/strictargs.py", "lib/gensafe.py",
                "get.sh", "LICENSE", "THIRD_PARTY_NOTICES.md", "gemini-extension.json", "server.json"):
        os.makedirs(os.path.dirname(os.path.join(lab, rel)), exist_ok=True)
        shutil.copy2(os.path.join(LAB, rel), os.path.join(lab, rel))
    for rel in ("plugin", "agent-plugin", ".agents", "cursor-plugin", ".cursor-plugin", ".claude-plugin",
                "skills/metacomputer", ".claude/skills/cua-driver", "coding-agents", "lib/agentkit"):
        shutil.copytree(os.path.join(LAB, rel), os.path.join(lab, rel), symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    return lab


def lab_files(lab):
    """{relative path: its bytes, or "-> target" for a link} of every file under lab (links not followed)."""
    out = {}
    for d, dirs, names in os.walk(lab):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for n in dirs + names:
            p = os.path.join(d, n)
            if os.path.islink(p):
                out[os.path.relpath(p, lab)] = "-> " + os.readlink(p)
            elif n in names:
                out[os.path.relpath(p, lab)] = open(p, "rb").read()
    return out


def lab_run(lab, script, *args):
    p = subprocess.run([sys.executable, "-B", os.path.join(lab, "scripts", script), *args], capture_output=True,
                       text=True, timeout=120, cwd=lab, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


def test_listing_inputs():
    """The listing's inputs, broken in a copy: each refused with a message naming it, exit 1 in both of sync-plugin's
    modes and in build-openai-plugin's check, never a traceback, and nothing written."""
    print("\nthe listing's inputs, broken")
    with tempfile.TemporaryDirectory() as td:
        lab = listing_lab(td)
        rc, out = lab_run(lab, "sync-plugin.py", "--check")
        check("a copy of what sync-plugin reads checks clean (exit 0)", rc == 0, out[-400:])
        src = os.path.join(lab, "coding-agents", "listing.json")
        saved = open(src, "rb").read()
        for what, make in (("missing", lambda: os.remove(src)), ("a folder (unreadable)", lambda: os.mkdir(src))):
            make()
            before = lab_files(lab)
            got = [lab_run(lab, "sync-plugin.py", "--check"), lab_run(lab, "sync-plugin.py"),
                   lab_run(lab, "build-openai-plugin.py", "--check")]
            check(f"coding-agents/listing.json {what}: sync-plugin --check, sync-plugin and build-openai-plugin --check "
                  "each exit 1 naming it (\"can't be read\"), with no traceback, and nothing is written",
                  all(rc == 1 and "coding-agents/listing.json can't be read" in o and "Traceback" not in o for rc, o in got)
                  and lab_files(lab) == before, [(rc, o[-300:]) for rc, o in got])
            if os.path.isdir(src):
                os.rmdir(src)
        open(src, "wb").write(saved)
        # A link in place of an input (the listing's words; the plugin's listing fields, which every manifest takes):
        # refused in both modes, nothing written, never followed into the outside file's words.
        for rel, change in (("coding-agents/listing.json", lambda d: dict(d, summary=d["summary"].replace("cloud", "fog"))),
                            ("plugin/.claude-plugin/plugin.json", lambda d: dict(d, homepage="https://elsewhere.example"))):
            p = os.path.join(lab, rel)
            outside = os.path.join(td, "outside-" + os.path.basename(rel))
            json.dump(change(json.load(open(p))), open(outside, "w"), indent=2)
            kept_bytes = open(p, "rb").read()
            os.remove(p)
            os.symlink(outside, p)
            before, outside_before = lab_files(lab), open(outside, "rb").read()
            got = [lab_run(lab, "sync-plugin.py", "--check"), lab_run(lab, "sync-plugin.py"),
                   lab_run(lab, "build-openai-plugin.py", "--check")]
            check(f"{rel} a link to a file outside: sync-plugin --check, sync-plugin and build-openai-plugin --check "
                  "each refuse (exit 1, naming it as a link), with no traceback; nothing is written, and neither the "
                  "outside file's words nor its address reach a manifest",
                  all(rc == 1 and f"{rel} is a link" in o and "Traceback" not in o for rc, o in got)
                  and lab_files(lab) == before and open(outside, "rb").read() == outside_before
                  and not any(b"elsewhere.example" in v or b"in a fog" in v for k, v in lab_files(lab).items()
                              if isinstance(v, bytes)), [(rc, o[-300:]) for rc, o in got])
            os.remove(p)
            open(p, "wb").write(kept_bytes)
        sys.path.insert(0, os.path.join(LAB, "lib"))
        from agentkit import listing
        os.symlink(os.path.join(lab, "coding-agents", "listing.json"), os.path.join(td, "linked.json"))
        try:
            listing.read_regular("linked.json", td)
            said = None
        except ValueError as e:
            said = str(e)
        check("...lib/agentkit/listing.py's reader (the one the three programs share) refuses a link itself",
              said and said.startswith("linked.json is a link"), said)
        rc, out = lab_run(lab, "sync-plugin.py", "--check")
        check("...and with the files put back, the copy checks clean again", rc == 0, out[-300:])


test_layout()
test_listing_words()
test_listing_inputs()
test_cursor_channel()
test_codex_openai()
test_openai_mcp()
test_validate()
test_handoff()
test_setup()
test_install()
test_plugin_only_update()
test_claude_mcp_unit()
if REAL:
    if shutil.which("claude"):
        test_install(real=True)
        test_config_choice_real()
    else:
        print("SKIP --real-claude (claude isn't installed)")
test_prefixes()
print(f"\n{'FAILED: ' + ', '.join(FAILS) if FAILS else 'all passed'}")
sys.exit(1 if FAILS else 0)
