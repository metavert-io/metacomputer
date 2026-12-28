#!/usr/bin/env python3
"""--help and -h, wherever a person types them: the usage, exit 0, and nothing else.

Every command of bin/metacomputer and its subcommands (and the programs it hands them to: scripts/*.sh, lib/*.py) is
run with --help and with -h, after the command and after its subcommand and arguments, on a copy of the checkout
(tests/test_multi_vm.py's Box) with a throwaway HOME. Stand-ins on PATH record any call of the programs that reach a
VM, the VM runner, a provider, the vault, the network or this Mac's settings (ssh, the runner, sprite, oci, curl,
osascript, security, ...), and a sitecustomize.py on PYTHONPATH records every socket a Python helper opens and every
such program it starts by its full path. A form fails when it doesn't exit 0 with usage on stdout, when anything was
called, or when any file or folder of the copy, its HOME, its private folders or its socket folder was made, changed
or removed. A command added to the dispatch without rows here fails too. Every program in scripts/, install.sh,
get.sh and every lib/ program with a __main__, run on its own with -h and --help, must call and write nothing too; those
a person runs print their usage and exit 0.

No VM, no network; nothing of this Mac's VMs, settings, vault or agents is read or touched.

    python3 tests/test_help.py
"""
import concurrent.futures
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
from test_multi_vm import Box, PY, write  # noqa: E402

FAILS = []
COUNT = [0]
# Node, for the Node programs (the MCP Bundle's entry): the one on this PATH before the stand-ins go first; none, and
# their rows are left out, said (tests/test_mcpb.py does the same).
NODE = shutil.which("node")
FLAGS = ("--help", "-h")
H = "{H}"

# Programs whose call is an action: the VM, its runner, the network, a provider, the vault, this Mac's settings.
STANDINS = ("ssh", "scp", "sftp", "mosh", "mosh-client", "rsync", "curl", "wget", "git", "nc", "ncat", "socat",
            "osascript", "security", "open", "pbcopy", "pbpaste", "launchctl", "tailscale", "sprite", "oci", "sudo",
            "ssh-keygen", "ssh-add", "ssh-agent", "claude", "codex", "gemini", "openclaw", "hermes", "npm", "npx",
            "node", "brew", "swift", "swiftc", "xcrun", "xcodebuild", "make", "go", "cargo", "cc", "clang",
            "sandbox-exec", "pfctl", "ffmpeg", "ffprobe", "rclone", "hdiutil", "diskutil", "qemu-img", "mkisofs",
            "xorriso", "lume", "mcomp-vm", "lume-secure", "caffeinate", "pkill", "killall", "shop", "say", "afplay",
            "tmux", "screencapture", "defaults", "networksetup", "softwareupdate", "gh", "mcomp-vault",
            "tccutil", "dscl", "sysadminctl", "pmset", "scutil", "vncpasswd", "tigervncpasswd", "uv", "pip", "pip3")

RECORDER = """#!/bin/sh
printf '%s\\n' "standin $(basename "$0") $*" >> "${MCOMP_HELP_CALLS:-/dev/null}"
exit 97
"""
# The vault: every call recorded; it says it's a release build when asked (bin/metacomputer asks before anything).
VAULT_RECORDER = """#!/bin/sh
printf '%s\\n' "standin $(basename "$0") $*" >> "${MCOMP_HELP_CALLS:-/dev/null}"
case "$1 ${2:-}" in "version --json") echo '{"build":"release"}' ;; *) exit 64 ;; esac   # 64: the vault's usage error
"""
# The VM runner: every call recorded; it answers where it keeps VMs and that it has none (what loading a computer's
# settings asks of it, scripts/lib.sh's identity check), so the copy's plain commands run (warm).
RUNNER = """#!/bin/sh
printf '%s\\n' "standin $(basename "$0") $*" >> "${MCOMP_HELP_CALLS:-/dev/null}"
case "$1 ${2:-}" in
  "config get") printf 'Default VM storage: home (%s)\\n\\nConfigured VM storage locations:\\n  - home: %s (default)\\n' \
                  "$FAKE_STORAGE" "$FAKE_STORAGE" ;;
  "ls "*) echo '[]' ;;
  *) exit 97 ;;
esac
"""

SITECUSTOMIZE = r'''
import os
import socket
import subprocess

_LOG = os.environ.get("MCOMP_HELP_CALLS")
_NAMES = set((os.environ.get("MCOMP_HELP_WATCH") or "").split(","))


def _note(what):
    try:
        fd = os.open(_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (" ".join(str(what).split())[:400] + "\n").encode())
        finally:
            os.close(fd)
    except Exception:
        pass


if _LOG:
    def _connect(self, addr):
        _note(f"python connect {self.family!r} {addr!r}")
        raise OSError(111, "connections are refused while --help runs (tests/test_help.py)")

    def _connect_ex(self, addr):
        _note(f"python connect_ex {self.family!r} {addr!r}")
        return 111

    socket.socket.connect = _connect
    socket.socket.connect_ex = _connect_ex
    _init = subprocess.Popen.__init__

    def _popen(self, args, *a, **k):
        exe = k.get("executable") or (args if isinstance(args, (str, bytes)) else (list(args) or [""])[0])
        if os.path.basename(os.fsdecode(exe)).split()[0:1] and os.path.basename(os.fsdecode(exe)).split()[0] in _NAMES:
            _note(f"python runs {os.fsdecode(exe)}")
        return _init(self, args, *a, **k)

    subprocess.Popen.__init__ = _popen
'''

# The settings of the copy's computers: its main VM, another VM on this Mac, your own server and a Fly Sprite.
VMS = {
    "config/local.env": 'VM_NAME=helpvm\nBASELINE_NAME=helpvm-baseline\nBROWSERS="firefox"\n',
    "config/vms/other.env": "SSH_PORT=2402\nVNC_PORT=6102\n",
    "config/vms/far.env": ("SSH_PORT=2403\nVNC_PORT=6103\nPLACE=server\nPROVIDER=ubuntu-vm\nTRANSPORT=ssh\n"
                           "SSH_HOST=192.0.2.10\nSSH_HOST_PORT=2222\nSETUP_USER=owner\nIDLE_STOP=off\nEGRESS=internet\n"),
    "config/vms/spr.env": ("SSH_PORT=2404\nVNC_PORT=6104\nPLACE=sprites\nPROVIDER=sprites\nTRANSPORT=sprite\n"
                           "SPRITE_ORG=my-org\nSPRITE_NAME=sp1\nEGRESS=internet\n"),
    # a Mac host this checkout controls (docs/hosts.md), and a computer on it
    "config/hosts/hh.env": ("HOST_SSH=u@192.0.2.11\nHOST_PORT=22\nHOST_CONTROLLER=abc123\n"
                            "HOST_PYTHON=/opt/homebrew/bin/python3\nHOST_CHECKOUT=/Users/u/metacomputer\n"),
    "config/vms/hv.env": ("SSH_PORT=2405\nVNC_PORT=6105\nPLACE=hh\nPROVIDER=mac-host\nTRANSPORT=host\nSSH_HOST=hh\n"
                          "SSH_HOST_PORT=22\nIDLE_STOP=off\nEGRESS=internet\nVNC_PASSWORD_STORE=file\n"),
}
URL = "https://example.com"

# (computer: [] for the default one, or ["--vm", NAME]; the command; its arguments, {H} where the flag goes).
# Destructive commands first; then every other command and subcommand of the dispatch.
FORMS = [
    # build, reset, restore, baseline: the VM's disk
    ([], "build", [H]), ([], "build", ["--replace", H]), ([], "build", [H, "--replace"]),
    ([], "build", ["--replace", "--yes", H]), ([], "build", ["--replace", "--yes", "--discard-unsynced", H]),
    (["--vm", "other"], "build", [H]), (["--vm", "other"], "build", ["--replace", H]),
    ([], "reset", [H]), ([], "reset", ["--yes", H]), ([], "reset", ["--yes", "--discard-unsynced", H]),
    (["--vm", "other"], "reset", ["--yes", H]),
    ([], "restore", [H]), ([], "restore", ["ck", H]), ([], "restore", ["ck", "--yes", H]), ([], "restore", [H, "ck"]),
    ([], "baseline", [H]), ([], "baseline", ["--yes", H]), (["--vm", "other"], "baseline", ["--yes", H]),
    ([], "checkpoint", [H]), ([], "checkpoint", ["ck", H]), ([], "checkpoint", ["ck", "--replace", H]),
    ([], "checkpoint", ["--delete", "ck", H]), ([], "checkpoint", ["--delete", "ck", "--yes", H]),
    ([], "checkpoints", [H]),
    # vm create / delete, cloud teardown
    ([], "vm", [H]), ([], "vm", ["create", H]), ([], "vm", ["create", "newvm", H]),
    ([], "vm", ["create", "newvm", "--yes", H]), ([], "vm", ["create", "newvm", "--no-build", "--yes", H]),
    ([], "vm", ["create", "newvm", "--on", "oci", "--yes", H]),
    ([], "vm", ["create", "newvm", "--on", "server", "--host", "192.0.2.9", "--user", "u", H]),
    ([], "vm", ["create", "newvm", "--on", "sprites", "--org", "o", H]),
    ([], "vm", ["create", "newvm", "--os", "macos", H]),
    ([], "vm", ["create", "newvm", "--os", "macos", "--setup-help", "none", "--after-setup", "keep", "--approve", "later", H]),
    # Mac hosts you control (docs/hosts.md): this Mac's host commands, a computer on a host, and a host's agent
    ([], "vm", ["create", "newvm", "--on", "hh", H]), ([], "vm", ["create", "newvm", "--on", "hh", "--os", "macos", H]),
    ([], "vm", ["create", "newvm", "--on", "hh", "--os", "macos", "--from", "hv", H]),
    ([], "host", [H]), ([], "host", ["add", "h2", "--ssh", "u@192.0.2.12", H]),
    ([], "host", ["add", "h2", "--ssh", "u@192.0.2.12", "--port", "2222", "--fingerprint", "SHA256:" + "A" * 43,
                  "--checkout", "/opt/m", "--python", "/usr/bin/python3", H]),
    ([], "host", ["list", H]), ([], "host", ["list", "--json", H]), ([], "host", ["status", "hh", H]),
    ([], "host", ["status", "hh", "--json", H]), ([], "host", ["remove", "hh", H]),
    ([], "host", ["doctor", H]), ([], "host", ["doctor", "--json", H]),
    # (a host's agent is its key line's own program, not a command of bin/metacomputer's: entrypoints'
    # lib/hostkit/agent.py row and tests/test_hosts.py run it)
    *[(["--vm", "hv"], c, a) for c, a in (
        ("start", [H]), ("stop", ["--force", H]), ("build", [H]), ("checkpoint", ["ck", H]),
        ("checkpoint", ["--delete", "ck", H]), ("checkpoints", [H]), ("restore", ["ck", H]), ("reset", ["--yes", H]),
        ("net", ["status", H]), ("net", ["egress", "off", H]), ("view", ["--tunnel", H]), ("status", [H]),
        ("macos", ["approve", H]), ("vm", ["delete", "hv", H]), ("vm", ["delete", "hv", "--forget", H]))],
    # a guest's own command (guests/macos/cli.sh)
    ([], "macos", [H]), ([], "macos", ["approve", H]), ([], "macos", ["consents", "--json", H]),
    (["--vm", "other"], "macos", ["approve", H]), ([], "macos", ["approve", "--vm", "other", H]),
    ([], "vm", ["delete", H]), ([], "vm", ["delete", "other", H]), ([], "vm", ["delete", "other", "--confirm", "other", H]),
    ([], "vm", ["delete", "other", "--confirm", "other", "--force", "--delete-vault", "--delete-volumes", H]),
    ([], "vm", ["delete", H, "other", "--confirm", "other"]), ([], "vm", ["list", H]),
    ([], "vm", ["move", H]), ([], "vm", ["move", "other", "--storage", "ext", H]),
    ([], "vm", ["move", "other", "--storage", "ext", "--confirm", "other", H]),
    ([], "vm", ["move", "other", "--storage", "ext", "--dry-run", H]),
    ([], "vm", ["create", "newvm", "--storage", "ext", "--no-build", "--yes", H]),
    ([], "cloud", [H]), ([], "cloud", ["teardown", H]), ([], "cloud", ["teardown", "oci", H]),
    ([], "cloud", ["teardown", "sprites", H]), ([], "cloud", ["teardown", "hetzner", "--forget", "0" * 32, H]),
    ([], "cloud", ["status", "oci", H]), ([], "cloud", ["doctor", "vultr", H]), ([], "cloud", ["setup", "oci", H]),
    ([], "cloud", ["setup", "digitalocean", "--json", H]),
    # secrets (the vault): every subcommand
    ([], "secrets", [H]),
    *[([], "secrets", [*sub, H]) for sub in (
        ["init"], ["set", "x"], ["set", "x", "--kind", "card"], ["delete", "x"], ["bind"], ["policy", "x"],
        ["policy", "x", "--approval", "each"], ["unlock"], ["unlock", "--for", "30m"], ["rekey"], ["recover"],
        ["rotate-session-key"], ["approve", "abcd1234"], ["rule", "add"], ["rule", "list"], ["rule", "remove", "x"],
        ["import-passwords", "--browser", "chrome"], ["import-session", "--browser", "chrome"],
        ["audit-sink", "add"], ["audit-sink", "remove", "x"], ["audit-sink", "list"], ["list"],
        ["fill", "x", "--field", "password"], ["fill", "x", "--field", "otp", "--human"], ["status"], ["audit"],
        ["login", "x", "--password-selector", "#p"], ["requests"], ["deny", "abcd1234"], ["lock"],
        ["session", "save", "x", "--profile", "p"], ["session", "load", "x"], ["session", "policy", "x"],
        ["session", "delete", "x"], ["token", "x"], ["token", "renew", "--all"], ["tokens"], ["revoke", "--all"],
        ["ask", "--site", "s", "--kind", "code", "--why", "w"], ["give", "abcd1234"], ["code", "--site", "s"],
        ["relay", "--site", "s"], ["pay", "card", "--origin", URL], ["pay", "--purchase", "k", "--done"],
        ["merchant-rules", URL], ["ap2", "key"], ["ap2", "init"], ["wba", "status"], ["wba", "init"],
        ["shop-card", "x", "--spend-request", "y"], ["shop-complete", "c", "--shop", "s"], ["shop-cli", "set"],
        ["spend-resolve"], ["disconnect"], ["version"])],
    ([], "secrets", [H, "set", "x"]),
    ([], "shop", [H]), ([], "shop", ["status", H]), ([], "shop", ["login", H]), ([], "shop", ["login", "--wait", "90", H]),
    ([], "shop", ["complete", "c", "--shop", "s", "--instrument", "-", H]), ([], "shop", ["card", "x", H]),
    # net (the VM's network)
    ([], "net", [H]), ([], "net", ["status", H]), ([], "net", ["allow", "example.com", H]),
    ([], "net", ["allow", "example.com", "--for", "2h", H]), ([], "net", ["remove", "example.com", H]),
    ([], "net", ["clear", H]), ([], "net", ["egress", "off", H]), ([], "net", [H, "clear"]),
    # the VM's life
    ([], "start", [H]), ([], "start", ["--no-volumes", H]), ([], "stop", [H]), ([], "stop", ["--force", H]),
    ([], "stop", ["--force", "--override", H]), ([], "restart", [H]), ([], "restart", ["--no-volumes", H]),
    ([], "status", [H]), ([], "status", ["--json", H]), ([], "desktop-restart", [H]),
    ([], "input-reset", [H]), ([], "input-reset", ["--check", H]), ([], "setup", [H]), ([], "setup", ["--yes", H]),
    ([], "setup", ["--no-build", "--yes", H]), ([], "update", [H]), ([], "update", ["--check", H]),
    ([], "update", ["--restart", H]), ([], "version", [H]), ([], "version", ["--json", H]),
    # computers elsewhere: their own start, stop, build, snapshots, network and live view
    *[(["--vm", "far"], c, a) for c, a in (
        ("start", [H]), ("stop", ["--force", H]), ("restart", [H]), ("build", [H]), ("build", ["--replace", H]),
        ("reset", ["--yes", H]), ("baseline", [H]), ("restore", ["ck", H]), ("checkpoint", ["ck", H]),
        ("checkpoints", [H]), ("net", ["egress", "off", H]), ("net", ["status", H]), ("net", ["allow", "x", H]),
        ("volume", ["list", H]), ("logs", [H]), ("view", ["--tunnel", H]), ("status", [H]), ("vm", ["delete", "far", H]))],
    *[(["--vm", "spr"], c, a) for c, a in (
        ("reset", ["--yes", H]), ("restore", ["ck", H]), ("checkpoint", ["ck", H]), ("checkpoint", ["--delete", "ck", H]),
        ("baseline", [H]), ("checkpoints", [H]), ("net", ["allow", "x", "--exact", H]), ("net", ["clear", H]),
        ("view", ["--tunnel", H]), ("logs", ["40", H]), ("desktop-restart", [H]), ("start", [H]), ("stop", [H]))],
    # the rest of the dispatch
    ([], "test", [H]), ([], "test", ["A", "B", H]), ([], "who", [H]), ([], "who", ["--json", H]), ([], "release", [H]),
    ([], "notify", [H]), ([], "notify", ["text", H]), ([], "notify", ["text", "--why", "login", "--action", "a", H]),
    ([], "handoff", [H]), ([], "handoff", ["--why", "login", "--say", "do it", H]), ([], "handoff", ["done", H]),
    ([], "handoff", ["done", "--note", "n", H]), ([], "handoff", ["cancel", H]), ([], "handoff", ["wait", H]),
    ([], "handoff", ["status", H]), ([], "handoff", ["status", "--json", H]),
    ([], "events", [H]), ([], "events", ["status", H]), ([], "events", ["sink", H]), ([], "events", ["sink", "add", H]),
    ([], "events", ["sink", "add", "x", "--url", URL, H]), ([], "events", ["sink", "list", H]),
    ([], "events", ["sink", "show", "x", H]), ([], "events", ["sink", "test", "x", H]),
    ([], "events", ["sink", "remove", "x", H]), ([], "events", ["tail", H]), ([], "events", ["tail", "5", H]),
    ([], "events", ["emit", "needs_you", "x", "--message", "m", H]), ([], "events", ["drain", H]),
    ([], "events", ["watcher", H]), ([], "events", ["watcher", "start", H]), ([], "events", ["watcher", "stop", H]),
    ([], "events", ["watcher", "status", H]),
    ([], "inspect", [H]), ([], "inspect", ["windows", H]), ([], "inspect", ["processes", "--json", H]),
    ([], "inspect", ["ports", H]), ([], "inspect", ["files", "--minutes", "5", H]), ([], "inspect", ["browser", H]),
    ([], "inspect", ["system", H]), ([], "where", [H]),
    ([], "call", [H]), ([], "call", ["list_windows", H]), ([], "call", ["--session", "s", "click", "{}", H]),
    ([], "hub", [H]), ([], "hub", ["status", H]), ([], "hub", ["status", "--json", H]), ([], "hub", ["start", H]),
    ([], "hub", ["stop", H]), ([], "hub", ["stop", "--if-idle", H]), ([], "hub", ["env", "--json", H]),
    ([], "browser", [H]), ([], "browser", ["default", H]), ([], "browser", ["default", "chrome", H]),
    ([], "browser", ["mode", "page", H]), ([], "browser", ["pacing", "fast", H]), ([], "browser", ["profiles", H]),
    ([], "browser", ["profiles", "--new", "p", H]), ([], "browser", ["profiles", "--delete", "p", "--yes", H]),
    ([], "browser", ["--json", H]),
    ([], "rename", [H]), ([], "rename", ["a", "b", H]),
    ([], "web", [H]), *[([], "web", [w, URL, H]) for w in ("compare", "responsive", "a11y", "open-untrusted", "read",
                                                             "page")],
    ([], "web", ["gpu", H]), ([], "web", ["debug", H]),
    ([], "trace", [H]), ([], "trace", ["start", "t", H]), ([], "trace", ["stop", H]), ([], "trace", ["list", H]),
    ([], "trace", ["show", "t", H]), ([], "trace", ["export", "t", "--out", "f", H]),
    ([], "each", [H]), ([], "each", ["main,other", H]), ([], "each", ["--timeout", "5", "main", H]),
    ([], "put", [H]), ([], "put", ["f", H]), ([], "put", ["f", "--to", "d", "--overwrite", H]),
    ([], "get", [H]), ([], "get", ["x", H]), ([], "get", ["x", "d", "--task", "t", H]),
    ([], "shot", [H]), ([], "shot", ["out.png", H]), ([], "contact-sheet", [H]), ([], "contact-sheet", ["x.mp4", H]),
    ([], "task", [H]), ([], "task", ["start", "slug", H]), ([], "task", ["start", "slug", "--no-sync", H]),
    ([], "task", ["finish", "mcomp-20260101-000000-slug", H]), ([], "task", ["start", "slug", "--expect", "c.toml", H]),
    ([], "task", ["start", "slug", "--no-sync", "--expect", "c.toml", H]),
    ([], "task", ["verify", "mcomp-20260101-000000-slug", H]), ([], "task", ["verify", "mcomp-20260101-000000-slug", "--json", H]),
    ([], "task", ["show", "mcomp-20260101-000000-slug", H]), ([], "task", ["show", "mcomp-20260101-000000-slug", "--json", H]),
    ([], "task", ["list", H]), ([], "task", ["list", "--json", H]),
    ([], "list", [H]), ([], "list", ["--json", H]), ([], "list", ["--on", "mac", H]), ([], "list", ["--on", "local", H]),
    ([], "list", ["--os", "macos", H]), ([], "list", ["--os", "ubuntu", "--json", H]),
    ([], "default", [H]), ([], "default", ["other", H]), ([], "default", ["--json", H]),
    ([], "default", ["--os", "macos", H]), ([], "default", ["--os", "macos", "other", H]),
    ([], "default", ["--os", "macos", "--clear", H]), ([], "default", ["--os", "ubuntu", "--json", H]),
    (["--os", "ubuntu"], "status", [H]), (["--os", "macos"], "who", [H]),
    ([], "volume", [H]), ([], "volume", ["create", "v", "--size", "1G", H]), ([], "volume", ["create", "v", H]),
    ([], "volume", ["create", "v", "--folder", "/tmp", H]),
    ([], "volume", ["create", "v", "--s3", "--bucket", "b", "--endpoint", URL, H]), ([], "volume", ["list", H]),
    ([], "volume", ["delete", "v", H]), ([], "volume", ["delete", "v", "--yes", H]),
    ([], "volume", ["resize", "v", "--size", "2G", H]), ([], "volume", ["keys", "v", H]),
    ([], "volume", ["test", "v", H]), ([], "volume", ["sync", "v", "--force", H]),
    ([], "refdisk", [H]), ([], "refdisk", ["create", "r", "--from", "/tmp", H]), ([], "refdisk", ["list", H]),
    ([], "refdisk", ["delete", "r", "--yes", H]),
    ([], "record", [H]), ([], "record", ["start", H]), ([], "record", ["start", "n", "10", H]),
    ([], "record", ["stop", H]), ([], "record", ["stop", "--discard", H]), ([], "record", ["status", H]),
    ([], "record", ["moments", "f.json", H]),
    ([], "recordings", [H]), ([], "recordings", ["--sync", H]), ([], "recordings", ["5", H]),
    ([], "view", [H]), *[([], "view", [v, H]) for v in ("--open", "--print", "--tailnet", "--forget", "--remember",
                                                          "--no-remember", "--tunnel")],
    ([], "view", ["--open", "--remember", H]),
    ([], "sh", [H]), ([], "sh", ["-c", "true", H]), ([], "sh", ["--file", "x.sh", H]), ([], "sh", ["-", H]),
    ([], "sh", ["-c", "true", "--read-only", "--json", H]), ([], "sh", [H, "-c", "true"]),
    ([], "claude", [H]), *[([], "claude", [*a, H]) for a in (
        ["start"], ["--token", "k"], ["start", "--token", "k", "--show"], ["send", "hi"], ["send", "hi", "--wait"],
        ["read"], ["read", "--lines", "5"], ["wait"], ["keys", "Enter"], ["show"], ["status"], ["renew"],
        ["renew", "--ttl", "1h"], ["stop"], ["stop", "--revoke"])],
    ([], "ssh", [H]), ([], "ssh", ["ops", H]), ([], "ssh", ["admin", H]),
    ([], "mcp", [H]), ([], "mcp-lazy", [H]),
    ([], "actions", [H]), ([], "actions", ["list", H]), ([], "actions", ["list", "--days", "3", H]),
    ([], "actions", ["show", H]), ([], "actions", ["show", "latest", "--json", H]), ([], "actions", ["verify", H]),
    ([], "actions", ["verify", "--all", H]),
    ([], "security", [H]), ([], "security", ["apply", H]), ([], "security", ["--json", H]),
    ([], "learn", [H]), *[([], "learn", [*a, H]) for a in (
        ["report"], ["report", "--since", "7d", "--json"], ["review"], ["list"], ["approve", "x"], ["reject", "x"],
        ["remove", "x"], ["edit", "x"], ["add"], ["bench", "--config", "t.env"])],
    ([], "agents", [H]), ([], "agents", ["--json", H]), ([], "agents", ["check", H]), ([], "agents", ["check", "--json", H]),
    ([], "logs", [H]), ([], "logs", ["40", H]),
    ([], "help", [H]), ([], "-h", []), ([], "--help", []), ([], "help", []),
    # metacomputer's own plumbing: never typed by a person, and still nothing on --help
    ([], "_health", [H]), ([], "_runinfo", [H]), ([], "_task-sync", [H]),
    ([], "_vnc-install", [H]), ([], "_vnc-push", [H]), ([], "_build-save", [H]), ([], "_build-save", ["--discard-unsynced", H]),
]

# Where --help or -h is something else: a word of the guest's command, or a script's own argument after --. These
# run nothing either here (the stand-ins answer for the VM), and are never taken for metacomputer's usage.
NOT_HELP = [
    ([], "ssh", ["ops", "ls", H]),           # ls -h / ls --help in the guest
    ([], "sh", ["-c", "true", "--", H]),     # the script's own argument
]


# Programs run on their own (a developer's scripts, and the helpers bin/metacomputer runs): -h and --help start
# nothing, write nothing and end. Those a person runs print their usage and exit 0; the rest are metacomputer's own
# plumbing, which may answer with a usage error (exit 2) as long as they do nothing else.
SOURCED = {"scripts/lib.sh", "scripts/vm-commands.sh"}
PERSON_RUNS = {"install.sh", "get.sh", "lib/mcp_client.py"}      # besides every program in scripts/


def direct_targets():
    out = ["install.sh", "get.sh"]
    agents = sorted(f"coding-agents/{n}" for n in os.listdir(os.path.join(LAB, "coding-agents"))
                    if os.path.isdir(os.path.join(LAB, "coding-agents", n)))
    guests = sorted(f"guests/{n}" for n in os.listdir(os.path.join(LAB, "guests"))
                    if os.path.isdir(os.path.join(LAB, "guests", n)))
    for d in ("scripts", "lib", "lib/cloud", "lib/agentkit", "lib/guestkit", "lib/hostkit", *agents, *guests):
        for f in sorted(os.listdir(os.path.join(LAB, d))):
            rel = f"{d}/{f}"
            if rel in SOURCED or not f.endswith((".sh", ".py")):
                continue
            if f.endswith(".py") and "__main__" not in open(os.path.join(LAB, rel)).read():
                continue
            out.append(rel)
    return out


def forms():
    out = []
    for vm, cmd, args in FORMS:
        if H not in args:
            out.append((vm, cmd, list(args)))
            continue
        for f in FLAGS:
            out.append((vm, cmd, [f if a == H else a for a in args]))
    return out


def dispatch_commands():
    """The command words of bin/metacomputer's main dispatch (its last `case "$cmd" in`), as test_session_guard reads them."""
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    block = src[src.rindex('case "$cmd" in'):]
    block = block[:block.index("\nesac")]
    words = set()
    for line in block.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and ")" in s and line.startswith("  ") and not line.startswith("   "):
            label = s.split(")", 1)[0]
            if label != "*":
                words.update(label.split("|"))
    return words


def check(name, cond, detail=""):
    COUNT[0] += 1
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-900:]})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


class Lab:
    """One copy of the checkout with its settings, stand-ins and watched folders (one per worker)."""

    def __init__(self, td, tag):
        self.box = Box(td, tag)
        shutil.copy(os.path.join(LAB, "get.sh"), self.box.co)
        self.calls_dir = os.path.join(td, "calls-" + tag)
        os.makedirs(self.calls_dir)
        self.standins = os.path.join(td, "standins-" + tag)
        for n in STANDINS:
            write(os.path.join(self.standins, n), RECORDER, 0o755)
        write(os.path.join(self.box.home, ".local", "bin", "mcomp-vm"), RUNNER, 0o755)          # the VM runner
        write(os.path.join(self.box.home, ".local", "share", "metacomputer", "bin", "mcomp-vault"), RECORDER, 0o755)
        write(self.box.vault, VAULT_RECORDER, 0o755)                                              # MCOMP_VAULT_BIN
        for d in ("bench", "plugin", "agent-plugin", "cursor-plugin", os.path.join("tests", "skill")):
            shutil.copytree(os.path.join(LAB, d), os.path.join(self.box.co, d), ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("run_tests.py", "agentic_claude.sh"):
            shutil.copy(os.path.join(LAB, "tests", f), os.path.join(self.box.co, "tests", f))
        os.makedirs(os.path.join(self.box.root, "victim"), exist_ok=True)       # what a delete would take (safe-rmtree)
        self.qcow2raw = os.path.join(td, "qcow2raw")
        self.site = os.path.join(td, "site-" + tag)
        write(os.path.join(self.site, "sitecustomize.py"), SITECUSTOMIZE)
        for path, text in VMS.items():
            self.box.settings(path, text)
        self.n = 0

    def env(self, calls):
        e = self.box.env(MCOMP_HELP_CALLS=calls, MCOMP_HELP_WATCH=",".join(STANDINS), PYTHONPATH=self.site,
                         LUME=os.path.join(self.box.home, ".local", "bin", "mcomp-vm"),
                         HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9",
                         ALL_PROXY="http://127.0.0.1:9", NO_PROXY="")
        e["PATH"] = self.standins + ":" + e["PATH"]
        for k in ("CODEX_SANDBOX", "CURSOR_SANDBOX", "CLAUDECODE", "SSH_AUTH_SOCK"):
            e.pop(k, None)
        return e

    def watched(self):
        """Every folder whose contents a command could change: the copy and its HOME, its private folders, the per-VM
        vaults' folder and the socket folders of its computers."""
        dirs = [self.box.root, self.box.tmp]
        uid = os.getuid()
        for vm in ("helpvm", "other", "far", "spr", "hv", "newvm", "main"):
            for co in {self.box.co, os.path.realpath(self.box.co)}:
                h = hashlib.sha1(f"{co}:{vm}".encode()).hexdigest()[:8]
                dirs.append(f"/tmp/mcomp-{uid}-{h}")
        return dirs

    def snapshot(self):
        seen = {}
        for d in self.watched():
            if not os.path.lexists(d):
                continue
            for root, dnames, fnames in os.walk(d):
                for n in dnames + fnames:
                    p = os.path.join(root, n)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    seen[p] = (st.st_mode, st.st_size, st.st_mtime_ns)
            try:
                st = os.lstat(d)
                seen[d] = (st.st_mode, st.st_size, st.st_mtime_ns)
            except OSError:
                pass
        return seen

    def run(self, vm, cmd, args, timeout=60):
        self.n += 1
        calls = os.path.join(self.calls_dir, f"{self.n}.log")
        before = self.snapshot()
        try:
            r = subprocess.run([self.box.mc, *vm, cmd, *args], env=self.env(calls), capture_output=True, text=True,
                               timeout=timeout, stdin=subprocess.DEVNULL, start_new_session=True)
            rc, out, err = r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired as e:
            rc, out, err = "timeout", (e.stdout or b"").decode("utf-8", "replace"), (e.stderr or b"").decode("utf-8", "replace")
        after = self.snapshot()
        called = open(calls).read().splitlines() if os.path.exists(calls) else []
        changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
        return rc, out, err, called, changed

    def close(self):
        self.box.close()


def warm(lab):
    """What every command does before it reads its arguments (scripts/lib.sh makes the computer's run, log and socket
    folders), once per computer, so the forms are compared with that."""
    for vm in ([], ["--vm", "other"], ["--vm", "far"], ["--vm", "spr"], ["--vm", "hv"]):
        rc, out, err, called, _ = lab.run(vm, "where", [])
        if rc != 0 or [c for c in called if not c.startswith("standin mcomp-vm config get")]:
            return f"`metacomputer {' '.join(vm)} where` on the copy: exit {rc}, calls {called}: {err[-600:]}"
    return None


def run_direct(lab, rel, flag, timeout=60):
    """One program run on its own with -h or --help, from the copy's root."""
    path = os.path.join(lab.box.co, rel)
    argv = ([PY, "-B", path] if rel.endswith(".py") else ["/bin/bash", path]) + [flag]
    calls = os.path.join(lab.calls_dir, f"direct-{lab.n}.log")
    lab.n += 1
    before = lab.snapshot()
    try:
        r = subprocess.run(argv, env=lab.env(calls), capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, start_new_session=True, cwd=lab.box.co)
        rc, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = "timeout", "", ""
    after = lab.snapshot()
    called = open(calls).read().splitlines() if os.path.exists(calls) else []
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    return rc, out, err, called, changed


def run_forms(td, items, tag):
    lab = Lab(td, tag)
    try:
        problem = warm(lab)
        if problem:
            return [((), problem, None)]
        out = []
        for item in items:
            if item[0] == "direct":
                out.append((item, None, run_direct(lab, item[1], item[2])))
                continue
            if item[0] == "shape":
                out.append((item, None, lab.run(list(item[1]), item[2], list(item[3]))))
                continue
            if item[0] == "strict":
                out.append((item, None, lab.run(list(item[2]), item[3], list(item[4]))))
                continue
            if item[0] == "valid":
                out.append((item, None, run_entry(lab, item[1], list(item[2]), True)))
                continue
            if item[0] == "misuse":
                out.append((item, None, run_entry(lab, item[1], list(item[2]), False)))
                continue
            vm, cmd, args = item
            out.append(((tuple(vm), cmd, tuple(args)), None, lab.run(vm, cmd, args)))
        return out
    finally:
        lab.close()



# --- options that take a value (bin/metacomputer mc_value_options) ------------------------------------------------
# The word after one of these is its value, never a request for usage (`sh --file --help` reads the file named --help,
# as before); every other -h or --help before `--` is. The table must say what each command's own parser does.

def provider_manifests():
    """lib/cloud/manifests.py: the providers' command-line data."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    from cloud import manifests
    return manifests


def bash_tables():
    """mc_value_options and mc_help_subcommands for every command, as bin/metacomputer has them."""
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    found = [re.search(rf"^{n}\(\) \{{.*?^\}}$", src, re.S | re.M) for n in ("mc_value_options", "mc_help_subcommands",
                                                                           "mc_help_asked")]
    fns = "\n".join(m.group(0) if m else f"{n}() {{ :; }}"     # a checkout without one: an empty table
                    for m, n in zip(found, ("mc_value_options", "mc_help_subcommands", "mc_help_asked")))
    # The providers' own options are their manifests' (lib/cloud/providers.sh, which bin/metacomputer reads first).
    fns = f'. "{os.path.join(LAB, "lib", "cloud", "providers.sh")}"\n' + fns
    cmds = sorted(dispatch_commands())
    script = fns + '\nfor c in "$@"; do printf "%s\\t%s\\t%s\\n" "$c" "$(mc_value_options "$c" | tr -s " \\n" " ")" ' \
                   '"$(mc_help_subcommands "$c")"; done'
    out = subprocess.run(["/bin/bash", "-c", script, "_", *cmds], capture_output=True, text=True, timeout=60).stdout
    vals, subs = {}, {}
    for line in out.splitlines():
        c, v, s = (line.split("\t") + ["", ""])[:3]
        vals[c] = set(v.split())
        subs[c] = set(s.split())
    return vals, subs, fns


def argparse_options():
    """{prog: {option: takes a value}} and {prog: subcommand names} of the argparse entry points, from the parsers their
    main() builds when asked for --help (in this process, nothing else run)."""
    import argparse
    import contextlib
    import importlib
    import importlib.util
    import io
    sys.path.insert(0, os.path.join(LAB, "lib"))
    seen, subs = {}, {}
    real_add, real_sub = argparse.ArgumentParser.add_argument, argparse._SubParsersAction.add_parser
    flagish = (argparse._StoreTrueAction, argparse._StoreFalseAction, argparse._CountAction, argparse._HelpAction,
               argparse._VersionAction, argparse._StoreConstAction, argparse._AppendConstAction)

    def add(self, *a, **k):
        act = real_add(self, *a, **k)
        for o in act.option_strings:
            seen.setdefault(self.prog, {})[o] = act.nargs != 0 and not isinstance(act, flagish)
        return act

    def add_parser(self, name, **k):
        p = real_sub(self, name, **k)
        subs.setdefault(self._prog_prefix, set()).add(name)
        return p
    argparse.ArgumentParser.add_argument, argparse._SubParsersAction.add_parser = add, add_parser
    old_env = dict(os.environ)
    try:
        os.environ["HOME"] = tempfile.mkdtemp(prefix="mchelp-parse-")
        for mod, argvs in (("events", [["--help"]]), ("handoff", [["--help"]] + [[s, "--help"] for s in ("done", "cancel",
                                                                                                        "wait", "status")]),
                           ("learn", [["--help"]]), ("agents", [["--help"]]), ("payments/shop/shop.py", [["--help"]]),
                           ("browser_tools", [["--help"]]), ("traces", [["--help"]]), ("update", [["version", "--help"]]),
                           ("storage", [["--help"]]), ("netpolicy", [["--help"]]), ("remote", [["--help"]])):
            if "/" in mod:              # a package's program (a payment rail's), by its path in the checkout
                spec = importlib.util.spec_from_file_location("mchelp_" + re.sub(r"\W", "_", mod), os.path.join(LAB, mod))
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
            else:
                m = importlib.import_module(mod)
            for argv in argvs:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        m.main(argv)
                    except SystemExit:
                        pass
    finally:
        argparse.ArgumentParser.add_argument, argparse._SubParsersAction.add_parser = real_add, real_sub
        shutil.rmtree(os.environ["HOME"], ignore_errors=True)
        os.environ.clear()
        os.environ.update(old_env)
    return seen, subs


def hand_parsed(rel, pattern):
    """Options of a hand-written parser that take a value: each `== "OPT"` (or `in ("A", "B")`) branch whose body (up
    to the next branch) takes the following word (pattern)."""
    src = open(os.path.join(LAB, rel)).read().splitlines()
    out = set()
    for i, line in enumerate(src):
        m = re.search(r'(?:==|in) \(?((?:"-[-a-z]+"(?:, )?)+)\)?:\s*$', line)
        if not m:
            continue
        ind = len(line) - len(line.lstrip())
        body = []
        for x in src[i + 1:i + 12]:
            if x.strip() and len(x) - len(x.lstrip()) <= ind:
                break
            body.append(x)
        if any(re.search(pattern, x) for x in body):
            out |= set(re.findall(r'"(-[-a-z]+)"', m.group(1)))
    return out


def vault_values():
    """The vault's options that take a value (one, or a list), from its declarations (vault/ArgSpecs.swift, and each
    payment rail's: the Swift files lib/paykit/vault.py says the vault's build compiles)."""
    rails = subprocess.run([PY, "-B", os.path.join(LAB, "lib", "paykit", "vault.py"), "files"], capture_output=True,
                           text=True, check=True).stdout.split()
    src = "\n".join(open(os.path.join(LAB, f)).read() for f in [os.path.join("vault", "ArgSpecs.swift")] + rails)
    consts = {m.group(1): re.findall(r'"([a-z][a-z0-9-]*)"', m.group(2))
              for m in re.finditer(r"let (\w+)\s*(?::\s*Set<String>)?\s*=\s*(?:Set\()?\[([^\]]*)\]", src)}
    vals = set()
    for m in re.finditer(r"\bArgSpec\(", src):
        depth, i = 1, m.end()
        while depth and i < len(src):
            depth += {"(": 1, ")": -1}.get(src[i], 0)
            i += 1
        body = src[m.end():i - 1]
        for v in re.finditer(r"(?:values|lists):\s*(.*?)(?=,\s*(?:values|lists|flags|words):|$)", body, re.S):
            vals |= set(re.findall(r'"([a-z][a-z0-9-]*)"', v.group(1)))
            for ident in re.findall(r"\b([a-z]\w*)\b", v.group(1)):
                vals |= set(consts.get(ident, []))
    return {"--" + x for x in vals}


def bash_fn(rel, name):
    src = open(os.path.join(LAB, rel)).read()
    m = re.search(rf"^{name}\(\) \{{.*?^\}}$", src, re.S | re.M)
    return m.group(0) if m else ""


def forms_values(rel, prefix=""):
    """The options that take a value in the forms a hand-parsed program declares (lib/strictargs.py expect(), as it
    describes them itself under MCOMP_PARSE_ONLY=describe), in its forms that start with PREFIX: `--name VALUE` and
    `[--name VALUE]`."""
    r = subprocess.run([PY, "-B", os.path.join(LAB, rel)], env=dict(os.environ, MCOMP_PARSE_ONLY="describe"),
                       capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=LAB)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("parse-only-describe: ")), "")
    forms = json.loads(line.split(": ", 1)[1]).get("forms", []) if line else []
    return {o for f in forms if f.startswith(prefix) for o in re.findall(r"\[?(--[a-z][a-z-]*) [A-Z~]", f)}


def real_value_options():
    """What each command's own parser takes a value for."""
    seen, _subs = argparse_options()

    def progs(prefix, skip=()):
        return {o for p, opts in seen.items() if p == prefix or p.startswith(prefix + " ")
                if not any(p == f"{prefix} {s}" for s in skip) for o, takes in opts.items() if takes}
    real = {
        "events": progs("metacomputer events", skip=("notify", "_recording", "watch", "has-sinks", "needs-watcher")),
        "notify": progs("metacomputer events notify"),
        "handoff": progs("metacomputer handoff"), "learn": progs("metacomputer learn"),
        "net": progs("metacomputer net", skip=("_expire", "render")), "volume": progs("metacomputer volume"),
        "refdisk": progs("metacomputer refdisk"), "shop": progs("metacomputer shop"), "trace": progs("metacomputer trace"),
        "web": progs("metacomputer web"), "update": progs("metacomputer update"), "version": progs("metacomputer version"),
        "agents": progs("metacomputer agents"), "cloud": progs("remote.py cloud"),
        "sh": hand_parsed("lib/vm_shell.py", r"value\(\)"),
        "claude": hand_parsed("lib/vm_claude.py", r"value\(\)"),
        "call": forms_values("lib/mcomp_sdk.py", "call "),
        "put": hand_parsed("lib/guest_put.py", r"rest\[i \+ 1\]"),
        "each": forms_values("lib/each.py"),
        "secrets": vault_values(),
        # bin/metacomputer's and scripts/vm-commands.sh's own parsers: an option whose branch reads the next word ($2);
        # vm create's providers' own options (their manifests') each read it in vm_create's one branch for them
        "vm": set(re.findall(r'^\s*(--[a-z-]+)\) (?:vc_once [^;]*; )?\[ \$# -ge 2 \][^\n]*"\$2"',
                             open(os.path.join(LAB, "scripts", "vm-commands.sh")).read(), re.M))
              | ({o[0] for o in provider_manifests().create_options()}
                 if 'printf -v "${ov//-/_}" \'%s\' "$2"' in bash_fn("scripts/vm-commands.sh", "vm_create") else set()),
        "list": set(re.findall(r'^\s*(--[a-z-]+)\)[^\n]*"\$2"', bash_fn("scripts/vm-commands.sh", "vm_list"), re.M)),
        "default": set(re.findall(r'^\s*(--[a-z-]+)\)[^\n]*"\$2"', bash_fn("scripts/vm-commands.sh", "vm_default"), re.M)),
        "inspect": {o for g in re.findall(r'^\s*((?:--[a-z-]+\|?)+)\)[^\n]*"\$\{?2', bash_fn("bin/metacomputer", "do_inspect"),
                                          re.M) for o in g.split("|")},
        "get": set(re.findall(r'(--[a-z-]+)\) \w+="\$\{2:-\}"; shift 2', bash_fn("bin/metacomputer", "do_get"))),
        "shot": set(re.findall(r'(--[a-z-]+)\) \w+="\$\{2:-\}"; shift 2', bash_fn("bin/metacomputer", "do_shot"))),
        "task": set(re.findall(r'(--[a-z-]+)\) \w+="\$\{2:-\}"; shift ;;', bash_fn("bin/metacomputer", "do_task"))),
        "browser": {o for g in re.findall(r'case "\$\{2:-\}" in\n\s*((?:--[a-z-]+\|?)+)\)', bash_fn("bin/metacomputer",
                                                                                                    "do_browser"))
                    for o in g.split("|")},
        "checkpoint": set(re.findall(r'"\$\{1:-\}" = "(--[a-z-]+)" \]; then\n\s*ckpt_name "\$\{2:-\}"',
                                     bash_fn("bin/metacomputer", "do_checkpoint"))),
    }
    return real, _subs


def value_option_checks():
    print("\noptions that take a value: bin/metacomputer's table against each command's own parser")
    vals, subs, fns = bash_tables()
    real, parsed_subs = real_value_options()
    for cmd in sorted(set(real) | {c for c, v in vals.items() if v}):
        want, have = real.get(cmd, set()), vals.get(cmd, set())
        check(f"{cmd}: mc_value_options names exactly the options its own parser takes a value for",
              want == have and (want or cmd in ("version", "agents")), (sorted(want - have), sorted(have - want)))
    # The subcommands whose own usage is asked for exist in that parser (a word not there would be an error there).
    prefix = {"volume": "metacomputer volume", "refdisk": "metacomputer refdisk", "events": "metacomputer events",
              "learn": "metacomputer learn", "shop": "metacomputer shop", "web": "metacomputer web",
              "trace": "metacomputer trace"}
    for cmd, words in sorted(subs.items()):
        if not words:
            continue
        if cmd == "handoff":
            ok = words == {"done", "cancel", "wait", "status"}
        else:
            known = parsed_subs.get(prefix[cmd], set()) | {f"sink:{s}" for s in parsed_subs.get("metacomputer events sink", ())}
            ok = words <= known
        check(f"{cmd}: mc_help_subcommands names only subcommands its parser has", ok, sorted(words))
    # The scanner: an option's value is never a request for usage; -h or --help in a flag's place always is.
    pairs = sorted({(c, o) for c, v in vals.items() for o in v}
                   | {("sh", "--file"), ("sh", "-c"), ("handoff", "--note"), ("put", "--to"), ("secrets", "--field"),
                      ("vm", "--confirm"), ("volume", "--size")})
    script = fns + '\nwhile IFS=$\'\\t\' read -r c o; do\n' \
                   '  mc_help_asked "$c" "$o" --help && a=help || a=value\n' \
                   '  mc_help_asked "$c" "$o" x --help && b=help || b=value\n' \
                   '  mc_help_asked "$c" "$o" x -h && d=help || d=value\n' \
                   '  printf "%s %s %s %s %s\\n" "$c" "$o" "$a" "$b" "$d"\ndone'
    out = subprocess.run(["/bin/bash", "-c", script], input="".join(f"{c}\t{o}\n" for c, o in pairs),
                         capture_output=True, text=True, timeout=120).stdout.split("\n")
    wrong = [ln for ln in out if ln and ln.split()[2:] != ["value", "help", "help"]]
    check(f"the early scanner: after each of the {len(pairs)} options that take a value, --help is that value "
          "(`sh --file --help` reads the file named --help); after the value, --help and -h ask for usage",
          len([ln for ln in out if ln]) == len(pairs) and not wrong, wrong[:6])


# The P1 shape (codex audit, fix-cli round 2): an option that takes a value, then --help, then a word that would act
# (`handoff --transport 1 --help cancel` once cancelled the open handoff through the help path). For every command and
# every such option, nothing acts: the help path passes on fixed words only, and where --help is the option's value
# the command's own parser gets it as before and refuses the rest.
ACTING_WORD = {"sh": "rm", "claude": "stop", "call": "click", "each": "reset", "put": "f", "get": "x", "shot": "x",
               "inspect": "windows", "browser": "--yes", "checkpoint": "ck", "vm": "delete", "list": "delete",
               "cloud": "teardown", "handoff": "cancel", "notify": "hi", "events": "remove", "learn": "remove",
               "net": "clear", "volume": "delete", "refdisk": "delete", "shop": "complete", "trace": "delete",
               "update": "--yes", "web": "open-untrusted", "secrets": "delete"}


def shape_forms():
    """Every option that takes a value, by its command's own parser and by the table, then --help, then a word that
    would act."""
    vals, _subs, _fns = bash_tables()
    real, _ = real_value_options()
    out = [([], "handoff", ["--transport", "1", "--help", "cancel"]), ([], "handoff", ["--transport", "1", "-h", "done"])]
    for c in sorted(set(vals) | set(real)):
        for o in sorted(vals.get(c, set()) | real.get(c, set())):
            out.append(([], c, [o, "--help", ACTING_WORD.get(c, "delete"), "x"]))
    return out


def acting(called):
    """The calls that act: anything but the runner's lists and lookups, and the vault asked for its version or refusing
    a first word that's an option (it takes its command from its first word: `unknown command`)."""
    out = []
    for c in called:
        w = c.split()
        if w[:2] == ["standin", "mcomp-vm"] and (w[2:3] in (["get"], ["ls"]) or w[2:4] == ["config", "get"]):
            continue
        if w[1:2] in (["mcomp-vault"], ["vault-stand-in"]) and (w[2:3] == ["version"]
                                                                 or (len(w) > 2 and w[2].startswith("-"))):
            continue
        out.append(c)
    return out



# --- strict parsers (round 3) ---------------------------------------------------------------------------------------
# Every command refuses, before anything is done, what it wouldn't use: an option it doesn't have, a second value for
# an option that takes one, a word beyond its arguments, and a request for usage that isn't exactly -h or --help
# (`checkpoint --delete keep --delete --help --yes` once deleted keep: the second --delete and what followed it were
# never looked at). For every form of FORMS (its flag left out), each of those appended must end with a usage error
# and call nothing but the runner's lookups.
JUNK_OPTION = "--no-such-option"
# How a usage error says so: "usage:" itself, or a command's own words for one (vm_claude's, vm-commands.sh's).
USAGE_WORDS = ("usage", "given twice", "unknown option", "unexpected word", "unrecognized arguments",
               "isn't a request for usage", "isn't an option of", "takes no arguments", "unknown action", "takes one",
               "one vm name, please", "one vm at a time", "needs a value")
# A command that isn't there for a computer elsewhere refuses every form of it alike, before anything is called.
UNAVAILABLE = "isn't available for"
MALFORMED_HELP = ("--help=x", "-hx", "--hel")
# Forms whose last arguments take any number of words: an extra word is one more of them, not left over; and forms
# of FORMS that leave out a word the command needs, where an extra word is that word (`vm create NAME`).
VARIADIC = {("put",), ("test",), ("net", "allow"), ("net", "remove"), ("learn", "approve"), ("learn", "reject"),
            ("learn", "remove"), ("claude", "keys"), ("secrets", "rule"), ("ssh",), ("notify",)}   # notify TEXT...
FILLS_A_WORD = {("vm", ("create",)), ("vm", ("delete",)), ("notify", ()), ("call", ()), ("shot", ()),
                ("record", ("start",)), ("default", ()), ("restore", ()), ("checkpoint", ()), ("get", ()),
                ("contact-sheet", ()), ("rename", ()), ("task", ("start",)), ("actions", ("show",)),
                ("actions", ("verify",)), ("call", ("list_windows",)), ("default", ("--json",)), ("get", ("x",)),
                ("default", ("--os", "macos")), ("default", ("--os", "ubuntu", "--json")),
                ("web", ("gpu",)), ("web", ("debug",)), ("cloud", ("teardown",))}


# The options before the command (--vm NAME, --on PLACE), misused: given twice, or with a request for usage (or
# another option) for a value. `metacomputer --vm --help --vm NAME reset --yes` once reset the VM: the second --vm
# replaced the first, and nothing after saw the --help. Each is prefixed to every form: a usage error, nothing run.
GLOBAL_MISUSE = (("--vm", "--help", "--vm", "helpvm"), ("--vm", "-h"), ("--vm=--help=x",), ("--vm", "helpvm", "--vm", "helpvm"),
                 ("--on", "mac", "--on", "mac"), ("--on", "-hx"), ("--os", "ubuntu", "--os", "ubuntu"), ("--os", "-h"))


def strict_forms():
    vals, _subs, _fns = bash_tables()
    real, _ = real_value_options()
    out, seen = [], set()
    for vm, cmd, args in FORMS:
        base = [a for a in args if a != H]
        if (tuple(vm), cmd, tuple(base)) in seen:
            continue
        seen.add((tuple(vm), cmd, tuple(base)))
        for g in GLOBAL_MISUSE:
            out.append((f"global options misused ({' '.join(g)})", tuple(g) + tuple(vm), cmd, tuple(base)))
        if cmd in ("help", "-h", "--help", "ssh"):
            continue
        out.append(("an unknown option", tuple(vm), cmd, tuple(base + [JUNK_OPTION])))
        for bad in MALFORMED_HELP:
            out.append((f"a malformed request for usage ({bad})", tuple(vm), cmd, tuple(base + [bad])))
        words = [a for a in base if not a.startswith("-")]
        if ((cmd,) not in VARIADIC and (cmd, words[0] if words else "") not in VARIADIC
                and (cmd, tuple(base)) not in FILLS_A_WORD):
            out.append(("an extra word", tuple(vm), cmd, tuple(base + ["extra-word"])))
        valset = vals.get(cmd, set()) | real.get(cmd, set())
        flags = [a for i, a in enumerate(base) if a.startswith("--") and "=" not in a and a not in valset
                 and not (i and base[i - 1] in valset) and a != "--" and "--" not in base[:i]]
        if flags:
            out.append((f"its flag twice ({flags[0]})", tuple(vm), cmd, tuple(base + [flags[0]])))
        dup = [a for a in base if a in valset]
        if dup and base.index(dup[0]) + 1 < len(base):
            i = base.index(dup[0])
            out.append((f"either: a request for usage as {dup[0]}'s value", tuple(vm), cmd,
                        tuple(base[:i + 1] + ["--help"] + base[i + 2:])))
            if dup[0] not in ("-c", "--command"):     # a script's text may start with '-' (sh -c), as documented
                out.append((f"an option as {dup[0]}'s value", tuple(vm), cmd, tuple(base[:i + 1] + ["--bogus"] + base[i + 2:])))
        if dup:
            i = base.index(dup[0])
            out.append(("a second value for " + dup[0], tuple(vm), cmd,
                        tuple(base + [dup[0], base[i + 1] if i + 1 < len(base) else "x"])))
    return out


def lookups_only(called):
    """The calls a command may make before its arguments are refused: the runner's read-only lookups."""
    return [c for c in called if not (c.split()[:2] == ["standin", "mcomp-vm"]
                                      and (c.split()[2:3] in (["get"], ["ls"]) or c.split()[2:4] == ["config", "get"]))
            and c.split()[:4] not in (["standin", "vault-stand-in", "version", "--json"],     # do_secrets: a release build?
                                      ["standin", "vault-stand-in", "requests", "--json"])]  # approve: which request it is


def checkpoint_p1_checks(td):
    """codex re-check 2, P1: `checkpoint --delete keep --delete --help --yes` (and -h, and --help=x) deleted the
    checkpoint keep: --help was the second --delete's value to the help scanner, and do_checkpoint used only the first
    --delete and never looked at the rest. On a copy whose runner (tests/test_multi_vm.py's, which logs every delete)
    has the checkpoint, each is refused and nothing is deleted; the plain form still deletes it."""
    from test_multi_vm import vm as runner_vm
    b = Box(td, "ckpt-p1")
    try:
        b.settings("config/local.env", 'VM_NAME=helpvm\nBASELINE_NAME=helpvm-baseline\nBROWSERS="firefox"\n')
        for args in (["--delete", "keep", "--delete", "--help", "--yes"], ["--delete", "keep", "--delete", "-h", "--yes"],
                     ["--delete", "keep", "--help=x", "--yes"], ["--delete", "keep", "-hx", "--yes"],
                     ["--delete", "keep", "--yes", "extra-word"], ["--delete", "keep", "--yes", "--no-such-option"]):
            b.set_vms([runner_vm("helpvm"), runner_vm("helpvm-ckpt-keep")])     # (its delete log emptied too)
            r = b.run("checkpoint", *args)
            check(f"checkpoint {' '.join(args)}: refused (usage error), the checkpoint kept", r.returncode == 2
                  and not b.deletes() and "helpvm-ckpt-keep" in b.vms(), (r.returncode, b.deletes(), r.stderr[-300:]))
        # codex re-check 3, P1: the same with a request for usage hidden as the first of two --vm (the second replaced
        # it before either help scanner or the strict parsers looked): it deleted keep.
        for pre in (["--vm", "--help", "--vm", "helpvm"], ["--vm", "-h", "--vm", "helpvm"], ["--vm", "--help=x", "--vm", "helpvm"],
                    ["--vm=-hx", "--vm", "helpvm"], ["--vm", "helpvm", "--vm", "helpvm"]):
            b.set_vms([runner_vm("helpvm"), runner_vm("helpvm-ckpt-keep")])
            r = b.run(*pre, "checkpoint", "--delete", "keep", "--yes")
            check(f"{' '.join(pre)} checkpoint --delete keep --yes: refused (usage error), the checkpoint kept",
                  r.returncode == 2 and "usage" in r.stderr and not b.deletes() and "helpvm-ckpt-keep" in b.vms(),
                  (r.returncode, b.deletes(), r.stderr[-300:]))
        b.set_vms([runner_vm("helpvm"), runner_vm("helpvm-ckpt-keep")])
        r = b.run("--vm", "helpvm", "checkpoint", "--delete", "keep", "--yes")
        check("...and `--vm helpvm checkpoint --delete keep --yes` deletes it (the copy's runner can)", r.returncode == 0
              and b.deletes() == ["helpvm-ckpt-keep"], (r.returncode, b.deletes(), r.stderr[-300:]))
        b.set_vms([runner_vm("helpvm"), runner_vm("helpvm-ckpt-keep")])
        r = b.run("checkpoint", "--delete", "keep", "--yes")
        check("...and `checkpoint --delete keep --yes` deletes it (the copy's runner can)", r.returncode == 0
              and b.deletes() == ["helpvm-ckpt-keep"], (r.returncode, b.deletes(), r.stderr[-300:]))
    finally:
        b.close()

# --- every program in the tree (tests/entrypoints.py): found by a scan, valid lines and every misuse (round 6) ---------
import entrypoints  # noqa: E402


def run_entry(lab, key, args, parse_only, timeout=60):
    """One program run on the copy with ARGS (its entry's interpreter, environment and stdin), as run_direct; with
    PARSE_ONLY its parser ends the run once it takes the line. A VM program runs its guard alone."""
    sp = entrypoints.PROGRAMS[key]
    rel = key.split("#")[0]
    path = os.path.join(lab.box.co, rel)
    fill = lambda x: x.replace("{BOX}", lab.box.root).replace("{CO}", lab.box.co)      # noqa: E731
    args = [fill(a) for a in args]
    if sp["run"] == "guard":
        shell = "/bin/bash" if "bash" in open(path).readline() else "/bin/sh"
        argv = [shell, "-c", entrypoints.guard_of(rel) + "\necho GUARD-PASSED", os.path.basename(rel), *args]
    elif sp["run"] == "go":
        argv = [lab.qcow2raw, *args]
    elif sp["run"] == "uninstalled":
        argv = ["/bin/bash", path, *args]
    elif sp["run"] in ("node", "node-uninstalled"):
        argv = [NODE, path, *args]
    else:
        argv = {"py": [PY, "-B", path], "bash": ["/bin/bash", path], "sh": ["/bin/sh", path]}[sp["run"]] + args
    calls = os.path.join(lab.calls_dir, f"entry-{lab.n}.log")
    lab.n += 1
    env = lab.env(calls)
    env.update({k: fill(v) for k, v in sp["env"].items()})
    if sp["run"] in ("uninstalled", "node-uninstalled"):     # no metacomputer set up: an empty home, no MCOMP_HOME
        env["HOME"] = os.path.join(lab.box.root, "empty-home")
        os.makedirs(env["HOME"], exist_ok=True)
        env.pop("MCOMP_HOME", None)
        env["CLAUDE_CODE_PLUGIN_CACHE_DIR"] = os.path.join(lab.box.root, "no-plugins")
    if parse_only:
        env["MCOMP_PARSE_ONLY"] = "1"
    before = lab.snapshot()
    try:
        r = subprocess.run(argv, env=env, input=sp["stdin"], capture_output=True, text=True, timeout=timeout,
                           start_new_session=True, cwd=lab.box.co)
        rc, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = "timeout", "", ""
    after = lab.snapshot()
    called = open(calls).read().splitlines() if os.path.exists(calls) else []
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p)
                     and "__pycache__" not in p and not os.path.isdir(os.path.join(p, "__pycache__"))
                     and not p.startswith(os.path.join(lab.box.root, "empty-home")))
    return rc, out, err, called, changed


def entry_point_checks(td):
    found = entrypoints.entry_points()
    covered = {k.split("#")[0] for k in entrypoints.PROGRAMS}
    check(f"every program in the tree ({len(found)}, found by a scan: executable, #!, __main__, tools/*/main.go) has its "
          "entry in tests/entrypoints.py", not (found - covered) and len(found) > 80, sorted(found - covered))
    check("...and the entries name no program the tree doesn't have", not (covered - found), sorted(covered - found))
    vo = open(os.path.join(TESTS, "test_vault_ops.py")).read()
    check("...the vault's every form is walked by tests/test_vault_ops.py (spec_walk, _tunnel and its dispatch included)",
          "def spec_walk(" in vo and "runMain's every command" in vo and '"_tunnel"' in vo)
    # Each program is run by something in the repository (its callers, which its valid lines are), by a person as its
    # usage says, or it's a library run only to refuse being run.
    bad = []
    for key, sp in entrypoints.PROGRAMS.items():
        if sp == "FORMS" or "#" in key:
            continue
        if sp["by"] == "callers" and not entrypoints.caller_lines(key):
            bad.append(key)
        if sp["by"] != "sourced" and not sp["rows"]:
            bad.append(key + " (no valid line)")
    check("...each has valid lines, and one run by the repository has a caller in it (bin/, scripts/, lib/, "
          "guests/, providers/, vault/, install.sh, get.sh, the launchers, bench/)", not bad, bad)
    for key, o in entrypoints.GUARD_OPTIONS.items():
        rel = key[0] if isinstance(key, tuple) else key
        g = entrypoints.guard_of(rel)
        check(f"{' '.join(key) if isinstance(key, tuple) else key}: its guard's options are the ones it reads (in the "
              "guard itself)", all(x in g for x in o["flags"] + o["values"]))


def build_qcow2raw(td):
    """tools/qcow2raw, built (offline, from Go's module cache) into TD, as scripts/build-tools.sh builds it."""
    out = os.path.join(td, "qcow2raw")
    r = subprocess.run(["go", "build", "-o", out, "."], cwd=os.path.join(LAB, "tools", "qcow2raw"), capture_output=True,
                       text=True, env=dict(os.environ, GOFLAGS="-mod=mod", GOPROXY="off"), timeout=600)
    check("tools/qcow2raw builds (Go, offline) for its rows", r.returncode == 0, r.stderr[-400:])
    return out


def entry_items(td):
    """Phase A: every program's valid lines (its callers', and one per declared form or subcommand), parse-only."""
    items = []
    for key, sp in sorted(entrypoints.PROGRAMS.items()):
        if sp == "FORMS":
            continue
        if sp["run"] in ("node", "node-uninstalled") and not NODE:
            print(f"SKIP {key}: no node on this Mac to run it with")
            continue
        rows = [list(r) for r in sp["rows"]]
        if sp["synth"]:
            rel = key.split("#")[0]
            r = subprocess.run([PY, "-B", os.path.join(LAB, rel)], env=dict(os.environ, MCOMP_PARSE_ONLY="describe"),
                               capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=LAB)
            line = next((ln for ln in r.stdout.splitlines() if ln.startswith("parse-only-describe: ")), None)
            check(f"{key}: its declaration describes itself (MCOMP_PARSE_ONLY=describe)", line is not None,
                  (r.returncode, r.stdout[-200:], r.stderr[-200:]))
            if line:
                for row in entrypoints.synth_rows(json.loads(line.split(": ", 1)[1])):
                    if row not in rows:
                        rows.append(row)
        items += [("valid", key, tuple(row)) for row in rows]
    return items


def entry_results(results):
    """Phase A's checks, and phase B's rows (every misuse after each valid line)."""
    misuse, forms_seen = [], {}
    for key, problem, res in results:
        if problem or key[0] != "valid":
            continue
        _, ekey, row = key
        rc, out, err, called, changed = res
        sp = entrypoints.PROGRAMS[ekey]
        words = f"{ekey} {' '.join(row)}"
        if sp["run"] in ("uninstalled", "node-uninstalled"):
            check(f"{words} (nothing set up): the usage, exit 0, nothing run", rc == 0 and "usage" in out and not called
                  and not changed, (rc, out[-200:], err[-200:], called[:3]))
            misuse += [("misuse", ekey, (w,), "not-run", f"{w} with nothing set up") for w in ("status", "--bogus", "-hx")]
            continue
        if sp["run"] == "guard":
            info = entrypoints.guard_info(ekey.split("#")[0], list(row))
            ok = rc == 0 and "GUARD-PASSED" in out
        else:
            line = next((ln for ln in out.splitlines() if ln.startswith("parse-only: ")), "")
            try:
                info = json.loads(line.split(" taken ", 1)[1]) if " taken " in line else None
            except ValueError:
                info = None
            ok = rc == 99 and info is not None      # parse only: exit 99, never 0 (a guard run this way refuses)
        check(f"{words}: a valid line (as its callers pass it, or its declaration makes it) is taken (parse only: exit 99 "
              "and its declaration), nothing called, connected or written", ok and not called and not changed,
              (rc, called[:3], changed[:3], (err or out)[-300:]))
        if not ok:
            continue
        if sp["run"] == "guard":
            info = dict(info)
        if "form" in info:
            forms_seen.setdefault(ekey, set()).add(info["form"])
            forms_seen.setdefault(ekey + "#n", info.get("forms"))
        for what, args, want in entrypoints.misuse_rows(list(row), info):
            if sp["run"] == "guard" and what == "a word too many":
                args = list(row) + ["extra0", "extra1", "extra2"]
            misuse.append(("misuse", ekey, tuple(args), want, what))
    for key in [k for k in forms_seen if not k.endswith("#n")]:
        n = forms_seen.get(key + "#n")
        if n:
            check(f"{key}: every one of its {n} declared forms has a valid line", forms_seen[key] >= set(range(n)),
                  sorted(set(range(n)) - forms_seen[key]))
    return misuse


def misuse_check(key, res):
    _, ekey, args, want, what = key
    rc, out, err, called, changed = res
    words = f"{ekey} {' '.join(args)}"
    ok_rc = {"refuse": rc == 2, "either": rc in (0, 2), "not-run": rc not in (0, "timeout")}[want]
    check(f"{words}: {what} is {dict(refuse='refused (exit 2)', either='answered or refused', **{'not-run': 'not run'})[want]}; "
          "nothing is called, connected or written", ok_rc and not called and not changed,
          (rc, called[:3], changed[:3], (err or out)[-240:]))


def setup_options_check():
    """`metacomputer setup` refuses what install.sh wouldn't take before it asks for a terminal (mc_strict), so its list
    of install.sh's options must be install.sh's: every option of install.sh's loop, and nothing else."""
    inst = open(os.path.join(LAB, "install.sh")).read()
    loop = re.search(r'^for a in "\$@"; do\n(.*?)^done$', inst, re.S | re.M).group(1)
    theirs = set(re.findall(r"(?<![\w-])(--?[a-z][a-z=-]*)(?=[|)])", loop.split("-h|--help")[0]))   # its case labels
    # The agents' options (--FLAG, --no-FLAG, --only-FLAG and each one's own) are lib/agentkit/agents.sh's list, which
    # install.sh's loop takes through agent_option and bin/metacomputer's names by its variable.
    agent_opts = re.search(r"^MC_AGENT_INSTALL_FLAGS='([^']*)'$",
                           open(os.path.join(LAB, "lib", "agentkit", "agents.sh")).read(), re.M).group(1).split()
    if '*) agent_option "$a" ||' in loop:
        theirs |= set(agent_opts)
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    m = re.search(r'^    setup\)\s.*?mc_take "setup [^"]*" 0 0 "([^"]*)"', src, re.S | re.M)
    ours = set(m.group(1).replace("\\\n", " ").replace("$MC_AGENT_INSTALL_FLAGS", " ".join(agent_opts)).split()) if m else set()
    check("setup's options in bin/metacomputer's strict parser are install.sh's (none missing, none extra)",
          ours and ours == theirs, (sorted(theirs - ours), sorted(ours - theirs)))


def own_parser_checks(td):
    """Programs bin/metacomputer hands its arguments to refuse them themselves too (run here directly, past bin's own
    grammar): guest_put took an unknown option for a file to copy; actionlog's verify --all left the named files unread."""
    marker, real = os.path.join(td, "transport-ran"), os.path.join(td, "a-file.txt")
    with open(real, "w") as f:
        f.write("x\n")
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "guest_put.py"), "--transport", "3", "/usr/bin/touch",
                        marker, marker, real, "--bogus"], capture_output=True, text=True, timeout=60)
    check("lib/guest_put.py: an unknown option is a usage error, never a file to copy; nothing is run",
          r.returncode == 2 and "unknown option" in r.stderr and not os.path.exists(marker), (r.returncode, r.stderr))
    home = os.path.join(td, "own-parsers-home")
    os.makedirs(home, exist_ok=True)
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", "--all", "some.jsonl"],
                       capture_output=True, text=True, timeout=60, env=dict(os.environ, HOME=home))
    check("lib/actionlog.py: verify --all with a file named is a usage error (one or the other)",
          r.returncode == 2 and "not both" in r.stderr, (r.returncode, r.stderr[-300:]))
    r = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "--no-such-option"],
                       capture_output=True, text=True, timeout=60, env=dict(os.environ, HOME=home))
    check("lib/actionlog.py: an unknown command or option says it's one, with the usage, on stderr (exit 2)",
          r.returncode == 2 and "unknown command" in r.stderr and "usage:" in r.stderr and not r.stdout,
          (r.returncode, r.stdout[-200:], r.stderr[-200:]))


def both_forms_checks(td):
    """What strictargs.expect() lets by is what the program uses: an option's value as --x VALUE or --x=VALUE, the options
    before the words or after them. (A program that checked its words and then read them again by hand took only the form
    its callers use.)"""
    sys.path[:0] = [os.path.join(LAB, "lib"), os.path.join(LAB, "coding-agents", "claude-code")]
    import agent_setup
    import claude_mcp
    import input_reset
    import liveview
    link, agent = os.path.join(td, "a-link"), sorted(agent_setup._agents())[0]
    os.symlink("nowhere", link)
    for mod, does, *lines in (
            (liveview, "clip", ["clip", "--clear-after", "5"], ["clip", "--clear-after=5"]),
            (liveview, "remember", ["remember", "--port", "5901", "--from-view"], ["remember", "--from-view", "--port=5901"]),
            (liveview, "remember", ["refresh", "--port", "5901"], ["refresh", "--port=5901"]),
            (liveview, "remembered", ["remembered", "--port", "5901", "--json"], ["remembered", "--json", "--port=5901"]),
            (liveview, "forget", ["forget", "--port", "5901"], ["forget", "--port=5901"]),
            (input_reset, "view_open", ["view", "--transport", "2", "ssh", "-T"], ["view", "--transport=2", "ssh", "-T"]),
            (input_reset, "cli", ["reset", "--check", "--transport", "1", "ssh"], ["reset", "--transport=1", "--check", "ssh"]),
            (claude_mcp, "line", ["user-get", "n", "--root", "r", "--link", "l"], ["user-get", "--link=l", "--root=r", "n"]),
            (agent_setup, "ours_link", ["link-ours", link, "--root", "r"], ["link-ours", "--root=r", link]),
            (agent_setup, "status", ["status", agent, "--root", "r", "--link", "l"], ["status", "--link=l", "--root=r", agent])):
        did = []
        for argv in lines:
            seen, real = [], getattr(mod, does)
            setattr(mod, does, lambda *a, **k: seen.append([x for x in a if not isinstance(x, dict)]) or 0)   # noqa: B023
            try:
                with open(os.devnull, "w") as null, contextlib.redirect_stdout(null), contextlib.redirect_stderr(null):
                    mod.main(argv)
            finally:
                setattr(mod, does, real)
            did.append(seen)
        check(f"{mod.__name__}.py {' '.join(lines[1]).replace(link, 'PATH')}: does what `{' '.join(lines[0]).replace(link, 'PATH')}` "
              "does", len(did[0]) == 1 and did[1] == did[0], did)
    log = os.path.join(td, "tunnel", "t.log")
    ways = [subprocess.run([sys.executable, os.path.join(LAB, "lib", "tunnellog.py"), *opts, "--", *cmd], capture_output=True,
                           text=True, timeout=60) for opts, cmd in (
        ([f"--log={log}", "--cap=4096", "--fork"], ["/bin/sh", "-c", "echo up; echo $0", "--log=x"]),
        (["--wait=0.2", "--listen=9", f"--log={log}"], ["/bin/sleep", "30"]))]
    check("tunnellog.py --log=PATH --cap=BYTES --fork, and --wait=SECONDS --listen=PORT: used as given, the command's own "
          "words its own", ways[0].returncode == 0 and ways[0].stdout == "up\n--log=x\n" and ways[1].returncode == 1
          and "didn't come up in time" in ways[1].stdout, ways)


def main():
    td = tempfile.mkdtemp(prefix="mchelp-", dir="/tmp")
    try:
        # Every command of the dispatch has rows here (a new one fails until it has).
        have = {cmd for _vm, cmd, _a in FORMS}
        missing = sorted(dispatch_commands() - have)
        check("every command of bin/metacomputer's dispatch has --help rows here", not missing, missing)

        value_option_checks()
        setup_options_check()
        entry_point_checks(td)
        build_qcow2raw(td)
        own_parser_checks(td)
        both_forms_checks(td)
        checkpoint_p1_checks(td)

        todo = (forms() + [("direct", rel, f) for rel in direct_targets() for f in FLAGS]
                + [("shape", tuple(vm), cmd, tuple(a)) for vm, cmd, a in shape_forms()]
                + [("strict", what, vm, cmd, a) for what, vm, cmd, a in strict_forms()]
                + entry_items(td))
        workers = max(2, min(8, (os.cpu_count() or 4)))
        parts = [todo[i::workers] for i in range(workers)]
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_forms, td, p, f"w{i}") for i, p in enumerate(parts)]
            for f in futs:
                results.extend(f.result())
        # Phase B: every misuse after each valid line phase A took (what each line's parser said it declares).
        misuse = entry_results(results)
        parts = [misuse[i::workers] for i in range(workers)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_forms, td, p, f"m{i}") for i, p in enumerate(parts)]
            for f in futs:
                for key, problem, res in f.result():
                    if problem:
                        check("the copy runs a plain command first (nothing called)", False, problem)
                    elif key[0] == "misuse":
                        misuse_check(key, res)
        for key, problem, res in results:
            if problem:
                check("the copy runs a plain command first (nothing called)", False, problem)
                continue
            if key[0] == "valid":
                continue                          # (entry_results)
            if key[0] == "strict":
                _, what, vm, cmd, args = key
                rc, out, err, called, changed = res
                words = " ".join(["metacomputer", *vm, cmd, *args])
                if cmd == "secrets":
                    # The vault parses its own arguments (its parseArgs refuses each of these: tests/test_vault_ops.py
                    # with a test build): bin/metacomputer hands them on whole and calls nothing else first.
                    vault = [c for c in lookups_only(called) if c.split()[1:2] == ["vault-stand-in"]]
                    whole = len(vault) == 1 and vault[0].split()[2:2 + len(args)] == list(args)
                    check(f"{words}: {what} is refused before the vault, or goes whole to the vault's own parser; nothing "
                          "else is called", rc not in (0, "timeout") and (not lookups_only(called) or (
                              whole and lookups_only(called) == vault)), (rc, called[:4], (err or out)[-300:]))
                    continue
                # A usage error, said as one (not some later refusal that happened to stop it), nothing called or written
                # (Python's own bytecode caches aside).
                said = (err + out).lower()
                if what.startswith("either: "):         # a request for usage: answered (exit 0) or refused, nothing done
                    check(f"{words}: {what[8:]} is answered or refused; nothing is called or written",
                          rc in (0, 2) and not lookups_only(called) and not [p for p in changed if "__pycache__" not in p
                                                                             and not os.path.isdir(os.path.join(p, "__pycache__"))],
                          (rc, called[:4], changed[:4], (err or out)[-300:]))
                    continue
                written = [p for p in changed if "__pycache__" not in p
                           and not os.path.isdir(os.path.join(p, "__pycache__"))]
                check(f"{words}: {what} is refused with a usage error, and nothing is called or written",
                      rc not in (0, "timeout") and not lookups_only(called) and not written
                      and (any(w in said for w in USAGE_WORDS) or (vm and UNAVAILABLE in said)),
                      (rc, called[:4], written[:4], (err or out)[-300:]))
                continue
            if key[0] == "shape":
                _, vm, cmd, args = key
                rc, out, err, called, changed = res
                words = " ".join(["metacomputer", *vm, cmd, *args])
                check(f"{words}: nothing acts (--help never an option's value followed by an action)",
                      rc != "timeout" and not acting(called), (rc, acting(called)[:4], err[-300:]))
                continue
            if key[0] == "direct":
                _, rel, flag = key
                rc, out, err, called, changed = res
                words = f"{rel} {flag} (run on its own)"
                if rel.startswith("scripts/") or rel in PERSON_RUNS:
                    check(f"{words}: its usage on stdout, exit 0", rc == 0 and out.strip() != "", (rc, out[-200:], err[-400:]))
                else:
                    check(f"{words}: ends by itself", rc != "timeout", (rc, err[-300:]))
                check(f"{words}: nothing called (VM, runner, ssh, provider, vault, network)", not called, called[:6])
                check(f"{words}: nothing written", not changed, changed[:6])
                continue
            vm, cmd, args = key
            rc, out, err, called, changed = res
            words = " ".join(["metacomputer", *vm, cmd, *args])
            text = out.lower()
            check(f"{words}: usage on stdout, exit 0", rc == 0 and ("usage" in text or "metacomputer" in text)
                  and out.strip() != "", (rc, out[-300:], err[-500:]))
            check(f"{words}: nothing called (VM, runner, ssh, provider, vault, network)", not called, called[:6])
            check(f"{words}: nothing written", not changed, changed[:6])

        # --help where it belongs to the guest's command or the script: not metacomputer's usage, and the stand-ins
        # show it went on to the VM's side (nothing real is reached).
        lab = Lab(td, "nothelp")
        try:
            warm(lab)
            for vm, cmd, args in NOT_HELP:
                for f in FLAGS:
                    a = [f if x == H else x for x in args]
                    rc, out, err, called, _ = lab.run(vm, cmd, a)
                    words = " ".join(["metacomputer", *vm, cmd, *a])
                    check(f"{words}: the guest's (or script's) own {f}, not metacomputer's usage",
                          "usage: metacomputer" not in out.lower() and rc != 0, (rc, out[-300:], err[-300:]))
        finally:
            lab.close()
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{COUNT[0] - len(FAILS)}/{COUNT[0]} passed")
    if FAILS:
        print(f"{len(FAILS)} FAILED")
        sys.exit(1)


if __name__ == "__main__":
    main()
