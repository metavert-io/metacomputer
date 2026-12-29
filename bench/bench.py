#!/usr/bin/env python3
"""metacomputer task benchmark: the same tasks, model, harness and budgets, one
switch changed at a time (HCU-style). See bench/README.md.

  bench/bench.py list [--set standard|lessons|all]
  bench/bench.py run [--tasks a,b|lessons] [--run-id ID] [switches...]     one headless session per task
  bench/bench.py check TASK [--setup]       (re)run a task's setup and/or check, no model
  bench/bench.py report RUN_ID              write results/bench/RUN_ID/summary.md
  bench/bench.py compare RUN_A RUN_B        per-task and total differences
  bench/bench.py remetric RUN_ID            recompute metrics from the saved transcripts
  bench/bench.py export RUN_ID              the run's public summary (bench/runs/): no paths, costs or transcripts

Task sets: `standard` (bench/tasks/, the default) and `lessons` (bench/tasks-lessons/: tasks that bring up
the stumbles `metacomputer learn`'s lessons are about). --tasks takes task ids and set names.

The VM comes from MCOMP_CONFIG (required: the benchmark resets that VM to its
baseline before every task). Switches (flag or environment variable):
  --model / BENCH_MODEL            default claude-opus-5-5
  --skill / BENCH_SKILL            skill directory (default: this checkout's skills/metacomputer)
  --shell / BENCH_SHELL            allow | forbid  (shell inside the VM: metacomputer ssh / sh)
  --coord-guard / BENCH_COORD_GUARD  off | on     (passed to the bridge as MCOMP_COORD_GUARD)
  --key-guard / BENCH_KEY_GUARD    off | note | on (passed to the bridge as MCOMP_KEY_GUARD; default off, as
                                                   runs before the key guard had it)
  --hub / BENCH_HUB                on | off       (passed as MCOMP_MCP_HUB; default: the VM config's MCP_HUB)
  --screen / BENCH_SCREEN          WxH, set with xrandr after each reset (default: the VM's own)
  --effort / BENCH_EFFORT          Claude Code effort level (default: the model's default)
  --budget / BENCH_BUDGET          per-task cap in USD (default 3; a task file may set its own)
  --cap / BENCH_CAP                total cap in USD for the run (default 60)
  --reset / BENCH_RESET            each | none    (reset the VM before each task)
  --lessons / BENCH_LESSONS        off | on       (the lessons approved with `metacomputer learn`, from
                                                   MCOMP_LESSONS_DIR or the default store; default off)
  --agent / BENCH_AGENT            claude | codex | gemini | hermes | openclaw (default claude). codex: `codex
                                   exec` with the work folder's project config (the skill in .agents/skills,
                                   metacomputer's rules in .codex/rules), Codex's default sandbox and model unless
                                   --model names a GPT model. gemini, hermes, openclaw: each session runs in a
                                   throwaway HOME made for it (isolate_session: none of your agent configuration,
                                   overrides or credentials; deleted afterwards through lib/safedelete.py), with
                                   approval only for metacomputer's own tools and command: gemini `gemini -p ... -o
                                   stream-json` (the server trusted, `metacomputer` shell commands allowed, nothing
                                   else; no yolo); hermes `hermes chat -q ... --format stream-json` in a Hermes home
                                   of the session's own (its server, tool search off; no --yolo); openclaw `openclaw
                                   agent exec ... --json` with a state folder of its own whose exec allowlist holds
                                   only metacomputer's command (it reports a summary, not each call). An agent's own
                                   default model unless --model names one. For all but claude, --budget, --cap and
                                   --effort don't apply: they report tokens, not a cost, so their runs count nothing
                                   against the cap (each task still has its timeout)
  --pass-env / BENCH_PASS_ENV      NAME[,NAME...]: for gemini, hermes and openclaw, the only variables of yours their
                                   sessions get (a model key, say), by name: set them for this command only (from your
                                   secrets manager); nothing else of your environment is passed
"""
import argparse
import contextlib
import datetime
import glob
import gzip
import hashlib
import io
import json
import math
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:   # Python before 3.11 (Apple's python3 is 3.9)
    sys.exit("bench.py needs Python 3.11 or later: run it with Homebrew's python3 (brew install python), "
             "or through metacomputer learn bench, which picks one")
import uuid

BENCH = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(BENCH)
CLI = os.path.join(LAB, "bin", "metacomputer")
sys.path.insert(0, BENCH)
import metrics  # noqa: E402
import report  # noqa: E402
sys.path.insert(0, os.path.join(LAB, "lib"))
import safedelete  # noqa: E402  (every folder deleted here goes through it)
import check  # noqa: E402  (the checks' runner, shared with metacomputer task verify)
import defaultvm  # noqa: E402  (which computer is your default one)
import procinfo  # noqa: E402  (the processes an agent's session leaves: its launcher's end)
from agentkit import manifests as _manifests, registry as _registry  # noqa: E402  (the agents' folders)

# The agents a session can run, by their --agent word (coding-agents/<name>/manifest.json "bench"), in the registry's order:
# each one's launcher is its folder's bench.py (its hooks, called with this module as B). The default, for a run that
# says none and an old run.json without one, is the registry's DEFAULT agent (by name, never its place in the list).
BENCH_AGENTS = {m["bench"]["switch"]: n for n, m in ((n, _manifests.manifest(n)) for n in _registry.AGENTS)
                if m.get("bench")}
# The agents bench doesn't run yet (their manifests' not_yet "bench"), by their install word: --agent WORD says why.
NOT_YET = {_manifests.manifest(n)["flag"]: (label, why) for n, label, why in _manifests.not_yet("bench")}
AGENTS = tuple(sorted(BENCH_AGENTS))
DEFAULT_AGENT = _manifests.manifest(_registry.DEFAULT)["bench"]["switch"]
B = sys.modules[__name__]


def hooks(agent):
    """The launcher (coding-agents/<name>/bench.py) of a session's agent, by its --agent word."""
    return _registry.module(BENCH_AGENTS[agent], "bench")


def prog_of(agent):
    """The agent's command (its manifest's prog)."""
    return _manifests.manifest(BENCH_AGENTS[agent])["prog"]

RESULTS = os.environ.get("BENCH_RESULTS") or os.path.join(LAB, "results", "bench")
TASKS = os.path.join(BENCH, "tasks")
# Task sets, by name: the default set, and the one built to bring up what the lessons address (bench/README.md).
TASK_SETS = {"standard": TASKS, "lessons": os.path.join(BENCH, "tasks-lessons")}
FIX = os.path.join(BENCH, "fixtures")
GUEST = os.path.join(BENCH, "guest")
SRV = "~/.cache/bench-srv"          # in the VM: fixture server, its log and helpers (hidden from ~/bench)
PREFIX = ("Use your virtual computer (the metacomputer) for this. Leave the virtual computer running when you "
          "finish; no recording is needed.\n\n")
SHELL_FORBID = ("\n\nDon't use a shell inside the virtual computer for this (no `metacomputer ssh` or "
                "`metacomputer sh`): work through its desktop.")
DEFAULTS = {"model": hooks(DEFAULT_AGENT).DEFAULT_MODEL, "skill": os.path.join(LAB, "skills", "metacomputer"), "shell": "allow",
            "coord_guard": "off", "key_guard": "off", "hub": "", "screen": "", "effort": "", "budget": "3", "cap": "60", "reset": "each",
            "lessons": "off", "agent": DEFAULT_AGENT, "pass_env": ""}


sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)
import termsafe  # noqa: E402  (the VM's words on their way to a terminal)


def log(msg):
    # (a setup's error and a check's score come from the VM)
    print(f"[{time.strftime('%H:%M:%S')}] {termsafe.escape_for_terminal(msg)}", flush=True)


def note(msg):
    """log() on the way out: what read this run's output can be gone (a closed terminal), which must end no clean-up."""
    try:
        log(msg)
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())     # nor may the next line


class Stops:
    """A stop asked for during a run: Ctrl-C, a kill, a closed terminal. The first one raises wherever the run is
    (KeyboardInterrupt, or SystemExit with 128 + the signal's number), so what it holds is given back on the way out. While
    something is held() it's only noted, and raised at its end: bench waits for the metacomputer command it runs (and says
    so), for a session's end and for the run's own clean-up. Later ones change nothing."""

    def __init__(self):
        self.asked, self.raised, self.depth, self.command = None, False, 0, None

    def catch(self):
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(s) != signal.SIG_IGN:      # one that's ignored stays so (nohup)
                signal.signal(s, self.came)

    def came(self, num, _frame):
        first, self.asked = not self.asked, self.asked or num
        if not self.depth:
            self.go()
        elif first and self.command:
            try:                      # (never print: this may have come in the middle of one)
                os.write(sys.stdout.fileno(), f"stopping once metacomputer {self.command} is done\n".encode())
            except OSError:
                pass

    def go(self):
        if self.asked and not self.raised:
            self.raised = True
            raise KeyboardInterrupt if self.asked == signal.SIGINT else SystemExit(128 + self.asked)

    @contextlib.contextmanager
    def held(self):
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
        if not self.depth:
            self.go()


STOPS = Stops()


# --- the VM, through this checkout's CLI ------------------------------------------------------
# The variables named with --pass-env (a model key, say) are for the agent sessions only. metacomputer's own commands
# that bench runs get bench's environment without them: reset and start, whose VM runner, gateway and hub keep running
# after them, and every other (stop, status, who, put, ssh, the settings it reads); so do the metacomputer commands of
# every agent's session, its MCP server's included, through the launchers in its work folder (prepare_workdir).
SESSION_ONLY = set()


def sessions_only(sw):
    """Note the variables this run hands its sessions only (--pass-env), before any metacomputer command runs."""
    SESSION_ONLY.update(pass_env_names(sw))


def own_env():
    """The environment for metacomputer's own commands: bench's, without the variables meant for the sessions only."""
    return {k: v for k, v in os.environ.items() if k not in SESSION_ONLY}


def mc(*args, input=None, timeout=300):
    """(exit status, output, errors) of a metacomputer command. It ends whole, a reset say, whatever stops the run: it's in a
    session of its own, since a terminal sends Ctrl-C to every program of the one that runs there. So it has no terminal
    either: without INPUT, its input is empty."""
    with STOPS.held():
        STOPS.command = args[0]
        try:
            r = subprocess.run([CLI, *args], input=input, stdin=subprocess.DEVNULL if input is None else None,
                               capture_output=True, text=True, timeout=timeout, env=own_env(), start_new_session=True)
            return r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"timed out after {timeout} s: metacomputer {' '.join(args[:2])}"
        finally:
            STOPS.command = None


def guest(script, timeout=300):
    return mc("ssh", "ops", "bash -s", input=script, timeout=timeout)


# What says which computer a command acts on. A question about one computer in particular leaves all of it out but its own
# answer: another computer chosen there, or your default one, would be taken for it.
CHOICES = ("MCOMP_VM", "MCOMP_CONFIG", "MCOMP_NO_DEFAULT_VM", "MCOMP_VM_ARG", "MCOMP_OS_ARG")


def choosing(**choice):
    """The environment in which CHOICE (MCOMP_CONFIG=FILE, say), and nothing else, says which computer is meant."""
    return dict({k: v for k, v in own_env().items() if k not in CHOICES}, **choice)


def settings_of(env, *names):
    """(the values of NAMES as scripts/lib.sh has them with ENV, None); (None, why) when it refuses the settings."""
    r = subprocess.run(["bash", "-c", '. "$1/scripts/lib.sh" >/dev/null; shift; for n in "$@"; do printf "%s\\n" "${!n}"; done',
                        "_", LAB, *names], capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
    out = r.stdout.split("\n")
    if r.returncode != 0 or len(out) <= len(names):
        said = [ln.strip() for ln in r.stderr.splitlines() if ln.strip()]
        return None, (said[-1] if said else "scripts/lib.sh didn't say why").removeprefix("metacomputer: ").rstrip(".")
    return out[:len(names)], None


def vm_config():
    got, why = settings_of(own_env(), "VM_NAME", "BASELINE_NAME", "SSH_PORT", "VM_DISPLAY")
    if got is None:
        sys.exit(f"the settings can't be used: {why}")
    return dict(zip(("vm", "baseline", "ssh_port", "display"), got))


def status():
    rc, out, _ = mc("status", "--json", timeout=120)
    try:
        return json.loads(out)
    except ValueError:
        return {"ready": False}


def busy_others():
    rc, out, _ = mc("who", "--json", timeout=60)
    try:
        d = json.loads(out)
    except ValueError:
        return []
    return [s for s in d.get("sessions", []) if s.get("active")] + list(d.get("direct", []))


def reset_vm():
    rc, out, err = mc("reset", "--yes", timeout=900)
    st = status()
    return rc == 0 and st.get("ready"), (err or out)[-400:], st


def set_screen(size):
    script = (". /run/user/$(id -u)/metacomputer/session.env; export DISPLAY XAUTHORITY; "
              "o=$(xrandr | awk '/ connected/{print $1; exit}'); xrandr --output \"$o\" --mode " + size +
              " && sleep 2 && xrandr | awk '/\\*/{print $1; exit}'")
    rc, out, err = guest(script, timeout=60)
    return out.strip() if rc == 0 else f"error: {(err or out).strip()[:200]}"


# --- tasks ----------------------------------------------------------------------------------
def load_set(name):
    """The tasks of one set, in file order, each marked with its set."""
    tasks = []
    for p in sorted(glob.glob(os.path.join(TASK_SETS[name], "*.toml"))):
        with open(p, "rb") as f:
            t = tomllib.load(f)
        t.setdefault("id", os.path.basename(p)[:-5])
        t["set"] = name
        tasks.append(t)
    return tasks


def load_tasks(ids=None):
    """The tasks to run: the standard set when `ids` is empty; otherwise a comma list of task ids and set names
    (`lessons`, `standard`), in that order, each task once."""
    if not ids:
        return load_set("standard")
    by = {t["id"]: t for s in TASK_SETS for t in load_set(s)}
    out, missing = [], []
    for i in [x.strip() for x in ids.split(",") if x.strip()]:
        picked = load_set(i) if i in TASK_SETS else [by[i]] if i in by else None
        if picked is None:
            missing.append(i)
            continue
        out += [t for t in picked if t["id"] not in {x["id"] for x in out}]
    if missing:
        sys.exit(f"unknown task(s): {', '.join(missing)} (bench/bench.py list --set all)")
    return out


SETUP_LIB = r"""
set -e
mkdir -p ~/bench/out
to_odf() { # FORMAT SRC OUTDIR: convert with a separate LibreOffice profile (never the user's)
  local so=/usr/bin/soffice
  [ -x "$HOME/.local/lib/lo-calc/program/soffice" ] && so="$HOME/.local/lib/lo-calc/program/soffice"
  mkdir -p "$3"
  "$so" -env:UserInstallation=file:///tmp/lo-bench-setup --headless --convert-to "$1" --outdir "$3" "$2" >/dev/null 2>&1 || true
  rm -rf /tmp/lo-bench-setup
  local b; b="$(basename "$2")"; [ -f "$3/${b%.*}.$1" ] || { echo "to_odf: no $3/${b%.*}.$1" >&2; return 1; }
}
"""


def setup_task(t):
    """Files, the fixture server, Calc if needed, then the task's own setup. Returns a dict."""
    info = {"ok": False}
    t0 = time.time()
    rc, out, err = guest("mkdir -p ~/bench/out " + SRV)
    if rc != 0:
        info["error"] = (err or out)[-300:]
        return info
    for f in t.get("files", []):
        rc, out, err = mc("put", os.path.join(FIX, "files", f), "--to", "~/bench", "--overwrite")
        if rc != 0:
            info["error"] = f"put {f}: {(err or out)[-200:]}"
            return info
    if "calc" in t.get("requires", []):
        cache = os.path.join(RESULTS, "cache", "lodeb")
        mc("put", os.path.join(GUEST, "calc-overlay.sh"), "--to", SRV, "--overwrite")
        if os.path.isdir(cache):
            mc("put", cache, "--to", SRV, "--overwrite")
        rc, out, err = guest(f"cd {SRV} && if [ ! -e /usr/lib/libreoffice/program/libsclo.so ] && ! ls lodeb/*.deb >/dev/null 2>&1; "
                             "then mkdir -p lodeb && (cd lodeb && apt-get download libreoffice-calc libreoffice-uiconfig-calc >/dev/null); fi; "
                             "bash calc-overlay.sh lodeb", timeout=300)
        info["calc"] = out.strip().split("\n")[-1] if rc == 0 else None
        if rc != 0:
            info["error"] = f"calc: {(err or out)[-300:]}"
            return info
    if t.get("serve"):
        mc("put", os.path.join(FIX, "site"), "--to", SRV, "--overwrite")
        mc("put", os.path.join(GUEST, "server.py"), "--to", SRV, "--overwrite")
        rc, out, err = guest(
            f"cd {SRV} && : > requests.jsonl && (setsid nohup python3 server.py site requests.jsonl 8000 "
            "</dev/null >server.err 2>&1 &) && for i in 1 2 3 4 5 6 7 8 9 10; do python3 -I -c "
            "'import urllib.request; urllib.request.urlopen(\"http://127.0.0.1:8000/index.html\", timeout=2)' "
            "2>/dev/null && break; sleep 0.5; done && : > requests.jsonl && echo serving")
        if "serving" not in out:
            info["error"] = f"server: {(err or out)[-300:]}"
            return info
    if t.get("setup"):
        rc, out, err = guest(SETUP_LIB + t["setup"], timeout=300)
        if rc != 0:
            info["error"] = f"setup: {(err or out)[-300:]}"
            return info
    info["ok"] = True
    info["s"] = round(time.time() - t0, 1)
    return info


# A task's check runs through lib/check.py, the runner `metacomputer task verify` uses too: over `metacomputer ssh ops`,
# in a fresh private folder in the guest under python3 -I, with checklib copied into that folder only. Its result is
# what this always returned: the check's report, or not passed with the end of what went wrong.
CHECK_HEAD = check.CHECK_HEAD
# The guest gives a check the whole 120 s the ssh call used to have, as before; the Mac waits check.GRACE_S longer (150 s)
# for connecting and starting Python, so the check's own time is never cut short.
CHECK_TIMEOUT_S = 120


def mc_transport(cmd, data, timeout):
    """lib/check.py's transport for bench: `metacomputer ssh ops CMD`, the payload on its standard input."""
    rc, out, err = mc("ssh", "ops", cmd, input=data.decode(), timeout=timeout)
    if rc == 124 and err.startswith("timed out after"):
        raise check.TransportTimeout(err)
    return rc, out.encode(), err.encode()


def check_task(t):
    return check.bench_result(check.run(mc_transport, "snippet", t["check"], CHECK_TIMEOUT_S))


# --- the headless session ---------------------------------------------------------------------
def trusted_prog(path=None, name=None):
    """The default agent's program (or another agent's, with name: its command) as an absolute path, looked up on PATH
    as it was before the
    shim folder goes in front (absolute entries only), and owned by you or root and not
    writable by other accounts. The session runs this file, never a program of that name found
    through the shim folder."""
    name = name or prog_of(DEFAULT_AGENT)
    entries = [d for d in (path if path is not None else os.environ.get("PATH", "")).split(os.pathsep) if os.path.isabs(d)]
    p = shutil.which(name, path=os.pathsep.join(entries))
    if not p:
        sys.exit(f"{name} isn't on PATH")
    real = os.path.realpath(p)
    st = os.stat(real)
    if st.st_uid not in (0, os.getuid()) or st.st_mode & 0o022:
        sys.exit(f"refusing {real}: owned by another account or writable by others")
    return real


# What of your environment an isolated session keeps: what a program needs to run, nothing that configures an agent
# or holds a credential. Variables named with --pass-env come on top.
SESSION_ENV_KEEP = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "USER", "LOGNAME", "SHELL")
# metacomputer's own settings its command reads (which test VM, and the guards that hold a session to it); never one
# that holds a credential.
SESSION_MCOMP_KEEP = ("MCOMP_CONFIG", "MCOMP_EXPECT_VM", "MCOMP_EXPECT_BASELINE", "MCOMP_EXPECT_CONFIG_SHA",
                      "MCOMP_EXPECT_SSH_PORT", "MCOMP_EXPECT_HOSTKEY", "MCOMP_LESSONS_DIR")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")


def tokens_only(agent):
    """An agent that reports tokens, never a cost (its launcher's TOKENS_ONLY; one bench doesn't know counts as one): no
    budget, no cap, cost n/a."""
    agent = agent or DEFAULT_AGENT
    return agent not in BENCH_AGENTS or hooks(agent).TOKENS_ONLY


def _hooks_or_default(agent):
    return hooks(agent if agent in BENCH_AGENTS else DEFAULT_AGENT)


def prepare_workdir(run_id, sw):
    """A fresh private folder (mkdtemp: 0700, yours, an unpredictable name in your own
    temporary folder) outside any repository (so no project instructions are picked up), with the
    skill under test as a project skill and `metacomputer` on PATH for this checkout.
    A predictable shared path like /tmp/mcomp-bench/<run> could be made in advance by
    another account, with an agent's program of its own in the shim folder."""
    work = tempfile.mkdtemp(prefix=f"mcomp-bench-{run_id}-")
    st = os.lstat(work)
    if not os.path.isdir(work) or os.path.islink(work) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        sys.exit(f"refusing the work folder {work}: not a private folder of yours")
    skill_dst = os.path.join(work, _hooks_or_default(sw.get("agent")).SKILL_HOME, "skills", "metacomputer")
    shutil.copytree(sw["skill"], skill_dst)
    # The skill names the installed launcher; point the copy at the session's own (agent-bin, below), which runs the
    # checkout under test.
    for p in glob.glob(os.path.join(skill_dst, "**", "*.md"), recursive=True):
        s = open(p).read()
        open(p, "w").write(s.replace("~/.local/bin/metacomputer", agent_launcher(work)))
    # metacomputer's commands for the session, whichever agent it is: launchers in the work folder (agent-bin) that run
    # this checkout's with your HOME and without the variables named with --pass-env (the agent's, a model key: never
    # metacomputer's, nor a hub's or gateway's such a command may start). Its MCP server is the first, and the shim
    # folder (first on PATH where the session keeps your HOME) holds links to them.
    os.makedirs(os.path.join(work, "agent-bin"), 0o700)
    write_launchers(work, sw)
    shim = os.path.join(work, "bin")
    os.mkdir(shim, 0o700)
    for launcher in agent_launchers(work):
        os.symlink(launcher, os.path.join(shim, os.path.basename(launcher)))
    cfg = os.path.join(work, "mcp.json")
    env = {"MCOMP_CONFIG": os.environ["MCOMP_CONFIG"], "MCOMP_COORD_GUARD": sw["coord_guard"],
           "MCOMP_KEY_GUARD": sw.get("key_guard") or "off"}
    if os.environ.get("MCOMP_EXPECT_VM"):
        env["MCOMP_EXPECT_VM"] = os.environ["MCOMP_EXPECT_VM"]
    if sw.get("hub"):
        env["MCOMP_MCP_HUB"] = sw.get("hub")
    env.update(lessons_env(sw))
    json.dump({"mcpServers": {"metacomputer": {"type": "stdio", "command": agent_launcher(work), "args": ["mcp-lazy"],
                                               "env": env}}}, open(cfg, "w"))
    h = hooks(sw["agent"]) if sw.get("agent") in BENCH_AGENTS else None
    if h is not None and hasattr(h, "prepare"):
        h.prepare(B, work, shim)            # what the agent's session reads in the work folder (its launcher's)
    # An isolated session's HOME is a throwaway one; metacomputer, the system under test, keeps yours (its settings, SSH
    # keys and vault are there): its launchers go first on that session's PATH, and they are the only commands its
    # approvals allow. A session that keeps your HOME (its launcher isn't ISOLATED) has the shim folder first instead.
    return work, cfg, shim


def write_launchers(work, sw):
    """The session's metacomputer commands (agent_launchers): each runs this checkout's CLI with your HOME, without the
    variables named with --pass-env, whatever the agent's own environment holds."""
    drop = [n for n in pass_env_names(sw) if ENV_NAME.fullmatch(n)]
    for launcher in agent_launchers(work):
        with open(launcher, "w") as f:
            f.write(f"#!/bin/sh\nHOME={shlex.quote(os.path.expanduser('~'))}; export HOME\n"
                    + (f"unset {' '.join(drop)}\n" if drop else "")
                    + f"exec {shlex.quote(CLI)} \"$@\"\n")
        os.chmod(launcher, 0o700)


def agent_launchers(work):
    return [os.path.join(work, "agent-bin", n) for n in ("metacomputer", "mcomp")]


def agent_launcher(work):
    return agent_launchers(work)[0]


def agent_server(cfg, timeout_key, timeout):
    """The session's MCP server (command, args, env) as the default agent's sessions get it, for another agent's config; it runs
    with your HOME (metacomputer's state is there), whatever HOME the agent has."""
    srv = json.load(open(cfg))["mcpServers"]["metacomputer"]
    return {"command": srv["command"], "args": ["mcp-lazy"], "env": dict(srv["env"], HOME=os.path.expanduser("~")),
            timeout_key: timeout}


def prompt_of(t, sw):
    return PREFIX + t["prompt"].strip() + (SHELL_FORBID if sw["shell"] == "forbid" else "")


def own_model(sw):
    """The model to name, or None for the agent's own default (switches_from sets AGENT-default)."""
    return None if sw["model"].endswith("-default") else sw["model"]


def pass_env_names(sw):
    return [n for n in (sw.get("pass_env") or "").replace(" ", "").split(",") if n]


def session_env(sw, home):
    """An isolated session's environment: only what a program needs (SESSION_ENV_KEEP), the throwaway HOME, the
    metacomputer settings its server and command read, and the variables named with --pass-env."""
    env = {k: os.environ[k] for k in SESSION_ENV_KEEP if k in os.environ}
    env["HOME"] = home
    for k in SESSION_MCOMP_KEEP:
        if k in os.environ:
            env[k] = os.environ[k]
    for n in pass_env_names(sw):
        if n in os.environ:
            env[n] = os.environ[n]
    return env


def isolate_session(agent, sw, work, cfg, home, prog, env):
    """Set up an isolated session's throwaway HOME for one agent; returns its command line (after the program) and the
    environment (its launcher's isolate: approval goes to metacomputer only, as far as each agent can scope it)."""
    return hooks(agent).isolate(B, sw, work, cfg, home, prog, env)


def end_isolated(agent, prog, home):
    """After an isolated session, however it ended: what the agent's launcher stops (its end: a gateway the session
    started, say), then the throwaway HOME deleted through safedelete."""
    h = hooks(agent)
    if hasattr(h, "end"):
        h.end(B, prog, home)
    safedelete.rmtree(home, quiet=True)


def _call(state, name, inp, content, is_err, cid=None):
    """One finished tool call as the stream-json pair metrics.py and transcripts.py read."""
    state["calls"] = state.get("calls", 0) + 1
    cid = cid or f"call_{state['calls']}"
    return [{"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": cid, "name": name, "input": inp}]}, "session_id": state.get("sid")},
            {"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": cid, "content": content, "is_error": bool(is_err)}]},
             "session_id": state.get("sid")}]


# The agents' shell tools and their names for metacomputer's tools (their launchers' SHELL_TOOLS and TOOL_PREFIX).
SHELL_TOOLS = tuple(t for a in BENCH_AGENTS for t in getattr(hooks(a), "SHELL_TOOLS", ()))
TOOL_PREFIXES = tuple(getattr(hooks(a), "TOOL_PREFIX") for a in BENCH_AGENTS if getattr(hooks(a), "TOOL_PREFIX", None))


def _shell_or_mcp(name, inp):
    """A tool's name as the stream-json events name it: an agent's shell tool as Bash, metacomputer's as
    mcp__metacomputer__*."""
    if name in SHELL_TOOLS:
        return "Bash", {"command": (inp or {}).get("command") or ""}
    for p in TOOL_PREFIXES:
        if name.startswith(p):
            return "mcp__metacomputer__" + name[len(p):], inp
    return name, inp


def lessons_env(sw):
    """The lessons switch for the session's MCP server: MCOMP_LESSONS on|off, and the store it reads
    (MCOMP_LESSONS_DIR as this run has it, else the default store)."""
    env = {"MCOMP_LESSONS": sw.get("lessons") or "off"}
    if os.environ.get("MCOMP_LESSONS_DIR"):
        env["MCOMP_LESSONS_DIR"] = os.environ["MCOMP_LESSONS_DIR"]
    return env


def lessons_record(sw):
    """What the sessions get: how many lessons and a hash of the exact instruction text (lib/learn_store.py)."""
    import hashlib
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import learn_store
    env = dict(os.environ, **lessons_env(sw))
    text = learn_store.instructions_text(env)
    s = learn_store.summary(env)
    try:
        ids = [x.get("id") for x in learn_store.approved(env)[0][:s["delivered"]]] if text else []
    except Exception:
        ids = []
    return {"lessons_count": s["delivered"] if text else 0,
            "lessons_hash": hashlib.sha256(text.encode()).hexdigest()[:12] if text else None,
            "lessons_ids": ids,             # which lessons (a comparison names the tasks whose targets they answer)
            "lessons_problem": s["problem"]}


def read_or_none(path):
    """A file's bytes as they are (what's compared with it later, or put back, has to be exactly them), or None when it
    can't be read."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def run_session(t, sw, work, cfg, shim, tdir, prog=None):
    """One headless session, start to end. A stop asked for meanwhile ends it, and is raised once all of it is over."""
    agent = sw.get("agent") or DEFAULT_AGENT
    prog = prog or trusted_prog(os.environ.get("PATH", ""), prog_of(agent))   # before the shim goes first
    with STOPS.held():
        if not hooks(agent).ISOLATED:
            return _session(t, sw, work, cfg, shim, tdir, prog, None)
        home = tempfile.mkdtemp(prefix="mcomp-bench-home-")      # private (0700), removed when the session ends
        try:
            return _session(t, sw, work, cfg, shim, tdir, prog, home)
        finally:
            end_isolated(agent, prog, home)


# What's left of a session gets this long to end (s): its helpers, once the agent has ended by itself; all of it once it's
# asked to (SIGTERM); and once it's killed.
SESSION_END_S = (5, 15, 5)


def end_session(proc):
    """End what's left of a session: the agent and every process of its group (it has one of its own, so a stop at the
    terminal reaches none of them). True once there's none."""
    def left():
        try:
            os.killpg(proc.pid, 0)
            return True
        except (ProcessLookupError, PermissionError):      # none, or only ones that have ended (macOS)
            return False
    by_itself = proc.poll() is not None
    for sig, wait in list(zip((None, signal.SIGTERM, signal.SIGKILL), SESSION_END_S))[0 if by_itself else 1:]:
        if sig is not None:
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if proc.poll() is not None and not left():
                return True
            time.sleep(0.05)
    return False


def _session(t, sw, work, cfg, shim, tdir, prog, home):
    h = hooks(sw.get("agent") or DEFAULT_AGENT)
    kept = h.before(B) if hasattr(h, "before") else None     # what its launcher puts back after the session (after)
    try:
        return _agent_run(t, sw, work, cfg, shim, tdir, prog, home)
    finally:
        if hasattr(h, "after"):
            h.after(B, kept, cfg)


def _agent_run(t, sw, work, cfg, shim, tdir, prog, home):
    agent = sw.get("agent") or DEFAULT_AGENT
    h = hooks(agent)
    env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE"}
    if home:
        args, env = isolate_session(agent, dict(sw, _task=t), work, cfg, home, prog, session_env(sw, home))
        env["PATH"] = os.path.dirname(agent_launcher(work)) + os.pathsep + env.get("PATH", "")
        budget = None
    else:
        args, budget = h.args(B, t, sw, cfg)
    if not home:
        env["PATH"] = shim + os.pathsep + env.get("PATH", "")
    env["MCOMP_COORD_GUARD"] = sw["coord_guard"]
    env["MCOMP_KEY_GUARD"] = sw.get("key_guard") or "off"
    if sw.get("hub"):
        env["MCOMP_MCP_HUB"] = sw.get("hub")
    env.update(lessons_env(sw))
    timeout = int(t.get("timeout_s", 600))
    events, times = [], []
    state = {"cwd": work, "calls": 0}
    mapper = (lambda ev, st: h.events(B, ev, st)) if hasattr(h, "events") else None
    envelope = getattr(h, "ENVELOPE", False)
    whole = []                     # an agent whose output is one JSON envelope, possibly over several lines

    def reader():
        for line in proc.stdout:
            if envelope:
                whole.append(line)
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            for e in (mapper(ev, state) if mapper else [ev]):
                small = metrics.compact(e)
                dt = round(time.time() - t0, 2)
                events.append(small)
                times.append(dt)
                tr.write(json.dumps({"t": dt, **small}) + "\n")

    timed_out = False
    t0, deadline = time.time(), time.monotonic() + timeout
    with gzip.open(os.path.join(tdir, "transcript.jsonl.gz"), "wt") as tr, open(os.path.join(tdir, "session.stderr"), "w") as err:
        proc = subprocess.Popen([prog, *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=err, text=True, start_new_session=True)
        th = threading.Thread(target=reader, daemon=True)
        try:
            th.start()
            while proc.poll() is None and not STOPS.asked and not timed_out:
                try:
                    proc.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    timed_out = time.monotonic() > deadline
            wall = round(time.time() - t0, 1)
            if timed_out:
                log(f"  timeout after {timeout} s; stopping the session")
            elif proc.poll() is None:
                note("  a stop was asked for: ending the agent's session first")
        finally:
            if not end_session(proc):
                note(f"  some of the session's processes didn't end (process group {proc.pid})")
            if th.ident:
                th.join(timeout=10)
        if envelope:
            try:
                env_obj = json.loads("".join(whole))
            except ValueError:
                env_obj = None
            for e in h.envelope_events(env_obj, state):
                small = metrics.compact(e)
                dt = round(time.time() - t0, 2)
                events.append(small)
                times.append(dt)
                tr.write(json.dumps({"t": dt, **small}) + "\n")
    return events, times, {"exit": proc.returncode, "timed_out": timed_out, "wall_s": wall,
                           "timeout_s": timeout, "budget_usd": budget, "max_turns": int(t.get("max_turns", 60))}


# --- a run --------------------------------------------------------------------------------------
def agent_version(agent, prog):
    """What the agent says its version is (the first line of `PROG --version`), as run.json records it: its launcher's
    version() where it has one (what it can read when the agent can't tell, say), and an unknown version said as
    "unknown", never "vunknown"."""
    try:
        out = subprocess.run([prog, "--version"], capture_output=True, text=True, timeout=300,
                             stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    line = (out.strip().splitlines() or [""])[0]
    h = hooks(agent) if agent in BENCH_AGENTS else None
    if h is not None and hasattr(h, "version"):
        line = h.version(B, line, out)
    return re.sub(r"(?<![A-Za-z0-9])v(unknown)\b", r"\1", line)


def git_info():
    # None of the caller's GIT_* (a git hook's GIT_DIR, say): git would answer for another repository.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def g(*a):
        return subprocess.run(["git", "-C", LAB, *a], capture_output=True, text=True, env=env).stdout.strip()
    return {"sha": g("rev-parse", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(g("status", "--porcelain", "--untracked-files=no"))}


def skill_hash(d):
    import hashlib
    h = hashlib.sha256()
    for p in sorted(glob.glob(os.path.join(d, "**", "*"), recursive=True)):
        if os.path.isfile(p):
            h.update(os.path.relpath(p, d).encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()[:12]


def switches_from(a):
    sw = {}
    for k, d in DEFAULTS.items():
        v = getattr(a, k, None)
        sw[k] = v if v not in (None, "") else os.environ.get("BENCH_" + k.upper(), d)
    sw["skill"] = os.path.abspath(os.path.expanduser(sw["skill"]))
    if sw["agent"] in NOT_YET and sw["agent"] not in AGENTS:
        label, why = NOT_YET[sw["agent"]]
        sys.exit(f"bench doesn't run {label} yet ({why}); --agent takes {'|'.join(AGENTS)}")
    if sw["shell"] not in ("allow", "forbid") or sw["coord_guard"] not in ("on", "off") or sw["reset"] not in ("each", "none") \
            or sw["key_guard"] not in ("on", "note", "off") \
            or sw["hub"] not in ("", "on", "off") or sw["lessons"] not in ("on", "off") or sw["agent"] not in AGENTS:
        sys.exit("bad switch value (shell allow|forbid, coord-guard on|off, key-guard on|note|off, hub on|off, reset "
                 f"each|none, lessons on|off, agent {'|'.join(AGENTS)})")
    if any(not ENV_NAME.fullmatch(n) for n in pass_env_names(sw)):
        sys.exit("--pass-env takes variable names (NAME[,NAME...]), never values")
    if hasattr(hooks(sw["agent"]), "model"):     # the agent's own default model unless --model names one it runs
        sw["model"] = hooks(sw["agent"]).model(sw, DEFAULTS["model"])
    if not os.path.isfile(os.path.join(sw["skill"], "SKILL.md")):
        sys.exit(f"no SKILL.md in {sw['skill']}")
    for k in ("budget", "cap"):
        try:
            x = float(sw[k])
        except (TypeError, ValueError):
            x = float("nan")
        if not math.isfinite(x) or x <= 0:
            sys.exit(f"--{k} must be a positive number of US dollars (got {sw[k]!r})")
    return sw


def charge(rec):
    """What a task's record counts against the cap: its reported cost, or, when a session ran and reported none
    (killed at the timeout, crashed, cut off), its whole budget: an unknown cost is never free."""
    cost = (rec.get("metrics") or {}).get("cost_usd")
    if isinstance(cost, (int, float)) and not isinstance(cost, bool) and math.isfinite(cost) and cost >= 0:
        return float(cost)
    sess = rec.get("session") or {}
    if sess:
        return float(sess.get("budget_usd") or rec.get("budget_usd") or 0)
    return 0.0


def reservations_of(meta):
    """The budget reservations a run.json holds: `reservations` (each with its own id), plus the single
    `reserved` and the `unrecorded_reservations` that runs before them wrote."""
    out = []
    for r in (meta or {}).get("reservations") or []:
        if isinstance(r, dict) and r.get("id"):
            out.append(r)
    legacy = [(meta or {}).get("reserved")] + list((meta or {}).get("unrecorded_reservations") or [])
    for r in legacy:
        if isinstance(r, dict) and r.get("task"):
            out.append(dict(r, id=r.get("id") or f"legacy-{r.get('task')}-{r.get('at')}", legacy=True))
    seen, uniq = set(), []
    for r in out:
        if r["id"] not in seen:
            seen.add(r["id"])
            uniq.append(r)
    return uniq


def reconciled(res, recs):
    """A reservation is settled only by the record of its own attempt (its cost, or its budget when the cost is
    unknown, is then charged through that record): one that names its id. A reservation migrated from a run
    before ids can be settled only by a record from before ids too (one with no `reservation`) for its task and
    time; a later attempt's record names its own reservation and never settles an older one. Deterministic and
    idempotent: records are only ever appended, so a settled reservation stays settled and an unsettled one is
    charged on every resume."""
    if res.get("legacy"):
        return any("reservation" not in r and r.get("task") == res.get("task")
                   and str(r.get("started", "")) >= str(res.get("at", "")) for r in recs)
    return any(r.get("reservation") == res["id"] for r in recs)


def spent_so_far(recs, reservations):
    """(spent, outstanding): what the run has spent, each record charged as charge() says, plus every reservation
    no record settles: a session whose runner died before recording it. Outstanding reservations stay in run.json
    and are charged on every later resume, however many there are."""
    outstanding = [r for r in reservations if not reconciled(r, recs)]
    spent = sum(charge(r) for r in recs)
    for r in outstanding:
        try:
            spent += max(0.0, float(r.get("usd") or 0))
        except (TypeError, ValueError):
            pass
    return spent, outstanding


def write_whole(p, text):
    """A file of a run, replaced by rename: what it held stays until all of the new one is on the disk."""
    tmp = p + f".tmp-{os.getpid()}"
    try:
        with open(tmp, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_meta(rdir, meta):
    """run.json (a reservation must never be lost to a half-written file)."""
    write_whole(os.path.join(rdir, "run.json"), json.dumps(meta, indent=2))


def main_vm():
    """(the name of this checkout's main VM, None): config/local.env's (the defaults' without that file), whatever this run
    was given and whichever computer is the default one. (None, why) when that can't be told."""
    got, why = settings_of(choosing(MCOMP_NO_DEFAULT_VM="1"), "VM_NAME")
    return (got[0], None) if got and got[0] else (None, why or "its settings name none")


def in_use(vm):
    """Why VM is a computer you use, which no benchmark may reset; None for a test VM. That's this checkout's main VM (one
    handed over as that, BENCH_PROTECTED_VM, comes on top), your default computer and an operating system's. While one of
    those can't be told, it could be this one."""
    main, why = main_vm()
    if vm in ("metacomputer", main, os.environ.get("BENCH_PROTECTED_VM")):
        return "it's your main VM"
    if main is None:
        return f"which computer is your main VM can't be told, so it may be this one ({why})"
    folder = os.path.join(LAB, "config")
    for f in sorted(os.listdir(folder)):
        m = defaultvm.OS_FILE.fullmatch(f)
        if f != "default-vm" and not m:
            continue
        what = f"your default {m.group(1)} computer" if m else "your default computer"
        try:
            name = defaultvm.read(os.path.join(folder, f))
        except defaultvm.Refused as e:
            return f"which one is {what} can't be told, so it may be this one ({e})"
        if name == vm:
            return f"it's {what} (config/{f})"
    return None


def config_sha():
    try:
        with open(os.environ["MCOMP_CONFIG"], "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except (OSError, KeyError):
        return ""


ALLOW_MAIN = {"on": False}


def verify_target():
    """The VM about to be reset, checked again: never one you use (in_use; --allow-main-vm lets it), and, when a caller
    confirmed one (`metacomputer learn bench`: BENCH_EXPECT_VM, _BASELINE, _CONFIG_SHA), exactly that VM from
    exactly that settings file. The settings are shell code that can change between runs. Returns vm_config()."""
    vc = vm_config()
    e = os.environ.get
    if not vc["vm"]:
        sys.exit("the settings name no VM")
    why = None if ALLOW_MAIN["on"] else in_use(vc["vm"])
    if why:
        sys.exit(f"MCOMP_CONFIG names {vc['vm']}, and {why}. Every task resets its VM: use a test VM (or pass --allow-main-vm).")
    for key, now in (("BENCH_EXPECT_VM", vc["vm"]), ("BENCH_EXPECT_BASELINE", vc["baseline"]),
                     ("BENCH_EXPECT_CONFIG_SHA", config_sha())):
        if e(key) and e(key) != now:
            sys.exit(f"refusing: the settings changed since they were confirmed ({key}: expected {e(key)[:16]}, "
                     f"now {now[:16] or 'nothing'}); no VM was reset")
    return vc


def require_config(allow_main):
    config = os.environ.get("MCOMP_CONFIG")
    if not config:
        sys.exit("Set MCOMP_CONFIG to the test VM's settings file: the benchmark resets that VM before each task.")
    if not os.path.isfile(config):
        sys.exit(f"MCOMP_CONFIG names {config}, and there's no such file: it takes the test VM's settings file.")
    ALLOW_MAIN["on"] = bool(allow_main)
    vc = verify_target()
    # Every metacomputer command this run starts (reset, stop, the sessions' bridge) refuses once the settings
    # name another VM than this one (bin/metacomputer, MCOMP_EXPECT_VM); a reset also checks, in its own process
    # and right before it replaces the VM, the baseline and the settings file's hash (expect_guard).
    os.environ["MCOMP_EXPECT_VM"] = vc["vm"]
    os.environ["MCOMP_EXPECT_BASELINE"] = os.environ.get("BENCH_EXPECT_BASELINE") or vc["baseline"]
    os.environ["MCOMP_EXPECT_CONFIG_SHA"] = os.environ.get("BENCH_EXPECT_CONFIG_SHA") or config_sha()
    return vc


def check_run_id(run_id):
    """A run's folder is one of its own in the results folder: its tasks' folders are deleted and made again."""
    if run_id in (".", "..") or "/" in run_id or any(ord(c) < 32 or ord(c) == 127 for c in run_id):
        sys.exit("--run-id is the name of a folder in the results folder: no / in it, and not . or ..")
    return run_id


def check_deletes(rdir, tasks):
    """Refuses a run whose task folders may not be deleted (lib/safedelete.py) before any VM is reset or budget kept."""
    dirs = [d for d in (os.path.join(rdir, t["id"]) for t in tasks) if os.path.lexists(d)]
    try:
        prot = safedelete.protected() if dirs else []
        for d in dirs:
            safedelete.check(d, prot)
    except safedelete.Refused as e:
        sys.exit(f"nothing was run: this run's earlier results can't be replaced: {e}")


def cmd_run(a):
    # Before any of metacomputer's commands (the settings require_config reads too): they never get those variables.
    sessions_only({"pass_env": a.pass_env or os.environ.get("BENCH_PASS_ENV", "")})
    vc = require_config(a.allow_main_vm)
    sw = switches_from(a)
    sessions_only(sw)
    tasks = load_tasks(a.tasks)
    h = hooks(sw["agent"])
    if hasattr(h, "refuse"):               # before any VM is reset: refused now rather than at the first session
        h.refuse(B, sw, trusted_prog(None, prog_of(sw["agent"])))
    run_id = check_run_id(a.run_id or datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    rdir = os.path.join(RESULTS, run_id)
    check_deletes(rdir, tasks)
    os.makedirs(rdir, exist_ok=True)
    tokens = tokens_only(sw["agent"])         # an agent that reports tokens: no dollars to count
    agent_v = agent_version(sw["agent"], trusted_prog(None, prog_of(sw["agent"])))
    meta = {"run_id": run_id, "started": datetime.datetime.now().isoformat(timespec="seconds"),
            "metacomputer": git_info(), "vm": vc["vm"], "baseline": vc["baseline"], "agent_version": agent_v,
            **({h.VERSION_KEY: agent_v} if getattr(h, "VERSION_KEY", None) else {}),
            "switches": dict(sw, skill_hash=skill_hash(sw["skill"]), **lessons_record(sw),
                             coord_guard_in_bridge=os.path.exists(os.path.join(LAB, "lib", "mcp_hub.py"))
                             and "MCOMP_COORD_GUARD" in open(os.path.join(LAB, "lib", "mcp_hub.py")).read(),
                             key_guard_in_bridge=os.path.exists(os.path.join(LAB, "lib", "mcp_hub.py"))
                             and "MCOMP_KEY_GUARD" in open(os.path.join(LAB, "lib", "mcp_hub.py")).read()),
            "tasks": [t["id"] for t in tasks],
            "task_sets": sorted({t.get("set", "standard") for t in tasks}),
            "vm_options": status().get("options")}   # the optional hardening (action log, SSH, driver mode)
    # Resuming: keep the first start time, and count what the run has spent already against the cap.
    old = json.load(open(os.path.join(rdir, "run.json"))) if os.path.exists(os.path.join(rdir, "run.json")) else None
    old_agent = ((old or {}).get("switches") or {}).get("agent") or DEFAULT_AGENT
    if old and old_agent != sw["agent"]:
        # one agent per run: its costs (dollars or none), its reports and its comparison all assume it
        sys.exit(f"run {run_id} was made with {old_agent}; a run holds one agent's results: use another --run-id")
    all_recs = report.load_all(rdir)
    if old:
        meta["started"] = old.get("started", meta["started"])
        meta["resumed"] = old.get("resumed", []) + [datetime.datetime.now().isoformat(timespec="seconds")]
        if old.get("switches") != meta["switches"] or (old.get("metacomputer") or {}).get("sha") != meta["metacomputer"]["sha"]:
            meta["resume_note"] = {"earlier_switches": old.get("switches"), "earlier_metacomputer": old.get("metacomputer")}
    spent, meta["reservations"] = spent_so_far(all_recs, reservations_of(old))
    cap = float(sw["cap"])
    write_meta(rdir, meta)
    log(f"run {run_id}: {len(tasks)} task(s) on VM {vc['vm']}, model {sw['model']}, cap ${sw['cap']}"
        + (f"; ${spent:.2f} spent already, {len(meta['reservations'])} unsettled reservation(s) counted"
           if old else ""))
    # done = the latest record of each task, unless that was an infrastructure failure (retried)
    done = {r["task"] for r in report.latest(all_recs) if not infra_reason(r)}
    work = None
    try:
        with STOPS.held():
            work, cfg, shim = prepare_workdir(run_id, sw)
        for i, t in enumerate(tasks, 1):
            if t["id"] in done:
                log(f"[{i}/{len(tasks)}] {t['id']}: already in this run, skipped")
                continue
            budget = 0.0 if tokens else float(t.get("budget_usd") or sw["budget"])  # no dollars to count for tokens
            if not tokens and spent + budget > cap:       # those runs (older ones charged budgets) aren't capped
                log(f"stopping: ${spent:.2f} spent, the next task could take ${budget:.2f}, cap ${cap:.2f}")
                meta["stopped"] = f"cap: ${spent:.2f} spent before {t['id']}"
                break
            others = busy_others()
            if others:
                log(f"stopping: another controller is using {vc['vm']}: {json.dumps(others)[:300]}")
                meta["stopped"] = "VM in use by another controller"
                break
            log(f"[{i}/{len(tasks)}] {t['id']}: {t.get('title', '')}")
            # reserve the task's budget before its session starts: if this process dies before the record is
            # written, every later resume charges it
            res = {"id": uuid.uuid4().hex[:12], "task": t["id"], "usd": budget,
                   "at": datetime.datetime.now().isoformat(timespec="seconds")}
            meta["reservations"].append(res)
            write_meta(rdir, meta)
            rec = run_task(t, sw, rdir, work, cfg, shim)
            rec["budget_usd"] = budget
            rec["reservation"] = res["id"]
            rec["agent"] = sw["agent"]
            if not tokens and rec.get("session") and not isinstance((rec.get("metrics") or {}).get("cost_usd"), (int, float)):
                rec["cost_unknown"] = True       # no cost reported: counted at its budget
            spent += charge(rec)
            with open(os.path.join(rdir, "results.jsonl"), "a") as f:
                f.write(json.dumps(rec) + "\n")
                f.flush()
                os.fsync(f.fileno())
            meta["reservations"] = [r for r in meta["reservations"] if r["id"] != res["id"]]   # settled by the record
            write_meta(rdir, meta)
            mm = rec["metrics"]
            log(f"  {'PASS' if rec['check'].get('pass') else 'fail'} score={rec['check'].get('score')} "
                + (f"tokens={mm.get('input_tokens') or 0:,} in/{mm.get('output_tokens') or 0:,} out " if tokens
                   else f"cost=${mm.get('cost_usd') or 0:.2f} ")
                + f"turns={mm.get('turns')} {rec['session'].get('wall_s')} s "
                f"shots={mm.get('screenshots')} tree={mm.get('tree_reads')} shell={mm.get('shell_calls')}"
                + ("" if tokens else f"  (run total ${spent:.2f})"))
            why = infra_reason(rec)
            if why and why.startswith("api"):
                # A usage or rate limit fails every later task in a second; stop, and retry
                # these tasks by running the same --run-id again later.
                log(f"stopping: {why}")
                meta["stopped"] = why
                break
    finally:
        with STOPS.held():
            try:
                if STOPS.raised:
                    meta["stopped"] = "interrupted"
                meta["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
                meta["spent_usd"] = round(spent, 4)
                write_meta(rdir, meta)
            finally:
                if work:
                    kept = io.StringIO()
                    safedelete.rmtree(work, quiet=True, out=kept)
                    if kept.getvalue():
                        note(kept.getvalue().strip())
                if not a.keep_running:
                    note(f"stopping {vc['vm']}")
                    mc("stop", timeout=300)
    path = report.write_summary(rdir)
    log(f"summary: {path}")


infra_reason = report.infra_reason


def run_task(t, sw, rdir, work, cfg, shim):
    tdir = os.path.join(rdir, t["id"])
    safedelete.rmtree(tdir)
    os.makedirs(tdir)
    rec = {"task": t["id"], "title": t.get("title"), "route": t.get("route"), "apps": t.get("apps", []),
           "set": t.get("set", "standard"), "targets": list(t.get("targets") or []),
           "task_lessons": list(t.get("lessons") or []),
           "started": datetime.datetime.now().isoformat(timespec="seconds"), "infra_retries": 0}
    st = {}
    for attempt in range(2):
        if sw["reset"] == "each":
            verify_target()                     # right before every reset
            ok, msg, st = reset_vm()
        else:
            st = status()
            ok, msg = st.get("ready"), ""
            if not ok:
                mc("start", timeout=600)
                st = status()
                ok = st.get("ready")
        setup = {"ok": False, "error": msg}
        if ok:
            rec["screen"] = set_screen(sw["screen"]) if sw["screen"] else None
            setup = setup_task(t)
        if setup.get("ok"):
            break
        rec["infra_retries"] += 1
        log(f"  infrastructure problem ({setup.get('error', '')[:160]}); {'retrying' if attempt == 0 else 'giving up'}")
    g = st.get("guest") or {}
    rec["env"] = {"driver_version": g.get("driver_version"), "resolution": g.get("resolution"),
                  "mcp_server": (st.get("mcp") or {}).get("server"), "calc": setup.get("calc")}
    rec["setup"] = setup
    if not setup.get("ok"):
        rec.update(session={}, check={"pass": False, "score": 0.0, "error": "setup failed"},
                   metrics=metrics.analyze([]), infra_failure=True)
        return rec
    events, times, sess = run_session(t, sw, work, cfg, shim, tdir)
    rec["session"] = sess
    for _ in range(20):              # let the session's bridge exit and drop its claim
        if not busy_others():
            break
        time.sleep(0.5)
    rec["check"] = check_task(t)
    rec["metrics"] = metrics.analyze(events, times)
    if rec["env"]["resolution"] and sw["screen"]:
        rec["env"]["resolution"] = rec.get("screen")
    why = infra_reason(rec)
    if why:
        rec["infra_failure"] = why
    json.dump(rec, open(os.path.join(tdir, "result.json"), "w"), indent=2)
    return rec


def cmd_remetric(a):
    """Recompute every task's metrics from its saved transcript (after changing metrics.py)."""
    rdir = os.path.join(RESULTS, a.run_id)
    recs = report.load_all(rdir)
    last = {r["task"]: i for i, r in enumerate(recs)}   # a task's folder holds its latest attempt only
    for i, rec in enumerate(recs):
        p = os.path.join(rdir, rec["task"], "transcript.jsonl.gz")
        if last[rec["task"]] != i or not os.path.exists(p):
            continue
        events, times = [], []
        for line in gzip.open(p, "rt"):
            ev = json.loads(line)
            times.append(ev.pop("t", 0.0))
            events.append(ev)
        rec["metrics"] = metrics.analyze(events, times)
        write_whole(os.path.join(rdir, rec["task"], "result.json"), json.dumps(rec, indent=2))
    # (what the run has spent and which tasks are done is read from it when the run is resumed)
    write_whole(os.path.join(rdir, "results.jsonl"), "".join(json.dumps(rec) + "\n" for rec in recs))
    print(report.write_summary(rdir))


def cmd_check(a):
    require_config(a.allow_main_vm)
    t = load_tasks(a.task)[0]
    if a.setup:
        print(json.dumps(setup_task(t)))
    print(json.dumps(check_task(t), indent=2))


def cmd_list(a):
    sets = list(TASK_SETS) if a.set == "all" else [a.set or "standard"]
    for s in sets:
        if s not in TASK_SETS:
            sys.exit(f"no task set {s!r} (sets: {', '.join(TASK_SETS)}, all)")
        if len(sets) > 1:
            print(f"[{s}]")
        for t in load_set(s):
            req = f"  needs {','.join(t['requires'])}" if t.get("requires") else ""
            tg = f"  targets: {', '.join(t['targets'])}" if t.get("targets") else (
                "  (control: no built-in lesson)" if s == "lessons" else "")
            print(f"{t['id']:<18} {t.get('route', ''):<7} {t.get('title', '')}{req}{tg}")


def cmd_export(a):
    print(json.dumps(report.public_summary(os.path.join(RESULTS, a.run_id)), indent=2))


def main():
    ap = strictargs.Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--set", default="standard", help="standard, lessons or all")
    ex = sub.add_parser("export")
    ex.add_argument("run_id")
    r = sub.add_parser("run")
    r.add_argument("--tasks")
    r.add_argument("--run-id")
    for k in DEFAULTS:
        r.add_argument("--" + k.replace("_", "-"), dest=k)
    r.add_argument("--keep-running", action="store_true", help="leave the VM running afterwards")
    r.add_argument("--allow-main-vm", action="store_true")
    c = sub.add_parser("check")
    c.add_argument("task")
    c.add_argument("--setup", action="store_true", help="run the task's setup first (no reset)")
    c.add_argument("--allow-main-vm", action="store_true")
    rp = sub.add_parser("report")
    rp.add_argument("run_id")
    cp = sub.add_parser("compare")
    cp.add_argument("run_a")
    cp.add_argument("run_b")
    rm = sub.add_parser("remetric")
    rm.add_argument("run_id")
    a = ap.parse_args()
    if a.cmd in ("run", "check"):
        STOPS.catch()
    try:
        command(a)
    except KeyboardInterrupt:
        note("stopped")
        sys.exit(128 + signal.SIGINT)


def command(a):
    if a.cmd == "run":
        cmd_run(a)
    elif a.cmd == "remetric":
        cmd_remetric(a)
    elif a.cmd == "check":
        cmd_check(a)
    elif a.cmd == "list":
        cmd_list(a)
    elif a.cmd == "export":
        cmd_export(a)
    elif a.cmd == "report":
        print(open(report.write_summary(os.path.join(RESULTS, a.run_id))).read())
    elif a.cmd == "compare":
        print(open(report.write_compare(os.path.join(RESULTS, a.run_a), os.path.join(RESULTS, a.run_b))).read())


if __name__ == "__main__":
    main()
