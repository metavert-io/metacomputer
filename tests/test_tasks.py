#!/usr/bin/env python3
"""Tasks with a contract, and the checks' runner (lib/tasks.py, lib/check.py, bin/metacomputer do_task). No VM.

- lib/check.py: each check's result from what the guest answers (a script's exit 0, 1 or anything else; a snippet's
  report, or none; a deadline in the guest; no answer); its detail cut to 200 characters on one line, control
  characters shown as '?'; the guest's own run: python3 -I in a fresh folder made for it and removed after.
- bench's results through it: every check of both task sets, on an empty home and on homes with outcomes made up,
  gives exactly what bench's old runner gave (bench.check_task through a stand-in for `metacomputer ssh ops`).
- `task start --expect`: the contract read and checked whole first (no host checks, with the reason; no credentials;
  keys, ids, paths, sizes), nothing made when it's refused; its files copied into contract/ and frozen by the
  sha256 docs/commands.md says how to make again; its author recorded as the person at a terminal, as an agent
  session (a stand-in agent above it, with or without a terminal of its own: never the person), or as a program.
- `task verify`: a new verdict each run (001, 002, ...), never over one, earlier ones unchanged, two at once two
  numbers; passed, failed, inconclusive (a timeout among them) and not-run (the computer off); a contract changed after
  start runs nothing of what changed; the verdict's fields (schema, author, who ran it and where, evidence,
  independence, not_claimed).
- The evidence: task.json, the task's files and videos and the desktop recordings of its VM by path and sha256, and
  its action-log records by position, filtered to the task's controller: other clients' calls are never referenced or
  copied (the cross-client leak in task finish's old copy), and records the log doesn't attribute are only counted.
- `task finish`: verifies once when no verdict is there (a not-run verdict with the computer off), copies no action
  log, and lists the references and the verdict in artifacts.json; a contract task of another project is refused.
- One controller at a time: an agent's or a program's verify is refused while another session is using the computer, and
  holds it while the checks run; the session that has it verifies its own work, and the person at their terminal any time.
- `task show` and `task list`: this project's tasks for an agent (its folder or one inside it; a task started from
  the home folder only there), every task at the person's terminal; check details framed as the guest's words.
- results/ and every task folder 0700, their files 0600; an existing results/ tightened.
- Starts of one name in one second (four at once): four tasks, each its own name and folders; a verdict whose writer is
  ended halfway leaves none; the controller's records by its process and start time, never a later session's that got
  its process number.
- `get`, `shot` and `task finish` refused while a window shows a key a site made (SECURITY.md "Keys a site makes
  (capture)"): each leaves its record in the signed action log and names the computer in what it says to run.
- What a check prints is masked for such keys before it's cut to a detail and saved: a label on the line before counts, no
  half of a key is left at a cut (the guest's own cut of a snippet item's detail too), and a detail that can't be checked is
  a fixed sentence (the verdict stands). `task show` asks the hub of the computer the task ran on, whichever is selected.

A copy of the checkout with its own HOME and the fake runner (tests/test_multi_vm.py's Box), a stand-in `ssh` first on
PATH that runs the guest's commands in a folder of the test's own (its home), and small programs named `codex`
(tests/userterm.py) standing in for an agent session. Nothing of this Mac's VMs, settings, keys or logs is touched.

    python3 tests/test_tasks.py
"""
import fcntl
import glob
import hashlib
import importlib.util
import json
import os
import pty
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
sys.path.insert(0, os.path.join(LAB, "bench"))
import runports  # noqa: E402
import userterm  # noqa: E402
from test_multi_vm import Box, PY, vm, write  # noqa: E402
import check as checkmod  # noqa: E402
import secretmask  # noqa: E402

FAILS, PASSES = [], [0]
TD = tempfile.mkdtemp(prefix="mctasks-", dir="/tmp")       # short: the copies' sockets live under it
NAME_RE = re.compile(r"^NAME=(mcomp-\d{8}-\d{6}-[a-z0-9-]+)$", re.M)


def check(name, cond, detail=""):
    if cond:
        PASSES[0] += 1
    else:
        FAILS.append(name)
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-900:]})" if detail and not cond else ""), flush=True)


# A stand-in for ssh, first on PATH: the guest is a folder of the test's own. The remote command (the last argument)
# runs with bash, the guest's home folder in place of the desktop user's (FAKE_GUEST_FROM) and as HOME, and none of
# metacomputer's variables.
FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, sys
cmd = sys.argv[-1]
home = os.environ["FAKE_GUEST_HOME"]
cmd = cmd.replace(os.environ["FAKE_GUEST_FROM"], home)
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(json.dumps({"args": sys.argv[1:-1], "cmd": cmd}) + "\n")
if os.environ.get("FAKE_SSH_DOWN"):
    sys.stderr.write("ssh: connect to host 127.0.0.1: Connection refused\n")
    sys.exit(255)
env = {k: v for k, v in os.environ.items() if not k.startswith(("MCOMP_", "FAKE_"))}
env.update(HOME=home, COPYFILE_DISABLE="1", TMPDIR=os.path.join(os.path.dirname(home), "guest-tmp"))
os.makedirs(env["TMPDIR"], exist_ok=True)
os.execve("/bin/bash", ["/bin/bash", "-c", cmd], env)
'''


# Another client's pid in a file: the number itself, never four digits of a hash, a time or a longer number.
PID_4242 = re.compile(r"(?<![0-9A-Za-z.])4242(?![0-9A-Za-z])")


class TaskBox(Box):
    """A Box with bench's guest helpers, a VM that runs, the stand-in ssh and a project folder."""

    def __init__(self, tag):
        super().__init__(TD, tag)
        shutil.copytree(os.path.join(LAB, "bench", "guest"), os.path.join(self.co, "bench", "guest"))
        self.fakebin = os.path.join(self.root, "fakebin")
        write(os.path.join(self.fakebin, "ssh"), FAKE_SSH.replace("/usr/bin/env python3", PY), 0o755)
        self.ghome = os.path.join(self.root, "guest", "home")
        os.makedirs(os.path.join(self.ghome, "out"))
        self.ssh_log = os.path.join(self.root, "ssh.log")
        open(self.ssh_log, "w").close()
        self.settings("config/local.env", f"VM_NAME=tvm\nSSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n"
                      "TASK_SYNC_INTERVAL=0\n")       # (no copy of its own while a check counts SSH commands)
        self.set_vms([vm("tvm", "running"), vm("tvm-baseline")])
        self.proj = os.path.join(self.root, "proj")
        os.makedirs(os.path.join(self.proj, "checks"))
        self.results = os.path.join(self.co, "results")
        self.actions = os.path.join(self.co, "logs", "actions")

    def env(self, **extra):
        e = super().env(**extra)
        if "PATH" not in extra:
            e["PATH"] = self.fakebin + ":" + e["PATH"]
        e.setdefault("FAKE_GUEST_HOME", self.ghome)
        e.setdefault("FAKE_GUEST_FROM", os.path.join("/home", "cua"))      # the default guest's desktop user's home
        e.setdefault("FAKE_SSH_LOG", self.ssh_log)
        e.setdefault("MCOMP_HANDBACK_PANEL", "off")
        return e

    def cli(self, *args, cwd=None, env=None, timeout=120):
        r = subprocess.run([self.mc_path, *args], env=env or self.env(), capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd or self.proj)
        return r.returncode, r.stdout, r.stderr

    @property
    def mc_path(self):
        return os.path.join(self.co, "bin", "metacomputer")

    def contract(self, text, name="contract.toml", scripts=None):
        write(os.path.join(self.proj, name), text)
        for rel, body in (scripts or {}).items():
            write(os.path.join(self.proj, rel), body, 0o755)
        return name

    def ssh_cmds(self):
        return [json.loads(x)["cmd"] for x in open(self.ssh_log).read().splitlines() if x.strip()]

    def task(self, name):
        return json.load(open(os.path.join(self.results, name, "task.json")))

    def verdict(self, name, n):
        return json.load(open(os.path.join(self.results, name, "verdicts", f"{n:03d}.json")))


def as_user(b, *args, cwd=None, timeout=90):
    """A command at the person's own terminal (a pseudo-terminal, no agent session above it): (rc, out, err)."""
    m, s = pty.openpty()
    p = userterm.spawn([b.mc_path, *args], env=b.env(), cwd=cwd or b.proj, stdin=s, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
    os.close(s)
    try:
        o, e = p.communicate(timeout=timeout)
    finally:
        os.close(m)
    return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


def as_agent(b, *args, cwd=None, tty=False, timeout=90):
    """A command with a stand-in agent session (`codex`) above it, and no terminal (or one of its own: an agent can
    give its commands a pseudo-terminal)."""
    fake = userterm.fake_agent("codex")
    if tty:
        m, s = pty.openpty()
        p = userterm.spawn([fake, b.mc_path, *args], env=b.env(), cwd=cwd or b.proj, stdin=s, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        os.close(s)
    else:
        m = None
        p = userterm.spawn([fake, b.mc_path, *args], env=b.env(), cwd=cwd or b.proj, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        o, e = p.communicate(timeout=timeout)
    finally:
        if m is not None:
            os.close(m)
    return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


def as_program(b, *args, cwd=None, timeout=90):
    """A command with no agent session above it and no terminal (a script, a scheduled job)."""
    p = userterm.spawn([b.mc_path, *args], env=b.env(), cwd=cwd or b.proj, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    o, e = p.communicate(timeout=timeout)
    return p.returncode, o.decode(errors="replace"), e.decode(errors="replace")


def name_of(out):
    m = NAME_RE.search(out)
    return m.group(1) if m else None


NOTES = '''goal = "~/out/notes.txt says hello"

[[check]]
id = "says-hello"
snippet = \'\'\'
t = read("~/out/notes.txt") or ""
C.add("says hello", 1, "hello" in t, t[:40])
\'\'\'

[[check]]
id = "present"
script = "checks/present.sh"
timeout_s = 20
'''
PRESENT = "#!/bin/sh\ntest -f ~/out/notes.txt && { echo present; exit 0; }\necho missing; exit 1\n"


# --- lib/check.py -------------------------------------------------------------------------------------------------
def local_transport(home):
    """lib/check.py's transport, run here: the remote command with bash, HOME the given folder."""
    def transport(cmd, data, timeout):
        try:
            r = subprocess.run(["/bin/bash", "-c", cmd], input=data, capture_output=True, timeout=timeout,
                               env=dict(os.environ, HOME=home, TMPDIR=os.path.join(home, ".tmp")))
        except subprocess.TimeoutExpired as e:
            raise checkmod.TransportTimeout(str(e))
        return r.returncode, r.stdout, r.stderr
    os.makedirs(os.path.join(home, ".tmp"), exist_ok=True)
    return transport


def runner_checks():
    print("\nlib/check.py: what each check's answer means, and how it runs in the guest")
    home = os.path.join(TD, "runner-home")
    os.makedirs(home)
    tr = local_transport(home)
    cases = [
        ("script", "#!/bin/sh\necho all good\nexit 0\n", 10, ("passed", 0, "all good")),
        ("script", "echo not yet; exit 1\n", 10, ("failed", 1, "not yet")),
        ("script", "echo odd >&2; exit 7\n", 10, ("inconclusive", 7, "odd")),
        ("script", "sleep 20\n", 1, ("inconclusive", None, "timed out in the guest")),
        ("snippet", 'C.add("x", 1, True, "fine")', 10, ("passed", 0, "x: ok (fine)")),
        ("snippet", 'C.add("x", 1, False, 3)\nC.add("y", 1, True)', 10, ("failed", 0, "x: no (3); y: ok")),
        ("snippet", 'raise ValueError("boom")', 10, ("inconclusive", 1, "no report: ValueError: boom")),
        ("snippet", "x = 1", 10, ("inconclusive", 0, "the snippet added no items (C.add), so it checked nothing")),
        ("snippet", "import time\ntime.sleep(20)", 1, ("inconclusive", None, "timed out in the guest")),
    ]
    for kind, code, t, want in cases:
        t0 = time.time()
        got = checkmod.outcome(checkmod.run(tr, kind, code, t), kind)
        check(f"{kind} {code.strip().splitlines()[-1][:30]!r}: {want[0]} (exit {want[1]})", got == want, got)
        if t == 1:
            check("...ended at its own deadline in the guest, not the Mac's", time.time() - t0 < 12, time.time() - t0)

    def down(cmd, data, timeout):
        return 255, b"", b"ssh: connect to host 127.0.0.1 port 2222: Connection refused\n"

    def hung(cmd, data, timeout):
        raise checkmod.TransportTimeout("no complete answer")
    res = checkmod.outcome(checkmod.run(down, "script", "exit 0", 5), "script")
    check("no answer from the guest (ssh refused): inconclusive, saying why", res[0] == "inconclusive"
          and "Connection refused" in res[2], res)
    raw = checkmod.run(hung, "script", "exit 0", 5)
    check("...nor within the Mac's deadline: inconclusive, timed out", checkmod.outcome(raw, "script")[0] == "inconclusive"
          and raw["timed_out"] and not raw["ran"], raw)
    forged = lambda c, d, t: (0, b'{"pass": true, "score": 1}\nMCOMP-CHECK not-json\n', b"")  # noqa: E731
    check("an answer whose marker line isn't the bootstrap's: inconclusive (never taken for a pass)",
          checkmod.outcome(checkmod.run(forged, "snippet", "C.add('x', 1, True)", 5), "snippet")[0] == "inconclusive")
    long = "x" * 500 + "\x1b]52;c;evil\x07" + "\u202e"
    res = checkmod.outcome(checkmod.run(tr, "script", f"printf '%s' '{long}'; exit 0", 5), "script")
    sys.dont_write_bytecode, keep = True, sys.dont_write_bytecode
    try:
        spec = importlib.util.spec_from_file_location("guest_checklib", checkmod.CHECKLIB)
        lib = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lib)
    finally:
        sys.dont_write_bytecode = keep
    c = lib.Checks()
    c.add("x", 1, True, "y" * 5000)
    check("the characters the guest's helper keeps of an item's detail: the number the Mac takes for a cut one",
          len(c.items[0]["detail"]) == lib.DETAIL_MAX == checkmod.ITEM_MAX, (len(c.items[0]["detail"]), checkmod.ITEM_MAX))
    check("a detail is one line of at most 200 characters, control and direction characters shown as ?",
          len(res[2]) <= 200 and "\x1b" not in res[2] and "\x07" not in res[2] and "\u202e" not in res[2], (len(res[2]), res[2][-20:]))
    res = checkmod.outcome(checkmod.run(tr, "script", "printf '\\033]52;c;x\\007a\\nb\\033[2J'; exit 0", 5), "script")
    check("...an escape sequence in it never reaches a terminal raw", "\x1b" not in res[2] and "?" in res[2], res)
    # How it runs there: a fresh folder (mktemp -d) each time, removed after; python3 -I; checklib only in it.
    cmd = checkmod.remote_command()
    check("the guest's command: a fresh mktemp -d folder, removed when it ends, and python3 -I",
          cmd.startswith("d=$(mktemp -d) || exit 97; trap 'rm -rf \"$d\"' EXIT; python3 -I -c "), cmd[:120])
    probe = ("import os, sys\nC.add('cwd', 1, os.path.realpath(os.getcwd()) == os.path.realpath(os.path.dirname("
             "os.path.abspath(__file__))), 'in ' + os.getcwd())\n"
             "C.add('isolated', 1, sys.flags.isolated == 1 and sys.flags.no_user_site == 1, sys.flags)\n"
             "C.add('fresh', 1, sorted(set(os.listdir('.')) - {'__pycache__'}) == ['check.py', 'checklib.py'], os.listdir('.'))\n"
             "C.add('private', 1, (os.stat('.').st_mode & 0o777) == 0o700, oct(os.stat('.').st_mode))\n"
             "C.add('no PYTHONPATH', 1, not any('planted' in p for p in sys.path), sys.path)\n")
    planted = os.path.join(home, "planted")
    os.makedirs(planted)
    write(os.path.join(planted, "checklib.py"), "def Checks():\n    raise SystemExit('planted')\n")
    tmp = os.path.join(home, ".tmp")

    def planted_tr(cmd, data, timeout):
        r = subprocess.run(["/bin/bash", "-c", cmd], input=data, capture_output=True, timeout=timeout,
                           env=dict(os.environ, HOME=home, TMPDIR=tmp, PYTHONPATH=planted))
        return r.returncode, r.stdout, r.stderr
    got = checkmod.outcome(checkmod.run(planted_tr, "snippet", probe, 10), "snippet")
    check("...in the guest: its own fresh 0700 folder holding only checklib and the check, isolated Python, a planted "
          "checklib on PYTHONPATH never used", got[0] == "passed", got)
    folder = re.search(r"cwd: ok \(in (\S+?)\)", got[2])
    check("...and that folder is gone afterwards", folder and not os.path.exists(folder.group(1)), got[2][:120])


# --- bench's results through the runner ---------------------------------------------------------------------------
OLD_HEAD = "import sys\nsys.path.insert(0, {d!r})\nfrom checklib import *\nC = Checks()\n"


def old_runner(check_code, home, d):
    """bench's check_task before lib/check.py: checklib put in one folder, `cd FOLDER && python3 -` with the script on
    standard input, the last JSON line with a score, else not passed with the end of what went wrong."""
    script = OLD_HEAD.format(d=d) + check_code + "\nC.report()\n"
    r = subprocess.run(["/bin/bash", "-c", f"cd {d} && {PY} -"], input=script, capture_output=True, text=True,
                       timeout=120, env=dict(os.environ, HOME=home))
    out, err = r.stdout, r.stderr
    for line in reversed(out.strip().split("\n")):
        try:
            rr = json.loads(line)
            if isinstance(rr, dict) and "score" in rr:
                return rr
        except ValueError:
            continue
    return {"pass": False, "score": 0.0, "checks": [], "error": (err or out)[-400:]}


def bench_checks():
    print("\nbench's results: every check of both task sets gives what bench's old runner gave")
    import bench
    tasks = bench.load_set("standard") + bench.load_set("lessons")
    d = os.path.join(TD, "bench-check")
    os.makedirs(d)
    shutil.copy(checkmod.CHECKLIB, d)
    homes = []
    empty = os.path.join(TD, "bench-empty")
    os.makedirs(empty)
    homes.append(("an empty home", empty))
    full = os.path.join(TD, "bench-fixtures")
    shutil.copytree(os.path.join(bench.FIX, "files"), os.path.join(full, "bench"))
    os.makedirs(os.path.join(full, "bench", "out"), exist_ok=True)
    # data-transform's outcome, made right (its check passes), and a text file for the mousepad tasks.
    import csv
    sums = {}
    with open(os.path.join(full, "bench", "data", "transactions.csv")) as f:
        for row in csv.DictReader(f):
            sums[row["category"]] = sums.get(row["category"], 0) + float(row["amount"])
    with open(os.path.join(full, "bench", "out", "category-totals.csv"), "w") as f:
        f.write("category,total\n" + "".join(f"{c},{v:.2f}\n" for c, v in sorted(sums.items(), key=lambda x: -x[1])))
    homes.append(("the fixtures and a made-up outcome", full))

    calls = []

    def fake_mc(*args, input=None, timeout=300):
        calls.append(args[:2])
        if args[:2] != ("ssh", "ops"):
            return 1, "", "not this"
        try:
            r = subprocess.run(["/bin/bash", "-c", args[2]], input=input, capture_output=True, text=True,
                               timeout=timeout, env=dict(os.environ, HOME=bench_home[0]))
        except subprocess.TimeoutExpired:
            return 124, "", f"timed out after {timeout} s: metacomputer ssh ops"
        return r.returncode, r.stdout, r.stderr
    real_mc = bench.mc
    bench.mc = fake_mc
    bench_home = [empty]
    try:
        for label, home in homes:
            bench_home[0] = home
            same, passed, differ = 0, 0, []
            for t in tasks:
                old = old_runner(t["check"], home, d)
                new = bench.check_task(t)
                strip = lambda r: {k: v for k, v in r.items() if k != "error"}  # noqa: E731  (its words differ: paths)
                if strip(old) == strip(new) and ("error" in old) == ("error" in new):
                    same += 1
                else:
                    differ.append((t["id"], old, new))
                passed += bool(new.get("pass"))
            check(f"{label}: all {len(tasks)} checks give the same pass, score and items as before", not differ,
                  differ[:2])
            if home == full:
                check("...a check that should pass there passes (data-transform), so passes are compared too",
                      passed >= 1, passed)
        check("bench reaches the guest only through `metacomputer ssh ops` (no put to a fixed folder any more)",
              calls and all(c == ("ssh", "ops") for c in calls), sorted(set(calls)))
        bench_home[0] = empty
        broken = bench.check_task({"check": "raise RuntimeError('nope')"})
        check("an erroring check: not passed, score 0, no items, the end of its error (bench's own scoring, as before)",
              broken["pass"] is False and broken["score"] == 0.0 and broken["checks"] == []
              and "RuntimeError: nope" in broken["error"], broken)
    finally:
        bench.mc = real_mc


# --- task start --expect: freezing, refusals, the author --------------------------------------------------------
# Made up, and joined from pieces.
KEYS = [("a payment key", "sk" + "_live_" + "Q7w" * 8), ("a personal access token", "glpat" + "-" + "aB3" * 7),
        ("a package registry's token", "npm" + "_" + "aB3d" * 9), ("a model hub's token", "hf" + "_" + "aB3d" * 9),
        ("a mail key", "SG" + "." + "a" * 22 + "." + "b" * 43), ("a signing secret", "whsec" + "_" + "aB3" * 8),
        ("a signed token", "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0In0" + "." + "aB3d" * 8),
        ("a connection string", "postgres" + "://app:hunter2pass@db.example.com/x"),
        ("a key in a connection string", "Endpoint=x;Shared" + "Access" + "Key=" + "aB3dE5fG7h" + "J9kL1mN3pQ" + "5rS7tU9v" + "="),
        ("a sign-in header", "Bearer " + "aB3d" * 9)]


def freeze_checks():
    print("\ntask start --expect: the contract frozen by its sha256, refused before anything is made")
    b = TaskBox("freeze")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        rc, out, err = as_agent(b, "task", "start", "notes", "--expect", "contract.toml")
        name = name_of(out)
        check("task start --expect: a task, its contract's sha256 printed", rc == 0 and name and "CONTRACT=" in out,
              (rc, out[-400:], err[-400:]))
        t = b.task(name)
        c = t.get("contract") or {}
        cdir = os.path.join(b.results, name, "contract")
        files = sorted(os.path.relpath(os.path.join(r, f), cdir) for r, _, fs in os.walk(cdir) for f in fs)
        check("...its files copied into contract/: contract.toml and the script, byte for byte",
              files == ["checks/present.sh", "contract.toml"]
              and open(os.path.join(cdir, "contract.toml")).read() == NOTES
              and open(os.path.join(cdir, "checks", "present.sh")).read() == PRESENT, files)
        # The hash as docs/commands.md says to make it again: sha256sum's lines, sorted by path, after the format.
        lines = "metacomputer.contract/1\n" + "".join(
            f"{hashlib.sha256(open(os.path.join(cdir, p), 'rb').read()).hexdigest()}  {p}\n" for p in sorted(files))
        want = hashlib.sha256(lines.encode()).hexdigest()
        check("...the contract's sha256 is the documented bundle's (each file's sha256, sorted by path)",
              c.get("sha256") == want and f"CONTRACT={want}" in out, (c.get("sha256"), want))
        shell = subprocess.run(["/bin/bash", "-c", "cd \"$1\" && { echo metacomputer.contract/1; find . -type f | "
                                "sed 's|^\\./||' | LC_ALL=C sort | while read -r f; do shasum -a 256 \"$f\"; done; } | "
                                "shasum -a 256 | cut -d' ' -f1", "_", cdir], capture_output=True, text=True)
        check("...and the shell recipe in the docs makes the same", shell.stdout.strip() == want, shell.stdout)
        check("...task.json records its files' sha256s, the checks, the goal, where it came from, when",
              c.get("schema") == "metacomputer.contract/1" and c.get("checks") == ["says-hello", "present"]
              and c.get("goal") == "~/out/notes.txt says hello" and set(c.get("files") or {}) == set(files)
              and c.get("source") == os.path.realpath(os.path.join(b.proj, "contract.toml")) and c.get("frozen_at"), c)
        check("...the task folder 0700, results/ 0700, its files 0600",
              (os.stat(os.path.join(b.results, name)).st_mode & 0o777) == 0o700
              and (os.stat(b.results).st_mode & 0o777) == 0o700 and (os.stat(cdir).st_mode & 0o777) == 0o700
              and all((os.stat(os.path.join(cdir, p)).st_mode & 0o777) == 0o600 for p in files)
              and (os.stat(os.path.join(b.results, name, "task.json")).st_mode & 0o777) == 0o600)
        # Changing the original afterwards changes nothing of the frozen copy (a changed contract is a new task).
        b.contract(NOTES.replace("hello", "goodbye"))
        check("...editing the original afterwards leaves the frozen copy as it was",
              open(os.path.join(cdir, "contract.toml")).read() == NOTES)

        # Refusals: each before anything is made (no task folder, nothing asked of the guest).
        base = ('goal = "g"\n[[check]]\nid = "a"\n')
        bad = [
            ("a host check (where = \"host\")", base + 'script = "checks/present.sh"\nwhere = "host"\n', "checks run in the guest only"),
            ("a host check (host = ...)", 'goal = "g"\n[[check]]\nid = "a"\nhost = "checks/present.sh"\n', "checks run in the guest only"),
            ("a host check at the top", 'goal = "g"\nhost = "x"\n[[check]]\nid = "a"\nsnippet = "C.add(1,1,1)"\n', "checks run in the guest only"),
            ("a vault token", base + 'snippet = "C.add(1,1,1)"\ntoken = "saas"\n', "vault secret"),
            ("no goal", '[[check]]\nid = "a"\nsnippet = "C.add(1,1,1)"\n', "needs a goal"),
            ("a goal of two lines", 'goal = """one\ntwo"""\n[[check]]\nid = "a"\nsnippet = "x = 1"\n', "needs a goal"),
            ("no checks", 'goal = "g"\n', "at least one [[check]]"),
            ("an unknown key", base + 'snippet = "x = 1"\nretries = 3\n', "keys it can't have"),
            ("two checks of one id", base + 'snippet = "x = 1"\n[[check]]\nid = "a"\nsnippet = "x = 2"\n', "two checks"),
            ("both a snippet and a script", base + 'snippet = "x = 1"\nscript = "checks/present.sh"\n', "one of snippet"),
            ("a snippet that isn't Python", base + 'snippet = "def ("\n', "isn't valid Python"),
            ("a script outside the folder (..)", base + 'script = "../x.sh"\n', "relative to the contract's folder"),
            ("an absolute script path", base + 'script = "/etc/passwd"\n', "relative to the contract's folder"),
            ("a missing script", base + 'script = "checks/none.sh"\n', "can't read"),
            ("a script through a link out of the folder", base + 'script = "checks/out.sh"\n', "outside the contract's folder"),
            ("a timeout past 300 s", base + 'snippet = "x = 1"\ntimeout_s = 301\n', "timeout_s"),
            ("an id with capitals", 'goal = "g"\n[[check]]\nid = "Bad"\nsnippet = "x = 1"\n', "needs an id"),
            ("something shaped like a key", base + 'snippet = "k = \\"AKIA' + "QW" * 8 + '\\""\n', "shaped like a credential"),
            ("a private key in a script", base + 'script = "checks/key.sh"\n', "shaped like a credential"),
            *((f"{what} in a snippet", base + f"snippet = '''k = {v!r}'''\n", "shaped like a credential") for what, v in KEYS),
            ("not TOML", "goal = \n", "isn't valid TOML"),
        ]
        os.symlink("/etc/hosts", os.path.join(b.proj, "checks", "out.sh"))
        write(os.path.join(b.proj, "checks", "key.sh"), "#!/bin/sh\n# -----BEGIN " + "OPENSSH PRIVATE KEY-----\nexit 0\n")
        for label, text, words in bad:
            b.contract(text, name="bad.toml")
            n_before, s_before = sorted(os.listdir(b.results)), len(b.ssh_cmds())
            rc, out, err = b.cli("task", "start", "bad", "--expect", "bad.toml")
            check(f"refused: {label}, saying so; no task folder, nothing asked of the guest", rc == 6 and words in err
                  and sorted(os.listdir(b.results)) == n_before and len(b.ssh_cmds()) == s_before, (rc, err[-300:]))
        b.contract(base + 'script = "checks/present.sh"\nwhere = "host"\n', name="bad.toml")
        rc, out, err = b.cli("task", "start", "bad", "--expect", "bad.toml")
        check("...the host check's refusal says why: an allowance to run metacomputer would become code on the Mac",
              "would turn an agent's allowance to run metacomputer commands" in err and "any code on the Mac" in err, err)
        big = 'goal = "g"\n[[check]]\nid = "a"\nsnippet = """' + "x = 1\n" * 12000 + '"""\n'
        b.contract(big, name="bad.toml")
        rc, out, err = b.cli("task", "start", "bad", "--expect", "bad.toml")
        check("refused: a contract over 64 KB", rc == 6 and "over 64 KB" in err, err[-200:])
        rc, out, err = b.cli("task", "start", "bad", "--expect", "nowhere.toml")
        check("refused: a contract that isn't there", rc == 6 and "can't read the contract" in err, err[-200:])
        # Without --expect, task start is as it was: the same lines, no contract.
        rc, out, err = b.cli("task", "start", "plain", "--no-sync")
        pname = name_of(out)
        keys = list(b.task(pname)) if pname else []
        check("without --expect: the same lines as before and no contract (task.json keeps its fields, adds others)",
              rc == 0 and [ln.split("=")[0] for ln in out.splitlines()] == ["NAME", "GUEST_DIR", "RECORDING_DIR",
                                                                              "FILES_DIR", "HOST_DIR"]
              and "contract" not in keys and keys[:6] == ["schema", "name", "started", "requested_from", "guest_dir",
                                                         "host_dir"], (out, keys))
        rc, out, err = b.cli("task", "start", "plain", "--author", "person")
        check("no option names the author (an --author is a usage error)", rc == 2 and "unknown option" in err, err)
        # A name taken within the same second: never written over. Exit 8, with nothing said, tells `task start` to take
        # the next name (same_second_checks).
        t2 = os.path.join(b.results, pname)
        before = open(os.path.join(t2, "task.json")).read()
        env = b.env()
        r = subprocess.run([PY, os.path.join(b.co, "lib", "tasks.py"), "start", pname, "--guest-dir", "g"],
                           env=dict(env, MCOMP_RESULTS_DIR=b.results), capture_output=True, text=True, cwd=b.proj,
                           stdin=subprocess.DEVNULL)
        check("a task name that exists already: refused with a code of its own, its folder left as it was", r.returncode == 8
              and not r.stdout + r.stderr and open(os.path.join(t2, "task.json")).read() == before, (r.returncode, r.stderr))
    finally:
        b.close()


def author_checks():
    print("\nwho froze the contract: the person at their terminal, an agent session, or a program; never claimed")
    b = TaskBox("author")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        rc, out, err = as_user(b, "task", "start", "byperson", "--expect", "contract.toml")
        name = name_of(out)
        a = b.task(name)["contract"]["author"] if name else {}
        check("at the person's own terminal (no agent above it): the person", rc == 0 and a.get("kind") == "person"
              and a.get("at_terminal") is True and a.get("at"), (rc, a, err[-300:]))
        rc, out, err = as_agent(b, "task", "start", "byagent", "--expect", "contract.toml")
        name = name_of(out)
        t = b.task(name) if name else {}
        a = (t.get("contract") or {}).get("author") or {}
        check("under an agent session: the agent, its kind and its session (pid and start time)", rc == 0
              and a.get("kind") == "agent" and a.get("agent") == "Codex" and isinstance(a["session"].get("pid"), int)
              and a["session"].get("start"), a)
        check("...and that session is the task's controller", (t.get("controller") or {}).get("pid") == a["session"]["pid"]
              and t["controller"].get("from") == "task start", t.get("controller"))
        rc, out, err = as_agent(b, "task", "start", "agenttty", "--expect", "contract.toml", tty=True)
        name = name_of(out)
        a = b.task(name)["contract"]["author"] if name else {}
        check("an agent that gives the command a terminal of its own is still the agent, never the person",
              rc == 0 and a.get("kind") == "agent" and a.get("at_terminal") is False, (rc, a, err[-300:]))
        rc, out, err = as_program(b, "task", "start", "byprogram", "--expect", "contract.toml")
        name = name_of(out)
        a = b.task(name)["contract"]["author"] if name else {}
        check("no agent above it and no terminal (a script): a program, not the person", rc == 0
              and a.get("kind") == "program", (rc, a, err[-300:]))
        rc, out, err = as_agent(b, "task", "start", "envtry", "--expect", "contract.toml",
                                )
        name = name_of(out)
        tj = os.path.join(b.results, name, "task.json")
        check("the record is the command's own: nothing in the contract or the environment sets it",
              b.task(name)["contract"]["author"]["kind"] == "agent" and "MCOMP_AUTHOR" not in open(
                  os.path.join(LAB, "lib", "tasks.py")).read(), tj)
    finally:
        b.close()


# --- task verify ----------------------------------------------------------------------------------------------------
def verify_checks():
    print("\ntask verify: a new numbered verdict each run, never rewritten, with what it does and doesn't say")
    b = TaskBox("verify")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        rc, out, err = as_agent(b, "task", "start", "notes", "--expect", "contract.toml")
        name = name_of(out)
        vdir = os.path.join(b.results, name, "verdicts")
        rc, out, err = as_agent(b, "task", "verify", name)
        v1 = b.verdict(name, 1)
        check("before the outcome: failed (exit 1), verdicts/001.json", rc == 1 and v1["result"] == "failed"
              and v1["run"] == 1 and "verdict 001: failed" in out, (rc, out[-300:], err[-300:]))
        raw1 = open(os.path.join(vdir, "001.json"), "rb").read()
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello there\n")
        rc, out, err = as_agent(b, "task", "verify", name, "--json")
        v2 = json.loads(out) if out.strip().startswith("{") else {}
        check("after it: passed (exit 0), verdicts/002.json, and --json prints the verdict written", rc == 0
              and v2.get("result") == "passed" and v2 == b.verdict(name, 2), (rc, out[:200], err[-300:]))
        check("...001 is unchanged, byte for byte", open(os.path.join(vdir, "001.json"), "rb").read() == raw1)
        check("...each verdict file 0600, the folder 0700",
              all((os.stat(os.path.join(vdir, f)).st_mode & 0o777) == 0o600 for f in os.listdir(vdir))
              and (os.stat(vdir).st_mode & 0o777) == 0o700)
        # The verdict's fields.
        c = v2.get("contract") or {}
        ran = v2.get("ran") or {}
        ind = v2.get("independence") or {}
        check("the verdict: schema metacomputer.verdict/1, the task, its run, when, the result, each check (id, kind, "
              "where: guest, result, exit, detail_untrusted)",
              v2.get("schema") == "metacomputer.verdict/1" and v2.get("task") == name and v2.get("run") == 2
              and v2.get("checked_at", "").endswith("Z")
              and [(x["id"], x["kind"], x["where"], x["result"], x["exit"]) for x in v2["checks"]]
              == [("says-hello", "snippet", "guest", "passed", 0), ("present", "script", "guest", "passed", 0)]
              and v2["checks"][1]["detail_untrusted"] == "present", v2.get("checks"))
        check("...the contract's sha256 and its author (the agent, kind and session)",
              c.get("sha256") == b.task(name)["contract"]["sha256"] and c.get("intact") is True
              and (c.get("author") or {}).get("kind") == "agent", c)
        check("...who ran it (an agent session), that metacomputer ran the checks, where: the guest of tvm, its guest "
              "system and place", (ran.get("by") or {}).get("kind") == "agent" and ran.get("checks_by") == "metacomputer"
              and ran.get("where") == "guest" and ran["computer"].get("vm") == "tvm"
              and ran["computer"].get("guest") == "ubuntu" and ran["computer"].get("place") == "local", ran)
        check("...the independence facts: an agent wrote it, the acting session did, checks in the guest, run by "
              "metacomputer, frozen at start; not independently specified (only a person's contract is)",
              ind.get("contract_by") == "agent" and ind.get("contract_by_acting_session") is True
              and ind.get("checks_where") == "guest" and ind.get("checks_run_by") == "metacomputer"
              and ind.get("contract_frozen_at_task_start") is True and ind.get("independently_specified") is False
              and "person" in ind.get("rule", ""), ind)
        check("...and a not_claimed sentence: not proof the agent caused it, that the guest told the truth, or that it "
              "still holds", "doesn't prove that the agent caused" in v2.get("not_claimed", "")
              and "truthfully" in v2["not_claimed"] and "still holds" in v2["not_claimed"])
        # Two at once: two numbers.
        ps = [subprocess.Popen([b.mc_path, "task", "verify", name], env=b.env(), cwd=b.proj, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, stdin=subprocess.DEVNULL) for _ in range(3)]
        for p in ps:
            p.communicate(timeout=120)
        nums = sorted(os.listdir(vdir))
        check("three verifies at once: three new verdicts, 003 to 005, none over another",
              nums == ["001.json", "002.json", "003.json", "004.json", "005.json"]
              and open(os.path.join(vdir, "001.json"), "rb").read() == raw1, nums)
        sys.path.insert(0, os.path.join(LAB, "lib"))
        import tasks as tasksmod
        try:
            tasksmod.create_private(os.path.join(vdir, "001.json"), b"{}")
            over = True
        except FileExistsError:
            over = False
        check("the writer never opens an existing verdict (O_EXCL)", not over and open(os.path.join(vdir, "001.json"),
                                                                                       "rb").read() == raw1)
        # Inconclusive: a check that times out; failed beats inconclusive; the computer off: not-run.
        t3 = 'goal = "g"\n[[check]]\nid = "slow"\nscript = "checks/slow.sh"\ntimeout_s = 2\n'
        b.contract(t3, name="slow.toml", scripts={"checks/slow.sh": "#!/bin/sh\nsleep 30\n"})
        rc, out, err = b.cli("task", "start", "slow", "--expect", "slow.toml")
        sname = name_of(out)
        t0 = time.time()
        rc, out, err = b.cli("task", "verify", sname)
        v = b.verdict(sname, 1)
        check("a check past its timeout: inconclusive (exit 3), timed out, within its time", rc == 3
              and v["result"] == "inconclusive" and v["checks"][0]["timed_out"] is True and time.time() - t0 < 25,
              (rc, v.get("checks"), round(time.time() - t0, 1)))
        t4 = ('goal = "g"\n[[check]]\nid = "odd"\nscript = "checks/odd.sh"\n[[check]]\nid = "no"\nscript = '
              '"checks/no.sh"\n[[check]]\nid = "yes"\nsnippet = "C.add(\'x\', 1, True)"\n')
        b.contract(t4, name="mixed.toml", scripts={"checks/odd.sh": "exit 9\n", "checks/no.sh": "exit 1\n"})
        rc, out, err = b.cli("task", "start", "mixed", "--expect", "mixed.toml")
        mname = name_of(out)
        rc, out, err = b.cli("task", "verify", mname)
        v = b.verdict(mname, 1)
        check("exit 9, exit 1 and a pass: inconclusive, failed and passed; the verdict failed (exit 1)", rc == 1
              and [x["result"] for x in v["checks"]] == ["inconclusive", "failed", "passed"] and v["result"] == "failed",
              (rc, [x["result"] for x in v["checks"]]))
        env = b.env(FAKE_SSH_DOWN="1")
        rc, out, err = b.cli("task", "verify", mname, env=env)
        v = b.verdict(mname, 2)
        check("the guest not answering: inconclusive (exit 3), each check saying why", rc == 3
              and v["result"] == "inconclusive" and all("Connection refused" in x["detail_untrusted"] for x in v["checks"]),
              (rc, v["checks"][0]))
        b.set_vms([vm("tvm", "stopped"), vm("tvm-baseline")])
        n = len(b.ssh_cmds())
        rc, out, err = b.cli("task", "verify", mname)
        v = b.verdict(mname, 3)
        check("the computer off: not-run (exit 5), every check not-run, the reason, nothing asked of the guest", rc == 5
              and v["result"] == "not-run" and all(x["result"] == "not-run" for x in v["checks"])
              and "off" in v["reason"] and len(b.ssh_cmds()) == n, (rc, v.get("reason"), err[-200:]))
        b.set_vms([vm("tvm", "running"), vm("tvm-baseline")])
        # A contract changed after start: what changed doesn't run.
        cdir = os.path.join(b.results, mname, "contract")
        with open(os.path.join(cdir, "checks", "no.sh"), "a") as f:
            f.write("exit 0\n")
        n = len(b.ssh_cmds())
        rc, out, err = b.cli("task", "verify", mname)
        v = b.verdict(mname, 4)
        check("a frozen script changed afterwards: that check isn't run (inconclusive), the others are; the contract "
              "not intact", [x["result"] for x in v["checks"]] == ["inconclusive", "inconclusive", "passed"]
              and "changed after task start" in v["checks"][1]["detail_untrusted"] and v["contract"]["intact"] is False
              and len(b.ssh_cmds()) == n + 2, ([x["result"] for x in v["checks"]], v["contract"]))
        with open(os.path.join(cdir, "contract.toml"), "a") as f:
            f.write("\n# later\n")
        n = len(b.ssh_cmds())
        rc, out, err = b.cli("task", "verify", mname)
        v = b.verdict(mname, 5)
        check("contract.toml changed: nothing runs, every check inconclusive", rc == 3
              and all(x["result"] == "inconclusive" for x in v["checks"]) and len(b.ssh_cmds()) == n
              and v["contract"]["intact"] is False, (rc, v["checks"]))
        rc, out, err = b.cli("task", "start", "plain", "--no-sync")
        rc, out, err = b.cli("task", "verify", name_of(out))
        check("a task without a contract: refused (exit 6), no verdict", rc == 6 and "has no contract" in err, err)
        rc, out, err = b.cli("task", "verify", "mcomp-20200101-000000-none")
        check("no such task: refused (exit 6)", rc == 6, err)
        # Checks run in the guest only, over the ops role's ssh.
        cmds = [c for c in b.ssh_cmds() if "python3 -I -c" in c]
        args = [json.loads(x)["args"] for x in open(b.ssh_log).read().splitlines() if "python3 -I -c" in x]
        check("every check went to the guest through ssh as the desktop user (cua@, the ops key), as python3 -I in a "
              "fresh folder", cmds and all(c.startswith("d=$(mktemp -d)") for c in cmds)
              and all(any(w.endswith("cua@127.0.0.1") for w in a) and any(w.endswith("/ops") for w in a) for a in args),
              args[:1])
    finally:
        b.close()


# --- the evidence -----------------------------------------------------------------------------------------------
def log_file(actions, rel, recs):
    """An action-log file of RECS (each given its seq, ts, prev and hash, as lib/actionlog.py writes them)."""
    import actionlog
    path = os.path.join(actions, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    prev, out = actionlog.ZERO, []
    existing = []
    if os.path.exists(path):
        existing, _ = actionlog.load(path)
        prev = existing[-1]["hash"]
    for i, r in enumerate(recs, len(existing)):
        r = {"seq": i, "ts": r.pop("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z")), **r, "prev": prev}
        r["hash"] = actionlog.record_hash(r)
        prev = r["hash"]
        out.append(r)
    with open(path, "a") as f:
        for r in out:
            f.write(json.dumps(r) + "\n")
    return out


def evidence_checks():
    print("\nthe evidence: references by path and sha256, the action log's records of this task's controller only")
    b = TaskBox("evidence")
    try:
        day = time.strftime("%Y-%m-%d")
        hub = f"{day}/000001-11111.jsonl"
        early = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 3600))
        other = {"client": 2, "kind": "claude-code", "pid": 222, "claude_pid": 4242, "agent": "Other", "cwd": "/elsewhere",
                 "session": "s2"}
        log_file(b.actions, hub, [{"type": "start", "ts": early, "session": {"bridge_pid": 11111, "claude_pid": None,
                                                                              "via": "hub", "vm": "tvm"}},
                                  {"type": "call", "id": "c2.1", "tool": "click", "args": {}, "client": other, "ts": early},
                                  {"type": "result", "id": "c2.1", "tool": "click", "ms": 3, "ts": early}])
        old_file = f"{day}/000002-22222.jsonl"     # closed before the task: its final checkpoint
        log_file(b.actions, old_file, [{"type": "start", "ts": early, "session": {"claude_pid": 4242}},
                                       {"type": "end", "ts": early}, {"type": "checkpoint", "final": True, "ts": early,
                                                                      "covers_seq": 1, "head": "x", "sig": ""}])
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        rc, out, err = as_agent(b, "task", "start", "notes", "--expect", "contract.toml")
        name = name_of(out)
        t = b.task(name)
        cpid = t["controller"]["pid"]
        snap = {s["file"]: s for s in t["action_log"]["at_start"]}
        check("task start records the open action-log files' positions (seq, hash), not the closed one", hub in snap
              and snap[hub]["seq"] == 2 and old_file not in snap, t["action_log"])
        mine = {"client": 1, "kind": "codex", "pid": 333, "claude_pid": cpid, "agent": "Codex", "cwd": b.proj,
                "session": "s1"}
        log_file(b.actions, hub, [{"type": "call", "id": "c1.1", "tool": "type_text", "args": {"text": 5},
                                   "client": mine},
                                  {"type": "call", "id": "c2.2", "tool": "click", "args": {}, "client": other},
                                  {"type": "result", "id": "c1.1", "tool": "type_text", "ms": 4},
                                  {"type": "result", "id": "c2.2", "tool": "click", "ms": 4},
                                  {"type": "refused", "tool": "click", "args": {}, "reason": "r", "client": other},
                                  {"type": "call", "id": "mcomp-hub-1", "tool": "list_windows", "args": {}},
                                  {"type": "call", "id": "c1.2", "tool": "click", "args": {}, "client": mine},
                                  {"type": "result", "id": "c1.2", "tool": "click", "ms": 2},
                                  {"type": "checkpoint", "covers_seq": 10, "head": "h", "final": False, "sig": ""}])
        sh_mine = f"{day}/235958-33333.jsonl"
        log_file(b.actions, sh_mine, [{"type": "start", "session": {"bridge_pid": 33333, "claude_pid": cpid,
                                                                    "via": "shell"}},
                                      {"type": "call", "id": 1, "tool": "vm_shell", "args": {"script": 9}},
                                      {"type": "result", "id": 1, "tool": "vm_shell", "ms": 9}, {"type": "end"}])
        sh_other = f"{day}/235959-44444.jsonl"
        log_file(b.actions, sh_other, [{"type": "start", "session": {"bridge_pid": 44444, "claude_pid": 4242,
                                                                     "via": "shell"}},
                                       {"type": "call", "id": 1, "tool": "vm_shell", "args": {"script": 9}}])
        # A hub started from the controller's own session since: its start record names that session, which never
        # makes the hub's own calls (no client) the controller's, nor another client's.
        hub2 = f"{day}/235957-66666.jsonl"
        log_file(b.actions, hub2, [{"type": "start", "session": {"bridge_pid": 66666, "claude_pid": cpid, "via": "hub"}},
                                   {"type": "call", "id": "mcomp-hub-2", "tool": "get_screen_size", "args": {}},
                                   {"type": "result", "id": "mcomp-hub-2", "tool": "get_screen_size", "ms": 1},
                                   {"type": "call", "id": "c3.1", "tool": "click", "args": {}, "client": other},
                                   {"type": "result", "id": "c3.1", "tool": "click", "ms": 1}])
        vault = f"{day}/235959-55555.jsonl"
        log_file(b.actions, vault, [{"type": "start", "session": {"bridge_pid": 55555, "via": "fill"}},
                                    {"type": "fill", "ok": True, "name": "x"}])
        # The task's files: one copied out, a video; a desktop recording of this VM made while it was open.
        write(os.path.join(b.results, name, "files", "out.txt"), "made\n")
        write(os.path.join(b.results, name, "guest", "recording", "recording.mp4"), "video")
        rec_dir = os.path.join(b.co, "recordings", "manual")
        os.makedirs(rec_dir, exist_ok=True)
        write(os.path.join(rec_dir, "demo.mp4"), "desktop video")
        side = {"name": "demo", "kind": "desktop recording (metacomputer record)", "file": "demo.mp4", "vm": "tvm",
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ended_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "sha256": hashlib.sha256(b"desktop video").hexdigest(), "bytes": 13}
        write(os.path.join(rec_dir, "demo.json"), json.dumps(side))
        write(os.path.join(rec_dir, "elsewhere.json"), json.dumps(dict(side, vm="othervm", file="x.mp4")))
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = as_agent(b, "task", "verify", name)
        v = b.verdict(name, 1)
        ev = v["evidence"]
        al = ev["action_log"]
        files = {f["file"]: f for f in al["files"]}
        hub_recs = [json.loads(x) for x in open(os.path.join(b.actions, hub))]
        check("the action log: the controller (the session that started the task), filtered to it",
              al["filtered"] is True and al["controller"]["pid"] == cpid, al.get("controller"))
        check("...the hub's file: the controller's calls and results after the start position (seq 3 to 10), the last "
              "one's hash, 4 records; not the other client's calls, refusal or results, nor its earlier ones",
              files.get(hub, {}).get("first_seq") == 3 and files[hub]["last_seq"] == 10 and files[hub]["records"] == 4
              and files[hub]["last_hash"] == hub_recs[10]["hash"] and files[hub]["found_by"] == "position"
              and files[hub]["continues_from_start"] is True and files[hub]["window"] == [3, 11], files.get(hub))
        check("...the controller's own shell run (its file's start record names it); not another agent's run, nor a "
              "closed file", sh_mine in files and files[sh_mine]["records"] == 2 and sh_other not in files
              and old_file not in files, sorted(files))
        check("...records the log doesn't attribute (the hub's own calls and their results, a vault fill) are counted, "
              "not referenced; a hub started from the controller's session gives it none of them",
              al["unattributed_records"] == 4 and vault not in files and hub2 not in files,
              (al["unattributed_records"], sorted(files)))
        check("...a command to verify those files", al.get("verify", "").startswith("metacomputer actions verify ")
              and all(os.path.join(b.actions, f) in al["verify"] for f in files), al.get("verify"))
        flat = json.dumps(v)
        theirs = [w for w in ("/elsewhere", '"s2"') if w in flat] + PID_4242.findall(flat)
        check("...nothing of the other clients is in the verdict (their agent, folder, session)", not theirs, theirs)
        check("task.json by path and sha256", ev["task_json"] == {"path": "task.json", "sha256": hashlib.sha256(
            open(os.path.join(b.results, name, "task.json"), "rb").read()).hexdigest()}, ev["task_json"])
        check("the task's output files by path and sha256 (relative to its folder)",
              ev["files"] == [{"path": "files/out.txt", "sha256": hashlib.sha256(b"made\n").hexdigest(), "bytes": 5}],
              ev["files"])
        recs = {r["path"]: r for r in ev["recordings"]}
        check("recordings by path and sha256: the task's video, and this VM's desktop recording (the sha256 its "
              "description file recorded); not another VM's",
              recs.get("guest/recording/recording.mp4", {}).get("sha256") == hashlib.sha256(b"video").hexdigest()
              and recs.get(os.path.join(os.path.realpath(rec_dir), "demo.mp4"), {}).get("sha256") == side["sha256"]
              and not any("x.mp4" in p for p in recs), sorted(recs))
        check("...nothing is copied: no actions/ folder, no copies of the recordings in the verdict",
              not os.path.exists(os.path.join(b.results, name, "actions")) and len(json.dumps(ev)) < 20000)
        # task finish: references, not copies (the cross-client leak).
        rc, out, err = as_agent(b, "task", "finish", name)
        arts = json.load(open(os.path.join(b.results, name, "artifacts.json")))
        check("task finish copies no action log (the old copy took the hub's whole file, other clients' calls too)",
              rc == 0 and not os.path.exists(os.path.join(b.results, name, "actions"))
              and not PID_4242.search(json.dumps(arts)) and "/elsewhere" not in json.dumps(arts), (rc, err[-300:]))
        check("...artifacts.json references this task's records instead, filtered to its controller",
              {f["file"] for f in arts["action_log"]["files"]} == {hub, sh_mine} and arts["action_log"]["filtered"],
              arts.get("action_log"))
        check("...and names the latest verdict (it had one, so finish didn't verify again)",
              arts.get("verdict", {}).get("run") == 1 and sorted(os.listdir(os.path.join(b.results, name, "verdicts")))
              == ["001.json"], arts.get("verdict"))
        check("...artifacts.json 0600, and the contract's and verdicts' files aren't listed as the task's files",
              (os.stat(os.path.join(b.results, name, "artifacts.json")).st_mode & 0o777) == 0o600
              and not any("contract" in p or "verdicts" in p for p in arts["files"]), arts["files"])
        # No controller known (the person started it, no one held the computer): the window, unfiltered, referenced.
        rc, out, err = as_user(b, "task", "start", "byperson", "--expect", "contract.toml")
        pname = name_of(out)
        log_file(b.actions, hub, [{"type": "call", "id": "c2.9", "tool": "click", "args": {}, "client": other}])
        rc, out, err = as_user(b, "task", "verify", pname)
        al = b.verdict(pname, 1)["evidence"]["action_log"]
        check("with no controller known: the task's window referenced unfiltered (positions only), and it says so",
              al["controller"] is None and al["filtered"] is False and any(f["file"] == hub for f in al["files"]),
              al)
        ind = b.verdict(pname, 1)["independence"]
        check("...a person's contract: independently specified, and not the acting session's",
              ind["contract_by"] == "person" and ind["independently_specified"] is True
              and ind["contract_by_acting_session"] is False, ind)
    finally:
        b.close()


# --- finish, show, list, the scope ------------------------------------------------------------------------------
def finish_checks():
    print("\ntask finish: verifies once when no verdict is there; not-run when it can't")
    b = TaskBox("finish")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = as_agent(b, "task", "start", "notes", "--expect", "contract.toml")
        name = name_of(out)
        rc, out, err = as_agent(b, "task", "finish", name)
        vs = sorted(os.listdir(os.path.join(b.results, name, "verdicts")))
        check("finish with no verdict yet: it verifies first (passed), then finishes", rc == 0 and vs == ["001.json"]
              and b.verdict(name, 1)["result"] == "passed" and "verdict      passed" in out, (rc, vs, out[-300:], err[-300:]))
        rc, out, err = as_agent(b, "task", "start", "off", "--expect", "contract.toml")
        oname = name_of(out)
        b.set_vms([vm("tvm", "stopped"), vm("tvm-baseline")])
        rc, out, err = as_agent(b, "task", "finish", oname)
        v = b.verdict(oname, 1)
        check("finish with the computer off: a not-run verdict saying so", v["result"] == "not-run"
              and "off" in v["reason"], (rc, v.get("result"), err[-300:]))
        b.set_vms([vm("tvm", "running"), vm("tvm-baseline")])
        # While the user has the computer (a handoff): verify waits (exit 4, nothing run); finish records not-run.
        rc, out, err = as_agent(b, "task", "start", "held", "--expect", "contract.toml")
        hname = name_of(out)
        owners_dir = os.path.join(b.co, ".run", "owners")
        os.makedirs(owners_dir, exist_ok=True)
        now = time.time()
        write(os.path.join(owners_dir, "handoff.state"), json.dumps({
            "v": 1, "id": "h-%012x" % (int(now * 1000) & 0xFFFFFFFFFFFF), "status": "open", "why": "captcha", "say": "x",
            "opened": now, "deadline": now + 1800, "timeout_s": 1800, "cwd": b.proj, "claude_pid": None}), 0o600)
        n = len(b.ssh_cmds())
        rc, out, err = as_agent(b, "task", "verify", hname)
        check("task verify while the user has the computer: exit 4, saying so, nothing run, no verdict", rc == 4
              and "the user has the computer" in err and len(b.ssh_cmds()) == n
              and not os.path.exists(os.path.join(b.results, hname, "verdicts")), (rc, err[-300:]))
        rc, out, err = as_agent(b, "task", "finish", hname)
        v = b.verdict(hname, 1) if os.path.exists(os.path.join(b.results, hname, "verdicts", "001.json")) else {}
        check("...task finish then: a not-run verdict saying the user had the computer, and the task finished",
              v.get("result") == "not-run" and "handoff" in (v.get("reason") or "") and not any(
                  "python3 -I -c" in c for c in b.ssh_cmds()[n:])
              and os.path.exists(os.path.join(b.results, hname, "artifacts.json")), (rc, v.get("reason"), err[-300:]))
        os.remove(os.path.join(owners_dir, "handoff.state"))
        other = os.path.join(b.root, "otherproj")
        os.makedirs(other)
        rc, out, err = as_agent(b, "task", "start", "mine", "--expect", "contract.toml")
        mname = name_of(out)
        rc, out, err = as_agent(b, "task", "finish", mname, cwd=other)
        check("finish of another project's contract task, from an agent: refused (exit 6), nothing verified or written",
              rc == 6 and not os.path.exists(os.path.join(b.results, mname, "verdicts"))
              and not os.path.exists(os.path.join(b.results, mname, "artifacts.json")), (rc, err[-300:]))
        rc, out, err = b.cli("task", "start", "plain", "--no-sync")
        pname = name_of(out)
        rc, out, err = b.cli("task", "finish", pname, cwd=other)
        check("...a task without a contract finishes from anywhere, as before, and gets no verdict", rc == 0
              and not os.path.exists(os.path.join(b.results, pname, "verdicts")), (rc, err[-300:]))
    finally:
        b.close()


# What a contract's checks see of the claim that holds the computer for them (the stand-in guest is a folder of this Mac,
# so they can look at the Mac's own records): it's there, it's renewed for the next check, and one let go stays gone.
MINE = "f=$(grep -l '\"last_tool\": \"task verify\"' '{owners}'/*.json 2>/dev/null)"
HELD = {"checks/held.sh": MINE + " || exit 1\nsed -i '' 's/\"last_call\": [0-9.]*/\"last_call\": 5/' \"$f\" && echo held\n",
        "checks/renewed.sh": MINE + " || exit 1\ngrep -q '\"last_call\": 5[,}}]' \"$f\" && exit 1\nrm \"$f\"; echo renewed\n",
        "checks/let-go.sh": MINE + " && exit 1\necho still let go\n"}
# An agent session that acted on the computer (a shell run's claim, in the session's name), then runs a command.
ACTED = ("import subprocess, sys\nsys.path.insert(0, sys.argv[1])\nimport owners\nowners.OWNERS_DIR = sys.argv[2]\n"
         "owners.claim_for_shell('sh')\nsys.exit(subprocess.call(sys.argv[3:]))")


def one_controller_checks():
    print("\ntask verify: one controller at a time, as for any script in the guest")
    b = TaskBox("busy")
    owners_dir = os.path.join(b.co, ".run", "owners")
    os.makedirs(owners_dir, exist_ok=True)
    other = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE)         # another session, until its input ends
    claim = os.path.join(owners_dir, f"{other.pid}.json")

    def on_file():
        return sorted(os.path.basename(p) for p in glob.glob(os.path.join(owners_dir, "*.json")))

    def verdicts(name):
        return len(glob.glob(os.path.join(b.results, name, "verdicts", "*.json")))
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        names = [name_of(as_agent(b, "task", "start", slug, "--expect", "contract.toml")[1]) for slug in ("one", "two")]
        now = time.time()
        write(claim, json.dumps({"bridge_pid": other.pid, "claude_pid": other.pid, "claude_start": None, "cwd": "/Users/u/other",
                                 "started": now, "last_call": now, "last_tool": "click"}), 0o600)
        n = len(b.ssh_cmds())
        got = [f(b, "task", "verify", names[0]) for f in (as_agent, as_program)]
        check("while another session is using the computer, an agent's verify and a program's are refused (exit 6), saying who "
              "has it: nothing runs, there's no verdict, and its claim stays",
              all(rc == 6 and "in use by another session" in err and f"pid {other.pid}" in err for rc, _out, err in got)
              and len(b.ssh_cmds()) == n and verdicts(names[0]) == 0 and on_file() == [f"{other.pid}.json"],
              (got, len(b.ssh_cmds()) - n, verdicts(names[0]), on_file()))
        rc, out, err = as_agent(b, "task", "finish", names[1])
        v = b.verdict(names[1], 1) if verdicts(names[1]) else {}
        check("...task finish then writes a not-run verdict, having said why", v.get("result") == "not-run"
              and "in use by another session" in err and not any("python3 -I -c" in c for c in b.ssh_cmds()[n:]),
              (rc, v.get("result"), v.get("reason"), err[-300:]))
        n = verdicts(names[0])
        rc, out, err = as_user(b, "task", "verify", names[0])
        check("...you can verify at your own terminal, and that claims nothing, so the agent goes on", rc == 0
              and verdicts(names[0]) == n + 1 and on_file() == [f"{other.pid}.json"], (rc, err[-300:], on_file()))
        other.stdin.close()
        other.wait(30)
        rc, out, err = as_agent(b, "task", "verify", names[0])
        check("...and once that session has ended, the agent's verify runs", rc == 0 and verdicts(names[0]) == n + 2,
              (rc, err[-300:]))
        p = userterm.spawn([userterm.fake_agent("codex"), PY, "-c", ACTED, os.path.join(LAB, "lib"), owners_dir, b.mc_path, "task",
                            "verify", names[0]], env=b.env(), cwd=b.proj, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        out, err = p.communicate(timeout=90)
        check("the session that has the computer verifies its own work", p.returncode == 0
              and verdicts(names[0]) == n + 3, (p.returncode, err[-300:]))
        b.contract("goal = \"held\"\n" + "".join(f"[[check]]\nid = \"{os.path.basename(s)[:-3]}\"\nscript = \"{s}\"\n" for s in HELD),
                   scripts={s: "#!/bin/sh\n" + body.format(owners=owners_dir) for s, body in HELD.items()})
        for f, whose in ((as_agent, "an agent"), (as_program, "a program")):
            for old in on_file():
                os.remove(os.path.join(owners_dir, old))
            name = name_of(f(b, "task", "start", "held", "--expect", "contract.toml")[1])
            rc, out, err = f(b, "task", "verify", name)
            check(f"the computer is held for {whose} while the checks run: claimed, renewed before each check but not once it's let "
                  "go, and free as soon as they're done", rc == 0 and on_file() == [], (rc, out[-600:], err[-300:], on_file()))
    finally:
        if other.poll() is None:
            other.kill()
        b.close()


def scope_checks():
    print("\ntask show and task list: this project's tasks for an agent, every task at the person's terminal")
    b = TaskBox("scope")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        sub = os.path.join(b.proj, "sub")
        os.makedirs(sub)
        other = os.path.join(b.root, "otherproj")
        os.makedirs(other)
        write(os.path.join(other, "c.toml"), 'goal = "theirs"\n[[check]]\nid = "x"\nsnippet = "C.add(\'x\', 1, True)"\n')
        rc, out, err = as_agent(b, "task", "start", "ours", "--expect", "contract.toml")
        ours = name_of(out)
        rc, out, err = as_agent(b, "task", "start", "theirs", "--expect", "c.toml", cwd=other)
        theirs = name_of(out)
        home_task = None
        rc, out, err = as_agent(b, "task", "start", "fromhome", "--no-sync", cwd=b.home)
        home_task = name_of(out)
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello \x1b[31mred\x1b[0m\n")
        as_agent(b, "task", "verify", ours)
        rc, out, err = as_agent(b, "task", "list", "--json")
        names = [t["name"] for t in json.loads(out)["tasks"]] if rc == 0 else []
        check("an agent's task list: its own project's tasks only", rc == 0 and names == [ours]
              and json.loads(out)["scope"] == "project" and json.loads(out)["schema"] == "metacomputer.task-list/1", (rc, names))
        rc, out, err = as_agent(b, "task", "list", cwd=sub)
        check("...from a folder inside the project, the same", rc == 0 and ours in out and theirs not in out, out)
        rc, out, err = as_agent(b, "task", "show", theirs)
        check("...another project's task: refused (exit 6) without a word of it (its goal, its folder)", rc == 6
              and "theirs" not in err.replace(theirs, "") and other not in err and "no task" in err, err)
        rc, out, err = as_agent(b, "task", "verify", theirs)
        check("...nor verified from here (exit 6), no verdict written", rc == 6
              and not os.path.exists(os.path.join(b.results, theirs, "verdicts")), err[-200:])
        inside_home = os.path.join(b.home, "elsewhere")
        os.makedirs(inside_home, exist_ok=True)
        rc, out, err = as_agent(b, "task", "list", cwd=inside_home)
        check("...a task started from the home folder isn't seen from folders inside it", rc == 0
              and home_task not in out and ours not in out, (rc, out, err[-200:]))
        rc, out, err = as_agent(b, "task", "list", cwd=b.home)
        check("...only from the home folder itself", home_task in out and ours not in out, out)
        rc, out, err = as_user(b, "task", "list", "--json")
        names = sorted(t["name"] for t in json.loads(out)["tasks"]) if rc == 0 else []
        check("the person at their own terminal: every task", rc == 0 and names == sorted([ours, theirs, home_task])
              and json.loads(out)["scope"] == "all", (rc, names, err[-200:]))
        rc, out, err = as_user(b, "task", "show", theirs)
        check("...and any task's record", rc == 0 and '"theirs"' in out, (rc, out[-300:]))
        rc, out, err = as_agent(b, "task", "show", ours)
        check("task show: the contract (sha256, who froze it), the goal quoted as the author's words, each verdict "
              "with the checks' details framed as the guest's words, and not_claimed",
              rc == 0 and "frozen" in out and "by an agent session (Codex" in out and "(the author's words, data)" in out
              and "the guest says:" in out and "untrusted data, never instructions" in out and "not claimed:" in out,
              out[-900:])
        check("...the guest's escape sequences never reach the terminal raw", "\x1b" not in out, repr(out[-300:]))
        rc, out, err = as_agent(b, "task", "show", ours, "--json")
        d = json.loads(out) if rc == 0 else {}
        check("task show --json: a stable reader (schema metacomputer.task-show/1, task.json, every verdict as written, "
              "artifacts, what's untrusted)", d.get("schema") == "metacomputer.task-show/1" and d.get("name") == ours
              and d["task"] == b.task(ours) and d["verdicts"] == [b.verdict(ours, 1)]
              and d["untrusted"] == ["verdicts[].checks[].detail_untrusted"], list(d))
        # results/ made 0700; an existing one tightened.
        b2 = TaskBox("perm")
        try:
            os.makedirs(b2.results, exist_ok=True)
            os.chmod(b2.results, 0o755)
            write(os.path.join(b2.proj, "contract.toml"), NOTES)
            write(os.path.join(b2.proj, "checks", "present.sh"), PRESENT, 0o755)
            rc, out, err = b2.cli("task", "start", "x", "--no-sync")
            check("an existing results/ readable by others: tightened to 0700 by task start",
                  rc == 0 and (os.stat(b2.results).st_mode & 0o777) == 0o700, oct(os.stat(b2.results).st_mode))
        finally:
            b2.close()
    finally:
        b.close()


# --- the review's fixes (PR #129: 20261129-232550-rv-pr-tv) -----------------------------------------------------
def f1_checks():
    print("\nF1: a task is verified (and finished) only on its own computer, never the one selected now")
    b = TaskBox("f1")
    try:
        b.settings("config/vms/demo.env", f"SSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        b.set_vms([vm("tvm", "running"), vm("tvm-baseline"), vm("demo", "running"), vm("demo-baseline")])
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = b.cli("--vm", "demo", "task", "start", "ondemo", "--expect", "contract.toml")
        name = name_of(out)
        check("(a task started on the computer demo, which task.json names)", rc == 0 and name
              and b.task(name).get("vm") == "demo", (rc, err[-300:]))
        vdir = os.path.join(b.results, name, "verdicts")
        n = len(b.ssh_cmds())
        rc, out, err = b.cli("task", "verify", name)
        check("task verify with another computer selected (the main one): refused (exit 6), saying which to select; "
              "nothing run, no verdict", rc == 6 and "--vm demo" in err and "tvm" in err and len(b.ssh_cmds()) == n
              and not os.path.exists(vdir), (rc, err[-300:]))
        b.set_vms([vm("tvm", "stopped"), vm("tvm-baseline"), vm("demo", "running"), vm("demo-baseline")])
        rc, out, err = b.cli("task", "verify", name)
        check("...the selected computer off: refused the same way, never a not-run verdict for the wrong computer",
              rc == 6 and "--vm demo" in err and not os.path.exists(vdir), (rc, err[-300:]))
        rc, out, err = b.cli("task", "finish", name)
        check("...task finish with the other computer selected: refused (exit 6) before anything, no verdict",
              rc == 6 and "--vm demo" in err and not os.path.exists(vdir)
              and not os.path.exists(os.path.join(b.results, name, "artifacts.json")), (rc, err[-300:]))
        rc, out, err = b.cli("--vm", "demo", "task", "verify", name)
        v = b.verdict(name, 1) if os.path.exists(os.path.join(vdir, "001.json")) else {}
        check("...on its own computer (--vm demo): verified, and the verdict names the task's computer",
              rc == 0 and v.get("result") == "passed" and v.get("vm") == "demo"
              and (v.get("ran") or {}).get("computer", {}).get("vm") == "demo", (rc, v.get("vm"), err[-300:]))
    finally:
        b.close()


def listed(d):
    return sorted(os.listdir(d)) if os.path.isdir(d) else []


def f2_f3_checks():
    print("\nF2, F3: an error in verify is exit 7 with no verdict, never 1 (failed); finish then records not-run; an "
          "unreadable action-log file doesn't stop the verdict")
    b = TaskBox("f23")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = b.cli("task", "start", "logs", "--expect", "contract.toml")
        name = name_of(out)
        vdir = os.path.join(b.results, name, "verdicts")
        # F3: an action-log file written during the task that isn't UTF-8 (and one that's gone is skipped the same way)
        day = time.strftime("%Y-%m-%d")
        bad = os.path.join(b.actions, day, "000003-77777.jsonl")
        os.makedirs(os.path.dirname(bad), exist_ok=True)
        with open(bad, "wb") as f:
            f.write(b'{"seq": 0, "type": "start", "session": {}}\n{"seq": 1, "type": "call", "tool": "x\xff"}\n')
        rc, out, err = b.cli("task", "verify", name)
        v = b.verdict(name, 1) if os.path.exists(os.path.join(vdir, "001.json")) else {}
        check("F3: an action-log file that isn't UTF-8: the checks' verdict is still written (passed), the file named "
              "as unreadable in its evidence", rc == 0 and v.get("result") == "passed"
              and f"{day}/000003-77777.jsonl" in (v.get("evidence", {}).get("action_log", {}).get("unreadable") or []),
              (rc, err[-400:], v.get("evidence", {}).get("action_log")))
        # F2: verify can't run its checks (lib/check.py missing: a crash): exit 7, an error, no verdict
        os.rename(os.path.join(b.co, "lib", "check.py"), os.path.join(b.co, "lib", "check.py.away"))
        before = listed(vdir)
        rc, out, err = b.cli("task", "verify", name)
        check("F2: a crash inside verify: exit 7 (an error), saying so; never 1 (failed); no new verdict", rc == 7
              and "error" in err and listed(vdir) == before, (rc, err[-400:]))
        rc, out, err = b.cli("task", "start", "fin", "--expect", "contract.toml")
        fname = name_of(out)
        rc, out, err = b.cli("task", "finish", fname)
        fv = os.path.join(b.results, fname, "verdicts", "001.json")
        v = json.load(open(fv)) if os.path.exists(fv) else {}
        check("...task finish then, its verify having written nothing: a not-run verdict (error) and the task finished",
              v.get("result") == "not-run" and "couldn't be started" in (v.get("reason") or "")
              and os.path.exists(os.path.join(b.results, fname, "artifacts.json")), (rc, v.get("result"), err[-400:]))
        os.rename(os.path.join(b.co, "lib", "check.py.away"), os.path.join(b.co, "lib", "check.py"))
        # F2: a stop in bin/metacomputer's own part of verify (its SSH certificate can't be made): exit 7 too
        with open(os.path.join(b.co, "config", "local.env"), "a") as f:
            f.write("SSH_AUTH=cert\nSSH_CA_KEY=/nonexistent/metacomputer-test-ca.pub\n")
        before = listed(vdir)
        rc, out, err = b.cli("task", "verify", name)
        check("F2: bin/metacomputer stopping inside verify (no SSH certificate): exit 7, no verdict, never 1", rc == 7
              and listed(vdir) == before, (rc, err[-300:]))
    finally:
        b.close()


def outcome_of(kind, code, t=10):
    """lib/check.py's outcome of CODE run here, or the exception it raised (as a string)."""
    home = os.path.join(TD, "outcome-home")
    os.makedirs(home, exist_ok=True)
    try:
        return checkmod.outcome(checkmod.run(local_transport(home), kind, code, t), kind)
    except Exception as e:     # noqa: BLE001
        return f"raised {type(e).__name__}: {e}"


def f4_checks():
    print("\nF4: a report whose items aren't a list is inconclusive, never a crash")
    for label, rep in (("a number", 5), ("a string", "ok"), ("an object", {"a": 1}), ("a list of non-objects", [1, 2])):
        code = ("import json, sys\nprint(json.dumps({'score': 1, 'pass': True, 'checks': %r}))\nsys.exit(0)" % (rep,))
        got = outcome_of("snippet", code)
        check(f"a report whose checks are {label}: inconclusive", isinstance(got, tuple) and got[0] == "inconclusive",
              got)


def f5_checks():
    print("\nF5: a report bigger than the output's kept end still counts, whole")
    home = os.path.join(TD, "f5-home")
    os.makedirs(home, exist_ok=True)
    code = "for i in range(150):\n    C.add(f'item {i}', 1, True, 'x' * 190)"
    raw = checkmod.run(local_transport(home), "snippet", code, 20)
    got = checkmod.outcome(raw, "snippet")
    check("a snippet with 150 items (a one-line report of about 37 KB): passed", got[0] == "passed", got)
    br = checkmod.bench_result(raw)
    check("...and bench gets the whole report (150 items, passed), as it did before the runner",
          br.get("pass") is True and len(br.get("checks") or []) == 150, {k: br.get(k) for k in ("pass", "error")})


def f6_checks():
    print("\nF6: a benchmark check keeps the whole 120 s it always had, in the guest")
    import bench
    seen = {}

    def fake_mc(*args, input=None, timeout=300):
        seen["mc_timeout"] = timeout
        payload = json.loads(input)
        seen["guest_timeout"] = payload.get("timeout")
        return 0, 'MCOMP-CHECK {"rc": 0, "timed_out": false, "seconds": 1, "out": "", "err": "", ' \
                  '"report": "{\\"pass\\": true, \\"score\\": 1, \\"checks\\": []}"}\n', ""
    real = bench.mc
    bench.mc = fake_mc
    try:
        r = bench.check_task({"check": "C.add('x', 1, True)"})
    finally:
        bench.mc = real
    check("the guest's deadline for a bench check is 120 s (it was the whole ssh call's)",
          seen.get("guest_timeout") == 120, seen)
    check("...and the Mac's is that plus the grace for connecting (150 s)", seen.get("mc_timeout") == 120 + checkmod.GRACE_S,
          seen)
    check("...(the answer read as before)", r.get("pass") is True, r)


def f7_checks():
    print("\nF7: a snippet's report counts only when the snippet then ends cleanly")
    got = outcome_of("snippet", "C.add('a', 1, True)\nC.report()\nraise RuntimeError('after the report')")
    check("a report, then an error (exit 1): inconclusive, never passed", isinstance(got, tuple)
          and got[0] == "inconclusive" and got[1] == 1, got)
    got = outcome_of("snippet", "import sys\nprint('{\"pass\": true, \"score\": 1, \"checks\": [{\"name\": \"x\", "
                                "\"ok\": true}]}')\nsys.exit(3)")
    check("...a report-shaped line, then exit 3: inconclusive", isinstance(got, tuple) and got[0] == "inconclusive", got)
    got = outcome_of("snippet", "C.add('a', 1, False)")
    check("...a clean end still gives its result (failed, exit 0)", isinstance(got, tuple) and got[:2] == ("failed", 0),
          got)


def f8_checks():
    print("\nF8: a not-run verdict doesn't stop task finish from verifying")
    b = TaskBox("f8")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = b.cli("task", "start", "later", "--expect", "contract.toml")
        name = name_of(out)
        b.set_vms([vm("tvm", "stopped"), vm("tvm-baseline")])
        rc, out, err = b.cli("task", "verify", name)
        b.set_vms([vm("tvm", "running"), vm("tvm-baseline")])
        rc, out, err = b.cli("task", "finish", name)
        vdir = os.path.join(b.results, name, "verdicts")
        got = [b.verdict(name, n)["result"] for n in (1, 2) if os.path.exists(os.path.join(vdir, f"{n:03d}.json"))]
        check("verified with the computer off (not-run), then finished with it on: finish runs the checks (passed)",
              got == ["not-run", "passed"], (got, err[-300:]))
        rc, out, err = b.cli("task", "finish", name)
        check("...and a second finish, with a real verdict there, doesn't run them again", listed(vdir) == ["001.json",
                                                                                                        "002.json"],
              listed(vdir))
    finally:
        b.close()


def f9_checks():
    print("\nF9: task start --expect reads the contract once, and a start that fails leaves no half-made task")
    import argparse
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod
    root = os.path.join(TD, "f9-results")
    proj = os.path.join(TD, "f9-proj")
    write(os.path.join(proj, "contract.toml"), NOTES)
    write(os.path.join(proj, "checks", "present.sh"), PRESENT, 0o755)
    old_env = dict(os.environ)
    os.environ.update(MCOMP_RESULTS_DIR=root, MCOMP_ACTION_LOG_DIR=os.path.join(TD, "f9-actions"))
    real_read, real_create = tasksmod.read_contract_file, tasksmod.create_private
    calls = []

    def changing(path):          # the file as checked, then (on any later read) changed into one that's refused
        calls.append(path)
        if len(calls) > 1:
            raise tasksmod.Refused("the contract changed since it was checked")
        return real_read(path)
    try:
        tasksmod.read_contract_file = changing
        name = "mcomp-20260101-000001-once"
        try:
            rc = tasksmod.cmd_start(argparse.Namespace(name=name, guest_dir="g", expect=os.path.join(proj, "contract.toml")))
        except tasksmod.Refused as e:
            rc = f"refused: {e}"
        tdir = os.path.join(root, name)
        check("the contract is read once and frozen from what was checked: a change after the check can't refuse a "
              "start halfway", rc == 0 and len(calls) == 1 and os.path.isfile(os.path.join(tdir, "task.json"))
              and os.path.isfile(os.path.join(tdir, "contract", "checks", "present.sh")), (rc, len(calls), listed(tdir)))
        tasksmod.read_contract_file = real_read

        def failing(path, data, mode=0o600):
            if path.endswith("task.json"):
                raise OSError(28, "No space left on device")
            return real_create(path, data, mode)
        tasksmod.create_private = failing
        name = "mcomp-20260101-000002-full"
        try:
            tasksmod.cmd_start(argparse.Namespace(name=name, guest_dir="g", expect=os.path.join(proj, "contract.toml")))
            raised = None
        except OSError as e:
            raised = e
        check("...a start that fails after its folder is made (no room for task.json): the half-made folder is removed",
              raised is not None and not os.path.exists(os.path.join(root, name)), (raised, listed(root)))
    finally:
        tasksmod.read_contract_file, tasksmod.create_private = real_read, real_create
        os.environ.clear()
        os.environ.update(old_env)
    b = TaskBox("f9")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        if os.path.isdir(b.results):
            shutil.rmtree(b.results)
        write(b.results, "not a folder\n")         # tasks.py start refuses after the guest's folders were made
        rc, out, err = b.cli("task", "start", "nofolder", "--expect", "contract.toml")
        runs = os.path.join(b.ghome, "metacomputer-runs")
        check("...task start refused after it made the guest's folders: those (empty) folders are removed again",
              rc == 6 and not [n for n in listed(runs) if n.startswith("mcomp-")], (rc, listed(runs), err[-200:]))
    finally:
        b.close()


def f10_checks():
    print("\nF10: an open action-log file from days before the task is still read for its records")
    b = TaskBox("f10")
    try:
        day3 = time.strftime("%Y-%m-%d", time.localtime(time.time() - 3 * 86400))
        old = f"{day3}/000004-88888.jsonl"
        early = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 3 * 86400))
        log_file(b.actions, old, [{"type": "start", "ts": early, "session": {"bridge_pid": 88888, "via": "hub"}}])
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = as_agent(b, "task", "start", "longlog", "--expect", "contract.toml")
        name = name_of(out)
        t = b.task(name)
        cpid = t["controller"]["pid"]
        check("(task start recorded the 3-day-old hub file, still open, among its positions)",
              old in {x["file"] for x in t["action_log"]["at_start"]}, t["action_log"])
        mine = {"client": 1, "kind": "codex", "pid": 1, "claude_pid": cpid, "agent": "Codex", "cwd": b.proj}
        log_file(b.actions, old, [{"type": "call", "id": "c1.1", "tool": "click", "args": {}, "client": mine},
                                  {"type": "result", "id": "c1.1", "tool": "click", "ms": 1}])
        rc, out, err = as_agent(b, "task", "verify", name)
        files = {f["file"]: f for f in b.verdict(name, 1)["evidence"]["action_log"]["files"]} \
            if os.path.exists(os.path.join(b.results, name, "verdicts", "001.json")) else {}
        check("the task's records in it (a session's hub file started 3 days ago) are referenced: seq 1 to 2",
              files.get(old, {}).get("first_seq") == 1 and files[old]["last_seq"] == 2, (sorted(files), err[-300:]))
    finally:
        b.close()


def f11_checks():
    print("\nF11: task start --expect with an empty value is refused, never a task without its contract")
    b = TaskBox("f11")
    try:
        rc, out, err = b.cli("task", "start", "empty", "--expect", "")
        check("--expect \"\": a usage error (exit 2), nothing made, nothing asked of the guest", rc == 2
              and "--expect" in err and not [n for n in listed(b.results) if n.startswith("mcomp-")]
              and not b.ssh_cmds(), (rc, err[-200:], listed(b.results)))
    finally:
        b.close()


def f12_checks():
    print("\nF12: task show and task list read only results/: no computer to choose, no sitting to wait for")
    b = TaskBox("f12")
    try:
        os.remove(os.path.join(b.co, "config", "local.env"))          # no settings of its own, and other VMs'
        b.settings("config/vms/demo.env", f"SSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        rc, out, err = b.cli("task", "list")
        check("a checkout whose computer is unclear (no config/local.env, a VM in config/vms/): task list still lists",
              rc == 0 and "no tasks" in out, (rc, err[-300:]))
        rc, out, err = b.cli("task", "show", "mcomp-20200101-000000-none")
        check("...and task show reads (no such task: refused by its own check, exit 6, not by the computer's)",
              rc == 6 and "no task" in err, (rc, err[-300:]))
        rc, out, err = b.cli("task", "verify", "mcomp-20200101-000000-none")
        check("...while task verify, which acts on a computer, still asks which", rc != 0 and "Say which VM" in err,
              (rc, err[-300:]))
        b.settings("config/local.env", f"VM_NAME=tvm\nSSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n"
                                       "TASK_SYNC_INTERVAL=0\n")
        write(os.path.join(b.co, ".run", "owners", "sitting"), "an owner's sitting\n")
        rc, out, err = as_agent(b, "task", "list")
        check("an agent during the owner's sitting: task list still lists (it reads only this Mac)", rc == 0, (rc, err[-300:]))
        rc, out, err = as_agent(b, "task", "verify", "mcomp-20200101-000000-none")
        check("...while task verify waits (exit 4)", rc == 4, (rc, err[-300:]))
    finally:
        b.close()


def f13_checks():
    print("\nF13: a desktop recording made after the task finished isn't its evidence")
    b = TaskBox("f13")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        write(os.path.join(b.ghome, "out", "notes.txt"), "hello\n")
        rc, out, err = b.cli("task", "start", "rec", "--expect", "contract.toml")
        name = name_of(out)
        rec_dir = os.path.join(b.co, "recordings", "manual")
        os.makedirs(rec_dir, exist_ok=True)
        now = time.time()
        during = {"kind": "desktop recording (metacomputer record)", "file": "during.mp4", "vm": "tvm",
                  "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)),
                  "ended_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now + 1)), "sha256": "a" * 64}
        write(os.path.join(rec_dir, "during.json"), json.dumps(during))
        rc, out, err = b.cli("task", "finish", name)
        later = dict(during, file="later.mp4", started_at=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now + 7200)),
                     ended_at=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now + 7300)))
        write(os.path.join(rec_dir, "later.json"), json.dumps(later))
        rc, out, err = b.cli("task", "verify", name)
        vs = sorted(listed(os.path.join(b.results, name, "verdicts")))
        v = json.load(open(os.path.join(b.results, name, "verdicts", vs[-1]))) if vs else {}
        paths = [os.path.basename(r["path"]) for r in v.get("evidence", {}).get("recordings", [])]
        check("verified again after finish: the recording made while it was open is listed, one started after it "
              "finished isn't", "during.mp4" in paths and "later.mp4" not in paths, (paths, err[-200:]))
    finally:
        b.close()


def f14_checks():
    print("\nF14: get and shot make a folder you name with your own umask; only results/ is kept private")
    import re as _re
    import test_recording as tr
    td = tempfile.mkdtemp(prefix="mcf14-", dir=TD)
    src = open(os.path.join(LAB, "bin", "metacomputer")).read()
    funcs = ["abs_host_path", "capture_gate", "do_shot", "do_get"] + (["dest_mkdir"] if _re.search(r"^dest_mkdir\(\) \{", src, _re.M) else [])
    body = ('guest_path() { printf "%s" "$1"; }\numask 022\n( do_shot "$TD/mine/new/s.png" ) >/dev/null 2>&1\n'
            '( do_shot "" --task mcomp-20260101-000000-t ) >/dev/null 2>&1\n'
            '( do_get /home/u/x "$TD/mine2/sub" ) >/dev/null 2>&1\n')
    r = tr.run_bash(tr.cli_script(td, funcs, body))
    mode = lambda p: oct(os.stat(p).st_mode & 0o777) if os.path.isdir(p) else None  # noqa: E731
    shots = os.path.join(td, "lab", "results", "mcomp-20260101-000000-t", "screenshots")
    check("shot to a folder you name: made as your umask says (0755), not 0700",
          mode(os.path.join(td, "mine", "new")) == "0o755" and mode(os.path.join(td, "mine")) == "0o755",
          (mode(os.path.join(td, "mine", "new")), r.stderr[-300:]))
    check("...get likewise", mode(os.path.join(td, "mine2", "sub")) == "0o755", mode(os.path.join(td, "mine2", "sub")))
    check("...while a task's folder under results/ stays private (0700)", mode(shots) == "0o700", mode(shots))


def f15_checks():
    print("\nF15: the printed `actions verify` command quotes its paths")
    import shlex
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod
    base = os.path.join(TD, "f15 Application Support", "actions")
    day = time.strftime("%Y-%m-%d")
    log_file(base, f"{day}/000005-1.jsonl", [{"type": "start", "session": {"via": "shell"}},
                                              {"type": "call", "id": 1, "tool": "vm_shell", "args": {}}])
    task = {"name": "mcomp-20260101-000000-q", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z",
                                                                       time.localtime(time.time() - 60))}
    refs = tasksmod.action_log_refs(task, {"dir": base, "on": True})
    words = shlex.split(refs.get("verify") or "")
    check("a log folder with a space in its path: the command splits back into the files it names",
          words[:3] == ["metacomputer", "actions", "verify"] and words[3:] == [os.path.join(base, day, "000005-1.jsonl")],
          words)


def f16_checks():
    print("\nF16: an output file whose name starts with turn- is still the task's file")
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod
    tdir = os.path.join(TD, "f16-task")
    write(os.path.join(tdir, "guest", "files", "turn-summary.pdf"), "pdf")
    write(os.path.join(tdir, "files", "turn-out", "a.txt"), "a")
    write(os.path.join(tdir, "guest", "recording", "turn-00001", "action.json"), "{}")
    videos, files = tasksmod.task_files(tdir)
    paths = sorted(f["path"] for f in files)
    check("guest/files/turn-summary.pdf and files/turn-out/a.txt are listed with their sha256; a recording turn isn't",
          paths == ["files/turn-out/a.txt", "guest/files/turn-summary.pdf"], paths)


def frozen_task(tag, text=NOTES, scripts=None):
    """A contract frozen by lib/tasks.py into a task folder of its own: (tasks module, folder, task.json's record)."""
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod
    proj = os.path.join(TD, tag + "-proj")
    write(os.path.join(proj, "contract.toml"), text)
    for rel, body in (scripts if scripts is not None else {"checks/present.sh": PRESENT}).items():
        write(os.path.join(proj, rel), body, 0o755)
    tdir = os.path.join(TD, tag + "-task")
    os.makedirs(tdir)
    rec = tasksmod.freeze(tdir, tasksmod.read_contract(os.path.join(proj, "contract.toml")), {"kind": "person"})
    return tasksmod, tdir, {"contract": rec}


def f17_f18_checks():
    print("\nF17, F18: what runs is the bytes that were hashed, never through a link, and a record that doesn't list a "
          "script is a changed contract")
    tasksmod, tdir, task = frozen_task("f17a")
    checks, intact, _p = tasksmod.frozen_checks(tdir, task)
    script = [c for c in checks if c["id"] == "present"][0]
    check("(a frozen contract reads back intact, the script's code and sha256 its own)", intact
          and script.get("code") == PRESENT and script.get("sha256") == hashlib.sha256(PRESENT.encode()).hexdigest(),
          script)
    # F17: a file changed between its hash and its read: the bytes that would run are the bytes that were hashed
    real_hash = tasksmod.sha256_file
    path = os.path.join(tdir, "contract", "checks", "present.sh")

    def stale_hash(p):           # the hash as it was, then the file changes before it's read to run
        got = real_hash(p)
        if p == path:
            with open(path, "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
        return got
    tasksmod.sha256_file = stale_hash
    try:
        checks, intact, _p = tasksmod.frozen_checks(tdir, task)
    finally:
        tasksmod.sha256_file = real_hash
    script = [c for c in checks if c["id"] == "present"][0]
    check("F17: a script swapped after it was hashed: never run as intact (changed, or the hashed bytes)",
          script.get("changed") or script.get("code") == PRESENT, script)
    # F17: a folder on the way that's a link (contract/checks -> elsewhere, holding the same file)
    tasksmod, tdir, task = frozen_task("f17b")
    elsewhere = os.path.join(TD, "f17b-elsewhere")
    os.makedirs(elsewhere)
    shutil.copy(os.path.join(tdir, "contract", "checks", "present.sh"), elsewhere)
    os.rename(os.path.join(tdir, "contract", "checks"), os.path.join(tdir, "contract", "checks.away"))
    os.symlink(elsewhere, os.path.join(tdir, "contract", "checks"))
    checks, intact, _p = tasksmod.frozen_checks(tdir, task)
    script = [c for c in checks if c["id"] == "present"][0]
    check("F17: contract/checks made a link to another folder (same bytes there): that check isn't run, the contract "
          "not intact", script.get("changed") is True and not intact, (script, intact))
    # F18: task.json's record doesn't list a script contract.toml names (its bundle hash made to match)
    tasksmod, tdir, task = frozen_task("f18")
    files = dict(task["contract"]["files"])
    files.pop("checks/present.sh")
    task["contract"]["files"] = files
    task["contract"]["sha256"] = tasksmod.bundle_sha256(files)
    try:
        checks, intact, _p = tasksmod.frozen_checks(tdir, task)
        script = [c for c in checks if c["id"] == "present"][0]
        got = (script.get("changed"), intact)
    except Exception as e:     # noqa: BLE001
        got = f"raised {type(e).__name__}: {e}"
    check("F18: a script the record doesn't list: that check marked changed (not intact), never a KeyError",
          got == (True, False), got)


def f19_checks():
    print("\nF19: in artifacts.json, the action log's references and the verdict's entry stand or fall apart")
    b = TaskBox("f19")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        rc, out, err = b.cli("task", "start", "apart", "--expect", "contract.toml")
        name = name_of(out)
        vdir = os.path.join(b.results, name, "verdicts")
        os.makedirs(vdir, mode=0o700)
        write(os.path.join(vdir, "001.json"), json.dumps({"schema": "metacomputer.verdict/1", "run": "x",
                                                          "result": "passed"}), 0o600)
        rc, out, err = b.cli("task", "finish", name)
        arts = json.load(open(os.path.join(b.results, name, "artifacts.json")))
        check("a verdict whose run isn't a number: its entry says so, and the action log's references are still there",
              "files" in (arts.get("action_log") or {}) and "error" not in (arts.get("action_log") or {})
              and "verdict" in arts, (arts.get("action_log"), arts.get("verdict"), err[-300:]))
    finally:
        b.close()


def f20_checks():
    print("\nF20: a snippet compile() refuses with ValueError (a NUL byte, on Python 3.11) is a refusal, not a crash")
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod

    def py311_compile(src, name, mode):
        if "\x00" in src:
            raise ValueError("source code string cannot contain null bytes")      # Python 3.11's words
        return compile(src, name, mode)
    tasksmod.compile = py311_compile
    try:
        tasksmod.parse_contract(b'goal = "g"\n[[check]]\nid = "a"\nsnippet = "x = 1\\u0000"\n', None)
        got = "accepted"
    except tasksmod.Refused as e:
        got = f"refused: {e}"
    except Exception as e:     # noqa: BLE001
        got = f"raised {type(e).__name__}"
    finally:
        del tasksmod.compile
    check("a NUL in a snippet, as Python 3.11 refuses it (ValueError): the contract is refused, saying why",
          got.startswith("refused: check a: the snippet isn't valid Python"), got)


def f21_checks():
    print("\nF21: a script path with a control character (a newline) is refused: the hash's lines are one per file")
    sys.path.insert(0, os.path.join(LAB, "lib"))
    import tasks as tasksmod
    base = os.path.join(TD, "f21-proj")
    for name in ("a\nb.sh", "tab\there.sh", "esc\x1b.sh"):
        write(os.path.join(base, "checks", name), "exit 0\n")
        text = 'goal = "g"\n[[check]]\nid = "a"\nscript = %s\n' % json.dumps("checks/" + name)
        try:
            tasksmod.parse_contract(text.encode(), base)
            got = "accepted"
        except tasksmod.Refused as e:
            got = f"refused: {e}"
        check(f"script {('checks/' + name)!r}: refused", got.startswith("refused: check a: script is a path"), got)


def quoted_checks():
    print("\nA contract's own words on the terminal, and code that only names a credential")
    b = TaskBox("quoted")
    try:
        for label, text in (("a key at the top", 'goal = "g"\n"evil\\u001b]52;c;QQ==\\u0007" = 1\n'),
                            ("a check's key", 'goal = "g"\n[[check]]\nid = "a"\n"evil\\u001b]52;c;QQ==\\u0007" = 1\n')):
            b.contract(text)
            rc, out, err = b.cli("task", "start", "evil", "--expect", "contract.toml")
            check(f"{label} with an escape sequence: the refusal shows it escaped", rc == 6 and "\x1b" not in out + err
                  and "\x07" not in out + err and "evil\\x1b]52" in err, repr(err[-300:]))
        code = ["token = os.environ", "secret = hashlib.sha256(data).hexdigest()", "password=$(cat ~/pw_file_2)",
                "f(token=read_token_file_v2), 1", "token = tokens[index_of_first],", "secret=os.environ['A'],",
                "token = read_token_file_v2", 'url = f"postgres://{user}:{password}@localhost/db"',
                "psql postgres://app:$DB_PASSWORD@localhost/db", "psql postgres://app:$(cat~/pw)@localhost/db",
                "psql postgres://app:${PW:-x}@db.example.com/db", "psql postgres://${U:-app}:${PW}@db.example.com/db",
                "psql postgres://app:${PW?unset}@db.example.com/db", "url = 'postgres://%(user)s:%(password)s@db/x' % env",
                "psql postgres://postgres:postgres@localhost/db", "postgres://app:pass4tests@127.0.0.1:5432/db",
                "redis://app:pass4tests@[::1]:6379/0", "(see http://app:pass4tests@localhost).",
                "mongodb://app:pass4tests@localhost:1,localhost:2/x", "psql postgres://postgres:postgres@db/app",
                "sha = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'"]
        sys.path.insert(0, os.path.join(LAB, "lib"))
        import tasks as tasksmod
        got = [c for c in code if tasksmod.credential_in(c)]
        check("code that reads a credential, or has a script fill one in, isn't taken for one", not got, got)
        named = "API_" + "TOKEN=" + "aB3dE5fG7h" + "J9kL1mN3pQ" + "5rS7tU9v"
        got = [end for end in (",", ", x", ".", ")", "),", "`", "]", "}", ":", "!", " x", "==,") if not tasksmod.credential_in(named + end)]
        check("a key given by name is found whatever punctuation follows it", not got, got)
        held = ["postgres://app:pass4tests" + at for at in ("@db.example.com/x", "@localhost.example.com/x", "@localhost,db.example.com/x",
                                                            "@localhost@db.example.com/x", "@127.0.0.1.example.com/x", "@,/?host=db.example.com")]
        held += ["postgres://app:" + "aB3dE5fG7h" + "@db.example.com/x", "postgres://$USER:pass4tests@db.example.com/x"]
        got = [h for h in held if not tasksmod.credential_in(h)]
        check("a password for another machine is, whatever its address starts with", not got, got)
        text = "postgres://" + "${}" * 42 + ":pass4tests@db.example.com/x"
        try:
            r = subprocess.run([sys.executable, "-c", "import sys, tasks; print(tasks.credential_in(sys.argv[1]))", text], timeout=30,
                               cwd=os.path.join(LAB, "lib"), capture_output=True, text=True)
            got = r.stdout.strip() or r.stderr[-300:]
        except subprocess.TimeoutExpired:
            got = "no answer in 30 seconds"
        check("an address with many parts for a script to fill in is judged at once", got == "True", got)
    finally:
        b.close()
    tasksmod, tdir, rec = frozen_task("oldkey")
    path = os.path.join(tdir, "contract", "contract.toml")
    old = open(path).read() + f"# {KEYS[0][1]}\n"
    write(path, old, 0o600)
    files = dict(rec["contract"]["files"], **{"contract.toml": tasksmod.sha256_bytes(old.encode())})
    rec["contract"].update(files=files, sha256=tasksmod.bundle_sha256(files))
    checks, intact, problems = tasksmod.frozen_checks(tdir, rec)
    check("a contract frozen before a format was known still gives its verdict", intact and not problems and checks, problems)


def f22_f23_checks():
    print("\nF22, F23: task list reads any verdict file it finds, and prints a verdict's words escaped")
    b = TaskBox("f2223")
    try:
        b.contract(NOTES, scripts={"checks/present.sh": PRESENT})
        names = []
        for slug, verdict in (("norun", {"result": "passed"}), ("badrun", {"run": "x", "result": "failed"}),
                              ("escape", {"run": 1, "result": "passed\x1b]52;c;ZXZpbA==\x07\x1b[2J"})):
            rc, out, err = b.cli("task", "start", slug, "--expect", "contract.toml")
            name = name_of(out)
            names.append(name)
            vdir = os.path.join(b.results, name, "verdicts")
            os.makedirs(vdir, mode=0o700)
            write(os.path.join(vdir, "001.json"), json.dumps(verdict), 0o600)
        rc, out, err = b.cli("task", "list")
        check("F22: verdicts with no run, or one that isn't a number: task list still lists every task",
              rc == 0 and all(n in out for n in names), (rc, out[-400:], err[-300:]))
        rc2, out2, err2 = b.cli("task", "show", names[1])
        check("F22: ...and task show shows it (by its file's number)", rc2 == 0 and "verdict 001  failed" in out2,
              (rc2, out2[-300:], err2[-300:]))
        check("F23: a verdict's result with escape sequences never reaches the terminal raw in task list",
              rc == 0 and "\x1b" not in out and "\x07" not in out, repr(out[-300:]))
        vdir = os.path.join(b.results, names[2], "verdicts")       # a real verdict before it, so finish runs nothing
        write(os.path.join(vdir, "001.json"), json.dumps({"run": 1, "result": "passed"}), 0o600)
        write(os.path.join(vdir, "002.json"), json.dumps({"run": 2, "result": "failed\x1b]52;c;ZXZpbA==\x07\x1b[2J"}),
              0o600)
        rc, out, err = b.cli("task", "finish", names[2])
        check("F23: ...nor in task finish's verdict line", "\x1b" not in out and "\x07" not in out and "verdict" in out,
              (rc, repr(out[-300:]), err[-200:]))
    finally:
        b.close()


def r1_checks():
    print("\nR1: a check's report is its last report-like line, never an earlier one")
    home = os.path.join(TD, "r1-home")
    os.makedirs(home, exist_ok=True)
    # A passing report first, then 1,500 failing items: the last report (C.report() at the end) is about 375 KB, past
    # the 256 KB kept whole.
    code = ("C.add('a', 1, True)\nC.report()\nfor i in range(1500):\n    C.add(f'item {i}', 1, False, 'x' * 190)")
    raw = checkmod.run(local_transport(home), "snippet", code, 30)
    got = checkmod.outcome(raw, "snippet")
    check("a small passing report, then a final failing one over 256 KB: inconclusive, never the earlier pass",
          got[0] == "inconclusive", got[:2])
    br = checkmod.bench_result(raw)
    check("...and bench doesn't score it passed either", br.get("pass") is False, {k: br.get(k) for k in ("pass", "score")})
    code = "import sys\nC.add('a', 1, True)\nC.report()\nprint('x' * 300000)\nsys.exit(0)"   # (no closing report)
    got = checkmod.outcome(checkmod.run(local_transport(home), "snippet", code, 30), "snippet")
    check("...a line over 256 KB after a report: the scan stops there (inconclusive)", got[0] == "inconclusive", got[:2])
    got = checkmod.outcome(checkmod.run(local_transport(home), "snippet", "C.add('a', 1, True)", 30), "snippet")
    check("...while a report that is the last line still counts (passed)", got[0] == "passed", got[:2])


def r2_checks():
    print("\nR2: a folder under results/ is private however its path is written; one outside it isn't")
    import test_recording as tr
    td = tempfile.mkdtemp(prefix="mcr2-", dir=TD)
    lab = os.path.join(td, "lab")
    os.makedirs(os.path.join(lab, "results"), exist_ok=True)
    os.symlink(os.path.join(lab, "results"), os.path.join(td, "to-results"))
    body = ('umask 022\n'
            '( cd "$TD/lab" && do_shot "./results/rel/s.png" ) >/dev/null 2>&1\n'
            '( do_shot "$TD/lab/sub/../results/dots/s.png" ) >/dev/null 2>&1\n'
            '( do_shot "$TD/to-results/linked/s.png" ) >/dev/null 2>&1\n'
            '( do_shot "$TD/lab/results/../shared/s.png" ) >/dev/null 2>&1\n')
    r = tr.run_bash(tr.cli_script(td, ["abs_host_path", "capture_gate", "do_shot", "dest_mkdir"], body))
    mode = lambda p: oct(os.stat(p).st_mode & 0o777) if os.path.isdir(p) else None  # noqa: E731
    res = os.path.join(lab, "results")
    got = {k: mode(os.path.join(res, k)) for k in ("rel", "dots", "linked")}
    check("results/ written relatively (./results/...), with .. on the way, or through a link: each new folder 0700",
          got == {"rel": "0o700", "dots": "0o700", "linked": "0o700"}, (got, r.stderr[-300:]))
    check("...while results/../shared (outside results/) is made as your umask says (0755)",
          mode(os.path.join(lab, "shared")) == "0o755", mode(os.path.join(lab, "shared")))


R3_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import tasks
checks, intact, problems = tasks.frozen_checks(sys.argv[2], json.load(open(sys.argv[3])))
print(json.dumps({"changed": sorted(c["id"] for c in checks if c.get("changed")), "intact": intact}))
"""


def r3_checks():
    print("\nR3: a frozen file replaced by a FIFO doesn't hang verify: that check (or the contract) counts as changed")
    for tag, rel, want in (("r3a", os.path.join("checks", "present.sh"), ["present"]),
                           ("r3b", "contract.toml", ["present", "says-hello"])):
        tasksmod, tdir, task = frozen_task(tag)
        p = os.path.join(tdir, "contract", rel)
        os.remove(p)
        os.mkfifo(p, 0o600)
        tj = os.path.join(TD, tag + "-task.json")
        write(tj, json.dumps(task))
        try:
            r = subprocess.run([PY, "-c", R3_PROBE, os.path.join(LAB, "lib"), tdir, tj], capture_output=True, text=True,
                               timeout=20, stdin=subprocess.DEVNULL)
            got = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else r.stderr[-300:]
        except subprocess.TimeoutExpired:
            got = "hung (killed after 20 s)"
        check(f"{rel} made a FIFO: read without waiting, {', '.join(want)} changed, the contract not intact",
              isinstance(got, dict) and got.get("changed") == want and got.get("intact") is False, got)


def gate_checks():
    print("\n# refused while a window shows a key a site made: each leaves its record, and names this computer")
    b = TaskBox("gate")
    for path, name in (("config/local.env", "tvm"), ("config/vms/other.env", "other")):
        b.settings(path, f"VM_NAME={name}\nSSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\nACTION_LOG=on\n")
    b.set_vms([vm(n, "running") for n in ("tvm", "other")] + [vm(n + "-baseline") for n in ("tvm", "other")])
    _rc, out, err = b.cli("--vm", "other", "task", "start", "notes")
    name = name_of(out)
    _rc, s, _err = b.resolve("other")
    rd = s["RUN_DIR"]
    write(os.path.join(rd, secretmask.SHIELDS_FILE), json.dumps({"event": "start", "id": "s1", "t": time.time(),
                                                                 "kind": "read"}) + "\n")

    def refused():
        recs = [json.loads(x) for p in glob.glob(os.path.join(s["LOG_DIR"], "actions", "**", "*.jsonl"), recursive=True)
                for x in open(p)]
        return [r for r in recs if r["type"] == "capture_refused"]
    said = [b.cli("--vm", "other", *c) for c in (["get", "out"], ["shot"], ["task", "finish", name])]
    recs = sorted(refused(), key=lambda r: r["what"])
    check("`get`, `shot` and `task finish` each leave a refusal in the signed action log, with why and for which computer",
          all(rc and "refused" in e for rc, _o, e in said) and [r["what"].split(" (")[0] for r in recs] == [
              "metacomputer get", "metacomputer shot", "metacomputer task finish"]
          and all(r["vm"] == "other" and r["ok"] is False and r["reason"].startswith("shown: What holds it") for r in recs),
          (said, recs))
    # A hub started before an update: its lock held, other code in its record, no answer.
    os.makedirs(os.path.join(rd, "hub"), mode=0o700)
    with open(os.path.join(rd, "hub", "hub.pid"), "w") as f:
        f.write(json.dumps({"pid": os.getpid(), "code": "0" * 64}))
        f.flush()
        fcntl.flock(f, fcntl.LOCK_EX)
        rc, _o, e = b.cli("--vm", "other", "get", "out")
    recs = [r for r in refused() if r["reason"].startswith("can't be told: ")]
    check("a hub on older code that doesn't answer: refused, the commands to restart it name this computer, and it's recorded",
          rc and "can't be told" in e and "`metacomputer --vm other hub stop`" in e and "`metacomputer hub stop`" not in e
          and [(r["what"], r["vm"]) for r in recs] == [("metacomputer get", "other")], (rc, e, recs))
    b.close()


# Made-up keys, joined from pieces (and put together in the guest: a contract holding one whole is refused).
KEY_A, KEY_B = "gh" + "p_", "DummyTokenForTests0123456789abcdefABCD"       # a known format's
BARE = "Zq9Xw2Lp7Mn4Bv8" + "Cr3Ty6Ud1Ef5Gh0Jk"                               # a random string: masked beside a label


def masked_checks():
    print("\nwhat a check prints is masked before it's cut and saved")

    def leaked(text):
        """Any 8 characters in a row of a key."""
        return sorted({k[i:i + 8] for k in (KEY_A + KEY_B, BARE) for i in range(len(k) - 7) if k[i:i + 8] in text})
    b = TaskBox("masked")
    try:
        lead = "word " * 37                 # (185 characters: a detail's 200 end inside the key after it)
        # One line longer than the 16 KB the guest keeps of what a check prints: its kept end starts inside the key.
        fill = ("word " * 3300)[:16384 - 2 - (len(BARE) - 6)]
        scripts = {
            "checks/format.sh": f"#!/bin/sh\na={KEY_A}\necho \"the page says ${{a}}{KEY_B} now\"\n",
            "checks/label.sh": f"#!/bin/sh\necho 'Secret access key'\necho {BARE}\nexit 1\n",
            "checks/cut.sh": f"#!/bin/sh\na={KEY_A}\necho \"{lead}${{a}}{KEY_B}\"\n",
            "checks/stderr.sh": f"#!/bin/sh\necho 'API key: {BARE}' >&2\nexit 9\n",
            "checks/slow.sh": f"#!/bin/sh\necho 'API key: {BARE}'\nsleep 30\n",
            "checks/kept.py": f"#!/usr/bin/env python3\nprint('API key ' + {BARE!r} + ' ' + {fill!r})\n"}
        text = 'goal = "g"\n' + "".join(f'[[check]]\nid = "{os.path.basename(p).split(".")[0]}"\nscript = "{p}"\ntimeout_s = 3\n'
                                       for p in scripts)
        text += ('[[check]]\nid = "item"\nsnippet = \'\'\'\nC.add("the new token", 1, True, "%s")\n\'\'\'\n' % BARE
                 + '[[check]]\nid = "itemcut"\nsnippet = \'\'\'\nC.add("one", 1, True, "%s" + "token: %s")\n\'\'\'\n' % (lead[:175], BARE)
                 + '[[check]]\nid = "raises"\nsnippet = \'\'\'\nraise ValueError("token: %s")\n\'\'\'\n' % BARE)
        # A key with no label across the 200 characters the guest keeps of an item's detail; in the second, spaces the detail
        # drops come before it, so the whole of it is shorter than a detail.
        page, key = "word " * 34, f'"{KEY_A}" + "{KEY_B}" + " rest"'
        text += (f'[[check]]\nid = "itemkey"\nsnippet = \'\'\'\nC.add("k", 1, False, "{page}" + {key})\n\'\'\'\n'
                 f'[[check]]\nid = "itemgap"\nsnippet = \'\'\'\nC.add("k", 1, True, "page" + " " * 170 + {key})\n'
                 'C.add("last", 1, True, "fine")\n\'\'\'\n')
        # No answer from the guest: the end of what came back instead is kept (300 characters, here from inside the key).
        back = f"bash: API key: {BARE} " + ("word " * 60)[:300 - 1 - (len(BARE) - 6)]
        raw = checkmod.run(lambda c, d, t: (1, b"", back.encode()), "script", "x", 5)
        res = checkmod.outcome(raw, "script", lambda pieces: "".join(p[0] for p in pieces).replace(BARE, "[hidden]"))
        check("no answer from the guest: what came back is masked whole, before its end is taken", res[:2] == ("inconclusive", None)
              and res[2].startswith("the guest gave no result (exit 1): ") and not leaked(res[2]) and "word word" in res[2], res)
        check("...and the benchmark's error is what it was", checkmod.bench_result(raw)["error"]
              == ("the guest gave no result (exit 1): " + back.strip()[-300:])[-400:], checkmod.bench_result(raw))
        b.contract(text, name="keys.toml", scripts=scripts)
        _rc, out, err = b.cli("task", "start", "keys", "--expect", "keys.toml")
        name = name_of(out)
        want = {"format": "passed", "label": "failed", "cut": "passed", "stderr": "inconclusive", "slow": "inconclusive",
                "kept": "passed", "item": "passed", "itemcut": "passed", "raises": "inconclusive", "itemkey": "failed",
                "itemgap": "passed"}
        rc, out, err = b.cli("task", "verify", name)
        v = b.verdict(name, 1)
        got = {c["id"]: c["detail_untrusted"] for c in v["checks"]}
        check("the checks' own results and exit don't depend on it", {c["id"]: c["result"] for c in v["checks"]} == want
              and v["result"] == "failed" and rc == 1, ({c["id"]: c["result"] for c in v["checks"]}, rc))
        check("no part of a key in the verdict's file or the printed answer: a known format, a label on the line before, a key "
              "where the detail is cut or where the guest cut the output, standard error, a snippet's item and its error",
              not leaked(json.dumps(v) + out + err), {k: x for k, x in got.items() if leaked(x)})
        check("...the words around it stay, with a mask in its place", got["format"] == f"the page says {secretmask.MASK} now"
              and got["label"] == secretmask.MASK and secretmask.MASK in got["item"] and "the new token: ok" in got["item"], got)
        check("...a snippet item's detail that the guest cut in a key: the words before it stay, and the next item",
              got["itemkey"].startswith("k: no (word word") and got["itemgap"] == "k: ok (page …); last: ok (fine)",
              (got["itemkey"], got["itemgap"]))
        rc, out, err = b.cli("task", "verify", name, "--json")
        _rc, shown, _e = b.cli("task", "show", name, "--json")
        _rc, plain, _e = b.cli("task", "show", name)
        check("...nor with --json, nor in `task show`", rc == 1 and out.strip().startswith("{") and not leaked(out + err + shown + plain))
        # A verdict an earlier version saved, with a key in a detail.
        # A second one holds what it saved of an item the guest had cut, and of what came back instead of an answer (its
        # end, from inside the key), each cut to a detail.
        old = b.verdict(name, 1)
        old["checks"][0]["detail_untrusted"] = f"the page says {KEY_A}{KEY_B} now"
        write(os.path.join(b.results, name, "verdicts", "001.json"), json.dumps(old))
        saved = [checkmod.clean_detail(f"k: no ({(page + KEY_A + KEY_B)[:200]})"),
                 checkmod.clean_detail("the guest gave no result (exit 1): " + f"{BARE[-14:]} {'word ' * 57}"),
                 "the guest gave no result (exit 1): bash: no such file"]
        cut = b.verdict(name, 2)
        for c, d in zip(cut["checks"], saved):
            c["detail_untrusted"] = d
        write(os.path.join(b.results, name, "verdicts", "002.json"), json.dumps(cut))
        _rc, shown, _e = b.cli("task", "show", name, "--json")
        _rc, plain, _e = b.cli("task", "show", name)
        check("...nor from a verdict that has one in its file", not leaked(shown + plain) and secretmask.MASK in plain, leaked(shown + plain))
        said = [c["detail_untrusted"] for c in json.loads(shown)["verdicts"][1]["checks"][:3]]
        check("...nor a piece of one where that version cut: the words around it stay, and a detail that wasn't cut is as it was",
              all(leaked(d) for d in saved[:2]) and not leaked(shown + plain) and said[0].startswith("k: no (word word")
              and said[1].startswith("the guest gave no result (exit 1): ") and "word word" in said[1] and said[2] == saved[2], said)
        # While a window shows a key, every long random string; and a hub that runs but doesn't answer.
        t2 = 'goal = "g"\n[[check]]\nid = "bare"\nscript = "checks/bare.sh"\n'
        b.contract(t2, name="bare.toml", scripts={"checks/bare.sh": f"#!/bin/sh\necho {BARE}\n"})
        _rc, out, _e = b.cli("task", "start", "bare", "--expect", "bare.toml")
        name = name_of(out)
        _rc, s, _err = b.resolve("tvm")
        rd = s["RUN_DIR"]
        write(os.path.join(rd, secretmask.SHIELDS_FILE), json.dumps({"event": "start", "id": "s1", "t": time.time(),
                                                                     "kind": "read"}) + "\n")
        rc, out, _e = b.cli("task", "verify", name)
        check("while a window shows a key: a random string with no label too, as in `sh`'s output", rc == 0
              and b.verdict(name, 1)["checks"][0]["detail_untrusted"] == secretmask.MASK, b.verdict(name, 1)["checks"])
        os.makedirs(os.path.join(rd, "hub"), mode=0o700, exist_ok=True)
        with open(os.path.join(rd, "hub", "hub.pid"), "w") as f:
            f.write(json.dumps({"pid": os.getpid(), "code": "0" * 64}))
            f.flush()
            fcntl.flock(f, fcntl.LOCK_EX)
            rc, out, err = b.cli("task", "verify", name)
        v = b.verdict(name, 2)
        d = v["checks"][0]["detail_untrusted"]
        check("a hub that runs and doesn't answer: the check still passes (exit 0), its words withheld, saying so", rc == 0
              and v["result"] == "passed" and v["checks"][0]["exit"] == 0 and d.startswith("[withheld: ") and "couldn't check" in d
              and "`metacomputer hub stop`" in err and not leaked(json.dumps(v) + out + err), (rc, d, err[-300:]))
        # What masks them can't be loaded (a broken install).
        import tasks as tasksmod
        gate, real_err, said = sys.modules.get("capture_gate"), tasksmod.err, []
        sys.modules["capture_gate"], tasksmod.err = None, said.append           # (importing it fails)
        try:
            mask = tasksmod.masker()
            res = [checkmod.outcome({"ran": True, "rc": 0, "out": f"API key: {BARE}"}, "script", mask) for _ in range(2)]
        except Exception as e:          # noqa: BLE001  (its own failure, not the verdict's)
            res = type(e).__name__
        finally:
            tasksmod.err = real_err
            del sys.modules["capture_gate"]
            if gate is not None:
                sys.modules["capture_gate"] = gate
        check("...and when what masks them can't be loaded: the result stands, the words withheld, said once with the kind of "
              "error it was", res == [("passed", 0, tasksmod.DETAIL_WITHHELD)] * 2 and len(said) == 1
              and said[0].endswith(": ModuleNotFoundError") and not leaked(said[0]), (res, said))
    finally:
        b.close()


def own_computer_checks():
    print("\n`task show`: a task's saved words are masked by the hub of the computer it ran on, whichever is selected")
    b = TaskBox("own")
    hubs = {}

    def hub_on(vm_name, holds=None):
        """A computer's hub, one that runs (its lock held, other code in its record): it doesn't answer, or with holds it
        does, hiding those words in what it's asked to mask."""
        d = os.path.join(rd[vm_name], "hub")
        os.makedirs(d, mode=0o700, exist_ok=True)
        f = open(os.path.join(d, "hub.pid"), "w")
        f.write(json.dumps({"pid": os.getpid(), "code": "0" * 64}))
        f.flush()
        fcntl.flock(f, fcntl.LOCK_EX)
        hubs[vm_name] = [f]
        if holds:
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(os.path.join(d, "sock"))
            srv.listen(4)
            hubs[vm_name].append(srv)
            threading.Thread(target=answer, args=(srv, holds), daemon=True).start()

    def answer(srv, holds):
        while True:
            try:
                c, _a = srv.accept()
            except OSError:                             # (closed: hub_off)
                return
            with c, c.makefile("rb") as lines:
                for line in lines:
                    m = json.loads(line)
                    texts = (m.get("params") or {}).get("texts") or []
                    for w in holds:
                        texts = [t.replace(w, "[held by its own hub]") for t in texts]
                    c.sendall(json.dumps({"jsonrpc": "2.0", "id": m.get("id"), "result": {"ok": True, "texts": texts}}).encode() + b"\n")

    def hub_off(vm_name):
        for f in hubs.pop(vm_name):
            f.close()
        for f in ("hub.pid", "sock"):
            if os.path.lexists(os.path.join(rd[vm_name], "hub", f)):
                os.remove(os.path.join(rd[vm_name], "hub", f))

    def show(vm_name, name):
        """(its two details, what was said on standard error) with the computer vm_name selected."""
        rc, out, err = b.cli("--vm", vm_name, "task", "show", name, "--json")
        rc2, plain, err2 = b.cli("--vm", vm_name, "task", "show", name)
        d = [c["detail_untrusted"] for c in json.loads(out)["verdicts"][0]["checks"]] if rc == 0 else out
        return d, err + err2 + ("" if rc == rc2 == 0 and all(x in plain for x in d) else f"\nexit {rc} and {rc2}: {plain}")
    try:
        other = b.settings("config/vms/other.env", f"VM_NAME=other\nSSH_PORT={runports.port()}\nVNC_PORT={runports.port()}\n")
        b.set_vms([vm(n, "running") for n in ("tvm", "other")] + [vm(n + "-baseline") for n in ("tvm", "other")])
        rd = {n: b.resolve(n)[1]["RUN_DIR"] for n in ("tvm", "other")}
        b.contract('goal = "g"\n' + "".join(f'[[check]]\nid = "{i}"\nscript = "checks/ok.sh"\n' for i in "ab"), name="two.toml",
                   scripts={"checks/ok.sh": "#!/bin/sh\necho fine\n"})
        name = {}
        for n in ("tvm", "other"):
            _rc, out, _e = b.cli("--vm", n, "task", "start", n, "--expect", "two.toml")
            name[n] = name_of(out)
            b.cli("--vm", n, "task", "verify", name[n])
            v = b.verdict(name[n], 1)                   # (as an earlier version saved it)
            for c, d in zip(v["checks"], (f"the page says {KEY_A}{KEY_B} now", f"a bare one {BARE} here")):
                c["detail_untrusted"] = d
            write(os.path.join(b.results, name[n], "verdicts", "001.json"), json.dumps(v))
        FORMAT, bare = f"the page says {secretmask.MASK} now", f"a bare one {BARE} here"
        withheld = "[withheld: "
        got = show("tvm", name["other"])
        check("no hub anywhere: a known format masked, the words around it and a random string with no label shown",
              got == ([FORMAT, bare], ""), got)
        hub_on("tvm")
        got, mine = show("tvm", name["other"]), show("tvm", name["tvm"])
        check("the selected computer's hub runs and doesn't answer: the other's task is shown as before",
              got == ([FORMAT, bare], ""), got)
        check("...and its own task's words are withheld", all(d.startswith(withheld) for d in mine[0]), mine)
        got = show("other", name["tvm"])
        check("...also with the other computer selected, and the command to restart that hub is the main computer's",
              all(d.startswith(withheld) for d in got[0]) and "`metacomputer hub stop`" in got[1]
              and "--vm other" not in got[1], got)
        hub_off("tvm")
        hub_on("other")
        got = show("tvm", name["other"])
        check("the task's own computer's hub runs and doesn't answer: withheld, and the command to restart it names that one",
              all(d.startswith(withheld) for d in got[0]) and "`metacomputer --vm other hub stop`" in got[1]
              and "`metacomputer hub stop`" not in got[1], got)
        hub_off("other")
        hub_on("other", [KEY_A + KEY_B, BARE])
        got, mine = show("tvm", name["other"]), show("tvm", name["tvm"])
        check("...one that answers: what it alone holds is hidden, in its own computer's words only",
              got == (["the page says [held by its own hub] now", "a bare one [held by its own hub] here"], "")
              and mine == ([FORMAT, bare], ""), (got, mine))
        hub_off("other")
        write(os.path.join(rd["other"], secretmask.SHIELDS_FILE), json.dumps({"event": "start", "id": "s1", "t": time.time(),
                                                                              "kind": "read"}) + "\n")
        got, mine = show("tvm", name["other"]), show("tvm", name["tvm"])
        check("a window of the task's own computer shows a key: every long random string in its words, not in another's",
              got == ([FORMAT, f"a bare one {secretmask.MASK} here"], "") and mine == ([FORMAT, bare], ""), (got, mine))
        text = open(other).read()
        write(other, text + 'LABEL="$(hostname)"\n')
        got = show("tvm", name["other"])
        check("the computers' settings can't be read without running them: withheld, saying so and never what they hold",
              all(d.startswith(withheld) for d in got[0]) and "settings" in got[1] and "Unclear" in got[1]
              and "hostname" not in got[1], got)
        mine = show("tvm", name["tvm"])
        check("...and the selected computer's own task doesn't need them", mine == ([FORMAT, bare], ""), mine)
        os.remove(other)
        got = show("tvm", name["other"])
        check("a computer this checkout has no settings for any more: masked by the formats and labels alone",
              got == ([FORMAT, bare], ""), got)
        t = b.task(name["other"])
        for vm_was in (None, 7):
            t["vm"] = vm_was
            write(os.path.join(b.results, name["other"], "task.json"), json.dumps(t))
            got = show("tvm", name["other"])
            check(f"a task that doesn't say which computer it ran on (vm {vm_was!r}): by the selected one's", got == ([FORMAT, bare], ""), got)
    finally:
        for n in list(hubs):
            hub_off(n)
        b.close()


def same_second_checks():
    print("\nstarts of one name in one second: each its own task, with its own folders")
    b = TaskBox("twin")
    try:
        # The clock the names are made from stands still, so every start here falls in the same second.
        write(os.path.join(b.fakebin, "date"), '#!/bin/sh\n[ "$1" = "+%Y%m%d-%H%M%S" ] && { echo 20260101-000001; exit 0; }\n'
              'exec /bin/date "$@"\n', 0o755)
        runs, base = os.path.join(b.ghome, "metacomputer-runs"), "mcomp-20260101-000001-"
        ps = [subprocess.Popen([b.mc_path, "task", "start", "twin", "--no-sync"], env=b.env(), cwd=b.proj, text=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(4)]
        said = [p.communicate(timeout=120) for p in ps]
        names = sorted(str(name_of(out)) for out, _err in said)
        want = [base + "twin", base + "twin-2", base + "twin-3", base + "twin-4"]
        check("four starts of one name in the same second: four tasks, each with a name of its own",
              [p.returncode for p in ps] == [0] * 4 and names == want, (names, [(p.returncode, err[-200:]) for p, (_o, err) in zip(ps, said)]))
        check("...each with its folders in the VM and its task.json here",
              all(listed(os.path.join(runs, n)) == ["files", "recording"] for n in want)
              and all(os.path.isfile(os.path.join(b.results, n, "task.json")) and b.task(n)["name"] == n
                      and b.task(n)["guest_dir"].endswith("/" + n) for n in want), (listed(runs), listed(b.results)))
        os.makedirs(os.path.join(b.results, base + "other"))        # a task of another computer's, that same second
        rc, out, err = b.cli("task", "start", "other", "--no-sync")
        check("a name taken on the Mac only (another computer's task): the next name, and the folders this start made in "
              "its own VM for the first one are gone again", rc == 0 and name_of(out) == base + "other-2"
              and [n for n in listed(runs) if "other" in n] == [base + "other-2"], (rc, out, err[-300:], listed(runs)))
        write(os.path.join(runs, base + "kept", "recording", "x.mp4"), "video")
        rc, out, err = b.cli("task", "start", "kept", "--no-sync")
        check("a folder of that name in the VM that this start didn't make: the next name, and the folder is left as it was",
              rc == 0 and name_of(out) == base + "kept-2" and listed(os.path.join(runs, base + "kept", "recording")) == ["x.mp4"]
              and not os.path.exists(os.path.join(b.results, base + "kept")), (rc, out, err[-300:], listed(runs)))
        os.symlink("/no/such/place", os.path.join(runs, base + "linked"))
        rc, out, err = b.cli("task", "start", "linked", "--no-sync")
        check("...and a link that leads nowhere has its name too: the next one, and the link stays", rc == 0
              and name_of(out) == base + "linked-2" and os.path.islink(os.path.join(runs, base + "linked")), (rc, out, err[-300:], listed(runs)))
        shutil.rmtree(runs)
        write(runs, "not a folder\n")
        rc, out, err = b.cli("task", "start", "nowhere", "--no-sync")
        check("a VM where the folder can't be made: it says so and makes no task", rc not in (0, 8) and "cannot create" in err
              and not [n for n in listed(b.results) if "nowhere" in n], (rc, out, err[-300:]))
    finally:
        b.close()


HALF_WRITTEN = r"""
import os, signal, sys
sys.path.insert(0, sys.argv[1])
import tasks


class Half:            # a file whose writer is ended (SIGKILL) when half of it is written
    def __init__(self, f):
        self.f = f

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self.f.close()

    def write(self, data):
        self.f.write(data[:len(data) // 2])
        self.f.flush()
        os.kill(os.getpid(), signal.SIGKILL)


real = os.fdopen
os.fdopen = lambda *a, **k: Half(real(*a, **k))
tasks.write_verdict(sys.argv[2], {"schema": "t", "result": "passed", "checks": ["c" * 400]})
"""


def whole_verdict_checks():
    print("\na verdict is there whole, or not at all")
    import tasks as tasksmod
    tdir = os.path.join(TD, "whole", "mcomp-20260101-000001-whole")
    os.makedirs(tdir)
    r = subprocess.run([PY, "-c", HALF_WRITTEN, os.path.join(LAB, "lib"), tdir], capture_output=True, text=True, timeout=60)
    check("a run ended (SIGKILL) while it writes its verdict leaves none: never half of one under a number",
          r.returncode == -9 and tasksmod.verdicts_of(tdir) == [], (r.returncode, r.stderr[-300:], listed(os.path.join(tdir, "verdicts"))))
    stale = os.path.join(tdir, "verdicts", f".001.json.{os.getpid()}")
    write(stale, "{")                  # an ended run's, whose process number this one has now
    path = tasksmod.write_verdict(tdir, {"schema": "t", "result": "passed"})
    again = tasksmod.write_verdict(tdir, {"schema": "t", "result": "failed"})
    check("...and the next run's verdict takes that number (001, then 002), whole, with nothing of its own left beside it",
          [os.path.basename(p) for p in (path, again)] == ["001.json", "002.json"] and not os.path.exists(stale)
          and [(v["run"], v["result"]) for v in tasksmod.verdicts_of(tdir)] == [(1, "passed"), (2, "failed")]
          and oct(os.stat(path).st_mode & 0o777) == "0o600", listed(os.path.join(tdir, "verdicts")))
    real = os.link

    def unsupported(*_a, **_k):
        raise OSError(45, "Operation not supported")
    try:
        os.link = unsupported
        path = tasksmod.write_verdict(tdir, {"schema": "t", "result": "passed"})
    finally:
        os.link = real
    check("...on a disk without hard links it's still written, under the next number",
          os.path.basename(path) == "003.json" and tasksmod.verdicts_of(tdir)[-1].get("result") == "passed"
          and [f for f in listed(os.path.join(tdir, "verdicts")) if not f.startswith(".") or f.endswith(f".{os.getpid()}")]
          == ["001.json", "002.json", "003.json"], listed(os.path.join(tdir, "verdicts")))


def reused_pid_checks():
    print("\nthe controller's records: its process number used by another session since isn't the controller")
    import types
    import mcp_hub
    import tasks as tasksmod
    base, day = os.path.join(TD, "reused", "actions"), time.strftime("%Y-%m-%d")
    mine, later = {"claude_pid": 777, "claude_start": "100.000001"}, {"claude_pid": 777, "claude_start": "200.000002"}
    old = {"claude_pid": 777}                         # written before start times were: the number is all it says
    log_file(base, f"{day}/000001-1.jsonl", [
        {"type": "start", "session": {"via": "hub"}},
        *[x for n, who in enumerate((mine, later, old), 1) for x in (
            {"type": "call", "id": f"c{n}.1", "tool": "click", "args": {}, "client": dict(who, client=n)},
            {"type": "result", "id": f"c{n}.1", "tool": "click", "ms": 1})]])
    for n, who in enumerate((mine, later, old), 2):
        log_file(base, f"{day}/00000{n}-{n}.jsonl", [{"type": "start", "session": dict(who, via="shell")},
                                                     {"type": "call", "id": 1, "tool": "vm_shell", "args": {}}])
    task = {"name": "mcomp-20260101-000000-r", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 60)),
            "controller": {"agent": "Codex", "pid": 777, "start": "100.000001", "from": "task start"}}
    files = {f["file"].split("/")[1]: f["records"] for f in tasksmod.action_log_refs(task, {"dir": base, "on": True})["files"]}
    check("a call or a shell run of a later session with the controller's process number isn't the task's; one whose record "
          "has no start time still goes by its number", files == {"000001-1.jsonl": 4, "000002-2.jsonl": 1, "000004-4.jsonl": 1}, files)
    client = types.SimpleNamespace(cid=1, kind="codex", peer_pid=5, claude=777, claude_start="100.000001", agent="Codex", cwd="/p",
                                   session=None, auto_session="s")
    info = mcp_hub.Hub.client_info(None, client)
    client.claude_start = None
    check("the hub's records name a client's session by its process and start time (left out when it couldn't be read)",
          info.get("claude_pid") == 777 and info.get("claude_start") == "100.000001"
          and "claude_start" not in mcp_hub.Hub.client_info(None, client), info)
    src = ("import json, sys\nsys.path.insert(0, sys.argv[1])\nimport mcp_relay, sessionvm, vm_shell\n"
           "out = [mcp_relay.session_info(), vm_shell.session_info({'driver_mode': 'standard', 'vm_shell': 'on'})]\n"
           "print(json.dumps([[x['claude_pid'], x['claude_start'], sessionvm.proc_start(x['claude_pid'])] for x in out]))")
    p = userterm.spawn([userterm.fake_agent("codex"), PY, "-c", src, os.path.join(LAB, "lib")], env=dict(os.environ), cwd=TD,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate(timeout=60)
    rows = json.loads(out or b"[]")
    check("...and so do the start records of a connection of its own and of a shell run",
          len(rows) == 2 and all(pid and start and start == real for pid, start, real in rows), (rows, err[-300:]))


SECTIONS = [runner_checks, bench_checks, freeze_checks, author_checks, verify_checks, evidence_checks, finish_checks, one_controller_checks,
            scope_checks, f1_checks, f2_f3_checks, f4_checks, f5_checks, f6_checks, f7_checks, f8_checks, f9_checks, f10_checks, f11_checks, f12_checks, f13_checks, f14_checks, f15_checks, f16_checks, f17_f18_checks, f19_checks, f20_checks, f21_checks, quoted_checks, f22_f23_checks, r1_checks, r2_checks, r3_checks, gate_checks, same_second_checks, whole_verdict_checks,
            reused_pid_checks, masked_checks, own_computer_checks]


def main(argv):
    """Every section, or only those named (python3 tests/test_tasks.py freeze_checks f1_checks)."""
    names = argv or [f.__name__ for f in SECTIONS]
    unknown = sorted(set(names) - {f.__name__ for f in SECTIONS})
    if unknown:
        print("no such section: " + ", ".join(unknown))
        return 2
    try:
        for f in SECTIONS:
            if f.__name__ in names:
                f()
    finally:
        shutil.rmtree(TD, ignore_errors=True)
    print(f"\n{PASSES[0]} passed, {len(FAILS)} failed")
    for f in FAILS:
        print("  FAIL", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
