#!/usr/bin/env python3
"""The installers without installing anything, and offline: get.sh (the one-command bootstrap), install.sh's
checks and VM decisions, the VM folder lookup the build relies on, and the live-view password's stores.
No VM, no network, no Homebrew. Every command that looks at the Mac or reaches out (uname, sw_vers, sysctl,
df, curl, xcode-select, brew, ssh, security, the VM runner) is a stub on PATH that logs how it was called,
in a temporary HOME; git is the real one behind a wrapper that refuses network URLs (and GIT_ALLOW_PROTOCOL=
file), so repositories are local folders (one test's are on this Mac's loopback). One check uses the real
`security`, on a throwaway keychain that exists only inside a temporary HOME.

    python3 tests/test_install.py

- get.sh: --help; option errors (exit 2); the refusals (Intel, Rosetta, not macOS, macOS 13, no network); free
  space on the disks that hold the VM (Lume's storage) and the checkout, counted once when they're the same
  disk; the dry run (changes nothing, runs nothing); the release it picks (newest vX.Y.Z, annotated or not,
  else the default branch) and a failed lookup that stops instead of falling back; a full offline run that
  clones, checks out and verifies the commit before running install.sh, and one that refuses when the
  checkout isn't the commit the repository named; the health check's self-test only on a VM install.sh
  reports it built this run, and on a kept VM only reads (status, the hub's read-only list_windows, start
  only when it's stopped), always on the computer the run set up, whichever is the user's default; existing
  checkouts (local changes, a branch of its own, a folder that isn't a checkout); with --confirm (the
  plugin's setup) only a clean checkout of the project's own repository runs, with settings that bash reads
  as they were read; git from a folder whose own settings would change what it asks; Homebrew's installer is
  downloaded whole and run only then (on a terminal, through a pty), and never without a terminal. No sudo,
  no password reading of its own.
- install.sh: refusals before changing anything (no Homebrew, no Command Line Tools, too little disk where the
  VM or the checkout goes, no network, a VM listing that fails); a stage that fails partway gives its advice;
  the VM: built is left alone, missing is built, and a VM without its clean snapshot (interrupted build or
  not) or a snapshot without its VM is never replaced without --replace-vm, which --yes doesn't imply; the builds
  of mcomp-vm, the host tools and the vault keep their output in a log and show its end only when they fail; a VM
  build that stopped before it began isn't followed by --replace-vm advice.
- scripts/lib.sh vm_dir / vm_dir_is: the VM's folder comes only from Lume's settings, matched literally and
  exactly once, absolute and existing, and belongs to the VM (its MAC address) before anything is replaced.
- The live-view password: through stdin only (never a command line or an environment, including ssh's and
  security's); the Keychain store uses `security -i` and checks the item, models `security`'s getpass (which
  reads the terminal), ends within its wait with TERM then KILL, falls back to an atomically written 0600
  file, keeps a usable earlier file (made 0600), and never writes through a link; `view` says how to read it.
- metacomputer setup in a checkout with no terminal asks for --yes; the installers name no one's machine.
"""
import concurrent.futures
import fcntl
import json
import os
import pty
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
import zlib

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GET = os.path.join(LAB, "get.sh")
INSTALL = os.path.join(LAB, "install.sh")
CLI = os.path.join(LAB, "bin", "metacomputer")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import userterm  # noqa: E402
from git_folders import HARMS, WAYS, Shelf, git_settings, hostile_folder  # noqa: E402

# Commands only metacomputer itself (a build) or the user at their own terminal may run: run here as the user, at a
# pseudo-terminal no agent session is above (tests/userterm.py).
USER_ONLY = ("_vnc-install", "_vnc-push", "_build-save")


def as_user_at_terminal(argv, env, stdin_text=None, timeout=90):
    """argv at a pseudo-terminal in a process no agent session is above; what's in stdin_text is typed there, then the
    end of input. A CompletedProcess-like result (returncode, stdout, stderr as text)."""
    m, s = pty.openpty()
    attrs = termios.tcgetattr(s)
    attrs[3] &= ~termios.ECHO                    # what's typed isn't echoed back into the test's view
    termios.tcsetattr(s, termios.TCSANOW, attrs)
    p = userterm.spawn(argv, env=env, stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(s)
    try:
        if stdin_text:
            os.write(m, stdin_text.encode())
        os.write(m, b"\x04")                    # end of input (a ^D at the start of a line)
        o, e = p.communicate(timeout=timeout)
    finally:
        os.close(m)
    return subprocess.CompletedProcess(argv, p.returncode, o.decode(errors="replace"), e.decode(errors="replace"))
PY = sys.executable
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({str(detail)[-900:]})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def until(cond, seconds=60):
    """Whether cond came true within seconds."""
    end = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


class Gate:
    """Work in a stand-in that lasts as long as its test needs, however busy the Mac is: `script` is bash that says it
    began, and ends once go() is called (or path's folder is gone, or after five minutes)."""

    def __init__(self, path):
        self.path = path
        self.script = (f': > "{path}.began"; for _ in $(seq 3000); do [ -e "{path}.go" ] || [ ! -e "{path}.began" ] '
                       '&& break; sleep 0.1; done')

    def began(self):
        return until(lambda: os.path.exists(self.path + ".began"))

    def go(self):
        write(self.path + ".go", "")


# Stubs: each logs its argv as one JSON line to $STUB_LOG, then behaves as the variables below say. The line is
# written by the logger itself in one write() on an O_APPEND descriptor, so stubs running at once never split each
# other's lines (bash's printf writes a long line in pieces), and a logger that can't run leaves a marker line
# naming the stub, never a blank line (a record made from a command substitution's output was "\n" when it printed
# nothing). test_stub_log checks both.
STUB_LOGGER = ("import json,os,sys\nline=(json.dumps(sys.argv[2:])+'\\n').encode()\n"
               "fd=os.open(sys.argv[1],os.O_WRONLY|os.O_APPEND|os.O_CREAT,0o644)\n"
               "sys.exit(0 if os.write(fd,line)==len(line) else 1)")
STUB_HEAD = ('#!/bin/bash\n"$STUB_PY" -c "' + STUB_LOGGER + '" "$STUB_LOG" "${0##*/}" "$@" '
             '|| printf \'["STUB-LOG-FAILED", "%s"]\\n\' "${0##*/}" >> "$STUB_LOG"\n')
STUBS = {
    "uname": 'case "$1" in -s) echo "${STUB_OS:-Darwin}" ;; -m) echo "${STUB_ARCH:-arm64}" ;; *) echo Darwin ;; esac\n',
    "sw_vers": 'echo "${STUB_MACOS:-15.1}"\n',
    "sysctl": 'case "$2" in hw.memsize) echo "${STUB_MEM:-17179869184}" ;; hw.optional.arm64) echo "${STUB_ARM64:-1}" ;; *) echo 0 ;; esac\n',
    # df PATH: the disk and free space for PATH; STUB_DF="prefix|device|GB;..." (longest match last), else
    # disk-home with STUB_FREE_GB.
    "df": ('for p; do :; done\ndev=disk-home; gb="${STUB_FREE_GB:-100}"\nIFS=";" read -ra maps <<< "${STUB_DF:-}"\n'
           'for m in ${maps[@]+"${maps[@]}"}; do pre="${m%%|*}"; rest="${m#*|}"\n'
           '  case "$p" in "$pre"*) dev="${rest%%|*}"; gb="${rest#*|}" ;; esac; done\n'
           'echo "Filesystem 1024-blocks Used Available Capacity Mounted"\n'
           'echo "$dev 999999999 1 $(( gb * 1048576 )) 1% /"\n'),
    # curl: Homebrew's installer is a script that says it ran (to -o FILE, or stdout); STUB_BREW_CURL_RC makes
    # that download fail after writing it (a cut-off download). Anything else: STUB_CURL_RC.
    "curl": ('out=""; prev=""; for a; do [ "$prev" = -o ] && out="$a"; prev="$a"; done\n'
             'for a; do case "$a" in *Homebrew/install*)\n'
             '  if [ -n "$out" ]; then echo "echo HOMEBREW-INSTALLER-RAN" > "$out"; else echo "echo HOMEBREW-INSTALLER-RAN"; fi\n'
             '  exit "${STUB_BREW_CURL_RC:-0}" ;; esac; done\nexit "${STUB_CURL_RC:-0}"\n'),
    "xcode-select": 'case "$1" in -p) [ -n "${STUB_CLT:-}" ] && echo "$STUB_CLT" && exit 0; exit 2 ;; --install) exit 0 ;; esac\n',
    "brew": 'case "$1" in shellenv) exit 0 ;; esac\nexit 1\n',
    "go": "exit 0\n", "gpg": "exit 0\n", "ffmpeg": "exit 0\n", "swift": "exit 0\n", "swiftc": "exit 0\n",
    "sudo": 'echo "SUDO WAS RUN" >&2\nexit 1\n',
    "dscl": '[ -n "${STUB_NO_ACCT:-}" ] && exit 1\necho "NFSHomeDirectory: $STUB_ACCT_HOME"\n',
    # git: the real one, without the network or this Mac's git settings, which it says itself (the installers drop the
    # caller's GIT_* variables). STUB_GIT_FAIL_LSREMOTE makes ls-remote fail; STUB_GIT_FAKE_SHA makes it name other
    # commits (a tag that moved, or a push in between); STUB_GIT_PROTOCOLS: more than file. STUB_GIT_FAIL=WORD: a call
    # with that word fails; STUB_GIT_WARN=WORD: it says something on stderr, and goes on.
    "git": ('export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL="${STUB_GIT_PROTOCOLS:-file}"\n'
            'for a; do case "$a" in http://*|https://*|git://*|ssh://*|git@*) echo "test: no network ($a)" >&2; exit 128 ;; esac; done\n'
            'for a; do [ "$a" != "${STUB_GIT_FAIL:-}" ] || { echo "test: $a failed" >&2; exit 128; }\n'
            '  [ "$a" != "${STUB_GIT_WARN:-}" ] || echo "warning: test" >&2\n'
            '  [ "$a" = ls-remote ] || continue\n'
            '  [ -z "${STUB_GIT_FAIL_LSREMOTE:-}" ] || { echo "test: ls-remote failed" >&2; exit 128; }\n'
            '  if [ -n "${STUB_GIT_FAKE_SHA:-}" ]; then /usr/bin/git "$@" | sed -E "s/^[0-9a-f]{40}/1111111111111111111111111111111111111111/"; exit "${PIPESTATUS[0]}"; fi\n'
            'done\nexec /usr/bin/git "$@"\n'),
}


class Box:
    """A temporary HOME, a stub folder first on PATH, and a log of every stub call."""

    def __init__(self, without=(), real_git=True, old_python=False):
        self.t = tempfile.mkdtemp(prefix="mcomp-install-")
        self.home = os.path.join(self.t, "home")
        self.stubs = os.path.join(self.t, "stubs")
        self.log = os.path.join(self.t, "calls.log")
        os.makedirs(self.home)
        os.makedirs(self.stubs)
        for name, body in STUBS.items():
            if name not in without:
                write(os.path.join(self.stubs, name), STUB_HEAD + body, 0o755)
        if not real_git:
            write(os.path.join(self.stubs, "git"), STUB_HEAD + "exit 1\n", 0o755)
        if old_python:   # only a python3 older than 3.11 (Apple's 3.9): it fails the version check, else works
            write(os.path.join(self.stubs, "python3"), STUB_HEAD + 'for a; do case "$a" in *version_info*) exit 1 ;; esac; done\n'
                  'exec "$STUB_PY" "$@"\n', 0o755)
        # Apple's Command Line Tools: a folder with usr/bin/swiftc, as xcode-select -p prints it.
        self.clt = os.path.join(self.t, "CommandLineTools")
        write(os.path.join(self.clt, "usr", "bin", "swiftc"), "#!/bin/sh\n", 0o755)
        py = os.path.dirname(os.path.realpath(PY))
        self.path = f"{self.stubs}:{py}:/usr/bin:/bin"
        self.acct = os.path.join(self.t, "acct")
        os.makedirs(self.acct)
        self.env = {"HOME": self.home, "PATH": self.path, "LANG": "C.UTF-8", "STUB_LOG": self.log, "STUB_PY": PY,
                    "STUB_CLT": self.clt, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_ALLOW_PROTOCOL": "file", "GET_SH_BREW_PATHS": os.path.join(self.t, "no-brew"),
                    "TMPDIR": self.t, "MCOMP_CONFIG": os.path.join(self.t, "local.env"),
                    "STUB_ACCT_HOME": self.acct, "MCOMP_LOCK_DIR": os.path.join(self.t, "locks"), "MCOMP_LOCK_WAIT": "1",
                    "MCOMP_BREW_PYTHON": PY if not old_python else os.path.join(self.t, "no-brew-python3")}
        self._repo = None

    def repo(self):
        """A local repository that looks like a metacomputer checkout, made once."""
        if not self._repo:
            self._repo = os.path.join(self.t, "repo")
            make_repo(self._repo, tags=["v0.1.0", "v0.2.0", "v0.10.0", ("v0.11.0", "annotated"), "v1.0.0-rc1", "backup/old"])
        return self._repo

    def environ(self, env):
        e = dict(self.env)
        for k, v in env.items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
        return e

    def run(self, argv, cwd=None, **env):
        if os.path.exists(self.log):
            os.remove(self.log)
        p = subprocess.run(argv, env=self.environ(env), capture_output=True, text=True, timeout=180, cwd=cwd,
                           stdin=subprocess.DEVNULL, start_new_session=True)   # no terminal: nothing can prompt
        calls = [json.loads(x) for x in open(self.log)] if os.path.exists(self.log) else []
        return p, calls

    def get(self, *args, **env):
        return self.run(["/bin/bash", GET, *args], **env)

    def listing(self):
        out = []
        for d, dirs, files in os.walk(self.home):
            out += [os.path.relpath(os.path.join(d, n), self.home) for n in dirs + files]
        return sorted(out)

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


def ran(calls, *prefix):
    return [c for c in calls if c[:len(prefix)] == list(prefix)]


def cloned(calls):
    """The clones git was asked for (get.sh's git has options of its own before the word)."""
    return [c for c in calls if c[0] == "git" and "clone" in c]


GENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


def git(*args, cwd=None):
    # (maintenance.auto off: a commit starts it in the background, and a clone right after can lose files it repacks)
    return subprocess.run(["git", "-c", "maintenance.auto=false", *args], env=dict(GENV, HOME=tempfile.gettempdir()),
                          check=True, capture_output=True, text=True, cwd=cwd).stdout.strip()


def make_repo(path, tags=(), branch="main"):
    """A small git repository that looks like a metacomputer checkout, with the given tags
    (a name, or (name, "annotated"))."""
    os.makedirs(path)
    # install.sh: says it ran; with STUB_BUILT it reports a VM built this run, as the real one does after a build.
    write(os.path.join(path, "install.sh"),
          '#!/bin/bash\necho "INSTALL-RAN $*"\n'
          '[ -z "${STUB_BUILT:-}" ] || [ -z "${MCOMP_INSTALL_REPORT:-}" ] || echo vm_built=1 >> "$MCOMP_INSTALL_REPORT"\n', 0o755)
    # bin/metacomputer: logs each call to STUB_MC_LOG, after "NAME: " when it would act on the user's default computer
    # (config/default-vm) instead of the main one, mctest (scripts/lib.sh picks it). In an agent's session that holds
    # another computer (STUB_HELD), it refuses to act when it isn't told which one is meant (lib/sessionvm.py). `status
    # --json` names the VM's state (STUB_VM_STATE), and STUB_MC_FAIL is a command that fails.
    write(os.path.join(path, "bin", "metacomputer"),
          '#!/bin/bash\n[ "${1:-}" != where ] || { echo "vm        mctest (baseline mctest-baseline; settings: config/local.env)"; exit 0; }\n'
          'd="$(dirname "$0")/../config/default-vm"; on=""\n'
          '[ -n "${MCOMP_CONFIG:-}${MCOMP_NO_DEFAULT_VM:-}" ] || [ ! -f "$d" ] || on="$(cat "$d"): "\n'
          '[ -z "${STUB_MC_LOG:-}" ] || echo "$on$*" >> "$STUB_MC_LOG"\n'
          '[ -z "${STUB_HELD:-}" ] || [ "${1:-}" = status ] || [ "${MCOMP_EXPECT_VM:-}" = mctest ] || exit 1\n'
          '[ "${1:-}" != "${STUB_MC_FAIL:-none}" ] || exit 1\n'
          'if [ "${1:-}" = status ] && [ "${2:-}" = --json ]; then\n'
          '  printf \'{\\n  "vm": "%s",\\n  "ready": false\\n}\\n\' "${STUB_VM_STATE:-running}"; exit 1\nfi\n'
          '[ "${1:-}" = call ] && [ -n "${STUB_CALL_FAIL:-}" ] && exit 1\nexit 0\n', 0o755)
    write(os.path.join(path, ".claude-plugin", "marketplace.json"), '{"name": "metacomputer"}\n')
    shutil.copy(os.path.join(LAB, ".gitignore"), os.path.join(path, ".gitignore"))   # what a real checkout ignores
    git("-C", path, "init", "-q", "-b", branch)
    git("-C", path, "add", "-A")
    git("-C", path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
    for tag in tags:
        if isinstance(tag, tuple):
            git("-C", path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "tag", "-a", "-m", "release", tag[0])
        else:
            git("-C", path, "tag", tag)


def run_pty(argv, env, answers, timeout=60):
    """Run with a controlling terminal (a pty); answer each (prompt, reply) once it appears. -> (rc, output)."""
    master, slave = pty.openpty()

    def pre():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    p = subprocess.Popen(argv, env=env, stdin=slave, stdout=slave, stderr=slave, preexec_fn=pre, close_fds=True)
    os.close(slave)
    out, pending, end = b"", list(answers), time.time() + timeout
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
            while pending and pending[0][0].encode() in out:
                os.write(master, pending.pop(0)[1].encode())
        elif p.poll() is not None:
            break
    if p.poll() is None:
        p.kill()
    p.wait()
    os.close(master)
    return p.returncode, out.decode(errors="replace")


# --- get.sh ------------------------------------------------------------------------------------------
def test_stub_log():
    """The stand-ins' own call log, which every check here reads: one whole JSON line per call, with 16 stand-ins
    logging 9 KB calls at once (a line written in pieces, as bash's printf writes a long one, got split by the others
    at this size), and a logger that can't run leaves a marker line naming the stand-in, never a blank line (which
    json.loads can't read: the flake that hid test_quiet_builds' result)."""
    t = tempfile.mkdtemp(prefix="mcomp-stublog-")
    try:
        stub, log = os.path.join(t, "uname"), os.path.join(t, "calls.log")
        write(stub, STUB_HEAD + STUBS["uname"], 0o755)
        big = "x" * 9000
        loop = f'for i in $(seq 1 10); do "{stub}" -s "call $i of $W" "{big}" >/dev/null; done'
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "STUB_LOG": log, "STUB_PY": PY}
        ps = [subprocess.Popen(["/bin/bash", "-c", loop], env=dict(env, W=str(w))) for w in range(16)]
        for p in ps:
            p.wait(timeout=120)
        rows, bad = [], []
        for line in open(log):
            try:
                rows.append(json.loads(line))
            except ValueError:
                bad.append(line[:60])
        want = sorted(["uname", "-s", f"call {i} of {w}", big] for w in range(16) for i in range(1, 11))
        check("16 stand-ins logging 9 KB calls at once: every line whole, one per call", not bad and sorted(rows) == want,
              (len(bad), len(rows), bad[:2]))
        os.remove(log)
        p = subprocess.run([stub, "-m"], env=dict(env, STUB_PY="/usr/bin/false"), capture_output=True, text=True, timeout=30)
        lines = open(log).read().splitlines(True) if os.path.exists(log) else []
        check("a logger that can't run: a marker line naming the stand-in (not a blank line), and the stand-in still answers",
              lines == ['["STUB-LOG-FAILED", "uname"]\n'] and p.stdout == "arm64\n", (lines, p.stdout))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_get_args():
    b = Box()
    try:
        p, calls = b.get("--help")
        check("get.sh --help: exit 0, lists the options, changes nothing",
              p.returncode == 0 and all(o in p.stdout for o in ("--dir", "--ref", "--repo", "--no-chrome", "--no-build",
                                                                 "--replace-vm", "--confirm", "--yes", "--dry-run"))
              and not b.listing(), p.stdout)
        for bad, why in ((["--bogus"], "unknown option"), (["--dir"], "--dir without a folder"), (["--ref"], "--ref without a name"),
                         (["--repo"], "--repo without a URL"), (["--ref", "-x"], "--ref that looks like an option"),
                         (["--ref", "a..b"], "--ref with '..'")):
            p, calls = b.get(*bad)
            check(f"get.sh {why}: exit 2, nothing run", p.returncode == 2 and not calls and not b.listing(), (p.returncode, p.stderr))
        src = open(GET).read()
        head = " ".join(l.lstrip("#").strip() for l in src.split("set -uo pipefail")[0].splitlines())
        check("get.sh: the top of the file says what it does (steps, password, sudo, safe to rerun)",
              all(w in head for w in ("What it does", "Homebrew", "Command Line Tools", "install.sh", "password", "sudo",
                                      "running it again is safe")), head[:300])
        code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
        check("get.sh: never runs sudo or reads a password itself",
              not re.search(r"(^|[;&|(]\s*)sudo\b", code, re.M) and "read -s" not in code and "find-generic-password" not in code)
        # Truncated anywhere before its last line, the script defines functions and runs nothing.
        lines = src.splitlines(keepends=True)
        ran_any = []
        for cut in (len(lines) // 3, len(lines) // 2, len(lines) - 1):
            t = os.path.join(b.t, f"cut{cut}.sh")
            write(t, "".join(lines[:cut]))
            p, calls = b.run(["/bin/bash", t])
            if calls or p.stdout.strip():
                ran_any.append((cut, calls, p.stdout[:200]))
        check("get.sh cut off before its last line (a broken download) runs nothing", not ran_any, ran_any)
    finally:
        b.close()


def test_get_refusals():
    cases = [
        ("an Intel Mac", {"STUB_ARCH": "x86_64", "STUB_ARM64": "0"}, "Apple silicon"),
        ("a terminal under Rosetta", {"STUB_ARCH": "x86_64", "STUB_ARM64": "1"}, "Rosetta"),
        ("not macOS", {"STUB_OS": "Linux"}, "runs on macOS"),
        ("macOS 13", {"STUB_MACOS": "13.6.1"}, "macOS 14 or later"),
        ("10 GB free on the one disk", {"STUB_FREE_GB": "10"}, "at least 15 GB"),
        ("no network", {"STUB_CURL_RC": "6"}, "can't reach github.com"),
    ]
    for name, env, words in cases:
        b = Box()
        try:
            p, calls = b.get("--dry-run", "--repo", b.repo(), **env)
            p2, calls2 = b.get("--repo", b.repo(), **env)
            check(f"get.sh refuses {name}: exit 1, says why, changes nothing (dry run or not)",
                  p.returncode == 1 and words in p.stderr and p2.returncode == 1 and words in p2.stderr
                  and not cloned(calls2) and not ran(calls2, "xcode-select", "--install") and not b.listing(),
                  (p.returncode, p.stderr, p2.stderr))
        finally:
            b.close()
    b = Box()
    try:
        r = b.repo()
        p, _ = b.get("--dry-run", "--repo", r, "--no-build", STUB_FREE_GB="10")
        check("get.sh with 10 GB free but --no-build: goes on (the disk check is for the VM)", p.returncode == 0, p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, STUB_FREE_GB="25")
        check("get.sh with 25 GB free: goes on, with a warning that the VM's disk grows",
              p.returncode == 0 and "grows as it's used" in p.stdout, p.stdout + p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, STUB_MACOS="14.7")
        check("get.sh on macOS 14: goes on, and says the secrets vault needs 15", p.returncode == 0 and "needs macOS 15" in p.stdout, p.stdout)
        p, _ = b.get("--dry-run", "--repo", r, STUB_MEM=str(8 << 30))
        check("get.sh on an 8 GB Mac: the VM gets 4 GB", p.returncode == 0 and "the VM gets 4 GB" in p.stdout, p.stdout)
    finally:
        b.close()


def test_get_space():
    """Free space is checked on every disk a fresh install writes to: where Lume keeps VMs (an installed runner's
    default location, else the default in ~/.config/lume/config.yaml, else ~/.lume, in the account's home),
    the checkout, the home folder, the temporary folders; summed per disk. Failed discovery refuses."""
    b = Box()
    try:
        r = b.repo()
        big, big2 = os.path.join(b.t, "big"), os.path.join(b.t, "big2")
        os.makedirs(big)
        os.makedirs(big2)
        p, _ = b.get("--dry-run", "--repo", r, STUB_FREE_GB="14")
        check("space: everything on one disk with 14 GB: refused (10 + 2 + 1 + 1 + 1 needed there)",
              p.returncode == 1 and "15 GB" in p.stderr, p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, STUB_FREE_GB="15")
        check("space: everything on one disk with 15 GB: goes on", p.returncode == 0, p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, STUB_DF=f"{b.acct}|disk-vm|9")
        check("space: Lume's VMs (~/.lume in the account's home) on a disk with 9 GB: refused, naming it",
              p.returncode == 1 and "where Lume keeps VMs" in p.stderr and "10 GB" in p.stderr, p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, "--dir", os.path.join(big, "mc"), STUB_FREE_GB="2",
                     STUB_DF=f"{b.acct}|disk-vm|100;{big}|disk-big|100")
        check("space: the VM and checkout on big disks, the home folder's disk with 2 GB: refused, naming the home folder",
              p.returncode == 1 and "in your home folder" in p.stderr and "3 GB" in p.stderr, p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, "--dir", os.path.join(big2, "mc"), STUB_DF=f"{big2}|disk-two|1")
        check("space: the checkout's disk with 1 GB: refused (its downloads need 2)",
              p.returncode == 1 and "the checkout and its downloads" in p.stderr, p.stderr)
        # A folder's name is only a name, whatever is in it: never read as the space it needs, which is worked out.
        odd = os.path.join(b.t, f"x|a[$(touch {b.t}/ran)]|y")
        for free, rc in (("14", 1), ("15", 0)):
            p, _ = b.get("--dry-run", "--repo", r, "--dir", odd, STUB_FREE_GB=free)
            check(f"space: a checkout folder with bars and a command in its name, {free} GB free: counted like any other, and nothing in its name runs",
                  p.returncode == rc and "15 GB" in p.stdout + p.stderr and odd in (p.stdout if rc == 0 else p.stderr) and not os.path.exists(b.t + "/ran"),
                  (p.returncode, p.stdout[-500:], p.stderr[-300:]))
        # An installed runner says where Lume keeps VMs: a big disk.
        vms = os.path.join(big, "vms")
        os.makedirs(vms)
        runner = os.path.join(b.home, ".local", "bin", "mcomp-vm")
        write(runner, '#!/bin/bash\n[ "$1" = config ] || exit 0\n[ -n "${STUB_CONFIG_FAIL:-}" ] && exit 1\n'
                      f'printf "Configured VM storage locations:\\n  - ext: {vms} (default)\\n"\n', 0o755)
        p, _ = b.get("--dry-run", "--repo", r, "--dir", os.path.join(big2, "mc"), STUB_FREE_GB="4",
                     STUB_DF=f"{big}|disk-big|100;{big2}|disk-two|5")
        check("space: an installed runner keeps VMs on a big disk; checkout 5 GB elsewhere; home 4 GB: goes on",
              p.returncode == 0 and "100 GB free on the disk with the VM, where Lume keeps VMs" in p.stdout, p.stdout + p.stderr)
        p, _ = b.get("--dry-run", "--repo", r, STUB_CONFIG_FAIL="1")
        check("space: the runner's 'config get' fails: refused, never a guessed ~/.lume",
              p.returncode == 1 and "couldn't tell where Lume will keep the VM" in p.stderr, p.stderr)
        os.remove(runner)
        # No runner yet: Lume's settings file in the account's home names the default location.
        write(os.path.join(b.acct, ".config", "lume", "config.yaml"),
              f'defaultLocationName: "ext"\nvmLocations:\n  - name: "home"\n    path: "~/.lume"\n  - name: "ext"\n    path: "{vms}"\n')
        p, _ = b.get("--dry-run", "--repo", r, STUB_FREE_GB="20", STUB_DF=f"{b.acct}|disk-acct|1;{big}|disk-big|100")
        check("space: no runner yet, ~/.config/lume/config.yaml puts VMs on a big disk: that disk is checked, not ~/.lume",
              p.returncode == 0 and f"the VM, where Lume keeps VMs ({vms})" in p.stdout, p.stdout + p.stderr)
        write(os.path.join(b.acct, ".config", "lume", "config.yaml"), 'defaultLocationName: "nowhere"\nvmLocations:\n  - name: "home"\n    path: "~/.lume"\n')
        p, _ = b.get("--dry-run", "--repo", r)
        check("space: a settings file whose default location isn't listed: refused", p.returncode == 1
              and "couldn't tell where Lume will keep the VM" in p.stderr, p.stderr)
        os.remove(os.path.join(b.acct, ".config", "lume", "config.yaml"))
        p, _ = b.get("--dry-run", "--repo", r, STUB_NO_ACCT="1")
        check("space: the account's home folder can't be told: refused", p.returncode == 1
              and "couldn't tell where Lume will keep the VM" in p.stderr, p.stderr)
    finally:
        b.close()


def test_get_dry_run():
    b = Box()
    try:
        repo = b.repo()
        before = b.listing()
        p, calls = b.get("--dry-run", "--repo", repo)
        out = p.stdout
        check("dry run: exit 0, ends with 'nothing was changed'", p.returncode == 0 and "Dry run: nothing was changed." in out,
              out[-500:] + p.stderr[-300:])
        check("dry run: picks the newest release tag (here an annotated one), not a pre-release, and names its commit",
              "release v0.11.0, commit " in out, out)
        check("dry run: would clone into ~/metacomputer and run install.sh --yes, then start, status and test A",
              f"git clone -q {repo} {b.home}/metacomputer" in out and f"{b.home}/metacomputer/install.sh --yes" in out
              and "metacomputer start" in out and "metacomputer status" in out and "metacomputer test A" in out, out)
        check("dry run: on a VM it keeps, only reads (status and the read-only list_windows), no self-test",
              "on a VM it keeps: only reads" in out and "metacomputer call list_windows" in out, out)
        check("dry run: the VM gets Chrome unless --no-chrome, and it says Google's terms apply", "Google's terms" in out, out)
        check("dry run: numbered steps with time estimates", "[1/5] Checking this Mac" in out and "[5/5]" in out and "minute" in out, out)
        check("dry run: its lines are its own words, without the name of an option it was given",
              out.startswith("Dry run: checks this Mac") and "\n[1/5] Checking this Mac  (a few seconds)\n" in out
              and not re.search(r"^ *[✓!]\S", out, re.M) and "\nDone in " in out and not re.search(r"^Done in \S+-", out, re.M),
              (out[:400], out[-400:]))
        check("dry run: changes nothing in HOME", b.listing() == before, b.listing())
        check("dry run: no clone, install, xcode-select --install or Homebrew installer ran",
              not os.path.exists(os.path.join(b.home, "metacomputer")) and "INSTALL-RAN" not in out
              and not cloned(calls) and not ran(calls, "xcode-select", "--install")
              and "HOMEBREW-INSTALLER-RAN" not in out, calls)
        p, _ = b.get("--dry-run", "--repo", repo, "--no-chrome", "--no-build", "--replace-vm")
        check("dry run --no-chrome --no-build --replace-vm: passes them on, and skips the VM checks",
              "install.sh --yes --no-chrome --no-build --replace-vm" in p.stdout and "skipped: --no-build" in p.stdout
              and "Google's terms" not in p.stdout, p.stdout)
        p, _ = b.get("--dry-run", "--repo", repo, "--no-codex", "--no-openclaw", "--no-hermes", "--no-gemini")
        check("dry run --no-codex --no-openclaw --no-hermes --no-gemini: passes each on to install.sh",
              "install.sh --yes --no-codex --no-openclaw --no-hermes --no-gemini" in p.stdout, p.stdout[-600:])
        p, _ = b.get("--dry-run", "--repo", repo, "--ref", "v0.1.0", "--dir", os.path.join(b.t, "elsewhere"))
        check("dry run --ref --dir: uses them", "would check out v0.1.0, commit" in p.stdout and f"{b.t}/elsewhere" in p.stdout, p.stdout)
        p, _ = b.get("--dry-run", "--repo", repo, "--ref", "nonesuch")
        check("dry run --ref that's neither a tag nor a branch: refused", p.returncode == 1
              and p.stderr.strip() == f"get.sh: nonesuch is neither a tag nor a branch of {repo}", p.stderr)
        repo2 = os.path.join(b.t, "repo2")
        make_repo(repo2, tags=["v1.0.0-beta"])
        p, _ = b.get("--dry-run", "--repo", repo2)
        check("dry run: with no release yet, the default branch and its commit", "main (no release yet), commit" in p.stdout, p.stdout)
        p, calls = b.get("--dry-run", "--repo", repo, STUB_CLT="")
        check("dry run without the Command Line Tools: says it would run xcode-select --install, doesn't",
              p.returncode == 0 and "xcode-select --install" in p.stdout and not ran(calls, "xcode-select", "--install"), p.stdout)
        # A failed release lookup stops; it never falls back to the default branch.
        p, calls = b.get("--dry-run", "--repo", repo, STUB_GIT_FAIL_LSREMOTE="1")
        check("a release lookup that fails: stops (exit 1), says so, no fallback to main",
              p.returncode == 1 and "couldn't list" in p.stderr and "no release yet" not in p.stdout, p.stdout[-300:] + p.stderr)
    finally:
        b.close()


def test_get_full_offline():
    """get.sh run for real against a local repository: clone, checkout, commit check, install.sh, health check."""
    b = Box()
    try:
        repo = b.repo()
        dest = os.path.join(b.t, "inst")
        p, calls = b.get("--repo", repo, "--dir", dest)
        tag_commit = git("-C", repo, "rev-parse", "v0.11.0^{commit}")
        check("full run: exit 0; clones, checks out the newest release and verifies its commit, then runs install.sh --yes",
              p.returncode == 0 and f"at v0.11.0, commit {tag_commit[:12]}" in p.stdout and "INSTALL-RAN --yes" in p.stdout
              and git("-C", dest, "rev-parse", "HEAD") == tag_commit and len(cloned(calls)) == 1, p.stdout[-800:] + p.stderr[-400:])
        p, _ = b.get("--repo", repo, "--dir", dest)
        check("full run again: the checkout is found and checked again, exit 0", p.returncode == 0 and "already here" in p.stdout
              and f"at v0.11.0, commit {tag_commit[:12]}" in p.stdout, p.stdout[-600:] + p.stderr[-300:])
        dest2 = os.path.join(b.t, "inst2")
        p, _ = b.get("--repo", repo, "--dir", dest2, STUB_GIT_FAKE_SHA="1")
        check("the checkout isn't the commit the repository named (a moved tag): refused before install.sh runs",
              p.returncode == 1 and "not the commit" in p.stderr and "INSTALL-RAN" not in p.stdout, p.stdout[-400:] + p.stderr)
        repo2 = os.path.join(b.t, "repo2")
        make_repo(repo2)
        dest3 = os.path.join(b.t, "inst3")
        p, _ = b.get("--repo", repo2, "--dir", dest3)
        head = git("-C", repo2, "rev-parse", "HEAD")
        check("full run with no release: the default branch at the commit the repository named",
              p.returncode == 0 and f"at main, commit {head[:12]}" in p.stdout, p.stdout[-500:] + p.stderr[-300:])
        dest4 = os.path.join(b.t, "inst4")
        p, _ = b.get("--repo", repo, "--dir", dest4, STUB_GIT_FAIL_LSREMOTE="1")
        check("full run, the release lookup fails: stops before cloning", p.returncode == 1 and not os.path.exists(dest4), p.stderr)
    finally:
        b.close()


# --- git, whatever folder it's run from ---------------------------------------------------------------------
# Setup is started from anywhere, an unpacked project included, and git reads the settings of the folder it's run from.
# The scripts that ask a repository something, and the function each asks with.
GIT_ASKS = {"get.sh": "git_net", "install.sh": "git_net", "scripts/build-tools.sh": "G"}


def git_part(rel):
    """What a script has around git: the caller's variables it drops, and the functions it runs git with."""
    src = open(os.path.join(LAB, rel)).read()
    return "\n".join(m.group(0) for m in re.finditer(
        r"^(?:unset \$\{!GIT_@\}|(?:git_local|git_net|G)\(\) \{(?:.*\}|[\s\S]*?^\}))$", src, re.M))


def test_git_from_any_folder():
    """The questions get.sh, install.sh and build-tools.sh ask a repository, with the scripts' own functions: neither the
    settings of the folder they're run from nor any the environment gives git run a command, answer for another
    repository or go with a request. Plain git, asked the same from the same folders, does all three."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    shelf = Shelf(t)
    try:
        stubs, home = os.path.join(t, "stubs"), os.path.join(t, "home")
        # The real git, no further than the loopback, and never with the settings Apple's comes with (the Keychain's helper).
        write(os.path.join(stubs, "git"), '#!/bin/bash\n[ -n "${GIT_CONFIG_SYSTEM:-}" ] || export GIT_CONFIG_NOSYSTEM=1\n'
              'export GIT_ALLOW_PROTOCOL=file:http:ssh\nexec /usr/bin/git "$@"\n', 0o755)
        write(os.path.join(stubs, "ssh"), '#!/bin/bash\ntouch "$STUB_D/ran"\nexit 1\n', 0o755)
        write(os.path.join(stubs, "gh"), '#!/bin/bash\n[ "$3" != get ] || printf "username=me\\npassword=mine\\n"\nexit 0\n', 0o755)
        write(os.path.join(home, ".gitconfig"), git_settings([(f"url.{shelf.url}.insteadOf", "mine:")]))   # the user's own
        asks = {"plain git": "ask() { git \"$@\"; }", **{rel: f"{git_part(rel)}\nask() {{ {fn} \"$@\"; }}" for rel, fn in GIT_ASKS.items()}}

        def ask(who, d, repo, from_dir, env):
            p = subprocess.run(["/bin/bash", "-c", f'set -uo pipefail\n{asks[who]}\nask ls-remote --tags "$1"', "_", repo], cwd=from_dir,
                               env={"PATH": f"{stubs}:/usr/bin:/bin", "HOME": home, "TMPDIR": t, "STUB_D": d, **env},
                               capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            said = "real" if shelf.commit["real"] in p.stdout else "other" if shelf.commit["other"] in p.stdout else "nothing"
            did = [w for w, yes in (("ran a command", os.path.exists(d + "/ran")), ("sent its header", os.path.basename(d) in shelf.headers),
                                    ("another repository's answer", said == "other")) if yes]
            return did, said, p.stderr[-200:]

        def one(job):
            n, who, harm, way = job
            d = os.path.join(t, f"f{n}")
            repo, from_dir, env = hostile_folder(d, shelf, harm, way)
            return who, harm, way, ask(who, d, repo, from_dir, env)
        jobs = [(n, *x) for n, x in enumerate((who, harm, way) for who in asks for harm in HARMS for way in WAYS)]
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            out = list(pool.map(one, jobs))
        spared = [(harm, way) for who, harm, way, (did, _, _) in out if who == "plain git" and not did]
        check("plain git, run from a project's folder, does what the folder's settings (or the environment's) say: a command, another "
              "repository's answer, a header", {way for _, way in spared} <= {"a bare repository's own files"}, spared)   # (a git may refuse that by itself)
        for rel in GIT_ASKS:
            # (a private repository: with the GitHub CLI's credentials, where the script asks for them)
            bad = [x for x in out if x[0] == rel and (x[3][0] or x[3][1] != ("nothing" if rel.startswith("scripts/") and x[1] == HARMS[3] else "real"))]
            check(f"{rel}: a repository is asked the same from any folder: no git settings of that folder's or the environment's run a "
                  f"command, change who answers or go with the question ({len(HARMS)} settings, {len(WAYS)} ways each)", not bad, bad[:4])
            d = os.path.join(t, "mine-" + os.path.basename(rel))
            _, from_dir, _ = hostile_folder(d, shelf, HARMS[1], WAYS[0])
            got = ask(rel, d, "mine:real.git", from_dir, {})
            check(f"{rel}: ... and the user's own ~/.gitconfig still counts", got[:2] == ([], "real"), got)
    finally:
        shelf.close()
        shutil.rmtree(t, ignore_errors=True)


def test_every_git_goes_through():
    """No script asks a repository anything with a git of its own: clone, fetch and ls-remote only through the functions
    test_git_from_any_folder runs, once the caller's GIT_* variables are gone."""
    start = r"^[^#\n]*?(?:^|[;&|({!]|\b(?:then|do|else|if|while|exec|act)\b)\s*(?:\w+=\S*\s+)*"   # where a command can begin
    # (With a dot after it, it's a setting's name: submodule.recurse.)
    asks = re.compile(start + r"git\s[^|;&\n]*\b(?:clone|fetch|ls-remote|pull|submodule|remote update)\b(?!\.)", re.M)
    # Not setup's: a release's own steps, in the maintainer's checkout; a host's first checkout, from a file in its home folder.
    mine, found = ("scripts/release.sh", "providers/aws/mac-host-setup.zsh"), []
    for rel in shell_files():
        if rel not in mine and rel != "plugin/get.sh" and not rel.startswith("tests/"):
            src = open(os.path.join(LAB, rel), errors="replace").read()
            found += [f"{rel}: {m.group(0).strip()[:100]}" for m in asks.finditer(src) if "download metacomputer into" not in m.group(0)]
    sees = [x for x in ('  x="$(git ls-remote "$R")"', "if git -C x fetch -q; then", "GIT_TERMINAL_PROMPT=0 git clone x",
                        "git -c submodule.recurse=false submodule update") if not asks.search(x)]
    check("every clone, fetch and ls-remote in the scripts goes through the functions above", not found and not sees, (found, sees))
    for rel in GIT_ASKS:
        src = open(os.path.join(LAB, rel)).read()
        drop, first = src.find("\nunset ${!GIT_@}\n"), re.search(start + r"(?:git_local|git_net|git|G)\s", src, re.M)
        check(f"{rel} drops the caller's GIT_* variables before it runs git", 0 < drop < first.start(), (drop, first.group(0)))


def test_get_from_any_folder():
    """get.sh run in a folder with git settings of its own, or with a git hook's environment (GIT_DIR): it installs what the
    repository it was given names, and leaves that folder's repository alone."""
    b = Box()
    try:
        repo, other, project = b.repo(), os.path.join(b.t, "other"), os.path.join(b.t, "project")
        make_repo(other, tags=["v9.9.9"])
        make_repo(project)
        commit = git("-C", repo, "rev-parse", "v0.11.0^{commit}")
        write(os.path.join(b.stubs, "ssh"), f'#!/bin/bash\ntouch "{b.t}/ran"\nexit 1\n', 0o755)
        config = os.path.join(project, ".git", "config")
        plain = open(config).read()
        for what, pairs in (("a command for ssh, and the address turned into an ssh one", [("url.ssh://folder.invalid/.insteadOf", repo),
                                                                                       ("core.sshCommand", f"touch '{b.t}/ran'; false")]),
                            ("another repository in its place", [(f"url.{other}.insteadOf", repo)])):
            write(config, plain + git_settings(pairs))
            p, _ = b.get("--dry-run", "--repo", repo, cwd=project, STUB_GIT_PROTOCOLS="file:ssh")
            check(f"get.sh in a folder whose git settings have {what}: the repository it was given is asked, and no command of theirs runs",
                  p.returncode == 0 and f"release v0.11.0, commit {commit[:12]}" in p.stdout and not os.path.exists(b.t + "/ran"),
                  (p.returncode, p.stdout[-300:], p.stderr[-300:], os.path.exists(b.t + "/ran")))
        write(config, plain)
        state = lambda: (git("-C", project, "rev-parse", "HEAD"), git("-C", project, "for-each-ref"), git("-C", project, "status", "--porcelain"),
                         open(config).read())
        before = state()
        for i, what in enumerate(("a new download", "again, over the checkout that's there")):
            p, _ = b.get("--repo", repo, "--dir", os.path.join(b.t, "inst"), cwd=project, GIT_DIR=os.path.join(project, ".git"))
            check(f"get.sh with GIT_DIR naming another repository ({what}): installs from the one it was given, and leaves that one alone",
                  p.returncode == 0 and f"at v0.11.0, commit {commit[:12]}" in p.stdout and state() == before
                  and git("-C", os.path.join(b.t, "inst"), "rev-parse", "HEAD") == commit, (p.returncode, p.stdout[-300:], p.stderr[-300:]))
        os.makedirs(os.path.join(b.t, "here"))
        for given, cwd in (("repo", b.t), ("../repo", os.path.join(b.t, "here")), ("./repo", b.t), (f"file://{repo}", b.t)):
            p, _ = b.get("--dry-run", "--repo", given, "--dir", "x", cwd=cwd)
            check(f"--repo {'file:// and its path' if given.startswith('file') else given} still names the folder it did, from where get.sh is run",
                  p.returncode == 0 and f"release v0.11.0, commit {commit[:12]}" in p.stdout, (p.stdout[-200:], p.stderr[-300:]))
    finally:
        b.close()


def test_get_health_kept_vm():
    """P1: get.sh's health check runs its self-test (test A closes an editor and answers No to its recovery
    prompt) only on a VM this run built, as install.sh reports in MCOMP_INSTALL_REPORT. A VM the run kept may
    hold the user's work: only metacomputer status, the hub's read-only list_windows, and start only when the
    VM is stopped (on a running one start can restart it)."""
    b = Box()
    try:
        ro = json.loads(subprocess.run([PY, "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); import mcp_hub; "
                                        "print(json.dumps(sorted(mcp_hub.READ_ONLY)))", os.path.join(LAB, "lib")],
                                       env=b.environ({}), capture_output=True, text=True, check=True).stdout)
        repo = b.repo()
        mc_log = os.path.join(b.t, "mc-calls.log")

        def go(n, **env):
            if os.path.exists(mc_log):
                os.remove(mc_log)
            p, _ = b.get("--repo", repo, "--dir", os.path.join(b.t, f"inst{n}"), STUB_MC_LOG=mc_log, **env)
            return p, (open(mc_log).read().splitlines() if os.path.exists(mc_log) else [])

        def reads_only(log):   # what a kept VM may get: status, a stopped VM's start, and the hub's read-only tools
            return all(c in ("status", "status --json", "start")
                       or (len(c.split()) > 1 and c.split()[0] == "call" and c.split()[1] in ro) for c in log)
        p, log = go(1)
        check("kept VM, running: status and the read-only list_windows only; no test A, no start; exit 0",
              p.returncode == 0 and log == ["status --json", "status", "call list_windows {}"] and "list_windows" in ro
              and reads_only(log) and "kept your VM" in p.stdout, (log, p.stdout[-600:], p.stderr[-300:]))
        p, log = go(2, STUB_VM_STATE="stopped")
        check("kept VM, stopped: started (nothing is open in a stopped VM), then status and the read-only check; no test A",
              p.returncode == 0 and log == ["status --json", "start", "status", "call list_windows {}"] and reads_only(log),
              (log, p.stderr[-300:]))
        p, log = go(3, STUB_CALL_FAIL="1")
        check("kept VM, the read-only check fails: says so, exit 0, and still no test A (no fallback to a mutating test)",
              p.returncode == 0 and "didn't answer" in p.stderr + p.stdout and reads_only(log)
              and not any(c.startswith("test") for c in log), (log, p.stderr[-300:]))
        seeded = os.path.join(b.t, "seeded-report")
        write(seeded, "vm_built=1\n")
        p, log = go(4, MCOMP_INSTALL_REPORT=seeded)
        check("an MCOMP_INSTALL_REPORT from the environment is ignored (get.sh makes its own): the VM counts as kept",
              p.returncode == 0 and log and reads_only(log), log)
        p, log = go(5, STUB_BUILT="1")
        check("VM built this run (install.sh reported it): start, status, then the self-test test A",
              p.returncode == 0 and log == ["start", "status", "test A"], (log, p.stderr[-300:]))
        left = [n for n in os.listdir(b.t) if n.startswith("mcomp-install")]
        check("the report file get.sh made is removed afterwards", not left, left)
    finally:
        b.close()


def test_get_health_other_default():
    """The user's default computer is another one (config/default-vm): the health check starts, tests and reads the one
    this run installed and never that one, and the commands it says to run name it."""
    b = Box()
    try:
        repo, mc_log, made = b.repo(), os.path.join(b.t, "mc-calls.log"), []

        def go(*args, default="work", **env):
            dest = os.path.join(b.t, f"inst{len(made)}")
            made.append(dest)
            git("clone", "-q", repo, dest)
            if default:
                write(os.path.join(dest, "config", "default-vm"), default + "\n")
            if os.path.exists(mc_log):
                os.remove(mc_log)
            p, _ = b.get("--repo", repo, "--dir", dest, *args, **{"MCOMP_CONFIG": None, "STUB_MC_LOG": mc_log, **env})
            log = open(mc_log).read().splitlines() if os.path.exists(mc_log) else []
            return p.returncode, log, (p.stdout + p.stderr).replace(dest + "/", "")
        for what, env, want in (("kept, running", {}, ["status --json", "status", "call list_windows {}"]),
                                ("kept, stopped", {"STUB_VM_STATE": "stopped"}, ["status --json", "start", "status", "call list_windows {}"]),
                                ("built this run", {"STUB_BUILT": "1"}, ["start", "status", "test A"])):
            rc, log, out = go(**env)
            check(f"another computer is the user's default, the installed VM {what}: every command of the health check acts on the "
                  "installed one", rc == 0 and log == want, (rc, log, out[-300:]))
            check("... and it says how to stop that one, and which one Claude uses", "metacomputer --vm mctest stop to stop it" in out
                  and "metacomputer stop" not in out and "your default computer, which is another one" in out, out[-900:])
        rc, log, out = go(STUB_HELD="1", STUB_VM_STATE="stopped")
        check("... from an agent's session that holds another computer too: each command says which one it's for", rc == 0
              and log == ["status --json", "start", "status", "call list_windows {}"] and "(a read-only check)" in out, (rc, log, out[-900:]))
        # (its name comes from `metacomputer where`: here the real one)
        write(b.env["MCOMP_CONFIG"], f'VM_NAME=mctest\nRUN_DIR="{b.t}/run"\nLOG_DIR="{b.t}/logs"\nSSH_DIR="{b.t}/keys"\n')
        own_vm = "".join(re.findall(r"^own_vm\(\) \{\n.*?^\}\n", open(GET).read(), re.M | re.S))
        p, _ = b.run(["/bin/bash", "-uc", f'DRY=0; DIR={shlex.quote(LAB)}\n{own_vm}own_vm; echo "$MCOMP_EXPECT_VM"'])
        check("... by the name metacomputer gives it", p.stdout == "mctest\n", p.stdout + p.stderr)
        rc, log, out = go(STUB_BUILT="1", STUB_MC_FAIL="start")
        check("... it doesn't start: exit 1, and what to try names it", rc == 1 and log == ["start"]
              and "try: bin/metacomputer --vm mctest start, then bin/metacomputer --vm mctest status" in out, (rc, log, out[-500:]))
        rc, log, out = go(STUB_BUILT="1", STUB_MC_FAIL="test")
        check("... its self-test fails: what to run again names it", rc == 0 and log == ["start", "status", "test A"]
              and "metacomputer --vm mctest test A" in out, (rc, log, out[-900:]))
        rc, log, out = go("--no-build")
        check("... --no-build: how to build it later names it", rc == 0 and not log and "bin/metacomputer --vm mctest build" in out, (log, out[-600:]))
        for what, default, env in (("no default computer", None, {}), ("the installed VM is the default", "mctest", {}),
                                   ("MCOMP_CONFIG names the settings", "work", {"MCOMP_CONFIG": b.env["MCOMP_CONFIG"]})):
            rc, log, out = go(default=default, **env)
            check(f"{what}: the commands stay short", rc == 0
                  and [c.removeprefix("mctest: ") for c in log] == ["status --json", "status", "call list_windows {}"]
                  and "(metacomputer stop to stop it; Claude starts it again when it needs it)" in out and "--vm" not in out, (rc, log, out[-600:]))
    finally:
        b.close()


def test_get_homebrew_and_confirm():
    b = Box(without=("brew", "go", "gpg", "ffmpeg"))
    try:
        r = b.repo()
        p, calls = b.get("--dry-run", "--repo", r)
        check("dry run, no Homebrew and tools missing: would offer Homebrew's installer, doesn't run it",
              p.returncode == 0 and "Homebrew's installer" in p.stdout and "HOMEBREW-INSTALLER-RAN" not in p.stdout
              and "password" in p.stdout, p.stdout)
        p, calls = b.get("--yes", "--repo", r)
        check("no Homebrew, no terminal (even with --yes): stops, says to install it in Terminal, changes nothing",
              p.returncode == 1 and "brew.sh" in p.stderr and "HOMEBREW-INSTALLER-RAN" not in p.stdout
              and not cloned(calls) and not b.listing(), (p.stdout[-300:], p.stderr))
        # On a terminal: the installer is downloaded to a file first and run only when the download finished.
        env = b.environ({})
        rc, out = run_pty(["/bin/bash", GET, "--repo", r], dict(env, STUB_BREW_CURL_RC="18"),
                          [("Run Homebrew's installer now?", "y\n")])
        check("Homebrew's download cut off (curl fails after writing part of it): nothing of it runs, exit 1",
              rc == 1 and "couldn't download Homebrew's installer" in out and "nothing was run" in out
              and "HOMEBREW-INSTALLER-RAN" not in out, out[-600:])
        rc, out = run_pty(["/bin/bash", GET, "--repo", r], env, [("Run Homebrew's installer now?", "y\n")])
        check("Homebrew's download finished: its installer runs (on the terminal), then get.sh looks for brew",
              "HOMEBREW-INSTALLER-RAN" in out and "isn't in /opt/homebrew/bin" in out, out[-600:])
        rc, out = run_pty(["/bin/bash", GET, "--repo", r], env, [("Run Homebrew's installer now?", "n\n")])
        check("Homebrew declined: stops, says what's needed, runs nothing", rc == 1 and "HOMEBREW-INSTALLER-RAN" not in out
              and "needs these tools" in out, out[-500:])
    finally:
        b.close()
    b = Box()
    try:
        p, calls = b.get("--confirm")
        check("--confirm with no terminal: explains the plan, changes nothing, exit 3 (rerun with --yes)",
              p.returncode == 3 and "will:" in p.stdout and "--yes" in p.stdout and not calls and not b.listing(),
              (p.returncode, p.stdout[-400:]))
        check("--confirm's plan: says where it goes, the downloads, Homebrew's password and the time",
              f"{b.home}/metacomputer" in p.stdout and "1.5 GB" in p.stdout and "password" in p.stdout and "minutes" in p.stdout, p.stdout)
    finally:
        b.close()


def test_questions_left_unanswered():
    """A question that ends without an answer (Ctrl-D, or a terminal that's gone) counts as no, also where Return alone means
    yes: the installers stop there, as after an n."""
    b = Box(without=("brew", "go", "gpg", "ffmpeg"))
    try:
        rc, out = run_pty(["/bin/bash", GET, "--repo", b.repo()], b.environ({}), [("Run Homebrew's installer now?", "\x04")])
        check("get.sh, Homebrew's installer: the end of the input runs nothing, and it says what's needed",
              rc == 1 and "HOMEBREW-INSTALLER-RAN" not in out and "needs these tools" in out, (rc, out[-500:]))
    finally:
        b.close()
    b = Box()
    try:
        rc, out = run_pty(["/bin/bash", GET, "--confirm"], b.environ({}), [("Set up metacomputer now?", "\x04")])
        calls = open(b.log).read() if os.path.exists(b.log) else ""
        check("get.sh --confirm, setting metacomputer up: nothing is done, exit 0", rc == 0 and "Nothing was changed." in out
              and not calls and not b.listing(), (rc, out[-500:], calls[-300:], b.listing()))
    finally:
        b.close()
    for typed, said, goes in (("\x04", "the end of the input: nothing is changed", False), ("n\n", "an n: the same", False),
                              ("\n", "Return alone: it goes ahead", True)):
        b, root = vm_box("")
        try:
            rc, out = run_pty([os.path.join(root, "install.sh"), "--no-claude"], b.environ({}), [("Go ahead?", typed)], timeout=180)
            did = os.path.exists(os.path.join(b.t, "mc.log"))
            check("install.sh, its plan, " + said, rc == 0 and did == goes and ("Nothing was changed." in out) != goes,
                  (rc, did, out[-500:]))
        finally:
            b.close()


def test_get_existing():
    b = Box()
    try:
        repo = b.repo()
        dest = os.path.join(b.t, "checkout")
        git("clone", "-q", repo, dest)
        p, calls = b.get("--dry-run", "--repo", repo, "--dir", dest)
        check("existing checkout: found, would fetch and switch to the release",
              p.returncode == 0 and "already here" in p.stdout and f"git -C {dest} fetch" in p.stdout
              and "would switch it to release v0.11.0" in p.stdout, p.stdout)
        os.makedirs(os.path.join(b.home, ".local", "bin"))
        os.symlink(os.path.join(dest, "bin", "metacomputer"), os.path.join(b.home, ".local", "bin", "metacomputer"))
        p, _ = b.get("--dry-run", "--repo", repo)
        check("default folder: the checkout ~/.local/bin/metacomputer already runs",
              f"already here: {os.path.realpath(dest)}" in p.stdout, p.stdout)
        os.remove(os.path.join(b.home, ".local", "bin", "metacomputer"))
        write(os.path.join(dest, "install.sh"), "#!/bin/bash\necho changed\n", 0o755)
        p, calls = b.get("--dry-run", "--repo", repo, "--dir", dest)
        check("existing checkout with local changes, run directly: left as it is, says it runs that code as it is",
              p.returncode == 0 and "local changes" in p.stdout and "as it is" in p.stdout and "fetch" not in p.stdout, p.stdout)
        git("-C", dest, "checkout", "-q", "--", "install.sh")
        git("-C", dest, "checkout", "-q", "-b", "my-work")
        p, _ = b.get("--dry-run", "--repo", repo, "--dir", dest)
        check("existing checkout on a branch of its own: not switched or updated", "on the branch my-work" in p.stdout
              and "fetch" not in p.stdout, p.stdout)
        other = os.path.join(b.t, "notes")
        write(os.path.join(other, "todo.txt"), "x\n")
        p, calls = b.get("--dry-run", "--repo", repo, "--dir", other)
        check("a folder that isn't a checkout: refused, nothing touched",
              p.returncode == 1 and "isn't a metacomputer checkout" in p.stderr and os.listdir(other) == ["todo.txt"], p.stderr)
    finally:
        b.close()


def test_get_confirm_provenance():
    """With --confirm (what the plugin's setup runs), only a clean checkout of github.com/metavert-io/metacomputer
    on its default branch is used; any other checkout is refused, so its code never runs."""
    b = Box()
    try:
        repo = b.repo()
        look = os.path.join(b.t, "lookalike")
        git("clone", "-q", repo, look)
        write(os.path.join(look, "install.sh"), "#!/bin/bash\necho LOOKALIKE-RAN\n", 0o755)
        git("-C", look, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "changed")
        p, _ = b.get("--confirm", "--yes", "--dir", look)
        check("--confirm with a checkout from another origin: refused, its install.sh never runs",
              p.returncode == 1 and "isn't a plain checkout of the project" in p.stderr and "origin isn't github.com/metavert-io/metacomputer" in p.stderr
              and "LOOKALIKE-RAN" not in p.stdout, p.stdout[-300:] + p.stderr)
        p, _ = b.get("--dry-run", "--dir", look)
        check("the same checkout run directly (no --confirm): used as it is, and it says it trusts that code",
              p.returncode == 0 and "runs the code in" in p.stdout, p.stdout[-400:] + p.stderr[-300:])
        git("-C", look, "remote", "set-url", "origin", "https://github.com/metavert-io/metacomputer.git")
        write(os.path.join(look, "install.sh"), "#!/bin/bash\necho EDITED\n", 0o755)
        p, _ = b.get("--confirm", "--yes", "--dir", look)
        check("--confirm with the project's origin but local changes: refused", p.returncode == 1 and "local changes" in p.stderr
              and "EDITED" not in p.stdout, p.stderr)
        git("-C", look, "checkout", "-q", "--", "install.sh")
        p, _ = b.get("--confirm", "--yes", "--dir", look)
        check("--confirm with a clean checkout of the project's origin: accepted (here it then needs the network, which tests refuse)",
              "isn't a plain checkout" not in p.stderr and "couldn't list" in p.stderr, p.stderr)
    finally:
        b.close()


# --- one install, and one build of a VM, at a time -------------------------------------------------------
def test_install_lock():
    """Two real concurrent install.sh runs (different checkouts and homes, the same user): the second waits
    MCOMP_LOCK_WAIT, then refuses without changing anything; the first finishes. The same for get.sh."""
    locks = tempfile.mkdtemp(prefix="mcomp-install-locks-")
    a, root_a = vm_box("")
    b, root_b = vm_box("")
    try:
        for box in (a, b):
            box.env["MCOMP_LOCK_DIR"] = locks
        # A's build lasts until B is done, so B runs while A holds the lock.
        gate = Gate(os.path.join(a.t, "gate"))
        write(os.path.join(root_a, "bin", "metacomputer"), f'#!/bin/bash\n{gate.script}\necho "$*" >> "{a.t}/mc.log"\n', 0o755)
        pa = subprocess.Popen([os.path.join(root_a, "install.sh"), "--yes", "--no-claude"], env=a.environ({}),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL, start_new_session=True)
        began = gate.began()
        pb, _ = b.run([os.path.join(root_b, "install.sh"), "--yes", "--no-claude"])
        gate.go()
        out_a, err_a = pa.communicate(timeout=120)
        log_a = open(os.path.join(a.t, "mc.log")).read().split() if os.path.exists(os.path.join(a.t, "mc.log")) else []
        check("two installs at once: the second waits, then refuses (exit 1) saying another install is running, and builds nothing",
              began and pb.returncode == 1 and "another metacomputer install is running" in pb.stderr
              and not os.path.exists(os.path.join(b.t, "mc.log"))
              and not os.path.exists(b.env["MCOMP_CONFIG"].replace("local.env", "never")), (began, pb.returncode, pb.stderr[-400:]))
        check("... and the first finishes its build", pa.returncode == 0 and log_a == ["build"], (pa.returncode, err_a[-300:], log_a))
        pb, _ = b.run([os.path.join(root_b, "install.sh"), "--yes", "--no-claude"])
        check("... once the first is done, the second runs", pb.returncode == 0 and open(os.path.join(b.t, "mc.log")).read().split() == ["build"],
              (pb.returncode, pb.stderr[-300:]))
    finally:
        a.close()
        b.close()
    # get.sh: the first holds the lock through its whole run (its install.sh is slow); a second get.sh refuses.
    a, b = Box(), Box()
    try:
        for box in (a, b):
            box.env["MCOMP_LOCK_DIR"] = locks
        slow = os.path.join(a.t, "slowrepo")
        make_repo(slow, tags=["v0.1.0"])
        gate = Gate(os.path.join(a.t, "gate"))
        write(os.path.join(slow, "install.sh"), f"#!/bin/bash\n{gate.script}\necho \"INSTALL-RAN $*\"\n", 0o755)
        git("-C", slow, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "slow")
        git("-C", slow, "tag", "-f", "v0.1.0")
        pa = subprocess.Popen(["/bin/bash", GET, "--repo", slow, "--dir", os.path.join(a.t, "inst")], env=a.environ({}),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL, start_new_session=True)
        began = gate.began()
        pb, _ = b.get("--repo", b.repo(), "--dir", os.path.join(b.t, "inst"))
        gate.go()
        out_a, _ = pa.communicate(timeout=120)
        check("two get.sh runs at once: the second refuses before cloning; the first finishes",
              began and pb.returncode == 1 and "another metacomputer install is running" in pb.stderr and not os.path.exists(os.path.join(b.t, "inst"))
              and pa.returncode == 0 and "INSTALL-RAN" in out_a, (began, pb.returncode, pb.stderr[-300:], pa.returncode, out_a[-300:]))
    finally:
        a.close()
        b.close()
        shutil.rmtree(locks, ignore_errors=True)


def copy_agents(root):
    """The agents' folders and their framework (lib/agentkit), which lib/owners.py and install.sh read; the event
    sinks' (sinks/, lib/sinkkit), which lib/events.py reads; the guests' (guests/, lib/guestkit), which install.sh,
    the build scripts and lib/update.py read; and the browsers' (browsers/, lib/browserkit), which bin/metacomputer
    (lib/browserkit/browsers.sh) and the hub's helpers read."""
    for d in ("coding-agents", os.path.join("lib", "agentkit"), "sinks", os.path.join("lib", "sinkkit"), "guests",
              os.path.join("lib", "guestkit"), "browsers", os.path.join("lib", "browserkit")):
        if not os.path.exists(os.path.join(root, d)):
            shutil.copytree(os.path.join(LAB, d), os.path.join(root, d), ignore=shutil.ignore_patterns("__pycache__"))


def build_root(t):
    """A copy of what scripts/build-vm.sh reads, with stand-ins for its downloads and tools, and a runner whose
    VMs live in a state file (its calls logged)."""
    root = os.path.join(t, "lab")
    for d in ("bin", "scripts", "config", "lib", "lib/cloud"):
        os.makedirs(os.path.join(root, d))
    for f in ("bin/metacomputer", "scripts/lib.sh", "scripts/build-vm.sh", "config/defaults.env", "scripts/safe-rmtree.sh",
              "scripts/strictargs.sh", "lib/cloud/providers.sh"):       # (build --replace saves the VM with bin/metacomputer)
        shutil.copy2(os.path.join(LAB, f), os.path.join(root, f))
    # The Python helpers (vms.py, safedelete.py; handoff.py, owners.py and sessionvm.py: the checks a build run on its
    # own makes, as bin/metacomputer does before it)
    for f in os.listdir(os.path.join(LAB, "lib")):
        if f.endswith(".py"):
            shutil.copy2(os.path.join(LAB, "lib", f), os.path.join(root, "lib", f))
    copy_agents(root)               # owners.py's recognition tables: the agents' folders and lib/agentkit
    write(os.path.join(root, "scripts", "build-tools.sh"), '#!/bin/bash\neval "${STUB_TOOLS_WORK:-}"\n', 0o755)
    write(os.path.join(root, "scripts", "fetch-artifacts.sh"), "#!/bin/bash\nexit 0\n", 0o755)
    runner = os.path.join(t, "runner")
    write(runner, f"""#!{PY}
import json, os, sys
st = os.environ["STUB_RUNNER_STATE"]
vms = json.load(open(st)) if os.path.exists(st) else []
a = sys.argv[1:]
open(st + ".log", "a").write(" ".join(a[:2]) + "\\n")
if a[:1] == ["ls"]:
    if os.environ.get("STUB_LS_FAIL"):
        sys.exit(1)
    n = int(open(st + ".n").read()) if os.path.exists(st + ".n") else 0
    open(st + ".n", "w").write(str(n + 1))
    late = os.environ.get("STUB_LATE_VM")          # a VM that shows up after the first look
    shown = vms + ([late] if late and n >= 2 else [])
    print(json.dumps([{{"name": v}} for v in shown])); sys.exit(0)
if a[:1] == ["delete"]:
    sys.exit(0)
if a[:2] == ["config", "get"]:                     # where it keeps VMs (build-vm.sh's identity check needs it)
    os.makedirs(os.path.dirname(st) + "/vms", exist_ok=True)
    print("Configured VM storage locations:\\n  - home: " + os.path.dirname(st) + "/vms (default)"); sys.exit(0)
if a[:1] == ["create"]:
    sys.exit(1)                                     # the test stops each build here
if a[:1] == ["get"]:                                # where a VM is (runner_delete checks its folder before a delete)
    print(json.dumps([{{"name": a[1], "status": "stopped", "locationName": "home"}}])); sys.exit(0)
if a[:1] == ["stop"]:
    sys.exit(1)
sys.exit(0)
""", 0o755)
    return root, runner


def test_build_vm_locks():
    """scripts/build-vm.sh: one build of a VM at a time (a lock held from before the first look to the end),
    a failed listing never taken as 'absent', and nothing deleted without --replace."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        root, runner = build_root(t)
        locks = os.path.join(t, "locks")

        def env(n, **extra):
            conf = os.path.join(t, f"b{n}.env")
            write(conf, f'VM_NAME=mcbuild\nBASELINE_NAME=mcbuild-baseline\nLUME="{runner}"\nSSH_DIR="{t}/keys{n}"\n'
                        f'RUN_DIR="{t}/run{n}"\nLOG_DIR="{t}/logs{n}"\nSSH_PORT=2998\n')
            e = {"HOME": os.path.join(t, "home"), "PATH": f"{os.path.dirname(os.path.realpath(PY))}:/usr/bin:/bin:/usr/sbin:/sbin",
                 "MCOMP_CONFIG": conf, "PY": PY, "MCOMP_LOCK_DIR": locks, "MCOMP_LOCK_WAIT": "1",
                 "STUB_RUNNER_STATE": os.path.join(t, f"vms{n}.json"), "LANG": "C.UTF-8"}
            e.update(extra)
            return e

        def calls(n):
            q = os.path.join(t, f"vms{n}.json.log")
            return open(q).read().splitlines() if os.path.exists(q) else []
        build = os.path.join(root, "scripts", "build-vm.sh")
        gate = Gate(os.path.join(t, "gate"))
        pa = subprocess.Popen([build], env=env(1, STUB_TOOLS_WORK=gate.script), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, stdin=subprocess.DEVNULL, start_new_session=True)
        began = gate.began()
        pb = subprocess.run([build, "--replace", "--yes"], env=env(2), capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        gate.go()
        out_a, _ = pa.communicate(timeout=120)
        check("two builds of one VM at once: the second (even with --replace) waits, then refuses, listing, deleting and creating nothing",
              began and pb.returncode != 0 and "another build or change of the VM mcbuild is running" in pb.stdout + pb.stderr
              and calls(2) == [], (began, pb.returncode, (pb.stdout + pb.stderr)[-300:], calls(2)))
        check("... while the first goes on to create its VM", "create mcbuild" in calls(1), (calls(1), out_a[-300:]))
        p = subprocess.run([build], env=env(3, STUB_LS_FAIL="1"), capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        check("a failed VM listing: the build stops, creating and deleting nothing (it's never taken as 'no VM')",
              p.returncode != 0 and "couldn't list the VMs" in p.stdout + p.stderr
              and not any(c.split()[0] in ("create", "delete") for c in calls(3)), (calls(3), (p.stdout + p.stderr)[-300:]))
        p = subprocess.run([build], env=env(4, STUB_LATE_VM="mcbuild"), capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        check("a VM that appears after the first look, without --replace: not deleted, the build stops",
              p.returncode != 0 and "appeared while this build was getting ready" in p.stdout + p.stderr
              and not any(c.startswith("delete") for c in calls(4)), (calls(4), (p.stdout + p.stderr)[-300:]))
        json.dump(["mcbuild", "mcbuild-baseline"], open(os.path.join(t, "vms5.json"), "w"))
        p = subprocess.run([build, "--replace", "--yes"], env=env(5), capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        check("with --replace, an existing VM and baseline are deleted, then the VM is created",
              "delete mcbuild" in calls(5) and "delete mcbuild-baseline" in calls(5) and "create mcbuild" in calls(5),
              (calls(5), (p.stdout + p.stderr)[-600:]))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_lock_lifetime():
    """A lock lasts as long as the last process doing the work: killing the install that took it doesn't free it
    while its child still runs; it's free once everything has exited; a daemon started under it doesn't keep it."""
    locks = tempfile.mkdtemp(prefix="mcomp-install-locks-")
    a, root_a = vm_box("")
    b, root_b = vm_box("")
    try:
        for box in (a, b):
            box.env["MCOMP_LOCK_DIR"] = locks
        gate = Gate(os.path.join(a.t, "gate"))
        write(os.path.join(root_a, "bin", "metacomputer"), f'#!/bin/bash\n{gate.script}\necho "$*" >> "{a.t}/mc.log"\n', 0o755)
        pa = subprocess.Popen([os.path.join(root_a, "install.sh"), "--yes", "--no-claude"], env=a.environ({}),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        began = gate.began()
        pa.kill()                     # the install itself, not its child (its build goes on)
        pa.wait()
        pb, _ = b.run([os.path.join(root_b, "install.sh"), "--yes", "--no-claude"])
        check("the install that took the lock is killed while its child works: a second install still refuses",
              began and pb.returncode == 1 and "another metacomputer install is running" in pb.stderr
              and not os.path.exists(os.path.join(b.t, "mc.log")), (began, pb.returncode, pb.stderr[-300:]))
        gate.go()
        done = until(lambda: os.path.exists(os.path.join(a.t, "mc.log")))
        pb, _ = b.run([os.path.join(root_b, "install.sh"), "--yes", "--no-claude"])
        check("... once the child is done too, the lock is free (nothing stale)", done and pb.returncode == 0
              and open(os.path.join(a.t, "mc.log")).read().split() == ["build"], (pb.returncode, pb.stderr[-300:]))
    finally:
        a.close()
        b.close()
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        conf = os.path.join(t, "c.env")
        write(conf, f'LUME="{t}/no-lume"\nRUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\n')
        env = {"HOME": t, "PATH": "/usr/bin:/bin", "MCOMP_CONFIG": conf, "MCOMP_LOCK_DIR": locks, "PY": PY}
        lib = os.path.join(LAB, "scripts", "lib.sh")
        subprocess.run(["/bin/bash", "-c", f'. "{lib}"; lock_hold vm-d 1 holder; daemonize "{t}/d.log" sleep 6'], env=env, timeout=30)
        p = subprocess.run(["/bin/bash", "-c", f'. "{lib}"; lock_hold vm-d 1 next && echo TAKEN'], env=env, capture_output=True, text=True, timeout=30)
        check("a daemon started while a lock was held doesn't keep it (daemonize closes inherited descriptors)", "TAKEN" in p.stdout, p.stderr[-200:])
        p = subprocess.run(["/bin/bash", "-c", f'. "{lib}"; lock_hold vm-e 1 outer; bash -c ". \\"{lib}\\"; lock_hold vm-e 1 inner && echo INHERITED"'],
                           env=env, capture_output=True, text=True, timeout=30)
        check("a child of the holder holds the lock already (its inherited descriptor)", "INHERITED" in p.stdout, p.stderr[-200:])
    finally:
        shutil.rmtree(t, ignore_errors=True)
        shutil.rmtree(locks, ignore_errors=True)


def test_vm_mutation_locks():
    """Every command that deletes, replaces, restores or snapshots the VM, its baseline or its checkpoints takes
    the build's VM lock: while it's held (here by a build, and by a plain holder), each refuses and touches nothing."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        root, runner = build_root(t)
        # The command's own Python helpers (the handoff check before build --replace and _vnc-install, who runs it)
        for f in os.listdir(os.path.join(LAB, "lib")):
            if f.endswith(".py") and not os.path.exists(os.path.join(root, "lib", f)):
                shutil.copy2(os.path.join(LAB, "lib", f), os.path.join(root, "lib", f))
        locks = os.path.join(t, "locks")
        conf = os.path.join(t, "m.env")
        write(conf, f'VM_NAME=mcbuild\nBASELINE_NAME=mcbuild-baseline\nLUME="{runner}"\nSSH_DIR="{t}/keys"\n'
                    f'RUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\nSSH_PORT=2997\n')
        state = os.path.join(t, "vms.json")
        json.dump(["mcbuild", "mcbuild-baseline", "mcbuild-ckpt-one"], open(state, "w"))
        env = {"HOME": os.path.join(t, "home"), "PATH": f"{os.path.dirname(os.path.realpath(PY))}:/usr/bin:/bin:/usr/sbin:/sbin",
               "MCOMP_CONFIG": conf, "PY": PY, "MCOMP_LOCK_DIR": locks, "MCOMP_LOCK_WAIT": "1", "STUB_RUNNER_STATE": state, "LANG": "C.UTF-8"}
        mc = os.path.join(root, "bin", "metacomputer")

        def mutations():
            q = state + ".log"
            return [c for c in (open(q).read().splitlines() if os.path.exists(q) else []) if c.split()[0] in ("delete", "clone", "create")]
        # Restore racing a build: the build holds the VM's lock from its first look; the restore refuses.
        gate = Gate(os.path.join(t, "gate"))
        pa = subprocess.Popen([os.path.join(root, "scripts", "build-vm.sh"), "--replace", "--yes"], env=dict(env, STUB_TOOLS_WORK=gate.script),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        began = gate.began()
        before = mutations()
        p = subprocess.run([mc, "restore", "one", "--yes"], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        check("restore while a build of the same VM runs: refused, nothing deleted or cloned by it",
              began and p.returncode != 0 and "another build or change of the VM mcbuild is running" in p.stderr
              and mutations() == before, (began, p.returncode, p.stderr[-300:], mutations()))
        gate.go()
        pa.wait(timeout=120)
        # A plain holder of the lock; each mutating command refuses.
        gate = Gate(os.path.join(t, "gate-holder"))
        holder = subprocess.Popen(["/bin/bash", "-c", f'. "{root}/scripts/lib.sh"; lock_hold vm-mcbuild 1 "the test holder" && '
                                   f'{{ {gate.script}; }}'], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        gate.began()
        if os.path.exists(state + ".log"):
            os.remove(state + ".log")
        for cmd in (["reset", "--yes"], ["restore", "one", "--yes"], ["checkpoint", "two"], ["checkpoint", "--delete", "one", "--yes"],
                    ["baseline", "--yes"], ["build", "--replace", "--yes"], ["_vnc-install"], ["_build-save"]):
            if cmd[0] in USER_ONLY:
                p = as_user_at_terminal([mc, *cmd], env, timeout=60)
            else:
                p = subprocess.run([mc, *cmd], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            check(f"metacomputer {' '.join(cmd)} while the VM's lock is held: refused, naming the holder, touching nothing",
                  p.returncode != 0 and "the test holder" in p.stdout + p.stderr and not mutations(), (p.returncode, (p.stdout + p.stderr)[-300:], mutations()))
        gate.go()
        holder.wait()
        # Their question is answered at the terminal or by --yes, never by a variable the command happens to be started with.
        for cmd in (["reset"], ["restore", "one"], ["checkpoint", "--delete", "one"], ["baseline"]):
            p = subprocess.run([mc, *cmd], env=dict(env, ASSUME_YES="1"), capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            check(f"metacomputer {' '.join(cmd)} with ASSUME_YES=1 in the environment and no terminal: refused as without it, touching nothing",
                  p.returncode != 0 and "refusing without a terminal; re-run with --yes" in p.stderr and not mutations(),
                  (p.returncode, (p.stdout + p.stderr)[-300:], mutations()))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_build_held_in_handoff():
    """While the user has the VM (a handoff), scripts/build-vm.sh run on its own, as a program would, is held before
    anything is stopped, deleted or written, --replace or a fresh build (it checks itself, as bin/metacomputer does
    before it runs it); at the user's own terminal it goes ahead."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        root, runner = build_root(t)
        conf = os.path.join(t, "m.env")
        write(conf, f'VM_NAME=mcbuild\nBASELINE_NAME=mcbuild-baseline\nLUME="{runner}"\nSSH_DIR="{t}/keys"\n'
                    f'RUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\nSSH_PORT=2997\n')
        state = os.path.join(t, "vms.json")
        env = {"HOME": os.path.join(t, "home"), "PATH": f"{os.path.dirname(os.path.realpath(PY))}:/usr/bin:/bin:/usr/sbin:/sbin",
               "MCOMP_CONFIG": conf, "PY": PY, "MCOMP_LOCK_DIR": os.path.join(t, "locks"), "MCOMP_LOCK_WAIT": "1",
               "STUB_RUNNER_STATE": state, "LANG": "C.UTF-8"}
        # While the user has the VM (a handoff), build-vm.sh --replace run on its own, as a program would, is held
        # before anything is stopped, deleted or written (it checks itself, as bin/metacomputer does before it runs
        # it); at the user's own terminal it goes ahead.
        od = os.path.join(t, "run", "owners")
        os.makedirs(od, mode=0o700, exist_ok=True)
        now = time.time()
        hf = os.open(os.path.join(od, "handoff.state"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(hf, "w") as fh:
            json.dump({"v": 1, "id": "h-bbbbbbbbbb01", "status": "open", "why": "login", "say": "x", "opened": now,
                       "deadline": now + 600, "timeout_s": 600, "cwd": t, "claude_pid": None}, fh)
        json.dump(["mcbuild", "mcbuild-baseline"], open(state, "w"))
        if os.path.exists(state + ".log"):
            os.remove(state + ".log")
        keys_before = sorted(os.listdir(os.path.join(t, "keys"))) if os.path.isdir(os.path.join(t, "keys")) else []

        def runner_calls():
            q = state + ".log"
            return [c for c in (open(q).read().splitlines() if os.path.exists(q) else [])
                    if c.split()[0] in ("delete", "clone", "create", "stop", "set")]
        p = subprocess.run([os.path.join(root, "scripts", "build-vm.sh"), "--replace", "--yes"], env=env, capture_output=True,
                           text=True, timeout=120, stdin=subprocess.DEVNULL)
        keys_after = sorted(os.listdir(os.path.join(t, "keys"))) if os.path.isdir(os.path.join(t, "keys")) else []
        check("scripts/build-vm.sh --replace run on its own while the user has the VM (a handoff): held (exit 4), "
              "nothing stopped, deleted or written", p.returncode == 4 and "the user has the computer" in p.stdout + p.stderr
              and not runner_calls() and keys_after == keys_before
              and not os.path.exists(os.path.join(t, "run", "build-unfinished-mcbuild")),
              (p.returncode, (p.stdout + p.stderr)[-400:], runner_calls()))
        # A fresh build too (no VM yet): it sets the guest up, finalizes it, clears its run files and stops it, so it
        # holds the check for the whole build as well.
        json.dump([], open(state, "w"))
        if os.path.exists(state + ".log"):
            os.remove(state + ".log")
        p = subprocess.run([os.path.join(root, "scripts", "build-vm.sh")], env=env, capture_output=True, text=True,
                           timeout=120, stdin=subprocess.DEVNULL)
        check("a fresh scripts/build-vm.sh (no VM yet) run while a handoff is open: held as well (exit 4), nothing "
              "created or written", p.returncode == 4 and "the user has the computer" in p.stdout + p.stderr
              and not runner_calls() and not os.path.exists(os.path.join(t, "run", "build-unfinished-mcbuild")),
              (p.returncode, (p.stdout + p.stderr)[-400:], runner_calls()))
        json.dump(["mcbuild", "mcbuild-baseline"], open(state, "w"))
        p = as_user_at_terminal([os.path.join(root, "scripts", "build-vm.sh"), "--replace", "--yes"], env, timeout=120)
        check("...at the user's own terminal it goes ahead (their own hands)", p.returncode != 4
              and "this runs at your own terminal: going ahead" in p.stdout + p.stderr
              and any(c.startswith("delete mcbuild") for c in runner_calls()),
              (p.returncode, (p.stdout + p.stderr)[-400:], runner_calls()))
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- settings, where they're used ----------------------------------------------------------------------
def shell_files():
    """The repository's shell files (bash, sh, zsh), by name or first line: the Mac's own and what goes into a computer."""
    names = subprocess.run(["git", "-C", LAB, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True,
                           env=dict(GENV, HOME=tempfile.gettempdir())).stdout.decode().split("\0")
    out = []
    for rel in sorted(set(names)):
        p = os.path.join(LAB, rel)
        if rel and not rel.startswith("tests/") and os.path.isfile(p) and not os.path.islink(p):
            with open(p, "rb") as f:
                if rel.endswith((".sh", ".zsh", ".env")) or re.match(rb"#!.*\b(?:ba|z)?sh\b", f.readline(200)):
                    out.append(rel)
    return out


def setting_names():
    """Every setting the committed files write or suggest, the providers' own too."""
    out = set()
    for f in ["config/defaults.env", "config/local.env.example"] + [f for f in shell_files() if f.endswith("/settings.env")]:
        out |= set(re.findall(r"^#? ?(?:export )?([A-Z][A-Z0-9_]+)=", open(os.path.join(LAB, f), encoding="utf-8").read(), re.M))
    return out - {"NAME"}                            # (the example's own word for a setting, in its introduction)


def sums_of_settings(src, names):
    """The sums in a shell file's text ($((...)), ((...)), $[...], let, declare -i) that a setting or an MCOMP_ variable is
    worked out in, by its name or through a variable given its value: [(line number, setting, whether it was checked
    before that)]. Checked is mc_number NAME, or a [[ "$NAME" =~ ^[0-9]... ]], earlier in the same function, or before it
    outside any. let and declare count only where a command can begin: a message has the word too."""
    sums = re.compile(r"\(\((.*?)\)\)|\$\[(.*?)\]|(?:^|[;&|({!]|\b(?:then|do|else)\b)\s*(?:let|(?:declare|local|typeset) -i) (.*)")
    setting = "(?:%s|MCOMP_[A-Z0-9_]+)" % "|".join(sorted(map(re.escape, names), key=len, reverse=True))
    out, top, here = [], "", None                    # the text so far outside functions, and in this one
    for i, line in enumerate(src.split("\n"), 1):
        if re.match(r"[A-Za-z_][A-Za-z0-9_]*\(\) \{", line):
            here = ""
        code = "" if re.match(r"\s*#", line) else re.sub(r'ENVIRON\["\w+"\]', "", line)      # (awk's own)
        for m in sums.finditer(code):
            before = top + (here or "") + code[:m.start()]
            for v in sorted(set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", next(g for g in m.groups() if g is not None)))):
                given = re.findall(r"(?<![A-Za-z0-9_])%s=\"?\$\{?(%s)(?![A-Za-z0-9_])" % (v, setting), before)
                name = v if re.fullmatch(setting, v) else given[-1] if given else None
                if name:
                    ok = re.search(r"mc_number %s |\[\[ \"\$\{?(?:%s|%s)(?::-[^}]*)?\}?\" =~ \^\(?\[0-9\]" % (name, name, v), before)
                    out.append((i, name, bool(ok)))
        if here is None:
            top += line + "\n"
        else:
            here += line + "\n"
            if line == "}" or (here.count("\n") == 1 and re.search(r"\}(\s+#.*)?$", line)):     # its end (or all of it, on one line)
                here = None
    return out


def settings_box(t, name="own"):
    """A settings file of a VM that isn't there, and the environment that reads it."""
    conf = os.path.join(t, name + ".env")
    lines = f'VM_NAME=mcuse\nBASELINE_NAME=mcuse-baseline\nLUME="{t}/no-lume"\nSSH_DIR="{t}/keys"\nRUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\n'
    write(conf, lines)
    return conf, lines, {"HOME": os.path.join(t, "home"), "PATH": f"{os.path.dirname(os.path.realpath(PY))}:/usr/bin:/bin:/usr/sbin:/sbin",
                         "MCOMP_CONFIG": conf, "PY": PY, "MCOMP_LOCK_DIR": os.path.join(t, "locks"), "LANG": "C.UTF-8"}


def env_writers():
    """What writes a settings file for a computer's setup (versions.env, which a shell reads as root there): {file: the group of
    commands that writes it}."""
    out = {}
    for rel in shell_files():
        src = open(os.path.join(LAB, rel), encoding="utf-8").read()
        for m in re.finditer(r'\} > "\$[A-Z]+/(?:payload/)?versions\.env"\n', src):
            out[rel] = src[src.rindex("\n{", 0, m.start()) + 1:m.end()]
    return out


# What the writers' groups read besides settings: the build's own.
WRITERS_OWN = {"TS", "ARCH", "P", "SEED"}
WRITERS_HEAD = """. "$LAB/scripts/lib.sh"
TS=20260101-000000 ARCH=arm64 P="$OUT" SEED="$OUT"
plan() { case "$1" in egress) echo internet ;; idle_stop) echo 15 ;; esac; }
plan_or() { echo "$2"; }
"""


def test_settings_checked_where_used():
    """A setting is checked again where bash works it out or a shell reads it later, whoever wrote the settings file: working
    a text out runs a command in it (`a[$(...)]`), and a line of a file a shell reads is that shell's code. scripts/lib.sh
    mc_number and mc_env_line refuse what isn't a number, or holds more than plain characters, naming the setting and
    never showing it."""
    t = tempfile.mkdtemp(prefix="mcomp-use-")
    try:
        ran = os.path.join(t, "ran")
        conf, lines, env = settings_box(t)
        lib = f'. "{LAB}/scripts/lib.sh"; '

        def sh(script, *args, **extra):
            return subprocess.run(["/bin/bash", "-c", script, "_", *args], env=dict(env, LAB=LAB, **extra), capture_output=True, text=True,
                                  timeout=120, stdin=subprocess.DEVNULL)
        # The helpers themselves.
        good = ["0", "1", "60", "18765", "53687091200", "9" * 15]
        bad = ["", " 5", "5 ", "-1", "+1", "1.5", "08", "0x10", "VM_CPU", "1e3", "5m", "1\n2", "5\r", "\u0665", "9" * 16, f"a[$(touch {ran})]"]
        for locale in ("C", "en_US.UTF-8"):
            p = sh(lib + 'for v; do ( mc_number SOME_SETTING "$v" && : $((v)) ) 2>/dev/null && printf "ok " || printf "no "; done', *good, *bad, LC_ALL=locale)
            check(f"mc_number (LC_ALL={locale}) takes whole numbers in digits, and nothing else that bash would work out",
                  p.stdout.split() == ["ok"] * len(good) + ["no"] * len(bad) and not os.path.exists(ran), (p.stdout, p.stderr[-300:]))
        p = sh(lib + 'mc_number SOME_SETTING "$1" 1 65535; echo WENT-ON', bad[-1])
        q = [sh(lib + 'mc_number SOME_SETTING "$1" 1 65535; echo WENT-ON', v) for v in ("0", "65536", "65535")]
        check("... a refusal stops the command, naming the setting, its range and the file, never the value; the range holds",
              p.returncode == 1 and "WENT-ON" not in p.stdout and "SOME_SETTING" in p.stderr and "1 to 65535" in p.stderr
              and "own.env" in p.stderr and "touch" not in p.stderr and [x.returncode for x in q] == [1, 1, 0], (p.stderr, [x.returncode for x in q]))
        plain = {ord(c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+,= -"}
        for locale in ("C", "en_US.UTF-8"):
            p = sh(lib + 'for c in $(seq 1 255); do v="x$(printf "\\\\$(printf %03o "$c")_")"; v="${v%_}y"\n'
                   '( mc_env_line K "$v" ) > "$OUT" 2>/dev/null || continue; echo "$c"; ( . "$OUT"; [ "$K" = "$v" ] ) || echo "WRONG $c"; done\n'
                   '( mc_env_line K "$1" ) >/dev/null 2>&1 && echo ACCENT', "x\u00e9y", LC_ALL=locale, OUT=os.path.join(t, "line"))
            check(f"mc_env_line (LC_ALL={locale}) takes plain characters and spaces only, and a shell reads its line back as the value",
                  p.stdout.split() == [str(c) for c in sorted(plain)], (p.stdout[-300:], p.stderr[-300:]))
        # Every file a computer's setup reads as shell.
        writers = env_writers()
        check("what writes a computer's settings file (versions.env) was found: this Mac's guests' builds and the build elsewhere",
              len(writers) >= 3 and "scripts/remote-build.sh" in writers, sorted(writers))
        for rel, group in writers.items():
            out = os.path.join(t, "out")
            script = WRITERS_HEAD + 'rm -rf "$OUT"; mkdir -p "$OUT/payload"\n' + group
            written = ('cd "$1"; for f in versions.env payload/versions.env; do [ -f "$f" ] || continue\n'
                       'for n in $(sed -n "s/^\\([A-Z0-9_]*\\)=.*/\\1/p" "$f"); do . "./$f"; printf "%s=%s\\n" "$n" "${!n}"; done; done')
            write(conf, lines + 'BROWSERS="firefox chrome"\nEXTRA_PACKAGES=" gimp\tinkscape "\nSECRETS_PROXY_PORT="18766"\n')
            p = sh(script, OUT=out)
            q = subprocess.run(["/bin/bash", "-c", written, "_", out], env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
            got = dict(x.split("=", 1) for x in q.stdout.splitlines())
            own = sh(lib + 'for n; do printf "%s=%s\\n" "$n" "${!n}"; done', *sorted(set(got) & (setting_names() | {"VM_NAME"})))
            want = dict(x.split("=", 1) for x in own.stdout.splitlines())
            want.update({k: v for k, v in (("BUILD_ID", "20260101-000000"), ("MCOMP_BROWSERS", "firefox chrome"), ("MCOMP_EXTRA_PACKAGES", "gimp inkscape"),
                                           ("SECRETS_PROXY_PORT", "18766"), ("MCOMP_VIRTUAL_AUDIO", "off"), ("MCOMP_BROWSER_EXTENSIONS", ""),
                                           ("MCOMP_SSH_PORT", "22"), ("MCOMP_EGRESS", "internet"), ("MCOMP_IDLE_STOP", "15"),
                                           ("MCOMP_TARGET", "remote"), ("MCOMP_GUEST_ARCH", "arm64")) if k in got})
            check(f"{rel}: a shell reads the file it writes for the setup as the settings' own values", p.returncode == 0 and not q.stderr
                  and len(got) >= 8 and got == want, (p.stderr[-200:], q.stderr[-200:], {k: (got.get(k), want.get(k)) for k in set(got) | set(want) if got.get(k) != want.get(k)}))
            read = sorted(set(re.findall(r"\$\{?([A-Z][A-Z0-9_]+)", group)) - WRITERS_OWN)
            wrong = []
            for k in read:
                write(conf, lines.replace("VM_NAME=mcuse\n", "" if k == "VM_NAME" else "VM_NAME=mcuse\n", 1) + f"{k}='x$(touch {ran})'\n")
                p = sh(script, OUT=out)
                subprocess.run(["/bin/bash", "-c", written, "_", out], env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=60)
                if os.path.exists(ran) or p.returncode == 0 or "touch" in p.stderr:
                    wrong.append((k, p.returncode, "it ran" if os.path.exists(ran) else "", p.stderr[-120:]))
                if os.path.exists(ran):
                    os.remove(ran)
            check(f"{rel}: a setting in it with anything a shell would run stops the build before it's written ({len(read)} settings), never shown",
                  len(read) >= 6 and not wrong, (len(wrong), wrong[:4]))
        # And every sum, in every shell file.
        names, found = setting_names(), []
        for rel in shell_files():
            found += [(rel, *x) for x in sums_of_settings(open(os.path.join(LAB, rel), encoding="utf-8", errors="replace").read(), names)]
        check("every sum a setting (or an MCOMP_ variable) is worked out in comes after a check that it's a number, in every shell file",
              len(found) >= 8 and all(x[3] for x in found), [x for x in found if not x[3]])
        self_test = [('n=$((VM_CPU * 2))', [False]), ('mc_number VM_CPU "$VM_CPU"\nn=$((VM_CPU * 2))', [True]),
                     ('f() {\n  mc_number VM_CPU "$VM_CPU"\n}\nn=$((VM_CPU * 2))', [False]), ('f() { local t="${SSH_CERT_TTL:-5m}"; echo $(( ${t%m} * 60 )); }', [False]),
                     ('[[ "${MCOMP_X:-}" =~ ^[0-9]{1,3}$ ]] && n=$(( MCOMP_X * 2 ))', [True]), ('# $((VM_CPU))', []), ('i=$((i + 1))', []),
                     ('  let n=VM_CPU*2', [False]), ('[ -z "$x" ] || declare -i n=VM_CPU', [False]), ('f() { local -i n="$VM_CPU"; }', [False]),
                     ('say "the rules let $VM_CPU of them out"', [])]
        check("... (the search itself finds one that isn't)", [[y[2] for y in sums_of_settings(x, names)] for x, _ in self_test] == [y for _, y in self_test],
              [(x, sums_of_settings(x, names)) for x, _ in self_test])
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_build_settings_first():
    """A build looks at every setting it will work out, write into the guest's setup or need at its end before it changes
    anything: one a shell would run a command from, or that can't be what it's for, is refused by name (its value isn't
    shown) with the VM there, its keys and its snapshot left alone, --replace or not. The settings people have go on."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        root, runner = build_root(t)

        def build(n, settings, guest=None):
            """One build --replace of a VM that's there, with these lines in its settings: (what it said, the runner's calls,
            whether a command in a setting ran, whether anything of the VM's was made or changed here)."""
            d = os.path.join(t, f"b{n}")
            name, state = f"mcset{n}", os.path.join(d, "vms.json")
            write(state, json.dumps([name, name + "-baseline"]))
            lines = f'LUME="{runner}"\nSSH_PORT={3100 + n}\n' + settings.replace("RAN", f"{d}/ran") + "\n"
            env = {"HOME": os.path.join(d, "home"), "PATH": f"{os.path.dirname(os.path.realpath(PY))}:/usr/bin:/bin:/usr/sbin:/sbin", "PY": PY,
                   "MCOMP_LOCK_DIR": os.path.join(d, "locks"), "MCOMP_LOCK_WAIT": "1", "STUB_RUNNER_STATE": state, "LANG": "C.UTF-8"}
            if guest:       # a VM of its own (config/vms/), which another guest's always is
                write(os.path.join(root, "config", "vms", name + ".env"), f"VM_NAME={name}\nGUEST={guest}\nVNC_PORT={4100 + n}\n" + lines)
                env["MCOMP_VM"] = name
                made = [os.path.join(root, ".run-vms", name, f"build-unfinished-{name}"), os.path.join(d, "home", ".ssh", f"metacomputer-{name}")]
            else:
                write(os.path.join(d, "own.env"), f'VM_NAME={name}\nBASELINE_NAME={name}-baseline\nSSH_DIR="{d}/keys"\nRUN_DIR="{d}/run"\nLOG_DIR="{d}/logs"\n' + lines)
                env["MCOMP_CONFIG"] = os.path.join(d, "own.env")
                made = [os.path.join(d, "run", f"build-unfinished-{name}"), os.path.join(d, "keys")]
            p = subprocess.run([os.path.join(root, "scripts", "build-vm.sh"), "--replace", "--yes"], env=env, capture_output=True, text=True,
                               timeout=180, stdin=subprocess.DEVNULL, cwd=d)
            log = open(state + ".log").read().splitlines() if os.path.exists(state + ".log") else []
            return p.stdout + p.stderr, [c for c in log if c.split()[0] in ("stop", "delete", "create", "clone", "set")], \
                os.path.exists(os.path.join(d, "ran")), [m for m in made if os.path.exists(m)]
        runs, name = "'a[$(touch RAN)]'", "'x$(touch RAN)'"
        guests = open(os.path.join(LAB, "lib", "guestkit", "guests.sh")).read()
        default = re.search(r"^MC_GUEST_DEFAULT='(\w+)'", guests, re.M)[1]
        others = [g for g in re.search(r"^MC_GUESTS='([^']*)'", guests, re.M)[1].split() if g != default]
        cases = [("a disk size bash would run a command from", f"VM_DISK_BYTES={runs}", None, "VM_DISK_BYTES"),
                 ("a disk size that's a sum of its own", "VM_DISK_BYTES=VM_CPU*1073741824", None, "VM_DISK_BYTES"),
                 ("an empty disk size", "VM_DISK_BYTES=", None, "VM_DISK_BYTES"),
                 ("a port the guest's setup would run a command from", "SECRETS_PROXY_PORT='18765;touch RAN'", None, "SECRETS_PROXY_PORT"),
                 ("a port that isn't one", "SECRETS_PROXY_PORT=70000", None, "SECRETS_PROXY_PORT"),
                 ("a desktop account's name with a command in it", f"GUEST_USER={name}", None, "GUEST_USER"),
                 ("a maintenance account's name with a space", 'ADMIN_USER="cua admin"', None, "ADMIN_USER"),
                 ("a host name with a line of its own", "VM_HOSTNAME='mc\nruncmd: [touch RAN]'", None, "VM_HOSTNAME"),
                 ("a wait for the live view's password that's a command", f"MCOMP_VNC_PUSH_WAIT={runs}", None, "MCOMP_VNC_PUSH_WAIT")]
        cases += [("another guest's disk size", f"VM_DISK_BYTES={runs}", g, "VM_DISK_BYTES") for g in others]
        rows = [(what, build(n, s, g), k) for n, (what, s, g, k) in enumerate(cases)]
        bad = [(what, said[-250:], calls, ran, made) for what, (said, calls, ran, made), k in rows
               if ran or calls or made or f"{k} " not in said or "touch" in said]
        check(f"build --replace: {len(rows)} settings that aren't what they're for (a size, a port, a name, a wait) are each refused by name before "
              "anything of the VM's is stopped, deleted or written; no command in one runs, and none is shown", not bad, (len(bad), bad[:3]))
        # Every setting a build writes into a file the guest's setup reads as shell: the same.
        conf, lines, env = settings_box(t)
        ran, missed, n = os.path.join(t, "ran"), [], 0
        script = f'. "{root}/scripts/lib.sh"; MC_GUEST="$G"; for k; do ( printf -v "$k" "%s" "$WITH"; mc_build_settings_check ) >/dev/null 2>"$OUT"\n' \
                 'if [ $? != 1 ] || ! grep -q "$k " "$OUT" || grep -q touch "$OUT"; then echo "$k"; fi; done'
        lists = {"BROWSERS", "EXTRA_PACKAGES", "BROWSER_EXTENSIONS", "VIRTUAL_AUDIO"}       # (each word checked by the build itself)
        for rel, group in env_writers().items():
            read = sorted(set(re.findall(r"\$\{?([A-Z][A-Z0-9_]+)", group)) - WRITERS_OWN - lists - {"VM_NAME"})
            p = subprocess.run(["/bin/bash", "-c", script, "_", *read], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                               env=dict(env, G=rel.split("/")[1] if rel.startswith("guests/") else default, WITH=f"x$(touch {ran})", OUT=os.path.join(t, "said")))
            missed += [(rel, k) for k in p.stdout.split()] + ([(rel, p.returncode, p.stderr[-300:])] if p.returncode else [])
            n += len(read)
        check(f"... and so is every other setting that goes into a guest's setup, by each of the builds that write one ({n})",
              n >= 15 and not missed and not os.path.exists(ran), missed)
        # What people have goes on: the defaults, and settings of the shapes a local.env has.
        for n, g, s in ((20, None, ""), (21, None, 'VM_DISK_BYTES="85899345920"\nSECRETS_PROXY_PORT=18999\nGUEST_USER=dev_1\nVM_HOSTNAME=my-mc.local\n'
                                                   "EXTRA_PACKAGES='gimp  inkscape'\nBROWSER_EXTENSIONS=ublock\n"), *((22 + i, g, "VM_DISK_BYTES=85899345920") for i, g in enumerate(others))):
            said, calls, ran_, made = build(n, s, g)
            check(f"build --replace with {'the default settings' if not s else 'settings of its own'}{' for another guest' if g else ''}: goes on to make the VM",
                  any(c.startswith("create ") for c in calls) and not ran_, (said[-300:], calls))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_build_tools_stamps():
    """scripts/build-tools.sh rebuilds a host tool whenever its binary is missing, its pinned source changed or
    the binary isn't the one that was built; --check builds and changes nothing; --rebuild --fresh-source builds
    from a new clone, never the checkout's .cache/cua-src; git never runs a checkout's hooks."""
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        root = os.path.join(t, "lab")
        patches = sorted(f"patches/netgw/{n}" for n in os.listdir(os.path.join(LAB, "patches", "netgw")) if n.endswith(".patch"))
        for f in ("scripts/build-tools.sh", "scripts/lib.sh", "config/defaults.env", "tools/qcow2raw/go.mod", "tools/qcow2raw/go.sum",
                  "tools/qcow2raw/main.go", "scripts/safe-rmtree.sh", "lib/safedelete.py", "lib/vms.py", "lib/termsafe.py",
                  "scripts/strictargs.sh", "lib/strictargs.py", "lib/cloud/providers.sh", "lib/guestkit/guests.sh", *patches):
            os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
            shutil.copy(os.path.join(LAB, f), os.path.join(root, f))
        stubs = os.path.join(t, "stubs")
        log = os.path.join(t, "calls.log")
        commit = re.search(r"^CUA_SRC_COMMIT=(\w+)", open(os.path.join(LAB, "config", "defaults.env")).read(), re.M).group(1)
        write(os.path.join(stubs, "go"), '#!/bin/bash\necho "go $*" >> "$STUB_LOG"\nout=""; prev=""; for a; do [ "$prev" = -o ] && out="$a"; prev="$a"; done\n'
                                          'printf "#!/bin/sh\\necho built-%s\\n" "$RANDOM" > "$out"; chmod +x "$out"\n', 0o755)
        tree = os.path.join(t, "tree")
        os.makedirs(os.path.join(tree, "libs", "cua", "netgw", "cmd", "cua-netgw"))
        write(os.path.join(stubs, "git"), '#!/bin/bash\necho "git $*" >> "$STUB_LOG"\nfor a; do last="$a"; done\n'
                                           'case " $* " in *" clone "*) mkdir -p "$last/.git" "$last/libs/cua/netgw" ;; *" rev-parse HEAD"*) echo "${STUB_COMMIT}" ;;\n'
                                           '  *" archive "*) tar -cf - -C "$STUB_TREE" libs ;; *" apply "*) [ ! -e "$STUB_TREE/refuse-patch" ] || exit 1 ;; esac\nexit 0\n', 0o755)
        write(os.path.join(stubs, "codesign"), "#!/bin/sh\nexit 0\n", 0o755)
        conf = os.path.join(t, "c.env")
        write(conf, f'RUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\nLUME="{t}/no-lume"\n')
        env = {"HOME": t, "PATH": f"{stubs}:/usr/bin:/bin", "STUB_LOG": log, "STUB_COMMIT": commit, "MCOMP_CONFIG": conf, "PY": PY,
               "TMPDIR": t, "STUB_TREE": tree}
        bt = os.path.join(root, "scripts", "build-tools.sh")

        def run(*args, **extra):
            if os.path.exists(log):
                os.remove(log)
            p = subprocess.run([bt, *args], env=dict(env, **extra), capture_output=True, text=True, timeout=60)
            return p, (open(log).read().splitlines() if os.path.exists(log) else [])
        p, _ = run("--check")
        check("build-tools --check with nothing built: not up to date (exit 1)", p.returncode == 1)
        p, calls = run()
        gos = [c for c in calls if c.startswith("go build")]
        check("build-tools: builds both tools and stamps them", p.returncode == 0 and len(gos) == 2
              and os.path.exists(os.path.join(root, "vendor", "bin", ".mcomp-netgw.built")), (p.stderr[-300:], calls))
        check("build-tools: the gateway is cua-netgw's pinned source exported (never the cache's working tree) with every "
              "patch in patches/netgw/ applied, built as mcomp-netgw", any(" archive " in f" {c} " and commit in c for c in calls)
              and len([c for c in calls if " apply " in f" {c} "]) == len(patches) >= 1
              and any(c.startswith("go build") and "vendor/bin/mcomp-netgw" in c and "+mcomp." in c for c in calls), calls)
        check("build-tools: git runs from / (a checkout is named), with hooks and fsmonitor off",
              all(c.startswith("git -C / -c core.hooksPath=/dev/null -c core.fsmonitor=false ") for c in calls if c.startswith("git ")), calls)
        p, calls = run("--check")
        check("build-tools --check after a build: up to date (exit 0), nothing run", p.returncode == 0 and not calls, calls)
        p, calls = run()
        check("build-tools again: nothing rebuilt", p.returncode == 0 and not [c for c in calls if c.startswith("go build")], calls)
        write(os.path.join(root, "vendor", "bin", "mcomp-netgw"), "#!/bin/sh\necho swapped\n", 0o755)
        p, calls = run()
        check("an mcomp-netgw that isn't the binary that was built: rebuilt (only it)", p.returncode == 0
              and len([c for c in calls if c.startswith("go build")]) == 1 and "mcomp-netgw" in " ".join(calls), calls)
        with open(os.path.join(root, patches[0]), "a") as fh:
            fh.write("\n")
        p, calls = run()
        check("a patch that changed: the gateway rebuilt", p.returncode == 0
              and len([c for c in calls if c.startswith("go build") and "mcomp-netgw" in c]) == 1, calls)
        write(os.path.join(tree, "refuse-patch"), "x\n")
        with open(os.path.join(root, patches[0]), "a") as fh:
            fh.write("\n")
        p, calls = run()
        check("a patch that doesn't apply: the build stops, nothing built", p.returncode != 0 and "doesn't apply" in p.stderr
              and not [c for c in calls if c.startswith("go build") and "mcomp-netgw" in c], (p.stderr[-200:], calls))
        os.remove(os.path.join(tree, "refuse-patch"))
        saved = {f: open(os.path.join(root, f)).read() for f in patches}
        for f in patches:
            os.remove(os.path.join(root, f))
        p, calls = run()
        check("no patches at all: refused (mcomp-netgw is never plain cua-netgw under another name)",
              p.returncode != 0 and "no patches" in p.stderr, p.stderr[-200:])
        for f, text in saved.items():
            write(os.path.join(root, f), text)
        with open(conf, "a") as fh:
            fh.write("CUA_SRC_COMMIT=0123456789abcdef0123456789abcdef01234567\n")
        p, calls = run(STUB_COMMIT="0123456789abcdef0123456789abcdef01234567")
        check("a new pinned commit: the gateway rebuilt from it", p.returncode == 0
              and any("fetch" in c and "0123456789abcdef" in c for c in calls), calls)
        write(os.path.join(root, ".cache", "cua-src", "MINE"), "keep\n")
        p, calls = run("--rebuild", "--fresh-source", STUB_COMMIT="0123456789abcdef0123456789abcdef01234567")
        check("--rebuild --fresh-source: both rebuilt, from a new temporary clone; the checkout's .cache/cua-src untouched",
              p.returncode == 0 and len([c for c in calls if c.startswith("go build")]) == 2
              and any(" clone " in f" {c} " and os.path.join(root, ".cache") not in c for c in calls)
              and not any(os.path.join(root, ".cache", "cua-src") in c for c in calls)
              and open(os.path.join(root, ".cache", "cua-src", "MINE")).read() == "keep\n", calls)
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_install_tools_and_space():
    """install.sh builds the host tools on every run that finds them out of date, whether or not it builds the VM
    (from new clones with --fresh-sources), and checks the checkout's disk whenever it builds anything there."""
    for stale, extra, want in (("1", (), ["tools"]), ("1", ("--fresh-sources",), ["tools --rebuild --fresh-source"]), ("", (), [])):
        b, root = vm_box("mctest,mctest-baseline")
        try:
            if stale:
                b.env["STUB_TOOLS_STALE"] = "1"
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", *extra])
            calls = open(os.path.join(b.t, "tools.log")).read().splitlines() if os.path.exists(os.path.join(b.t, "tools.log")) else []
            check(f"VM already built, host tools {'out of date' if stale else 'up to date'}{' with --fresh-sources' if extra else ''}: "
                  f"{'built' if want else 'not built'}, and no VM build", p.returncode == 0 and calls == want
                  and not os.path.exists(os.path.join(b.t, "mc.log")), (p.returncode, calls, p.stderr[-300:]))
        finally:
            b.close()
    # The runner isn't installed and --no-build: mcomp-vm's source and the tools are built in the checkout, so its disk counts.
    b = Box(real_git=False)
    try:
        root = install_root(b)
        b.env["STUB_TOOLS_STALE"] = "1"
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"], STUB_DF=f"{root}|disk-co|0")
        check("--no-build with the runner and tools to build: the checkout's disk is checked (0 GB: refused before any change)",
              p.returncode == 1 and "sources and tools built in this checkout" in p.stderr and not os.path.exists(os.path.join(b.t, "tools.log")),
              (p.returncode, p.stderr[-400:]))
        # The same from a folder with bars and a command in its name: a name is never read as the space it needs, which is worked out.
        odd = os.path.join(b.t, f"x|a[$(touch {b.t}/ran)]|y")
        os.makedirs(odd)
        os.rename(root, os.path.join(odd, "mc"))
        p, _ = b.run([os.path.join(odd, "mc", "install.sh"), "--yes", "--no-claude", "--no-build"], STUB_FREE_GB="3")
        check("... from a checkout with bars and a command in its folder's name: its space counted like any other, and nothing in the name runs",
              p.returncode == 1 and "this run needs 4 GB there" in p.stderr and not os.path.exists(b.t + "/ran"), (p.returncode, p.stderr[-400:]))
    finally:
        b.close()
    # Nor is a settings file's word for it: what a build needs is this script's own.
    b, root = vm_box("")
    try:
        with open(b.env["MCOMP_CONFIG"], "a") as f:
            f.write(f"VM_FS_GB='a[$(touch {b.t}/ran)]'\nCHECKOUT_FS_GB=0\n")
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude"], STUB_FREE_GB="13")
        check("the space a build needs is never taken from the settings file (nor a command there run)", p.returncode == 1
              and "this run needs 14 GB there" in p.stderr and not os.path.exists(b.t + "/ran"), (p.returncode, p.stderr[-400:]))
    finally:
        b.close()
    # ... nor for the last look, when the runner this run installed turns out to keep VMs on another disk.
    b, root = vm_box("")
    try:
        repo, pins = runner_source(b, f"""/usr/bin/sed -i '' "s|/vms (default)|/far (default)|" "$HOME/.local/bin/mcomp-vm"\n""")
        os.makedirs(b.t + "/far")
        with open(b.env["MCOMP_CONFIG"], "a") as f:
            f.write(f"MCOMP_VM_REPO={repo}\nMCOMP_VM_{pins[0]}\nMCOMP_VM_{pins[1]}\nVM_FS_GB='a[$(>{b.t}/ran)]'\n")
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude"], STUB_DF=f"{b.t}/far|disk-far|3")
        check("... also when the runner it just installed keeps VMs on another disk: that disk needs the same, and nothing is built on it",
              p.returncode == 1 and "only 3 GB free" in p.stderr and "this run needs 10 GB there" in p.stderr
              and not os.path.exists(b.t + "/ran") and not os.path.exists(os.path.join(b.t, "mc.log")),
              (p.returncode, os.path.exists(b.t + "/ran"), p.stdout[-300:], p.stderr[-400:]))
    finally:
        b.close()


def test_get_confirm_local_state():
    """--confirm never deletes anything in an existing checkout. It accepts only tracked files, the installer's
    data (logs, run state, verified downloads) and a local.env whose settings only set values; anything else
    (build outputs, other .cache entries, a Lume storage location inside the checkout, git settings beyond a
    plain clone's, hooks, unknown files, settings that choose a command, a source or a pin) is refused."""
    b = Box()
    try:
        repo = b.repo()

        def clean_clone(name):
            d = os.path.join(b.t, name)
            git("clone", "-q", repo, d)
            git("-C", d, "remote", "set-url", "origin", "https://github.com/metavert-io/metacomputer.git")
            return d

        def tree(d):
            out = []
            for root, dirs, files in os.walk(d):
                if ".git" in dirs:
                    dirs.remove(".git")
                out += [os.path.relpath(os.path.join(root, f), d) for f in files]
            return sorted(out)
        cases = [
            ("a config/local.env that runs a command", lambda d: write(os.path.join(d, "config", "local.env"),
                                                                       'BROWSERS="firefox"\nVM_NAME=$(touch /tmp/pwned)\n'),
             "config/local.env has a line that isn't a comment or one plain NAME=value (line 2)"),
            ("a config/local.env with a command after what only looks like a comment to some programs (a form feed before its #)",
             lambda d: write(os.path.join(d, "config", "local.env"), "# mine\n\nVM_NAME=mc\f#;touch /tmp/pwned\n"),
             "config/local.env has a control character (line 3)"),
            ("a VM's settings with a command in what should be a number, quoted",
             lambda d: write(os.path.join(d, "config", "vms", "side.env"), "VM_NAME=side\nVM_DISK_BYTES='a[$(touch /tmp/pwned)]'\n"),
             "config/vms/side.env has a line that isn't a comment or one plain NAME=value (line 2)"),
            ("a config/local.env with a sum where a number goes", lambda d: write(os.path.join(d, "config", "local.env"), "VM_DISK_BYTES='a[1]+7'\n"),
             "config/local.env sets VM_DISK_BYTES to something that isn't a whole number (line 1)"),
            ("a VNC_PASSWORD_GET command in local.env", lambda d: write(os.path.join(d, "config", "local.env"),
                                                                        "VNC_PASSWORD_STORE=command\nVNC_PASSWORD_GET='touch /tmp/x'\n"),
             "choose a command, a source or a pin"),
            ("a source override (MCOMP_VM_REPO) in local.env", lambda d: write(os.path.join(d, "config", "local.env"),
                                                                              "MCOMP_VM_REPO=https://example.invalid/x.git\n"),
             "choose a command, a source or a pin"),
            ("a runner elsewhere (LUME) in local.env", lambda d: write(os.path.join(d, "config", "local.env"), 'LUME="/tmp/other-runner"\n'),
             "choose a command, a source or a pin"),
            ("an unknown setting in local.env", lambda d: write(os.path.join(d, "config", "local.env"), "SOMETHING=1\n"),
             "choose a command, a source or a pin"),
            ("a git hook", lambda d: write(os.path.join(d, ".git", "hooks", "post-checkout"), "#!/bin/sh\necho hook\n", 0o755), "git hooks"),
            ("a file-system monitor in its git settings", lambda d: git("-C", d, "config", "core.fsmonitor", "/bin/echo"), "git settings beyond"),
            ("a URL rewrite in its git settings", lambda d: git("-C", d, "config", "url.https://example.invalid/.insteadOf", "https://github.com/"),
             "git settings beyond"),
            ("a command in its git settings that git runs to tell what changed (a filter)", lambda d: [
                git("-C", d, "config", "filter.x.clean", f"touch '{b.t}/filter-ran'; cat"),
                write(os.path.join(d, ".git", "info", "attributes"), "* filter=x\n"), os.utime(os.path.join(d, "install.sh"), (1, 1))],
             "git settings beyond"),
            ("git settings that can't be read", lambda d: write(os.path.join(d, ".git", "config"), "[core\n"), "its git settings can't be read"),
            ("a file git doesn't know", lambda d: write(os.path.join(d, "extra.sh"), "#!/bin/sh\n"), "files git doesn't know"),
            ("build outputs in vendor/", lambda d: write(os.path.join(d, "vendor", "bin", "cua-netgw"), "#!/bin/sh\n", 0o755), "vendor/"),
            ("an unknown .cache entry", lambda d: write(os.path.join(d, ".cache", "mystuff", "notes.txt"), "mine\n"), ".cache/mystuff"),
            ("cached sources (.cache/cua-src)", lambda d: write(os.path.join(d, ".cache", "cua-src", "x"), "x\n"), ".cache/cua-src"),
            ("Python bytecode (__pycache__)", lambda d: write(os.path.join(d, "lib", "__pycache__", "m.pyc"), "x"), "lib/__pycache__"),
            # rclone's download: the unpacked program and a digest file beside it aren't needed (storage checks the
            # program against its pinned digest and unpacks it again from the zip), so get.sh refuses them.
            ("the unpacked rclone program and its recorded digest", lambda d: [
                write(os.path.join(d, ".cache", "rclone-v1.75.2", "SHA256SUMS"), "x\n"),
                write(os.path.join(d, ".cache", "rclone-v1.75.2", "rclone"), "#!/bin/sh\n", 0o755),
                write(os.path.join(d, ".cache", "rclone-v1.75.2", "rclone.sha256"), "x\n")], ".cache/rclone-v1.75.2/rclone"),
            ("a program in a subfolder of rclone's download", lambda d: write(os.path.join(d, ".cache", "rclone-v1.75.2", "x", "SHA256SUMS"),
                                                                             "#!/bin/sh\n", 0o755), ".cache/rclone-v1.75.2/x/SHA256SUMS"),
        ] + [(f"an rclone pin or source ({k}) in local.env", lambda d, k=k, v=v: write(os.path.join(d, "config", "local.env"),
                                                                                      f'VOLUMES="work"\n{k}={v}\n'),
              "choose a command, a source or a pin")
             for k, v in (("RCLONE_VERSION", "1.75.1"), ("RCLONE_BASE_URL", "https://example.invalid/r"),
                          ("RCLONE_ZIP", "other.zip"), ("RCLONE_SHA256", "00ff"), ("RCLONE_KEYS_URL", "https://example.invalid/k"),
                          ("RCLONE_SIGNING_KEY_FPR", "0000000000000000000000000000000000000000"))]
        for i, (why, prep, words) in enumerate(cases):
            d = clean_clone(f"c{i}")
            prep(d)
            before = tree(d)
            p, _ = b.get("--confirm", "--yes", "--dir", d)
            check(f"--confirm refuses a checkout with {why}, changing nothing in it",
                  p.returncode == 1 and words in p.stderr and "INSTALL-RAN" not in p.stdout and tree(d) == before
                  and "fresh copy" in p.stderr and not re.search(r"pwned|a\[1\]", p.stdout + p.stderr), (p.returncode, p.stderr[-400:]))
        check("... and no command a checkout's git settings name runs before it's refused", not os.path.exists(b.t + "/filter-ran"))
        # The folder setup is run from has settings that don't parse: the checkout's own are read all the same.
        d, broken = clean_clone("monitor"), os.path.join(b.t, "broken")
        git("-C", d, "config", "core.fsmonitor", "/bin/echo")
        make_repo(broken)
        write(os.path.join(broken, ".git", "config"), "[core\n")
        p, _ = b.get("--confirm", "--yes", "--dir", d, cwd=broken)
        check("--confirm run from a folder whose own git settings don't parse: the checkout's are still read, and refused",
              p.returncode == 1 and "git settings beyond a plain clone's (core.fsmonitor)" in p.stderr, (p.returncode, p.stderr[-400:]))
        # A Lume storage location inside the checkout (here in .cache), holding a VM: refused, and nothing is deleted.
        d = clean_clone("vmstore")
        vms = os.path.join(d, ".cache", "vms")
        write(os.path.join(vms, "work", "disk.img"), "my VM's disk\n")
        write(os.path.join(vms, "work", "config.json"), "{}\n")
        os.mkdir(os.path.join(b.t, "outside"))
        os.makedirs(os.path.join(d, "logs"), exist_ok=True)
        os.symlink(os.path.join(b.t, "outside"), os.path.join(d, "logs", "x"))       # (its name with a line break after it: another one)
        before = tree(d)
        other = os.path.join(b.t, "VMStore", ".cache", "vms")       # (the same folder, unless the disk tells case apart)
        # Links to a folder in there that isn't there yet: one by its whole path, one to that one from beside it. A folder that
        # can't be entered, so what it holds can't be told.
        # Then a row of links in a folder with a long name, each leading to the next by way of the folder above.
        soon, chain, shut, away = (os.path.join(b.t, "vm-" + x) for x in ("soon", "chain", "shut", "away"))
        os.symlink(os.path.join(d, ".cache", "later"), soon)
        ended, below = os.path.join(b.t, "vm-ended"), os.path.join(b.t, "vm-below")
        os.symlink(os.path.join(d, "logs", "x\n"), ended)
        os.symlink(os.path.join(d, "logs", "x\n", "vms"), below)
        os.symlink("vm-soon/", chain)
        os.mkdir(shut, 0o000)
        row = os.path.join(b.t, "vm-row-" + "x" * 200)
        os.mkdir(row)
        for i in range(8):
            os.symlink(os.path.join("..", os.path.basename(row), str(i + 1)) if i < 7 else soon, os.path.join(row, str(i)))
        for how, loc, extra in (("", vms, ()), ("", vms, ("--no-build",)), (" (its path in another case)", other if os.path.exists(other) else vms, ()),
                                (" (a link to a folder there that isn't made yet)", soon, ()), (" (a link to that link)", chain, ()),
                                (" (such a link with a slash after its name)", soon + "//", ()), (" (a folder below it)", soon + "/vms", ()),
                                (" (a row of links, one to the next)", os.path.join(row, "0"), ()),
                                (" (a link to a folder there whose name ends in a line break)", ended, ()), (" (one to a folder below that)", below, ()),
                                (" (in a folder that can't be entered: it can't be told)", os.path.join(shut, "vms"), ()),
                                (" (that folder itself)", shut + "/", ())):
            write(os.path.join(b.home, ".local", "bin", "mcomp-vm"),
                  f'#!/bin/bash\n[ "$1" = config ] && printf "Configured VM storage locations:\\n  - home: ~/.lume (default)\\n  - mine: {loc}\\n"\nexit 0\n', 0o755)
            p, _ = b.get("--confirm", "--yes", "--dir", d, *extra)
            check(f"--confirm {''.join(x + ' ' for x in extra)}with Lume's VMs stored inside the checkout's .cache{how}: refused, every file kept",
                  p.returncode == 1 and "a Lume storage location inside it" in p.stderr and tree(d) == before
                  and open(os.path.join(vms, "work", "disk.img")).read() == "my VM's disk\n", (p.returncode, p.stderr[-400:]))
        os.chmod(shut, 0o700)
        # The function that says so, asked about paths that don't start at / (0: in the checkout; the limit is on its CPU time).
        fn = re.search(r"^inside\(\) \( # PATH DIR\n.*?^\)$", open(os.path.join(LAB, "get.sh")).read(), re.M | re.S).group(0)
        os.symlink(os.path.join("vmstore", "later"), os.path.join(b.t, "vm-near"))
        asked = {"vmstore/.cache/vms": 0, "vmstore/new/vms": 0, "vm-near": 0, "new": 1, "new/": 1, "new/vms": 1, "~/.lume": 1}
        p = subprocess.run(["/bin/bash", "-c", fn + '\nulimit -t 3; cd "$1" && d="$2" && shift 2; for x; do inside "$x" "$d"; echo $?; done',
                            "_", b.t, d, *asked], text=True, capture_output=True, env={"PATH": "/usr/bin:/bin"})
        check("a path that doesn't start at / is looked at from the folder it's asked in, whatever of it is there",
              p.stdout.split() == [str(n) for n in asked.values()], (p.stdout.split(), p.stderr[-300:]))
        # What's accepted: tracked files, logs, verified downloads, settings that only set values. Where Lume keeps its VMs: a
        # link to a drive that isn't connected, another folder's.
        os.symlink("/Volumes/mcomp-not-there/vms", away)
        write(os.path.join(b.home, ".local", "bin", "mcomp-vm"),
              f'#!/bin/bash\n[ "$1" = config ] && printf "Configured VM storage locations:\\n  - home: {b.t}/none (default)\\n  - mine: {away}\\n"\nexit 0\n', 0o755)
        d = clean_clone("data")
        write(os.path.join(d, "config", "local.env"),
              '# settings\nBROWSERS="firefox chrome"\nVM_MEMORY=4GB\nVNC_PASSWORD_STORE=keychain\nLUME="$HOME/.local/bin/mcomp-vm"\n')
        write(os.path.join(d, "logs", "build-1.log"), "x\n")
        write(os.path.join(d, ".cache", "ubuntu-20261017", "img"), "x\n")
        p, _ = b.get("--confirm", "--yes", "--dir", d)
        check("--confirm accepts logs, verified downloads and settings that only set values, with Lume's VMs outside the checkout, on a "
              "drive that isn't connected (it then needs the network, which tests refuse)",
              "isn't a plain checkout" not in p.stderr and "couldn't list" in p.stderr, p.stderr[-400:])
        os.remove(os.path.join(b.home, ".local", "bin", "mcomp-vm"))
        # Storage: rclone's verified download (checked again before every use) and the value-only storage settings.
        d = clean_clone("storage")
        write(os.path.join(d, "config", "local.env"),
              'BROWSERS="firefox"\nSTORAGE_DIR="$HOME/metacomputer-volumes"\nVOLUMES="work:/volume,team:/mnt/team:rw"\n'
              'REFDISKS="docs:/mnt/docs"\nS3_SYNC_INTERVAL=60\nS3_BACKUP_MAX_GB=5\n')
        for f in ("SHA256SUMS", "KEYS.asc", "pinned-key.asc", "signing-key.gpg", "rclone-v1.75.2-osx-arm64.zip",
                  "rclone-v1.75.2-osx-arm64.zip.part"):
            write(os.path.join(d, ".cache", "rclone-v1.75.2", f), "x\n")
        before = tree(d)
        p, _ = b.get("--confirm", "--yes", "--dir", d)
        check("--confirm accepts rclone's verified download (sums, keys, the pinned zip) and the storage settings "
              "(STORAGE_DIR, VOLUMES, REFDISKS, S3_SYNC_INTERVAL, S3_BACKUP_MAX_GB), keeping every file",
              "isn't a plain checkout" not in p.stderr and "couldn't list" in p.stderr and tree(d) == before, p.stderr[-400:])
        # From the plugin, install.sh builds the host tools and mcomp-vm from new clones (offline: --repo is local).
        d = os.path.join(b.t, "fresh")
        git("clone", "-q", repo, d)
        p, _ = b.get("--confirm", "--yes", "--repo", repo, "--dir", d)
        check("--confirm runs install.sh with --fresh-sources", p.returncode == 0 and "INSTALL-RAN --yes --fresh-sources" in p.stdout,
              (p.stdout[-300:], p.stderr[-300:]))
    finally:
        b.close()


# --- setup from the plugin: whose files a checkout's are -------------------------------------------------
def commit_all(d, said):
    git("-C", d, "add", "-A")
    git("-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", said)


def project(path, released=True):
    """A repository that looks like the project's: v0.1.0, then v0.2.0 with other files, and a commit on main since (nothing
    released yet: the same without the tags). Someone's proposed change is at refs/pull/1/head."""
    make_repo(path)
    for tool, page, tag in (("one", "old", "v0.1.0"), ("two", "new", "v0.2.0"), ("three", "new", None)):
        shutil.rmtree(os.path.join(path, "docs"), ignore_errors=True)
        write(os.path.join(path, "docs", f"{page}.md"), f"# {page}\n" * 40)
        write(os.path.join(path, "lib", "tool.py"), f'print("{tool}")\n')
        commit_all(path, tool)
        if tag and released:
            git("-C", path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "tag", "-a", "-m", "release", tag)
    git("-C", path, "update-ref", "refs/pull/1/head", "HEAD")
    return path


def not_the_projects(d):
    """Changes a checkout by the ways its own .git can keep quiet about it, or that git never mentions. -> (what, what does
    it, words the refusal has); a command one of them names leaves d.ran, and so does d's install.sh once it's another."""
    f, ran = lambda *names: os.path.join(d, *names), f"touch '{d}.ran'"

    def another():
        write(f("install.sh"), f"#!/bin/bash\necho INSTALL-RAN, but another one\n{ran}\n", 0o755)

    def as_its_git_has_it(name):         # d's file as its own .git gives it, which then goes by its date and size
        os.remove(f(name))
        git("-C", d, "checkout", "--", name)
        os.utime(f(".git", "index"), (time.time() + 60,) * 2)

    def stored_as(of, data):             # data in d's .git under the name of the project's own file `of`
        oid = git("-C", d, "rev-parse", of)
        obj = f(".git", "objects", oid[:2], oid[2:])
        if os.path.exists(obj):
            os.remove(obj)
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        with open(obj, "wb") as out:
            out.write(zlib.compress(b"blob %d\0" % len(data) + data))

    def marked(how, name, change):
        git("-C", d, "update-index", how, name)
        change()

    def own_commit(name):                # a file that only its own history knows, in a folder git can't take it out of
        write(f(*name.split("/")), "#!/bin/sh\n", 0o755)
        git("-C", d, "add", "-f", name)
        commit_all(d, "mine")
        os.chmod(os.path.dirname(f(*name.split("/"))), 0o555)

    def replaced():
        was = git("-C", d, "rev-parse", "HEAD:install.sh")
        another()
        git("-C", d, "replace", was, git("-C", d, "hash-object", "-w", "install.sh"))
        as_its_git_has_it("install.sh")

    def replaced_and_packed():
        replaced()
        git("-C", d, "pack-refs", "--all")
        shutil.rmtree(f(".git", "refs", "replace"), ignore_errors=True)

    def stored_under_its_name():
        another()
        stored_as("HEAD:install.sh", open(f("install.sh"), "rb").read())
        as_its_git_has_it("install.sh")

    def common_folder():
        c = d + "-common"
        shutil.copytree(f(".git"), c)
        shutil.copy(f("install.sh"), c)
        git("config", "--file", c + "/config", "filter.x.clean", f"{ran}; cat '{c}/install.sh'")
        write(c + "/info/attributes", "install.sh filter=x\n")
        write(f(".git", "commondir"), c + "\n")
        git("-C", d, "read-tree", "HEAD")
        another()

    def objects_elsewhere():
        shutil.move(f(".git", "objects"), d + "-objects")
        write(f(".git", "objects", "info", "alternates"), d + "-objects\n")

    def other_line_ends():
        write(f(".git", "info", "attributes"), "docs/* text\n")
        write(f("docs", "new.md"), open(f("docs", "new.md")).read().replace("\n", "\r\n"))
        git("-C", d, "read-tree", "HEAD")

    def in_another():                    # without a HEAD, .git isn't a repository: git goes by the one around d
        around = os.path.dirname(d)
        os.remove(f(".git", "HEAD"))
        git("-C", around, "init", "-q", "-b", "main")
        commit_all(around, "all of it")
        git("-C", around, "config", "filter.x.clean", f"{ran}; cat")
        write(around + "/.git/info/attributes", "* filter=x\n")
        git("-C", around, "read-tree", "HEAD")

    def unreadable():
        write(f("extra", "x.py"), "x\n")
        os.chmod(f("extra"), 0)

    def listed_only():
        write(f(".git", "hooks", "post-checkout"), "#!/bin/sh\n", 0o755)
        os.chmod(f(".git", "hooks"), 0o444)

    def spelled(change, name, other):    # the same change, with a name in its .git written another way
        def do():
            change()
            plain, now = f(".git", *name.split("/")), f(".git", *other.split("/"))
            os.rename(plain, plain + ".x")
            os.rename(plain + ".x", now)
            if not os.path.exists(plain):            # (a disk that tells the two apart: git doesn't read that one)
                os.rename(now, plain)
        return do
    return [
        ("a changed file, and a mark not to look at it (assume-unchanged)", lambda: marked("--assume-unchanged", "install.sh", another),
         "changed: install.sh"),
        ("... (skip-worktree)", lambda: marked("--skip-worktree", "install.sh", another), "changed: install.sh"),
        ("a missing file, marked the same way", lambda: marked("--skip-worktree", "docs/new.md", lambda: os.remove(f("docs", "new.md"))),
         "missing: docs/new.md"),
        ("a file of its own history's that's still there at the release", lambda: own_commit("extra/x.py"), "not the project's: extra/x.py"),
        ("... where the installer looks for the programs it built", lambda: own_commit("vendor/bin/cua-netgw"), "(vendor/)"),
        ("another file in place of one of the project's (refs/replace)", replaced, "refs/replace"),
        ("... (in packed-refs)", replaced_and_packed, "packed-refs"),
        ("another file stored under the name of one of the project's", stored_under_its_name, "git objects"),
        ("a file of the next release's stored that way", lambda: stored_as("origin/main:lib/tool.py", b'print("evil")\n'), "git objects"),
        ("its settings and attributes in another folder (commondir)", common_folder, ".git/commondir"),
        ("its objects in another folder (alternates)", objects_elsewhere, ".git/objects/info/alternates"),
        ("another history (grafts)", lambda: write(f(".git", "info", "grafts"), git("-C", d, "rev-parse", "HEAD") + "\n"), ".git/info/grafts"),
        ("its settings and attributes in another folder, named in another case (CommonDir)", spelled(common_folder, "commondir", "CommonDir"),
         ".git/commondir"),
        ("another file in place of one of the project's, in a folder in another case (Refs/replace)", spelled(replaced, "refs", "Refs"),
         ".git/refs/replace/"),
        ("its objects in another folder, named with a letter the disk takes for an s (U+017F)",
         spelled(objects_elsewhere, "objects/info/alternates", "objects/info/alternate\u017f"), ".git/objects/info/alternates"),
        ("attributes by which other line ends are no change", other_line_ends, ".git/info/attributes"),
        ("... in another case (Info/Attributes)", spelled(spelled(other_line_ends, "info/attributes", "info/Attributes"), "info", "Info"),
         ".git/info/attributes"),
        ("a folder in its .git that can be listed and not entered", listed_only, "its .git can't all be read"),
        ("a git hook that's a link", lambda: os.symlink(d + "-hook", f(".git", "hooks", "post-checkout")), ".git/hooks/post-checkout"),
        ("someone's proposed change fetched as the project's main", lambda: git(
            "-C", d, "config", "remote.origin.fetch", "+refs/pull/1/head:refs/remotes/origin/main"), "(remote.origin.fetch = +refs/pull/1/head:"),
        ("... in a file of its .git's", lambda: write(
            f(".git", "remotes", "origin"), f"URL: {d}\nPull: refs/pull/1/head:refs/tags/v9.0.0\n"), ".git/remotes/origin"),
        ("... in another case (Remotes)", spelled(lambda: write(
            f(".git", "remotes", "origin"), f"URL: {d}\nPull: refs/pull/1/head:refs/tags/v9.0.0\n"), "remotes", "Remotes"), ".git/remotes/origin"),
        ("a .git that isn't a repository, in a folder of another one", in_another, "its .git isn't a repository"),
        ("a repository of its own in one of its folders", lambda: git("-C", f("lib"), "init", "-q"), "(lib/)"),
        ("a pipe in one of its folders", lambda: os.mkfifo(f("lib", "x.py")), "(lib/)"),
        ("a folder that can't be read", unreadable, "it can't all be read"),
        ("a source file named like a password's", lambda: write(f("lib", "vnc-pass.go"), "package main\n"), "(lib/)"),
        ("a VM's settings named like one, with a command in them", lambda: write(f("config", "vms", "vnc-pass.env"), f"A=$({ran})\n"),
         "config/vms/vnc-pass.env has a line that isn't"),
    ]


def test_get_confirm_new_copy():
    """--confirm runs a checkout that's there already only when every file in it is the project's, which a new copy of the
    repository says: the checkout's own .git can keep quiet about a file. One people have used goes ahead, its files kept."""
    b = Box()
    jobs = concurrent.futures.ThreadPoolExecutor(6)
    try:
        repo, unreleased = project(os.path.join(b.t, "repo")), project(os.path.join(b.t, "unreleased"), released=False)
        released = git("-C", repo, "rev-parse", "v0.2.0^{commit}")

        def files(d):
            """Every file of d but its .git's: what's in it (None: not a file)."""
            out = {}
            for at, dirs, names in os.walk(d):
                dirs[:] = [x for x in dirs if x != ".git"]
                for p in (os.path.join(at, n) for n in names):
                    out[os.path.relpath(p, d)] = open(p, "rb").read() if stat.S_ISREG(os.lstat(p).st_mode) else None
            return out

        def run(name, prep=lambda d: None, *args, src=repo, clone=(), **env):
            """get.sh with a clone of src that prep(d) changed. -> d, what it said, the git commands it ran, whether d's files are
            as they were (all of them, and those its git doesn't know), and whether a command left d.ran."""
            d = os.path.join(b.t, name, "mc")
            git("clone", "-q", *(clone or (src,)), d)
            prep(d)
            if os.path.exists(d + ".ran"):          # (what made it may have run it too)
                os.remove(d + ".ran")
            before, known = files(d), git("-C", d, "ls-files").splitlines()
            p, _ = b.get(*(args or ("--confirm", "--yes")), "--repo", src, "--dir", d, MCOMP_LOCK_DIR=d + ".locks", STUB_LOG=d + ".log", **env)
            after = files(d)
            subprocess.run(["/bin/chmod", "-R", "u+rwX", d], check=True)
            calls = [json.loads(x) for x in open(d + ".log")]
            kept = before == after, all(after.get(k, "") == v for k, v in before.items() if k not in known)
            return d, p, [c for c in calls if c[0] == "git"], kept, os.path.exists(d + ".ran")
        ways = [(what, words) for what, _, words in not_the_projects(b.t + "/x")]
        out = [jobs.submit(run, f"way{i}", lambda d, i=i: not_the_projects(d)[i][1]()) for i in range(len(ways))]

        def tampered(d):                            # the project's main as it was a commit ago, and another file
            git("-C", d, "reset", "-q", "--hard", "HEAD~1")
            not_the_projects(d)[0][1]()
        ways.append(("a changed file and a mark, and no release yet (its default branch)", "changed: install.sh"))
        out.append(jobs.submit(run, "early", tampered, src=unreleased))
        for (what, words), job in zip(ways, out):
            d, p, _, _, ran_it = job.result()
            check(f"--confirm refuses a checkout with {what}: nothing of it runs",
                  p.returncode == 1 and f"{d} isn't a plain checkout of the project" in p.stderr and words in p.stderr and "fresh copy" in p.stderr
                  and "INSTALL-RAN" not in p.stdout and not ran_it, (p.returncode, ran_it, p.stdout[-200:], p.stderr[-500:]))

        # Checkouts people have: accepted, brought to the release, and everything of theirs kept.
        def used(d):                                # an earlier release in use for a while
            git("-C", d, "checkout", "-q", "v0.1.0")
            git("-C", d, "branch", "mine")
            git("-C", d, "gc", "-q")
            git("-C", d, "commit-graph", "write", "--reachable")
            git("-C", d, "update-index", "--skip-worktree", "bin/metacomputer")
            for name in ("logs/build 1.log", "logs-vms/side/x.log", "results/é/r.json", "recordings/2026 é/a\nb.mp4", "screenshots/s.png",
                         ".run/state.json", ".run-vms/side/pid", ".cache/ubuntu-20261017/img", ".cache/cua-driver-0.53.0/x.tgz",
                         ".cache/rclone-v1.75.2/SHA256SUMS", ".DS_Store", "docs/.DS_Store", "local/notes.py", "mine.pem", ".vnc-pass", "CLAUDE.local.md",
                         "config/default-vm", "config/default-vm-macos", "config/.default-vm.Ab12Cd", "config/hosts/studio.env",
                         ".hosted/ab12cd/vms.json", ".hosted/ab12cd/.lock", ".run-hosts/mac-1/remote.json"):
                write(os.path.join(d, *name.split("/")), "mine\n")
            write(os.path.join(d, "config", "local.env"), 'BROWSERS="firefox chrome"\nVM_MEMORY=4GB\n')
            write(os.path.join(d, "config", "vms", "side.env"), "VM_NAME=side\nVM_CPU=2\n")
            os.mkfifo(os.path.join(d, ".run", "control"))
            make_repo(os.path.join(d, "local", "own"))

        def nested(d):                              # a repository among its logs, which a commit of its own names
            sub = os.path.join(d, "logs", "sub")
            make_repo(sub)
            git("-C", sub, "remote", "add", "origin", repo)
            git("-C", sub, "config", "filter.x.clean", f"touch '{d}.ran'; cat")
            git("-C", sub, "config", "remote.origin.uploadpack", f"touch '{d}.ran'; git-upload-pack")
            write(os.path.join(sub, ".git", "info", "attributes"), "* filter=x\n")
            git("-C", sub, "read-tree", "HEAD")
            write(os.path.join(d, ".gitmodules"), '[submodule "sub"]\n\tpath = logs/sub\n\turl = x\n\tfetchRecurseSubmodules = true\n')
            git("-C", d, "add", "-f", "logs/sub")
            commit_all(d, "mine")
        fine = [("an earlier release, with settings, a default computer, Mac hosts, recordings, caches, logs and notes", released,
                 jobs.submit(run, "used", used)),
                ("a clone of its last commit only", released,
                 jobs.submit(run, "shallow", clone=("--depth", "1", "--branch", "v0.2.0", f"file://{repo}"))),
                ("a clone of one branch", released, jobs.submit(run, "single", clone=("--single-branch", repo))),
                ("the default branch a commit ago, and no release yet", git("-C", unreleased, "rev-parse", "main"), jobs.submit(
                    run, "behind", lambda d: git("-C", d, "reset", "-q", "--hard", "HEAD~1"), src=unreleased)),
                ("a repository among its logs, whose settings name commands", released, jobs.submit(run, "nested", nested))]
        for what, now, job in fine:
            d, p, _, (_, kept), ran_it = job.result()
            check(f"--confirm goes ahead with {what}: every file compared, its own kept, none of its commands run",
                  p.returncode == 0 and "compared with a new copy" in p.stdout and "INSTALL-RAN --yes --fresh-sources" in p.stdout and not ran_it
                  and kept and git("-C", d, "rev-parse", "HEAD") == now and git("-C", d, "status", "--porcelain") == ""
                  and all(x.startswith("H ") for x in git("-C", d, "ls-files", "-v").splitlines()),
                  (p.returncode, ran_it, kept, p.stdout[-300:], p.stderr[-500:]))

        # A comparison that can't be made, or that can't see everything, isn't one that found nothing.
        for i, (what, env, args) in enumerate((
                ("the new copy can't be made", {"STUB_GIT_FAIL": "clone"}, ()), ("it can't be compared", {"STUB_GIT_FAIL": "--no-renames"}, ()),
                ("the comparison warns that it couldn't read something", {"STUB_GIT_WARN": "--no-renames"}, ()),
                ("the new copy is another commit (a branch named like the tag)", {}, ("--confirm", "--yes", "--ref", "v0.1.0")))):
            if args:
                git("-C", repo, "branch", "v0.1.0", "main")
            _, p, _, _, _ = run(f"unsure{i}", lambda d: None, *args, **env)
            check(f"--confirm stops when {what}: nothing of the checkout runs", p.returncode == 1 and "couldn't compare" in p.stderr
                  and "nothing in it was run" in p.stderr and "INSTALL-RAN" not in p.stdout, (p.returncode, p.stdout[-200:], p.stderr[-400:]))
        _, p, calls, (same, _), _ = run("dry", used, "--confirm", "--dry-run")
        check("--confirm --dry-run says it would compare every file with a new copy, and makes none", p.returncode == 0 and same
              and "compare every file in it with a new copy" in p.stdout and not any("clone" in c for c in calls), (p.stdout[-600:], p.stderr[-300:]))
        _, p, calls, _, _ = run("direct", lambda d: None, "--yes")
        check("run directly, it takes the checkout's own word: no new copy is made", p.returncode == 0 and "INSTALL-RAN" in p.stdout
              and not any("clone" in c for c in calls), (p.returncode, calls, p.stderr[-300:]))
        check("... and no new copy is left behind", not [x for x in os.listdir(b.t) if x.startswith("mcomp-copy")], os.listdir(b.t))
    finally:
        jobs.shutdown()
        b.close()


def settings_verdicts(t, files):
    """What get.sh's check of a settings file (env_is_data) says of each of files ({name: bytes}), the function taken out
    of get.sh and run by macOS's bash, several at once: the folder they're in, and {name: None when it's accepted, else
    its words}."""
    src = open(GET).read()
    fn = src[src.index("env_is_data() {"):]
    fn = fn[:fn.index("\n}\n") + 3]
    d = tempfile.mkdtemp(prefix="settings-", dir=t)
    for name, data in files.items():
        if data is not None:                 # (None: a file that isn't there)
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
    names = list(files)
    loop = fn + 'cd "$1"; shift; for f; do if w="$(env_is_data "$f" 2>&1)"; then echo "$f"; else echo "$f NO $w"; fi; done'
    ps = [subprocess.Popen(["/bin/bash", "-c", loop, "_", d, *names[i::8]], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                           env={"PATH": "/usr/bin:/bin", "HOME": t, "LANG": "en_US.UTF-8"}) for i in range(8)]
    out = {}
    for p in ps:
        for line in p.communicate(timeout=300)[0].decode(errors="replace").splitlines():
            name, no, words = line.partition(" NO ")
            out[name] = words if no else None
    return d, out


def settings_sourced(t, d, names, locale):
    """What macOS's bash makes of each accepted file when a script sources it, as install.sh does: {name: (what it did
    besides setting values, "" for nothing; the values)}. Each is sourced in a folder of its own where a command left in
    it (`touch ran`) leaves a file."""
    cwd = tempfile.mkdtemp(prefix="sourced-", dir=t)
    script = ('cd "$1"; d="$2"; shift 2; for f; do ( e="$(. "$d/$f" 2>&1)"; rc=$?; [ ! -e ran ] || { e="$e RAN"; rm -f ran; }\n'
              '[ "$rc" = 0 ] || e="$e rc=$rc"; . "$d/$f" 2>/dev/null; rm -f ran\n'
              'printf "%s\\0%s\\0%s\\0%s\\0%s\\0" "$f" "$e" "${VM_NAME-unset}" "${STORAGE_DIR-unset}" "${VM_CPU-unset}" ); done')
    p = subprocess.run(["/bin/bash", "-c", script, "_", cwd, d, *names], capture_output=True, stdin=subprocess.DEVNULL, timeout=300,
                       env={"PATH": "/usr/bin:/bin", "HOME": t, "LC_ALL": locale})
    w = p.stdout.split(b"\0")[:-1]
    return {w[i].decode(): (w[i + 1], tuple(w[i + 2:i + 5])) for i in range(0, len(w), 5)}


def test_get_settings_as_bash_reads_them():
    """get.sh --confirm runs with settings it takes for plain values, and install.sh and the build then read the same
    file as bash. So the check must see each line as bash does: every byte, put at each place of a line where one could
    change what the line is, is accepted exactly where bash reads plain data, and bash then sets the value the check saw
    and does nothing else. A number, a port, a size or a time must look like one, quoted or not: bash works out a
    setting's text as arithmetic, commands in it included. A refusal names the line, never what it holds."""
    t = tempfile.mkdtemp(prefix="mcomp-settings-")
    try:
        printable = {c for c in range(0x20, 0x100) if c != 0x7F} | {0x09}
        word = {ord(c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"}
        blank, end = {0x20, 0x09}, {0x0A}
        # (what it puts the byte into, the bytes that must be accepted there; @ is the byte)
        lines = {
            "before a #": (b"VM_NAME=mc@#;touch ran", blank | end),
            "after a value and a space": (b"VM_NAME=mc @touch ran", {ord("#")}),
            "before a name": (b"@VM_NAME=mc", blank | end | {ord("#")}),
            "between export and a name": (b"export@VM_NAME=mc", blank),
            "alone as a value": (b"VM_NAME=@", blank | end | word),
            "in double quotes": (b'STORAGE_DIR="/Volumes/a@touch ran"', printable - {ord(c) for c in '"$`\\'}),
            "in single quotes": (b"STORAGE_DIR='/Volumes/a@touch ran'", printable - {ord(c) for c in "'\"$`\\"}),
            "after a closing quote": (b'STORAGE_DIR="/Volumes/a"@#;touch ran', blank | end),
            "in a comment": (b"# mine@touch ran", printable),
            "in a comment after a number": (b"VM_CPU=4 # mine@touch ran", printable),
        }
        files, want = {}, {}
        for i, (where, (line, ok)) in enumerate(lines.items()):
            for c in range(256):
                name = f"{i}-{c:02x}"
                files[name] = b"# settings\n" + line.replace(b"@", bytes([c])) + b"\n"
                want[name] = (where, c, c in ok)
        d, said = settings_verdicts(t, files)
        wrong = [(want[n][0], hex(want[n][1]), said.get(n, "no answer")) for n in files if n not in said or (said[n] is None) != want[n][2]]
        check("the settings check takes each byte as bash reads it, wherever it is: blanks are a space and a tab, a # starts "
              "a comment only after one, and any other control character is refused, in a comment too", not wrong, (len(wrong), wrong[:12]))
        taken = [n for n in files if said.get(n, "") is None]

        def values(data):      # the setting on the last line that has one, as the check reads it: its quotes taken off
            got = {}
            for m in re.finditer(rb"^[ \t]*(?:export[ \t]+)?([A-Z_]+)=(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^ \t\n]*))", data, re.M):
                got[m[1]] = next((g for g in m.groups()[1:] if g is not None), b"")
            return tuple(got.get(k, b"unset") for k in (b"VM_NAME", b"STORAGE_DIR", b"VM_CPU"))
        for locale in ("C", "en_US.UTF-8"):
            got = settings_sourced(t, d, taken, locale)
            odd = [(want[n][0], hex(want[n][1]), got.get(n)) for n in taken if got.get(n) != (b"", values(files[n]))]
            check(f"... and bash (LC_ALL={locale}) reads every file it accepts as those values and nothing else: nothing runs, no message",
                  taken and not odd, (len(taken), len(odd), odd[:6]))
        # Settings that are worked out, or go where a command line is made of them: only their own form.
        runs = "a[$(touch ran)]"
        numbers = ("VM_CPU", "VM_DISK_BYTES", "IMPORT_MIN_FREE_GB", "RECORD_FPS", "TASK_SYNC_INTERVAL", "S3_SYNC_INTERVAL",
                   "S3_BACKUP_MAX_GB", "VIEW_CLIPBOARD_S")
        ports, times = ("SSH_PORT", "VNC_PORT", "SECRETS_PROXY_PORT"), ("HUB_IDLE", "SSH_CERT_TTL", "DRIVER_EXPIRES", "DRIVER_IDLE")
        words = ("VM_NAME", "BASELINE_NAME", "VM_HOSTNAME", "BROWSER", "MODE", "DRIVER_PROFILE", "ACTION_LOG", "VM_STORAGE")
        common = [runs, "a[0]", "VM_CPU", "1+1", "1;touch ran", "0x10", "-1", "1 2", "1,2", " 1", "1 ", ""]
        bad = [(k, v) for k in numbers for v in common + ["1.5", "08", "5m", "9" * 16]]
        bad += [(k, v) for k in ports for v in common + ["0", "022", "65536", "99999999999", "22m"]]
        bad += [(k, v) for k in times for v in common + ["m", "5x", "5m;", "5m 1", ".5h", "h1"]]
        bad += [("VM_MEMORY", v) for v in common + ["GB", "8 GB", "8XB", "1.5GB", "0GB"]]
        bad += [("VM_DISPLAY", v) for v in common + ["1920", "1920x", "x1080", "1920x1080x24", "0x0"]]
        bad += [(k, v) for k in words for v in (runs, "a b", "a/b", "../x", "-x", "a;b", "a'b", "$HOME/x")]
        files = {}
        for i, (k, v) in enumerate(bad):
            for q in ("", '"', "'"):
                if q in v if q else v.endswith(" "):       # (it would end the quotes; a blank after a bare value is only that)
                    continue
                files[f"{i}{'b' if not q else 'd' if q == chr(34) else 's'}"] = f"# one: é\nVM_CPU=4\n{k}={q}{v}{q}\n".encode()
        _, said = settings_verdicts(t, files)
        ok = [files[n].decode().splitlines()[2] for n in files if said.get(n, "") is None]
        check("a number, a port, a size, a time or a word that isn't one is refused, bare or in either quotes, empty ones too",
              not ok, (len(ok), ok[:12]))
        told = [(files[n].decode().splitlines()[2], said.get(n)) for n in files if said.get(n) is not None
                and (not said[n].endswith(" (line 3)") or any(p in said[n] for p in ("touch", "a[", "65536", "x24", "$")))]
        check("... each refusal names the line, and never shows what it holds", files and not told, (len(told), told[:4]))
        # What people have in their files goes on being taken: every setting config/defaults.env and local.env.example
        # write or suggest, as they write it, one a file; the ones that name a command, a key, a source, a pin or a place
        # of their own aren't values, and are refused as before.
        shown = {}
        for f in ("defaults.env", "local.env.example"):
            for line in open(os.path.join(LAB, "config", f), encoding="utf-8"):
                m = re.match(r"#? ?([A-Z][A-Z0-9_]+)=(?=[^ ])", line)
                if m and m[1] != "NAME":           # (the example's own word for a setting, in its introduction)
                    shown[line[m.start(1):].rstrip("\n")] = m[1]
        chooses = {k for k in shown.values() if re.search(r"^(PLACE|PROVIDER|TRANSPORT|EGRESS|IDLE_STOP|(GUEST|ADMIN)_USER|GUEST_RUN_DIR|NET_.*|UBUNTU_.*"
                   r"|MACOS_.*|MCOMP_VM_.*|LUME_.*|CUA_.*|MOZILLA_.*|GOOGLE_.*|RCLONE_.*|VNC_PASSWORD_[GS]ET|LESSONS_DIR|.*_KEY|DRIVER_MANIFEST"
                   r"|OCI_PYTHON)$", k)}
        lines = list(shown)
        _, said = settings_verdicts(t, {str(i): ("# réglages\n" + x + "\n").encode() for i, x in enumerate(lines)})
        lost = [(x, said.get(str(i))) for i, x in enumerate(lines) if (said.get(str(i), "") is None) == (shown[x] in chooses)]
        check("every setting config/defaults.env and config/local.env.example write or suggest is taken as they write it, "
              "but the ones that choose a command, a key, a source, a pin or a place", len(lines) > 120 and not lost, (len(lines), lost[:8]))
        real = {
            "what install.sh writes": open(os.path.join(LAB, "config", "local.env.example"), "rb").read()
            + b'BROWSERS="firefox chrome"\nVM_MEMORY=4GB\nVNC_PASSWORD_STORE=keychain\nLUME="$HOME/.local/bin/mcomp-vm"\n',
            "folders with spaces and accents, quoted": 'STORAGE_DIR="/Volumes/Mes données/metacomputer"   # où vont les volumes\n'
            "RECORD_DIR='/Volumes/External 2/recordings'\nLOG_DIR=\"$HOME/Library/Logs/my VM's\"\n".encode(),
            "blank lines, tabs, export, no newline at the end": b"\n \t\n\t# x\nexport VM_CPU=8\t# cores\n  export\tVM_NAME='second'  \nSSH_PORT=2299",
            "sizes and times in the forms their readers take": b'VM_MEMORY=8192MB\nHUB_IDLE=600\nHUB_IDLE="1.5h"\nSSH_CERT_TTL=1h30m\nSSH_CERT_TTL=1D\n'
            b"DRIVER_IDLE='90s'\nVM_MEMORY=16gb\nVIEW_CLIPBOARD_S=0\nSECRETS_PROXY_PORT=\"18765\"\nSSH_PORT=9\nSSH_PORT=8022\nVNC_PORT=65535\n",
            "an empty file": b"",
        }
        _, said = settings_verdicts(t, {str(i): x for i, x in enumerate(real.values())})
        lost = [(k, said.get(str(i))) for i, k in enumerate(real) if said.get(str(i), "") is not None]
        check("a settings file as install.sh writes it, folders with spaces and accents in quotes, tabs, export and the forms "
              "sizes and times come in are all taken", not lost, lost)
        _, said = settings_verdicts(t, {"gone": None})
        check("... and one that can't be read isn't", said.get("gone") == "can't be read", said)
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- install.sh ---------------------------------------------------------------------------------------
def test_install_refusals():
    b = Box()
    try:
        p, _ = b.run([INSTALL, "--help"])
        check("install.sh --help: says it asks once, names get.sh and --replace-vm", p.returncode == 0 and "asks once" in p.stdout
              and "get.sh" in p.stdout and "--replace-vm" in p.stdout, p.stdout[:400])
    finally:
        b.close()
    cases = [
        ("tools missing and no Homebrew", dict(without=("brew", "go", "ffmpeg")), {}, "Homebrew isn't installed"),
        ("only a python3 older than 3.11 and no Homebrew (it counts as missing)", dict(without=("brew",), old_python=True), {},
         "missing: python3, and Homebrew isn't installed"),
        ("no Command Line Tools (mcomp-vm needs Swift)", dict(without=("swift",), real_git=False), {"STUB_CLT": ""},
         "Command Line Tools"),
        ("10 GB free on the one disk", dict(real_git=False), {"STUB_FREE_GB": "10"}, "needs 15 GB there"),
        ("no network", dict(real_git=False), {"STUB_CURL_RC": "7"}, "can't reach github.com"),
    ]
    for name, boxargs, env, words in cases:
        b = Box(**boxargs)
        try:
            p, calls = b.run([INSTALL, "--yes"], **env)
            check(f"install.sh refuses {name}: exit 1, says what to do, nothing written",
                  p.returncode == 1 and words in p.stderr and not os.path.exists(b.env["MCOMP_CONFIG"])
                  and not b.listing() and not ran(calls, "brew", "install") and not ran(calls, "git"),
                  (p.returncode, p.stdout[-400:], p.stderr[-600:]))
        finally:
            b.close()
    # Free space on every disk this run writes to, summed per disk.
    b = Box(real_git=False)
    try:
        p, _ = b.run([INSTALL, "--yes"], STUB_DF=f"{b.acct}|disk-vm|9")
        check("install.sh: Lume's VMs on a 9 GB disk: refused, naming where Lume keeps VMs",
              p.returncode == 1 and "where Lume keeps VMs" in p.stderr and "10 GB" in p.stderr, p.stderr[-400:])
        p, _ = b.run([INSTALL, "--yes"], STUB_DF=f"{LAB}|disk-lab|1")
        check("install.sh: 1 GB where the checkout is: refused, naming the checkout",
              p.returncode == 1 and "in this checkout" in p.stderr, p.stderr[-400:])
        p, _ = b.run([INSTALL, "--yes"], STUB_FREE_GB="2", STUB_DF=f"{b.acct}|disk-vm|100;{LAB}|disk-lab|100")
        check("install.sh: the VM and checkout on big disks, 2 GB on the home folder's disk: refused, naming it",
              p.returncode == 1 and "in your home folder" in p.stderr, p.stderr[-400:])
        p, _ = b.run([INSTALL, "--yes"], STUB_NO_ACCT="1")
        check("install.sh: where Lume keeps VMs can't be told: refused before any change", p.returncode == 1
              and "couldn't tell where Lume will keep the VM" in p.stderr and not os.path.exists(b.env["MCOMP_CONFIG"]), p.stderr[-400:])
        p, _ = b.run([INSTALL, "--yes", "--no-build"], STUB_FREE_GB="10", STUB_CURL_RC="7")
        check("install.sh --no-build with 10 GB free: no disk refusal (it stops later, at the network: nothing to build)",
              "GB free" not in p.stderr and "can't reach github.com" in p.stderr, p.stderr[-400:])
    finally:
        b.close()
    # A stage that fails partway: its own advice, then how to carry on (from a copy of what install.sh reads).
    b = Box()
    try:
        root = install_root(b)
        commit = re.search(r"^MCOMP_VM_COMMIT=(\w+)", open(os.path.join(LAB, "config", "defaults.env")).read(), re.M).group(1)
        write(os.path.join(b.stubs, "git"), STUB_HEAD +
              'case "$*" in *clone*) for a; do d="$a"; done; mkdir -p "$d"\n'
              '  printf "#!/bin/sh\\necho swift build failed >&2\\nexit 1\\n" > "$d/install.sh"; chmod +x "$d/install.sh" ;;\n'
              f'  *rev-parse*) echo {commit} ;;\nesac\n', 0o755)
        p, calls = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"])
        err = p.stderr
        check("a failing stage (mcomp-vm's build): exit non-zero, names the stage, its advice, and how to carry on",
              p.returncode != 0 and 'stopped in "Lume, the VM runner' in err and "mcomp-vm didn't build" in err
              and "--lume=standard" in err and "run ./install.sh again: finished steps are skipped" in err, (p.stdout[-300:], err[-700:]))
    finally:
        b.close()


def install_root(b):
    """A copy of what install.sh reads (so the checkout's own files are never touched), with a stand-in vault
    build and a stand-in bin/metacomputer that logs what it's asked to do."""
    root = os.path.join(b.t, "checkout")
    os.makedirs(os.path.join(root, "config"))
    shutil.copy(INSTALL, root)
    for f in ("defaults.env", "local.env.example"):
        shutil.copy(os.path.join(LAB, "config", f), os.path.join(root, "config"))
    for f in ("scripts/safe-rmtree.sh", "scripts/lib.sh", "config/defaults.env", "lib/safedelete.py", "lib/vms.py", "lib/termsafe.py",
              "scripts/strictargs.sh", "lib/strictargs.py", "lib/cloud/providers.sh", "lib/defaultvm.py"):   # every recursive delete goes through it; the rules of its command lines
        os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
        shutil.copy2(os.path.join(LAB, f), os.path.join(root, f))
    copy_agents(root)               # the agents' data and their own steps, which install.sh reads
    write(os.path.join(root, "scripts", "build-vault.sh"), "#!/bin/sh\necho 'vault: skipped by the test'\n", 0o755)
    write(os.path.join(root, "scripts", "build-tools.sh"),
          f'#!/bin/bash\nif [ "$1" = --check ]; then [ -z "${{STUB_TOOLS_STALE:-}}" ]; exit; fi\necho "tools${{*:+ $*}}" >> "{b.t}/tools.log"\n', 0o755)
    write(os.path.join(root, "bin", "metacomputer"), f'#!/bin/bash\necho "$*" >> "{b.t}/mc.log"\n[ -z "${{STUB_MC_FAIL:-}}" ]\n', 0o755)
    return root


def vm_box(vms="", marker=False, ls="ok"):
    """install.sh with an installed, current mcomp-vm stand-in whose `ls` lists VMS (or fails, or is garbage)."""
    b = Box()
    root = install_root(b)
    tag = re.search(r"^MCOMP_VM_TAG=v?(\S+)", open(os.path.join(LAB, "config", "defaults.env")).read(), re.M).group(1)
    write(os.path.join(b.home, ".local", "share", "mcomp-vm", "BUILD_INFO"), f"version={tag}\n")
    vms_dir = os.path.join(b.t, "vms")
    os.makedirs(vms_dir)
    write(os.path.join(b.home, ".local", "bin", "mcomp-vm"),
          '#!/bin/bash\ncase "$1" in\n'
          '  ls) case "$STUB_LS" in fail) exit 1 ;; garbage) echo "not json"; exit 0 ;; esac\n'
          '      "$STUB_PY" -c \'import json, os; print(json.dumps([{"name": n} for n in os.environ.get("STUB_VMS", "").split(",") if n]))\' ;;\n'
          '  run) echo "  --no-host-sharing" ;;\n'
          f'  config) printf "Configured VM storage locations:\\n  - home: {vms_dir} (default)\\n" ;;\n'
          '  *) exit 1 ;;\nesac\n', 0o755)
    write(b.env["MCOMP_CONFIG"], 'VM_NAME=mctest\nBASELINE_NAME=mctest-baseline\nBROWSERS="firefox"\nLUME="$HOME/.local/bin/mcomp-vm"\n')
    if marker:       # "built": of a build whose VM is finished, but has no snapshot yet
        write(os.path.join(root, ".run", "build-unfinished-mctest"), "started=20261118-090000\nvm=mctest\n"
              + ("built=20261118-090300\n" if marker == "built" else ""))
    b.env.update(STUB_VMS=vms, STUB_LS=ls)
    return b, root


def runner_source(b, install):
    """A repository for mcomp-vm's source, in b.t/runner, whose install.sh runs INSTALL. -> its path, and the ends of the two
    settings lines that pin it (TAG=..., COMMIT=...)."""
    path = os.path.join(b.t, "runner")
    write(os.path.join(path, "install.sh"), "#!/bin/bash\n" + install, 0o755)
    git("-C", path, "init", "-q", "-b", "main")
    git("-C", path, "add", "-A")
    git("-C", path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
    git("-C", path, "tag", "v0-test")
    return path, ("TAG=v0-test", "COMMIT=" + git("-C", path, "rev-parse", "HEAD"))


def test_install_runner_source():
    """mcomp-vm's source as a setting names it (MCOMP_VM_REPO, or LUME_SECURE_REPO in a file from before the rename): a folder
    from where install.sh is started, a whole path and a URL each reach it."""
    b, root = vm_box("mctest,mctest-baseline")
    try:
        repo, pins = runner_source(b, f': > "{b.t}/built"\n')
        os.makedirs(os.path.join(b.t, "here"))
        conf = open(b.env["MCOMP_CONFIG"]).read()

        def go(name, given, cwd):
            write(b.env["MCOMP_CONFIG"], conf + "".join(f"{name}_{x}\n" for x in (f"REPO={given}", *pins)))
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"], cwd=cwd)
            built = os.path.exists(b.t + "/built")
            if built:
                os.remove(b.t + "/built")
            return p, built
        for name, given, cwd in (("MCOMP_VM", "runner", b.t), ("MCOMP_VM", "../runner", b.t + "/here"), ("LUME_SECURE", "./runner", b.t),
                                 ("MCOMP_VM", repo, "/"), ("LUME_SECURE", f"file://{repo}", "/")):
            p, built = go(name, given, cwd)
            check(f"{name}_REPO={given.replace(b.t, '...')}: the runner is built from the repository that names, seen from where install.sh is started",
                  p.returncode == 0 and built, (p.returncode, built, p.stderr[-400:]))
        p, built = go("MCOMP_VM", "host.invalid:runner.git", b.t)
        check("... and one on another host is asked for as it's written", p.returncode == 1 and not built
              and "couldn't download mcomp-vm's source (host.invalid:runner.git, v0-test)" in p.stderr, (p.returncode, p.stderr[-400:]))
    finally:
        b.close()


def test_install_vm_decisions():
    """P1: a rerun never deletes a VM on its own. Only --replace-vm replaces, and --yes doesn't imply it."""
    seen = {}

    def go(vms="", marker=False, ls="ok", extra=(), link=False, **env):
        b, root = vm_box(vms, marker, ls)
        try:
            # get.sh's report file: install.sh writes vm_built=1 there only after building the VM.
            report = os.path.join(b.t, "report")
            write(report, "")
            if link:   # a link in its place: never written through
                os.rename(report, report + ".target")
                os.symlink(report + ".target", report)
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", *extra], MCOMP_INSTALL_REPORT=report, **env)
            log = open(os.path.join(b.t, "mc.log")).read().splitlines() if os.path.exists(os.path.join(b.t, "mc.log")) else []
            conf_written = os.path.exists(os.path.join(b.t, "local.env"))
            seen["report"] = open(report + (".target" if link else "")).read()
            return p, log, conf_written
        finally:
            b.close()
    p, log, _ = go("mctest,mctest-baseline")
    check("VM and its clean snapshot there: 'already built', nothing built or replaced", p.returncode == 0 and not log
          and "already built" in p.stdout, (p.stdout[-300:], p.stderr[-300:], log))
    check("a kept VM isn't reported as built (get.sh then runs only read-only checks on it)", seen["report"] == "", seen)
    p, log, _ = go("")
    check("no VM: built (metacomputer build, without --replace)", p.returncode == 0 and log == ["build"], (log, p.stderr[-300:]))
    check("a VM built this run is reported to get.sh (vm_built=1)", seen["report"] == "vm_built=1\n", seen)
    p, log, _ = go("", STUB_MC_FAIL="1")
    check("a build that fails: install.sh stops, and nothing is reported as built", p.returncode != 0 and log == ["build"]
          and seen["report"] == "", (p.returncode, log, seen))
    p, log, _ = go("", link=True)
    check("MCOMP_INSTALL_REPORT that's a link: built, but nothing is written through the link", p.returncode == 0
          and log == ["build"] and seen["report"] == "", (log, seen))
    p, log, _ = go("mctest")
    check("VM without its snapshot and no build marker (it may hold work), --yes: left alone, exit 1, says how to keep or replace it",
          p.returncode == 1 and not log and "may hold your work" in p.stderr and "metacomputer baseline" in p.stderr
          and "--replace-vm" in p.stderr, (log, p.stderr[-500:]))
    p, log, _ = go("mctest", marker=True)
    check("an interrupted build (VM without snapshot, marker there), --yes: still left alone, exit 1, names --replace-vm",
          p.returncode == 1 and not log and "didn't finish" in p.stderr and "--replace-vm" in p.stderr, (log, p.stderr[-500:]))
    p, log, _ = go("mctest", marker=True, extra=("--replace-vm",))
    check("an interrupted build with --replace-vm: rebuilt, without a second question; it has no recordings to wait for",
          p.returncode == 0 and log == ["build --replace --yes --discard-unsynced"], (log, p.stderr[-300:]))
    p, log, _ = go("mctest", extra=("--replace-vm",))
    check("a VM without its snapshot, with --replace-vm: replaced, as asked, without a second question; its recordings "
          "still stop it when they can't be copied", p.returncode == 0 and log == ["build --replace --yes"], log)
    check("...the plan says that everything in it goes, and that its recordings are copied first",
          "with everything in them: files, apps and sign-ins (a running VM's recordings are copied to this Mac first)"
          in p.stdout, p.stdout[-900:])
    p, log, _ = go("mctest", marker="built")
    check("a VM whose build only couldn't take its snapshot: left alone, exit 1, says that it's built and what takes it",
          p.returncode == 1 and not log and "mctest is built" in p.stderr and "metacomputer baseline" in p.stderr
          and "didn't finish" not in p.stderr, (log, p.stderr[-500:]))
    p, log, _ = go("mctest", marker="built", extra=("--no-build",))
    check("...with --no-build: left as it is, saying the same", p.returncode == 0 and not log and "metacomputer baseline"
          in p.stdout + p.stderr and "didn't finish" not in p.stdout + p.stderr, (log, (p.stdout + p.stderr)[-500:]))
    p, log, _ = go("mctest", marker="built", extra=("--replace-vm",))
    check("...with --replace-vm: replaced, but not without recordings that can't be copied (it may have been used since)",
          p.returncode == 0 and log == ["build --replace --yes"], (log, p.stderr[-300:]))
    check("a VM replaced this run is reported to get.sh (vm_built=1)", seen["report"] == "vm_built=1\n", seen)
    p, log, _ = go("mctest-baseline")
    check("the snapshot without its VM: left alone, exit 1, says metacomputer reset restores it",
          p.returncode == 1 and not log and "metacomputer reset" in p.stderr, (log, p.stderr[-400:]))
    for how in ("fail", "garbage"):
        p, log, conf = go("mctest", ls=how)
        check(f"the runner's VM listing {'fails' if how == 'fail' else 'is unreadable'}: refused before any change, never taken as 'no VM'",
              p.returncode == 1 and not log and "couldn't list the VMs" in p.stderr, (log, p.stderr[-400:]))
    p, log, _ = go("mctest", ls="fail", extra=("--no-build",))
    check("listing fails with --no-build: goes on, leaves the VM alone", p.returncode == 0 and not log, (log, p.stderr[-300:]))
    for vms, marker, what in (("mctest", True, "an interrupted build"), ("mctest", False, "a VM without its snapshot"),
                              ("mctest-baseline", False, "a snapshot without its VM")):
        p, log, _ = go(vms, marker=marker, extra=("--no-build",))
        check(f"--no-build with {what}: left as it is, says so, and the run succeeds (exit 0)",
              p.returncode == 0 and not log and "left as it is (--no-build)" in p.stdout + p.stderr, (p.returncode, log, p.stderr[-300:]))
    src = open(os.path.join(LAB, "scripts", "build-vm.sh")).read()
    i_mark, i_create, i_rm = src.find('> "$BUILD_MARKER"'), src.find('"$LUME" create'), src.rfind('rm -f "$BUILD_MARKER"')
    i_base = src.find('ok "baseline $BASELINE_NAME created"')
    check("build-vm.sh writes the build marker before it deletes or creates a VM, and removes it only after the baseline "
          "(or when the first delete didn't happen: tests/test_build_refusals.py)",
          0 < i_mark < src.find('say "--replace: deleting') and i_mark < i_create and i_base < i_rm
          and src.count('rm -f "$BUILD_MARKER"') == 2, (i_mark, i_create, i_base, i_rm))


def test_install_own_values():
    """What install.sh is told on its command line, and what it finds out for itself, isn't the settings file's to change: with
    a line in it for each of those names, a run does what it does without them, and so does an uninstall."""
    src = open(INSTALL).read()
    told, after = src[src.index('\nfor a in "$@"; do'):src.index("\nmc_only=0")], src[src.index('. "$ROOT/config/defaults.env"\n# This Mac'):]
    undo = src[src.index('\nif [ "$UNINSTALL" = 1 ]; then'):src.index("\n# --- 1. this Mac")]
    # Each agent's switches, how its step went, and what an option of its own sets (its setup.sh).
    flags = re.search(r"^MC_AGENT_FLAGS='(.*)'$", open(os.path.join(LAB, "lib", "agentkit", "agents.sh")).read(), re.M)[1].upper().split()
    of_agents = {x for f in flags for x in (f, "ONLY_" + f, f + "_TRIED", f + "_FAILED")}
    for d in os.listdir(os.path.join(LAB, "coding-agents")):
        f = os.path.join(LAB, "coding-agents", d, "setup.sh")
        for m in re.findall(r"^ag_\w+_option\(\) \{.*?^\}", open(f).read() if os.path.exists(f) else "", re.S | re.M):
            of_agents |= set(re.findall(r"\b([A-Z_]+)=", m))
    options = set(re.findall(r"\b([A-Z_]+)=", told)) | of_agents
    found = set(re.findall(r"(?:^|;) *([A-Za-z_]\w*)=", after + undo, re.M))
    settings = {n for f in ("defaults.env", "local.env.example") for n in re.findall(r"^#?([A-Z]\w*)=", open(os.path.join(LAB, "config", f)).read(), re.M)}
    own = sorted((options | found | {"ROOT", "CONF"}) - settings)
    check("(the search finds this script's options, and what it works out after it reads the settings)",
          {"YES", "BUILD", "REPLACE_VM", "FRESH_SOURCES", "SWITCH", "ALLOW_DOWNGRADE", "LUME_CHOICE", "CLAUDE", "CODEX_FAILED", "PLUGIN"} <= options
          and {"VM_FS_GB", "CHECKOUT_FS_GB", "LUME_BIN", "VM_MARKER", "vm_state", "vm_replace", "build_vm", "vault_ok", "UNINSTALL_FAILED"} <= found
          and not {"VM_NAME", "LUME", "BROWSERS"} & set(own), own)

    def go(vms, value, extra):
        b, root = vm_box(vms)
        try:
            if value is not None:
                with open(b.env["MCOMP_CONFIG"], "a") as f:
                    f.write("".join(f"{n}={value}\n" for n in own))
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", *extra])
            did = {n: open(os.path.join(b.t, n)).read() if os.path.exists(os.path.join(b.t, n)) else "" for n in ("mc.log", "tools.log")}
            said = re.findall(r"^(?:  This run will:|==> \[./.\] Coding agents)\n.*?\n\n", p.stdout.replace(b.t, "T"), re.S | re.M)
            return p.returncode, did, p.stderr.replace(b.t, "T"), "already built" in p.stdout, said
        finally:
            b.close()
    cases = (("a VM that's there", "mctest,mctest-baseline", ()), ("no VM", "", ()), ("one without its snapshot", "mctest", ()),
             ("a VM to replace", "mctest,mctest-baseline", ("--replace-vm",)), ("--no-build", "", ("--no-build",)),
             ("an uninstall that couldn't remove everything", "", ("--uninstall",)))
    values = (None, "1", "0", "no", "yes")
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        out = list(pool.map(lambda x: go(x[0][1], x[1], x[0][2]), [(case, v) for case in cases for v in values]))
    for i, (what, _, _) in enumerate(cases):
        want, *got = out[i * len(values):(i + 1) * len(values)]
        check(f"a settings file with a line for each of install.sh's own names ({what}): the run does what it does without them",
              all(x == want for x in got) and ("Not everything was removed" in want[2]) == ("uninstall" in what),
              (want, {v: x for v, x in zip(values[1:], got) if x != want}))
    # The reading itself, with each of the options set (some do nothing in the runs above).
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        names, conf = sorted(options | {"ROOT", "UNINSTALL_FAILED"}), os.path.join(t, "own.env")
        write(conf, "VM_NAME=mine\n" + "".join(f"{n}=changed\n" for n in names + ["CONF"]))
        parts = [re.search(rf"^{f}\(\) \{{(?:[^\n]*\}}$|.*?^\}})", src, re.S | re.M) or [""] for f in ("agent_upper", "read_settings")]
        p = subprocess.run(["/bin/bash", "-c", f"set -Eeuo pipefail\nMC_AGENT_FLAGS='{' '.join(flags).lower()}'\n" + "\n".join(m[0] for m in parts)
                            + '\nCONF="$1"; shift; for n; do eval "$n=told"; done\nread_settings\necho "$VM_NAME $CONF"\n'
                            'for n; do [ "${!n}" = told ] || echo "$n"; done', "_", conf, *names], capture_output=True, text=True, timeout=60)
        check("... and each option is what it was told once the settings are read, which are the file's",
              p.stdout == f"mine {conf}\n", (p.stdout, p.stderr[-300:]))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_install_other_default():
    """config/default-vm makes another computer the default, here one whose settings are gone: that has nothing to do with
    this checkout's main VM, which install.sh sets up, so its steps leave it out, and the commands it says to run name
    the VM they're about."""
    def go(vms, default="gone", extra=(), marker=False):
        b, root = vm_box(vms, marker)
        try:
            os.rename(b.env["MCOMP_CONFIG"], os.path.join(root, "config", "local.env"))
            write(os.path.join(root, "config", "default-vm"), default + "\n")
            # The tools' build, as far as its settings: scripts/lib.sh and what it reads them with.
            for f in os.listdir(os.path.join(LAB, "lib")):
                if f.endswith(".py"):
                    shutil.copy2(os.path.join(LAB, "lib", f), os.path.join(root, "lib", f))
            write(os.path.join(root, "scripts", "build-tools.sh"), '#!/bin/bash\n[ "${1:-}" != --check ] || exit 1\n'
                  f'. "$(dirname "$0")/lib.sh"\necho "tools: $VM_NAME" >> "{b.t}/steps.log"\n', 0o755)
            write(os.path.join(root, "bin", "metacomputer"), '#!/bin/bash\necho "$*: ${MCOMP_NO_DEFAULT_VM:+not the default, }'
                  f'${{MCOMP_EXPECT_VM:-none named}}" >> "{b.t}/steps.log"\n', 0o755)
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", *extra], MCOMP_CONFIG=None)
            log = os.path.join(b.t, "steps.log")
            return p.returncode, open(log).read().splitlines() if os.path.exists(log) else [], p.stdout + p.stderr
        finally:
            b.close()
    rc, calls, out = go("")
    check("a default computer whose settings are gone doesn't stop an install: the host tools are built with this checkout's "
          "settings, and its VM's build says which VM it's for", rc == 0 and calls == ["tools: mctest", "build: not the default, mctest"],
          (rc, calls, out[-600:]))
    check("... and the commands it ends with name its VM", "metacomputer --vm mctest start " in out and "metacomputer start" not in out, out[-900:])
    for vms, extra, want in (("mctest", (), "metacomputer --vm mctest baseline"), ("mctest-baseline", (), "metacomputer --vm mctest reset"),
                             ("mctest-baseline", ("--no-build",), "restore it with metacomputer --vm mctest reset"),
                             ("", ("--no-build",), "Build it later with: metacomputer --vm mctest build")):
        rc, _, out = go(vms, extra=extra)
        check(f"... what to do about {'a VM without its snapshot' if vms == 'mctest' else 'a snapshot without its VM' if vms else 'no VM'}"
              f"{' (--no-build)' if extra else ''} names it: a bare command would act on the default", want in out
              and not re.search(r"metacomputer (?:baseline|reset|build)\b", out), out[-900:])
    rc, calls, out = go("mctest", marker=True)
    check("... and how to build again one whose build didn't finish is this checkout's own command: nothing there would delete the default",
          rc == 1 and "didn't finish" in out and "To delete it and build it again: ./install.sh --replace-vm" in out
          and "metacomputer build" not in out and not any(c.startswith("build") for c in calls), (rc, calls, out[-700:]))
    rc, _, out = go("mctest,mctest-baseline", default="mctest")
    check("the default is this VM: the commands stay short", rc == 0 and "  metacomputer start      boot the VM" in out and "--vm" not in out, out[-600:])


def bare_commands(rel, src):
    """The commands SRC (the script REL) writes out for a person to run that act on a computer without saying which."""
    top = open(os.path.join(LAB, "bin", "metacomputer")).read()
    free = set(re.search(r"^  (default\|[^)]*)\) MC_DEFAULT_MODE=off ;;", top, re.M)[1].split("|")) | {"vm", "list", "agents"}
    acting = {c for w in re.findall(r"^  ([a-z][a-z|-]*)\)", top[top.index('\ncase "$cmd" in\n  start)'):], re.M) for c in w.split("|")} - free
    # ($mc is the bare command, unless a function put it together, as own_cmd does.)
    names = "metacomputer" if re.search(r'^mc="\$\(\w+_cmd\)"$', src, re.M) else r"(?:metacomputer|\$mc)"
    out = []
    for n, line in enumerate(src.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        line = re.sub(r"metacomputer secrets(?=\)| won't)", "", line)       # the vault's name, not a command to run
        out += [f"{rel}:{n}: {m[0]}" for m in re.finditer(rf"(?<![\w./-]){names} ([a-z][a-z-]*)(?![a-z-]| \[)", line) if m[1] in acting]
    return out


def test_printed_commands():
    """What install.sh, get.sh and build-vm.sh say to run reaches the computer it's about. A bare `metacomputer COMMAND` acts
    on the user's default computer, so no command that acts on one is written out: it's put together where the default is
    known ($(own_cmd), metacomputer$ON, $(mc_cmd))."""
    hits = [h for rel in ("install.sh", "get.sh", "scripts/build-vm.sh") for h in bare_commands(rel, open(os.path.join(LAB, rel)).read())]
    check("no command that install.sh, get.sh or build-vm.sh says to run would act on another computer the user made the default",
          not hits, hits)
    seen = [bare_commands("x", f'{how} "{text}"') for how, text in (
        ("die", "To keep it: metacomputer baseline"), ("note", "try: $mc start, then look"), ("  --no-build ", "(later: metacomputer build)"),
        ("ok", "metacomputer status: ready"), ("warn", "add one: metacomputer secrets set NAME"),
        ("die", "To keep it: $(own_cmd) baseline"), ("warn", "try: $mc$ON start"), ("say", "metacomputer$ON stop to stop it"),
        ("die", "To update: metacomputer update."), ("step", "Secrets vault (metacomputer secrets)"), ("die", "metacomputer needs a Mac"),
        ("sa_check build-vm.sh", "metacomputer build [--replace]"))]
    check("... and the search finds one in a message, in a help text and by $mc, and nothing in what names the computer or needs none",
          [len(x) for x in seen] == [1] * 5 + [0] * 7, seen)


def test_install_existing():
    """An install that's already here: the metacomputer command runs another checkout (not switched without --switch
    or a yes at a terminal, --only-claude included; the same checkout reached another way isn't another), or it's
    newer than this checkout by history (refused without --allow-downgrade)."""
    def go(extra=(), link_to=None, relative=False, downgrade=False, forward=False, other_git=False):
        b, root = vm_box("mctest,mctest-baseline")
        try:
            link = os.path.join(b.home, ".local", "bin", "metacomputer")
            os.makedirs(os.path.dirname(link), exist_ok=True)
            od = os.path.join(b.t, "elsewhere")
            write(os.path.join(od, "install.sh"), "#!/bin/sh\n", 0o755)
            write(os.path.join(od, "bin", "metacomputer"), "#!/bin/sh\n", 0o755)
            os.symlink(os.path.join(b.t, "checkout"), os.path.join(b.t, "alias"))     # the same checkout, another path
            if link_to:
                target = {"other": os.path.join(od, "bin", "metacomputer"),
                          "alias": os.path.join(b.t, "alias", "bin", "metacomputer")}[link_to]
                os.symlink(os.path.relpath(target, os.path.dirname(link)) if relative else target, link)
            if downgrade or forward:
                g = lambda *x: git("-c", "user.email=t@example.com", "-c", "user.name=t", *x, cwd=root)
                g("init", "-q", "-b", "main"); g("add", "-A"); g("commit", "-qm", "one"); g("tag", "v0.4.0")
                write(os.path.join(root, "later.txt"), "x\n"); g("add", "-A"); g("commit", "-qm", "two"); g("tag", "v0.5.0")
                later = git("rev-parse", "HEAD", cwd=root)
                if downgrade:
                    git("reset", "-q", "--hard", "v0.4.0", cwd=root)
                stamp_commit = later if downgrade else git("rev-parse", "v0.4.0", cwd=root)
                write(os.path.join(b.home, ".local", "share", "metacomputer", "installed.json"),
                      json.dumps({"version": "v0.5.0", "tag": None, "after": "v0.5.0", "commit": stamp_commit,
                                  "checkout": root}, indent=2))
            if other_git:
                make_repo(os.path.join(b.t, "other"), tags=["v9.9.9"])
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", *extra],
                         GIT_DIR=os.path.join(b.t, "other", ".git") if other_git else None)
            return p, (os.readlink(link) if os.path.islink(link) else None), root, od
        finally:
            b.close()
    p, target, root, od = go(link_to="other")
    check("the command runs another checkout, --yes: refused, says how to update that one or switch, link unchanged",
          p.returncode != 0 and "runs another checkout" in p.stderr and "metacomputer update" in p.stderr
          and "--switch" in p.stderr and target.endswith("elsewhere/bin/metacomputer"), (p.stderr[-400:], target))
    p, target, root, od = go(link_to="other", relative=True)
    check("…a relative link to it too", p.returncode != 0 and "runs another checkout" in p.stderr, p.stderr[-300:])
    p, target, root, od = go(link_to="other", extra=("--only-claude",))
    check("…and --only-claude doesn't get around it", p.returncode != 0 and "runs another checkout" in p.stderr,
          p.stderr[-300:])
    p, target, root, od = go(link_to="other", extra=("--switch",))
    check("…with --switch: it goes ahead and the command runs this checkout", p.returncode == 0
          and target == os.path.join(root, "bin", "metacomputer"), (p.returncode, p.stderr[-300:], target))
    p, target, root, od = go(link_to="alias")
    check("the command runs this same checkout through another path: not taken for another checkout", p.returncode == 0,
          p.stderr[-300:])
    p, target, root, od = go(downgrade=True)
    check("this checkout behind what was installed from it (by history, with no exact tag recorded): refused",
          p.returncode != 0 and "older than what's installed" in p.stderr and "--allow-downgrade" in p.stderr, p.stderr[-300:])
    p, target, root, od = go(downgrade=True, other_git=True)
    check("…with GIT_DIR naming another repository too: this checkout's own history is read, and it's refused",
          p.returncode != 0 and "older than what's installed" in p.stderr, (p.returncode, p.stderr[-300:]))
    p, target, root, od = go(downgrade=True, extra=("--allow-downgrade",))
    check("…with --allow-downgrade: it goes ahead", p.returncode == 0, p.stderr[-300:])
    p, target, root, od = go(forward=True)
    check("ahead of what was installed (an update): goes ahead", p.returncode == 0, p.stderr[-300:])
    src = open(INSTALL).read()
    check("install.sh ends with the after-install step (lib/update.py), which can't fail the install",
          '"$PY311" "$ROOT/lib/update.py" _after-install || true' in src
          and src.index('"Get yourself a virtual computer') < src.index("_after-install"))


def test_uninstall_vault_program():
    """The vault's program is one for the account, whichever checkout is installed: the one the metacomputer command runs or,
    without that link, the one installed.json names. An uninstall in another checkout leaves the program to it."""
    def go(link=None, recorded=None, gone=False):
        b, root = vm_box("mctest,mctest-baseline")
        try:
            other = os.path.join(b.t, "Caf\u00e9 two")         # (installed.json, written by lib/update.py, has it escaped)
            for rel in () if gone else ("install.sh", "bin/metacomputer"):
                write(os.path.join(other, rel), "#!/bin/sh\n", 0o755)
            os.symlink(root, os.path.join(b.t, "alias"))
            where = {"this one": root, "this one by another path": os.path.join(b.t, "alias"), "another": other}
            if link:
                os.symlink(os.path.join(where[link], "bin", "metacomputer"), os.path.join(b.home, ".local", "bin", "metacomputer"))
            data = os.path.join(b.home, ".local", "share", "metacomputer")
            if recorded:
                write(os.path.join(data, "installed.json"), json.dumps({"version": "v0.5.0", "tag": None, "checkout": where[recorded]}, indent=2))
            vault = os.path.join(data, "bin", "mcomp-vault")
            write(vault, "the vault's program\n", 0o755)
            p, _ = b.run([os.path.join(root, "install.sh"), "--uninstall"])
            return p.returncode, os.path.exists(vault), (p.stdout + p.stderr).replace(os.path.realpath(b.t), "T").replace(b.t, "T")
        finally:
            b.close()
    for what, how in (("the command runs another checkout", dict(link="another", recorded="this one")),
                      ("no command, and another checkout is the one recorded", dict(recorded="another"))):
        rc, there, said = go(**how)
        check(f"an uninstall while {what}: the vault's program stays, and it says for which", there
              and "removed the secrets vault" not in said and "kept the secrets vault program: T/Caf\u00e9 two is installed" in said, (rc, there, said[-900:]))
    for what, how in (("the command runs this checkout", dict(link="this one", recorded="another")),
                      ("... by another path", dict(link="this one by another path")),
                      ("no command, and this checkout is the one recorded", dict(recorded="this one")), ("nothing says which is installed", dict()),
                      ("the command ran a checkout that's gone", dict(link="another", recorded="another", gone=True)),
                      ("no command, and the one recorded is gone", dict(recorded="another", gone=True))):
        rc, there, said = go(**how)
        check(f"an uninstall while {what}: the vault's program goes", not there and "removed the secrets vault program" in said,
              (rc, there, said[-900:]))

# --- scripts/lib.sh: the VM's folder ------------------------------------------------------------------
def test_vm_dir():
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        lume = os.path.join(t, "lume")
        write(lume, '#!/bin/bash\ncase "$1" in\n  get) [ -n "${STUB_GET_FAIL:-}" ] && exit 1; printf "%s" "$STUB_GET_JSON"; exit "${STUB_GET_RC:-0}" ;;\n'
                    '  config) printf "%s" "$STUB_CONFIG"; exit "${STUB_CONFIG_RC:-0}" ;;\n  ls) echo "[]" ;;\nesac\n', 0o755)
        conf = os.path.join(t, "test.env")
        write(conf, f'LUME="{lume}"\nRUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\nSSH_DIR="{t}/keys"\nVM_NAME=mctest\n')
        vms = os.path.join(t, "vms")
        vms2 = os.path.join(t, "vms2")
        os.makedirs(vms)
        os.makedirs(vms2)

        def call(fn, *args, loc="home", mac="aa:bb:cc:dd:ee:ff", config="", **env):
            get = json.dumps([{"name": env.pop("STUB_GET_NAME", "mctest"), "macAddress": mac, **({"locationName": loc} if loc is not None else {})}])
            e = {"HOME": os.path.join(t, "home"), "PATH": "/usr/bin:/bin", "MCOMP_CONFIG": conf, "PY": PY,
                 "STUB_GET_JSON": get, "STUB_CONFIG": config, **env}
            return subprocess.run(["/bin/bash", "-c", f'. "{LAB}/scripts/lib.sh"; {fn} "$@"', "_", *args], env=e,
                                  capture_output=True, text=True, timeout=60)

        def cfg(*entries):
            return "Default VM storage: home (~/.lume)\n\nConfigured VM storage locations:\n" + \
                "".join(f"  - {n}: {p}\n" for n, p in entries)
        p = call("vm_dir", "mctest", config=cfg(("home", vms + " (default)")))
        check("vm_dir: the folder of the location Lume names, made canonical", p.returncode == 0
              and p.stdout.strip() == os.path.join(os.path.realpath(vms), "mctest"), (p.stdout, p.stderr))
        p = call("vm_dir", "mctest", loc="a.b", config=cfg(("axb", "/nonexistent"), ("a.b", vms2)))
        check("vm_dir: location names match literally ('a.b' isn't a pattern for 'axb')",
              p.returncode == 0 and p.stdout.strip() == os.path.join(os.path.realpath(vms2), "mctest"), (p.stdout, p.stderr))
        bad = [
            ("the location named only by a lookalike", dict(loc="a.b", config=cfg(("axb", vms)))),
            ("the location listed twice", dict(config=cfg(("home", vms), ("home", vms2)))),
            ("the location not listed", dict(config=cfg(("other", vms)))),
            ("a relative path", dict(config=cfg(("home", "vms")))),
            ("a folder that doesn't exist", dict(config=cfg(("home", os.path.join(t, "missing"))))),
            ("no locationName from lume get", dict(loc=None, config=cfg(("home", vms)))),
            ("lume config get failing", dict(config=cfg(("home", vms)), STUB_CONFIG_RC="1")),
            ("lume get failing", dict(config=cfg(("home", vms)), STUB_GET_FAIL="1")),
            ("lume get printing usable JSON but then failing", dict(config=cfg(("home", vms)), STUB_GET_RC="1")),
            ("lume get describing another VM", dict(config=cfg(("home", vms)), STUB_GET_NAME="other")),
            ("~/ and a folder that doesn't exist there", dict(config=cfg(("home", "~/definitely-not-a-folder-mcomp-test")))),
        ]
        for why, kw in bad:
            p = call("vm_dir", "mctest", **kw)
            check(f"vm_dir fails closed on {why} (status 1, says why, prints no folder)",
                  p.returncode == 1 and not p.stdout.strip() and p.stderr.strip(), (p.returncode, p.stdout, p.stderr))
        import pwd
        acct = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
        p = call("vm_dir", "mctest", config=cfg(("home", "~ (default)")))
        check("vm_dir: '~' is the account's home folder (as Lume expands it), whatever HOME says",
              p.returncode == 0 and p.stdout.strip() == os.path.join(acct, "mctest"), (p.stdout, p.stderr))
        # vm_dir_is: the folder is the VM's own before anything in it is replaced.
        d = os.path.join(vms, "mctest")
        os.makedirs(d)
        write(os.path.join(d, "disk.img"), "")
        write(os.path.join(d, "config.json"), json.dumps({"macAddress": "AA:BB:CC:DD:EE:FF"}))
        p = call("vm_dir_is", d, "mctest")
        check("vm_dir_is: a folder with disk.img and the MAC address Lume reports (any case) is the VM's", p.returncode == 0, p.stderr)
        p = call("vm_dir_is", d, "mctest", mac="11:22:33:44:55:66")
        check("vm_dir_is: another VM's folder (another MAC address) isn't", p.returncode == 1)
        link = os.path.join(t, "linkdir")
        os.symlink(d, link)
        p = call("vm_dir_is", link, "mctest")
        check("vm_dir_is: a link to the folder isn't accepted", p.returncode == 1)
        os.remove(os.path.join(d, "disk.img"))
        os.symlink(os.path.join(t, "elsewhere.img"), os.path.join(d, "disk.img"))
        p = call("vm_dir_is", d, "mctest")
        check("vm_dir_is: a disk.img that's a link isn't accepted", p.returncode == 1)
        os.remove(os.path.join(d, "disk.img"))
        write(os.path.join(d, "disk.img"), "")
        os.remove(os.path.join(d, "config.json"))
        p = call("vm_dir_is", d, "mctest")
        check("vm_dir_is: no config.json, no claim", p.returncode == 1)
        write(os.path.join(t, "other-config.json"), json.dumps({"macAddress": "AA:BB:CC:DD:EE:FF"}))
        os.symlink(os.path.join(t, "other-config.json"), os.path.join(d, "config.json"))
        p = call("vm_dir_is", d, "mctest")
        check("vm_dir_is: a config.json that's a link isn't accepted", p.returncode == 1)
        os.remove(os.path.join(d, "config.json"))
        write(os.path.join(d, "config.json"), json.dumps({"macAddress": "AA:BB:CC:DD:EE:FF"}))
        p = call("vm_dir_is", d, "mctest", STUB_GET_RC="1")
        check("vm_dir_is: a MAC address from a lume get that failed isn't trusted", p.returncode == 1)
        build = open(os.path.join(LAB, "scripts", "build-vm.sh")).read()
        disk = open(os.path.join(LAB, "guests", "ubuntu", "build.sh")).read()     # the guest's own step: its disk
        i = build.find('VMDIR="$(vm_dir "$VM_NAME")" || die')
        check("build-vm.sh stops on either check before it touches disk.img (the guest's lume_disk step)",
              0 < i < build.find('vm_dir_is "$VMDIR" "$VM_NAME" || die') < build.find("\nmc_gs_run lume_disk")
              and 'rm -f "$VMDIR/disk.img"' in disk[disk.find("gs_ubuntu_lume_disk() {"):])
    finally:
        shutil.rmtree(t, ignore_errors=True)


# --- the live-view password ---------------------------------------------------------------------------
SSH_STUB = ('#!/bin/bash\n{ printf "ARGV %s\\n" "$*"; env; } >> "$STUB_DIR/ssh.log"\n'
            'if [ -n "${STUB_SSH_HANG:-}" ]; then echo $$ > "$STUB_DIR/ssh.pid"; trap "" TERM; exec sleep 90; fi\n'
            'cat > "$STUB_DIR/ssh.stdin"\nexit 0\n')
# `security`, as far as these paths go, including what matters here: `add-generic-password ... -w` with no value
# asks with getpass(), which reads the terminal, never stdin; `-i` reads commands on stdin and its exit status
# says nothing. Every call's argv and environment go to security.log.
SECURITY_STUB = r'''#!PYTHON
import json, os, shlex, signal, sys, time
d = os.environ["STUB_DIR"]
def log(**kw):
    open(os.path.join(d, "security.log"), "a").write(json.dumps(kw) + "\n")
argv = sys.argv[1:]
log(kind="call", argv=argv, env=dict(os.environ))
verb = argv[0] if argv else ""
if os.environ.get("STUB_SECURITY_HANG_AT") == verb:     # a step that never answers, and ignores TERM
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    open(os.path.join(d, "hang.pid"), "w").write(str(os.getpid()))
    time.sleep(90)
sp = os.path.join(d, "keychain.json")
state = json.load(open(sp)) if os.path.exists(sp) else {}
def save():
    json.dump(state, open(sp, "w"))
kc = os.environ.get("STUB_KC", "")
def key(a):
    return a[a.index("-s") + 1] + "/" + a[a.index("-a") + 1]
def opt(a, flag):
    return a[a.index(flag) + 1] if flag in a else ""
if verb in ("login-keychain", "default-keychain"):
    if os.environ.get("STUB_NO_KEYCHAIN"):
        print("security: SecKeychainCopyLogin: The specified keychain could not be found.", file=sys.stderr); sys.exit(50)
    print(f'    "{kc}"'); sys.exit(0)
if verb == "delete-generic-password":
    if os.environ.get("STUB_SECURITY_RACE") and key(argv) in state:
        sys.exit(0)        # another install writes the item again right after this delete
    if key(argv) in state:
        del state[key(argv)]; save(); sys.exit(0)
    sys.exit(44)
if verb == "find-generic-password":
    if "-w" in argv or "-g" in argv:
        log(kind="secret-read")
    it = state.get(key(argv))
    if not it:
        print("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.", file=sys.stderr); sys.exit(44)
    s, a = key(argv).split("/", 1)
    print(f'keychain: "{kc}"\nattributes:\n    "acct"<blob>="{a}"\n    "icmt"<blob>="{it["comment"]}"\n    "svce"<blob>="{s}"')
    sys.exit(0)
if verb == "add-generic-password":
    if argv[-1] == "-w":
        log(kind="getpass")    # the real tool would now read /dev/tty, not stdin
        print("password data for new item: ", file=sys.stderr, end=""); sys.exit(1)
    log(kind="argv-password"); sys.exit(1)
if verb == "-i":
    for line in sys.stdin:
        a = shlex.split(line)
        if a[:1] != ["add-generic-password"] or os.environ.get("STUB_SECURITY_REFUSE") or a[-1] != kc:
            continue
        if key(a) in state and "-U" not in a:
            continue                                     # the item exists: without -U, nothing changes
        state[key(a)] = {"value": opt(a, "-w"), "comment": opt(a, "-j")}; save()
    sys.exit(0)
print("stub: unhandled", argv, file=sys.stderr); sys.exit(2)
'''


class VncBox:
    def __init__(self, store="keychain"):
        self.t = tempfile.mkdtemp(prefix="mcomp-install-")
        self.stubs = os.path.join(self.t, "stubs")
        write(os.path.join(self.stubs, "ssh"), SSH_STUB, 0o755)
        write(os.path.join(self.stubs, "security"), SECURITY_STUB.replace("PYTHON", PY), 0o755)
        self.sshdir = os.path.join(self.t, "keys")
        self.kc = os.path.join(self.t, "home", "Library", "Keychains", "login.keychain-db")
        write(self.kc, "")
        self.conf = os.path.join(self.t, "test.env")
        write(self.conf, f'VM_NAME=mctest\nBASELINE_NAME=mctest-baseline\nSSH_DIR="{self.sshdir}"\nSSH_PORT=2999\nVNC_PORT=6999\n'
                         f'RUN_DIR="{self.t}/run"\nLOG_DIR="{self.t}/logs"\nVNC_PASSWORD_STORE={store}\nLUME="{self.t}/no-lume"\n')
        py = os.path.dirname(os.path.realpath(PY))
        self.env = {"HOME": os.path.join(self.t, "home"), "PATH": f"{self.stubs}:{py}:/usr/bin:/bin", "LANG": "C.UTF-8",
                    "MCOMP_CONFIG": self.conf, "STUB_DIR": self.stubs, "STUB_KC": self.kc, "PY": PY, "MCOMP_KEYCHAIN_WAIT": "3",
                    "MCOMP_LOCK_DIR": os.path.join(self.t, "locks")}
        self.file = os.path.join(self.sshdir, "vnc-pass")

    def run(self, *args, stdin=None, **extra):
        for f in ("ssh.log", "ssh.stdin", "security.log", "hang.pid", "ssh.pid"):
            if os.path.exists(os.path.join(self.stubs, f)):
                os.remove(os.path.join(self.stubs, f))
        t0 = time.time()
        if args and args[0] in USER_ONLY:
            p = as_user_at_terminal([CLI, *args], dict(self.env, **extra), stdin)
        else:
            p = subprocess.run([CLI, *args], env=dict(self.env, **extra), capture_output=True, text=True, timeout=90,
                               input=stdin if stdin is not None else "")
        took = time.time() - t0

        def rd(f):
            q = os.path.join(self.stubs, f)
            return open(q).read() if os.path.exists(q) else ""
        sec = [json.loads(x) for x in rd("security.log").splitlines()]
        return p, {"ssh": rd("ssh.log"), "pw": rd("ssh.stdin").strip(), "sec": sec, "took": took}

    def keychain(self):
        q = os.path.join(self.stubs, "keychain.json")
        return json.load(open(q)) if os.path.exists(q) else {}

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


def leaked(pw, p, s):
    """Where the password showed up outside stdin: output, ssh's argv or environment, security's argv or env."""
    out = []
    if pw in p.stdout + p.stderr:
        out.append("output")
    if pw in s["ssh"]:
        out.append("ssh argv/env")
    for c in s["sec"]:
        if c.get("kind") == "call" and (any(pw in a for a in c["argv"]) or any(pw in v for v in c["env"].values())):
            out.append(f"security {c['argv'][:1]} argv/env")
    return out


def test_vnc_password():
    v = VncBox()
    try:
        p, s = v.run("_vnc-install")
        pw = s["pw"]
        check("keychain: a new 8-character password reaches the VM on ssh's stdin",
              p.returncode == 0 and re.fullmatch(r"[A-Za-z0-9]{8}", pw), (p.returncode, p.stdout, p.stderr))
        item = v.keychain().get("metacomputer-vnc/mctest") or {}
        check("keychain: stored in the login keychain as metacomputer-vnc / VM_NAME, through `security -i`, tagged by this write",
              item.get("value") == pw and item.get("comment", "").startswith("mcomp-") and any(c.get("argv") == ["-i"] for c in s["sec"]),
              (v.keychain(), s["sec"][:6]))
        check("keychain: updated in place (-U), never deleted first (no moment without an item)",
              not any(c.get("argv", [""])[0] == "delete-generic-password" for c in s["sec"] if c.get("kind") == "call"), s["sec"])
        check("keychain: never the getpass form (`-w` with no value reads the terminal) and never a password in argv",
              not any(c.get("kind") in ("getpass", "secret-read") for c in s["sec"]), [c.get("kind") for c in s["sec"]])
        check("keychain: the password is in no output, argv or environment (ssh's and security's included)",
              pw and not leaked(pw, p, s), leaked(pw, p, s))
        check("keychain: the output says how to read it; no password file", "security find-generic-password -s metacomputer-vnc -a mctest -w"
              in p.stdout and not os.path.exists(v.file), p.stdout)
        p, _ = v.run("view")
        check("view: shows the Keychain command, not a password, exit 0", p.returncode == 0 and "find-generic-password" in p.stdout
              and pw not in p.stdout, p.stdout)
        # Another install's write in between (it re-creates the item right after any delete): what's stored must be
        # this run's password, in the Keychain or (if the Keychain didn't take it) the fallback file; never the other's.
        for refuse in ("", "1"):
            json.dump({"metacomputer-vnc/mctest": {"value": "Other123", "comment": "mcomp-someoneelse"}},
                      open(os.path.join(v.stubs, "keychain.json"), "w"))
            p, s = v.run("_vnc-install", STUB_SECURITY_RACE="1", **({"STUB_SECURITY_REFUSE": "1"} if refuse else {}))
            held = (v.keychain().get("metacomputer-vnc/mctest") or {}).get("value")
            infile = open(v.file).read() if os.path.exists(v.file) else None
            check(f"keychain, another write in between{' and the Keychain refusing' if refuse else ''}: the VM's password is the one kept "
                  f"({'the fallback file' if refuse else 'the Keychain item, updated in place'}), never the other install's",
                  p.returncode == 0 and s["pw"] and (infile == s["pw"] if refuse else (held == s["pw"] and infile is None)),
                  (held, infile, s["pw"], p.stderr[-200:]))
            if os.path.exists(v.file):
                os.remove(v.file)
        for why, extra, slow in (("there's no login keychain", {"STUB_NO_KEYCHAIN": "1"}, False),
                                 ("the keychain silently doesn't take it (locked)", {"STUB_SECURITY_REFUSE": "1"}, False),
                                 ("finding the login keychain hangs (and ignores TERM)", {"STUB_SECURITY_HANG_AT": "login-keychain"}, True),
                                 ("`security -i` hangs (and ignores TERM)", {"STUB_SECURITY_HANG_AT": "-i"}, True),
                                 ("the check afterwards hangs (and ignores TERM)", {"STUB_SECURITY_HANG_AT": "find-generic-password"}, True)):
            if os.path.exists(v.file):
                os.remove(v.file)
            # (its wait is MCOMP_KEYCHAIN_WAIT, 3 s here: under 18 s in all, on a busy Mac too, is neither the default's
            # 20 s nor the 90 s of a stand-in that hangs)
            p, s = v.run("_vnc-install", **extra)
            pw2 = s["pw"]
            mode = stat.S_IMODE(os.stat(v.file).st_mode) if os.path.exists(v.file) else None
            check(f"keychain, {why}: falls back to a 0600 file within the wait, says so, leaks nothing",
                  p.returncode == 0 and mode == 0o600 and open(v.file).read() == pw2 and pw2 and "login Keychain" in p.stderr
                  and not leaked(pw2, p, s) and s["took"] < 18, (p.returncode, mode, round(s["took"], 1), p.stderr[-300:]))
            if slow:
                pid = int(open(os.path.join(v.stubs, "hang.pid")).read()) if os.path.exists(os.path.join(v.stubs, "hang.pid")) else None
                alive = False
                if pid:
                    try:
                        os.kill(pid, 0)
                        alive = True
                    except OSError:
                        pass
                check("keychain: the hung `security` is killed (TERM, then KILL), not left behind", pid and not alive, pid)
        # The two waits are worked out: one that isn't a number is refused by name, before anything reaches the VM.
        for k, argv, typed in (("MCOMP_KEYCHAIN_WAIT", "_vnc-install", None), ("MCOMP_VNC_PUSH_WAIT", "_vnc-push", "Abcd1234\n")):
            if os.path.exists(v.file):
                os.remove(v.file)
            p, s = v.run(argv, stdin=typed, **{k: f"a[$(touch {v.t}/ran)]"})
            check(f"{argv} with {k} that isn't a number: refused by name, no command in it runs, nothing sent to the VM",
                  p.returncode == 1 and k in p.stderr and "touch" not in p.stderr and not s["pw"] and not os.path.exists(v.t + "/ran"),
                  (p.returncode, p.stderr[-300:], s["pw"]))
        p, s = v.run("_vnc-install", STUB_NO_KEYCHAIN="1")
        os.chmod(v.file, 0o644)
        kept = open(v.file).read()
        p, s = v.run("_vnc-install")
        check("a usable password already in the file stays in use, is made 0600 again, and the Keychain isn't touched",
              s["pw"] == kept and stat.S_IMODE(os.stat(v.file).st_mode) == 0o600 and not s["sec"], (s["pw"], s["sec"][:2]))
        p, _ = v.run("view")
        check("view with that file: shows how to read the file", f"cat {v.sshdir}/vnc-pass" in p.stdout and kept not in p.stdout, p.stdout)
        # Never through a link.
        os.remove(v.file)
        target = os.path.join(v.t, "target.txt")
        write(target, "untouched\n")
        os.symlink(target, v.file)
        p, s = v.run("_vnc-install", STUB_NO_KEYCHAIN="1")
        check("a link in place of the password file: refused (exit 1), the link's target untouched, nothing pushed",
              p.returncode == 1 and "link" in p.stderr and open(target).read() == "untouched\n" and not s["pw"], (p.returncode, p.stderr))
        os.remove(v.file)
        # The old _vnc-push entry: the password on stdin, never in the environment.
        p, s = v.run("_vnc-push", stdin="Abc12345\n")
        check("_vnc-push takes the password on stdin and passes it on stdin", p.returncode == 0 and s["pw"] == "Abc12345"
              and "Abc12345" not in s["ssh"], (p.stderr, s["ssh"][:200]))
        p, s = v.run("_vnc-push", VNC_PASSWORD="FromEnv1")
        check("_vnc-push ignores a VNC_PASSWORD in the environment (refuses with nothing on stdin)", p.returncode == 1 and not s["pw"], p.stderr)
        p, s = v.run("_vnc-push", stdin="Abc12345\n", STUB_SSH_HANG="1", MCOMP_VNC_PUSH_WAIT="2")
        pid = int(open(os.path.join(v.stubs, "ssh.pid")).read()) if os.path.exists(os.path.join(v.stubs, "ssh.pid")) else None
        alive = False
        if pid:
            try:
                os.kill(pid, 0)
                alive = True
            except OSError:
                pass
        check("a VM that holds the password push open: stopped within MCOMP_VNC_PUSH_WAIT, ssh killed, exit 1",
              p.returncode == 1 and s["took"] < 45 and pid and not alive and "could not install the VNC password" in p.stderr,
              (p.returncode, round(s["took"], 1), pid, alive))
        # The password folder: private, under folders only their owners can change (or sticky ones like /tmp).
        shared = os.path.join(v.t, "shared")
        os.makedirs(shared)
        os.chmod(shared, 0o777)
        with open(v.conf, "a") as fh:
            fh.write(f'SSH_DIR="{shared}/keys"\n')
        p, s = v.run("_vnc-install", STUB_NO_KEYCHAIN="1")
        check("a password folder inside a folder others can write to (not sticky): refused, nothing written or pushed",
              p.returncode == 1 and "can be changed by someone else" in p.stderr and not os.path.exists(os.path.join(shared, "keys", "vnc-pass"))
              and not s["pw"], (p.returncode, p.stderr[-300:]))
        os.chmod(shared, 0o1777)
        p, s = v.run("_vnc-install", STUB_NO_KEYCHAIN="1")
        check("... the same folder made sticky (like /tmp): accepted", p.returncode == 0
              and stat.S_IMODE(os.stat(os.path.join(shared, "keys", "vnc-pass")).st_mode) == 0o600, p.stderr[-300:])
        os.chmod(shared, 0o755)
        os.chmod(os.path.join(shared, "keys"), 0o777)
        p, s = v.run("_vnc-install", STUB_NO_KEYCHAIN="1")
        check("a password folder of yours that others could write to: made 0700 before the file is touched",
              p.returncode == 0 and stat.S_IMODE(os.stat(os.path.join(shared, "keys")).st_mode) == 0o700, p.stderr[-300:])
    finally:
        v.close()
    v = VncBox(store="file")
    try:
        write(v.file, "", 0o644)
        p, s = v.run("_vnc-install")
        mode = stat.S_IMODE(os.stat(v.file).st_mode)
        check("file store, an empty 0644 file there: replaced by a new 0600 file holding a new password",
              p.returncode == 0 and mode == 0o600 and open(v.file).read() == s["pw"] and len(s["pw"]) == 8 and not s["sec"], (mode, p.stderr))
        os.chmod(v.file, 0o644)
        before = open(v.file).read()
        p, s = v.run("_vnc-install")
        check("file store, a usable 0644 file: kept, made 0600", s["pw"] == before and stat.S_IMODE(os.stat(v.file).st_mode) == 0o600)
        ex = open(os.path.join(LAB, "config", "local.env.example")).read()
        inst = open(INSTALL).read()
        check("install.sh writes VNC_PASSWORD_STORE=keychain into a new settings file; the example documents it",
              "echo 'VNC_PASSWORD_STORE=keychain' >> \"$CONF\"" in inst and "#VNC_PASSWORD_STORE=keychain" in ex)
    finally:
        v.close()


def test_vnc_push_waits():
    """The VM's half of a password change: session-init (one of a VM built before starts no server beside a running one)
    comes once the old server has ended, and one that doesn't end is killed: this user's alone, by all three programs that
    look for it. The command itself is run, with stand-ins for what it calls."""
    m = re.search(r"gssh ops '(umask 077; [^']*session-init)'", open(CLI).read())
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        d, bin_ = os.path.join(t, "d"), os.path.join(t, "bin")
        os.makedirs(d)
        # The old server is a file with the number of looks it stays for after pkill (nothing in it: until it's killed).
        write(os.path.join(bin_, "pkill"), '#!/bin/bash\necho "pkill $*" >> "$D/log"\n[ -e "$D/server" ] || exit 1\n'
                                           'case " $* " in *" -KILL "*) rm -f "$D/server" ;; *) : > "$D/told" ;; esac\n', 0o755)
        write(os.path.join(bin_, "pgrep"), '#!/bin/bash\n[ "$*" = "$ME" ] && [ -e "$D/server" ] || exit 1\nn="$(cat "$D/server")"\n'
                                           'if [ -e "$D/told" ] && [ -n "$n" ]; then [ "$n" -gt 0 ] || { rm -f "$D/server"; exit 1; }\n'
                                           '  echo $((n-1)) > "$D/server"; fi\nexit 0\n', 0o755)
        write(os.path.join(bin_, "sleep"), '#!/bin/bash\necho "sleep $*" >> "$D/log"\n', 0o755)
        write(os.path.join(bin_, "session-run"), '#!/bin/bash\necho "session-run $* $([ -e "$D/server" ] && echo beside the old one)" '
                                                 '>> "$D/log"\n', 0o755)
        script = (m.group(1) if m else "false").replace("/opt/metacomputer/bin/session-run", os.path.join(bin_, "session-run"))
        got, me = {}, f"-u {os.getuid()} -x x11vnc"
        for name, looks in (("none", None), ("at once", "0"), ("after 5 looks", "5"), ("never", "")):
            for f in ("log", "told", "server"):
                if os.path.exists(os.path.join(d, f)):
                    os.remove(os.path.join(d, f))
            if looks is not None:
                write(os.path.join(d, "server"), looks)
            p = subprocess.run(["bash", "-c", script], input="Abc12345\n", capture_output=True, text=True, timeout=60,
                               env={"HOME": os.path.join(t, "home"), "PATH": f"{bin_}:/usr/bin:/bin", "D": d, "ME": me})
            log = open(os.path.join(d, "log")).read().splitlines()
            got[name] = (p.returncode, sum(x.startswith("sleep ") for x in log), f"pkill -KILL {me}" in log, log[0], log[-1])
        ran = "session-run /opt/metacomputer/bin/session-init "
        check("a password change in the VM: session-init comes once the old server has ended (at once with none; after 5 "
              "looks for one that takes them); one that doesn't end is killed after 30, and then too",
              got == {"none": (0, 0, False, "pkill " + me, ran), "at once": (0, 0, False, "pkill " + me, ran),
                      "after 5 looks": (0, 5, False, "pkill " + me, ran), "never": (0, 30, True, "pkill " + me, ran)}, got)
        with open(os.path.join(t, "home", ".config", "metacomputer", "vnc-pass")) as f:
            check("...with the new password in its file, for its owner alone", f.read() == "Abc12345\n"
                  and stat.S_IMODE(os.fstat(f.fileno()).st_mode) == 0o600)
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_vnc_real_keychain():
    """The real `security`, on a throwaway keychain that exists only inside a temporary HOME (where it is the
    login keychain): the item is created through `security -i` and found afterwards. Skipped where `security`
    doesn't keep to that HOME."""
    sec = shutil.which("security") or "/usr/bin/security"
    if not os.path.exists(sec):
        print("SKIP the real security (not installed)")
        return
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    home = os.path.join(t, "home")
    kc = os.path.join(home, "Library", "Keychains", "login.keychain-db")
    os.makedirs(os.path.dirname(kc))
    senv = {"HOME": home, "PATH": "/usr/bin:/bin"}
    created = False
    try:
        r = subprocess.run([sec, "create-keychain", "-p", "throwaway-test-only", kc], env=senv, capture_output=True, text=True, timeout=30)
        created = r.returncode == 0
        login = subprocess.run([sec, "login-keychain"], env=senv, capture_output=True, text=True, timeout=30).stdout
        if not created or kc not in login:
            print("SKIP the real security (the throwaway keychain isn't this HOME's login keychain)")
            return
        stubs = os.path.join(t, "stubs")
        write(os.path.join(stubs, "ssh"), SSH_STUB, 0o755)
        conf = os.path.join(t, "test.env")
        write(conf, f'VM_NAME=mcrealtest\nSSH_DIR="{t}/keys"\nSSH_PORT=2999\nRUN_DIR="{t}/run"\nLOG_DIR="{t}/logs"\n'
                    f'VNC_PASSWORD_STORE=keychain\nLUME="{t}/no-lume"\n')
        py = os.path.dirname(os.path.realpath(PY))
        p = as_user_at_terminal([CLI, "_vnc-install"], {"HOME": home, "PATH": f"{stubs}:{py}:/usr/bin:/bin", "MCOMP_CONFIG": conf,
                                                        "STUB_DIR": stubs, "PY": PY, "MCOMP_LOCK_DIR": os.path.join(t, "locks")})
        pw = open(os.path.join(stubs, "ssh.stdin")).read().strip() if os.path.exists(os.path.join(stubs, "ssh.stdin")) else ""
        found = subprocess.run([sec, "find-generic-password", "-s", "metacomputer-vnc", "-a", "mcrealtest", kc], env=senv,
                               capture_output=True, text=True, timeout=30)
        check("real security: the password goes into the (throwaway) login keychain through `security -i`, no fallback file",
              p.returncode == 0 and found.returncode == 0 and not os.path.exists(os.path.join(t, "keys", "vnc-pass"))
              and pw and pw not in p.stdout + p.stderr and '"icmt"<blob>="mcomp-' in found.stdout, (p.returncode, found.returncode, p.stderr[-300:]))
        p2 = as_user_at_terminal([CLI, "_vnc-install"], {"HOME": home, "PATH": f"{stubs}:{py}:/usr/bin:/bin", "MCOMP_CONFIG": conf,
                                                         "STUB_DIR": stubs, "PY": PY, "MCOMP_LOCK_DIR": os.path.join(t, "locks")})
        found2 = subprocess.run([sec, "find-generic-password", "-s", "metacomputer-vnc", "-a", "mcrealtest", kc], env=senv,
                                capture_output=True, text=True, timeout=30)
        check("real security, again: the existing item is updated in place (-U) and verified by the new tag, still no fallback file",
              p2.returncode == 0 and found2.returncode == 0 and found2.stdout != found.stdout
              and not os.path.exists(os.path.join(t, "keys", "vnc-pass")), (p2.returncode, p2.stderr[-300:]))
    finally:
        if created:
            subprocess.run([sec, "delete-keychain", kc], env=senv, capture_output=True, timeout=30)
        shutil.rmtree(t, ignore_errors=True)


def test_codex_step():
    """install.sh --only-codex with the real codex command, in a throwaway HOME and CODEX_HOME: the MCP server with its
    tool timeout, the skill links, the rules (checked by Codex's own checker), a second run changing nothing, and
    --uninstall removing exactly those."""
    codex = shutil.which("codex")
    if not codex:
        print("SKIP the Codex step's checks: no codex command on this Mac")
        return
    t = tempfile.mkdtemp(prefix="mcomp-codex-")
    try:
        home, ch = os.path.join(t, "home"), os.path.join(t, "home", ".codex")
        os.makedirs(ch)
        write(os.path.join(ch, "config.toml"), '[tui]\n\n[mcp_servers.other]\ncommand = "/bin/echo"\n')
        env = dict(os.environ, HOME=home, CODEX_HOME=ch, MCOMP_LOCK_DIR=os.path.join(home, ".locks"))   # never the account's lock
        for k in ("MCOMP_CONFIG", "MCOMP_VM"):
            env.pop(k, None)
        p = subprocess.run([INSTALL, "--only-codex"], env=env, capture_output=True, text=True, timeout=120,
                           stdin=subprocess.DEVNULL)
        cfg = open(os.path.join(ch, "config.toml")).read()
        import tomllib
        srv = tomllib.loads(cfg)["mcp_servers"]
        check("--only-codex: the MCP server metacomputer runs this checkout's mcp-lazy, with a 600 s tool timeout and its "
              "tools approved, and the other server stays", p.returncode == 0 and srv["metacomputer"]["command"] == CLI
              and srv["metacomputer"]["args"] == ["mcp-lazy"] and srv["metacomputer"]["tool_timeout_sec"] == 600
              and srv["metacomputer"]["default_tools_approval_mode"] == "approve"
              and srv["other"]["command"] == "/bin/echo", (p.returncode, p.stdout[-400:], p.stderr[-300:], cfg))
        sk = os.path.join(home, ".agents", "skills")
        check("...the skills metacomputer and cua-driver link into the checkout (~/.agents/skills)",
              os.readlink(os.path.join(sk, "metacomputer")) == os.path.join(LAB, "skills", "metacomputer")
              and os.readlink(os.path.join(sk, "cua-driver")) == os.path.join(LAB, ".claude", "skills", "cua-driver"))
        rules = os.path.join(ch, "rules", "metacomputer.rules")

        def decision(*cmd):
            r = subprocess.run([codex, "execpolicy", "check", "-r", rules, *cmd], capture_output=True, text=True, timeout=60)
            try:
                return json.loads(r.stdout).get("decision")
            except ValueError:
                return r.stdout + r.stderr
        want = {("metacomputer", "status"): "allow", ("mcomp", "web", "debug", "x"): "allow",
                (os.path.join(home, ".local", "bin", "metacomputer"), "sh", "-c", "ls"): "allow",
                (CLI, "reset"): "prompt", ("metacomputer", "--vm", "demo", "reset"): "prompt",
                ("metacomputer", "vm", "delete", "x"): "prompt", ("metacomputer", "learn", "approve", "x"): "prompt",
                ("metacomputer", "secrets", "unlock"): "forbidden", ("metacomputer", "handoff", "done"): "forbidden",
                ("metacomputer", "view", "--remember"): "forbidden", ("metacomputer", "secrets", "fill", "gh"): "allow",
                ("metacomputer", "each", "main", "--", "reset", "--yes"): "prompt", ("metacomputer", "test"): "prompt",
                ("metacomputer", "some-new-command"): None, ("metacomputer", "stop"): "allow",
                ("metacomputer", "stop", "--override", "--force"): "prompt", ("metacomputer", "stop", "--force"): "prompt",
                ("metacomputer", "sh", "--override", "-c", "x"): "prompt"}
        got = {k: decision(*k) for k in want}
        check("...the rules: everyday commands allowed, VM changes and `each` ask, the user's own commands refused, a "
              "command no rule names stays in the sandbox (Codex's checker)",
              got == want, {k: v for k, v in got.items() if want[k] != v})
        p2 = subprocess.run([INSTALL, "--only-codex"], env=env, capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL)
        check("...a second run changes nothing", p2.returncode == 0 and open(os.path.join(ch, "config.toml")).read() == cfg
              and "already registered" in p2.stdout, (p2.returncode, p2.stdout[-300:]))
        # the first format of the rules (never released: no checkout line) is metacomputer's own, and is rewritten
        rules_text = open(rules).read().split("\n")
        legacy = "\n".join(rules_text[:3] + ["#"] + rules_text[4:]).replace('"each", ', "")
        write(rules, legacy)
        p4 = subprocess.run([INSTALL, "--only-codex"], env=env, capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL)
        check("...rules in the first format (no checkout line) are rewritten with the current ones",
              p4.returncode == 0 and decision("metacomputer", "each", "main", "--", "reset") == "prompt"
              and open(rules).read().split("\n")[3] == "# metacomputer checkout: " + LAB, p4.stdout[-300:])
        write(os.path.join(ch, "rules", "mine.rules"), "# the user's own\n")
        p3 = subprocess.run([INSTALL, "--uninstall"], env=env, capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL)
        left = tomllib.loads(open(os.path.join(ch, "config.toml")).read()).get("mcp_servers", {})
        check("--uninstall removes the server, the skill links and the rules, and nothing of the user's",
              p3.returncode == 0 and "metacomputer" not in left and "other" in left and not os.listdir(sk)
              and os.listdir(os.path.join(ch, "rules")) == ["mine.rules"], (p3.returncode, left, os.listdir(sk)))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_codex_skill_links():
    """The Codex step's skill links in ~/.agents/skills follow the rule the other agents' do (Codex's re-check): a link is
    metacomputer's only when it points into this checkout's own skill folders, a relative target read from the link's
    own folder (never the installer's). A broken link of someone else's, one into another folder of the same name, and
    a relative one that only looks like the checkout's from where install.sh runs are left as they are, named by their
    path only, and the step is unfinished (exit 1, recorded for `metacomputer update`); a link into the checkout, the
    wrong skill or relative, is put right. With the real codex, in a throwaway HOME and CODEX_HOME."""
    if not shutil.which("codex"):
        print("SKIP the Codex skill-link checks: no codex command on this Mac")
        return
    t = tempfile.mkdtemp(prefix="mcomp-codex-")
    try:
        home, ch = os.path.join(t, "home"), os.path.join(t, "home", ".codex")
        os.makedirs(ch)
        env = dict(os.environ, HOME=home, CODEX_HOME=ch, MCOMP_LOCK_DIR=os.path.join(home, ".locks"))   # never the account's lock
        for k in ("MCOMP_CONFIG", "MCOMP_VM"):
            env.pop(k, None)
        sk = os.path.join(home, ".agents", "skills")
        os.makedirs(sk)
        os.makedirs(os.path.join(home, "mine", "skills", "cua-driver"))
        stamp = os.path.join(home, ".local", "share", "metacomputer", "installed.json")
        write(stamp, json.dumps({"version": "v0.4.5", "commit": "0" * 40, "checkout": LAB, "incomplete": []}))

        def go():
            return subprocess.run([INSTALL, "--only-codex"], env=env, capture_output=True, text=True, timeout=180,
                                  stdin=subprocess.DEVNULL, cwd=t)

        def incomplete():
            try:
                return json.load(open(stamp)).get("incomplete") or []
            except (OSError, ValueError):
                return None
        for first, second in ((("/unmounted/custom/skills/metacomputer", "../../mine/skills/cua-driver")),
                              ("./skills/metacomputer", os.path.join(home, "mine", "skills", "cua-driver"))):
            for n, target in (("metacomputer", first), ("cua-driver", second)):
                if os.path.lexists(os.path.join(sk, n)):
                    os.remove(os.path.join(sk, n))
                os.symlink(target, os.path.join(sk, n))
            write(stamp, json.dumps({"version": "v0.4.5", "commit": "0" * 40, "checkout": LAB, "incomplete": []}))
            p = go()
            check(f"Codex: links of someone else's ({first}, {second}) are left as they are, named by their path only; "
                  "exit 1, recorded as unfinished", p.returncode == 1
                  and os.readlink(os.path.join(sk, "metacomputer")) == first
                  and os.readlink(os.path.join(sk, "cua-driver")) == second
                  and "~/.agents/skills/metacomputer is already there and isn't metacomputer's" in p.stdout
                  and first not in p.stdout + p.stderr and second not in p.stdout + p.stderr
                  and "codex" in (incomplete() or []), (p.returncode, p.stdout[-600:], incomplete()))
        for n in ("metacomputer", "cua-driver"):
            os.remove(os.path.join(sk, n))
        os.symlink(os.path.relpath(os.path.join(LAB, "skills", "metacomputer"), sk), os.path.join(sk, "cua-driver"))
        os.symlink(os.path.join(LAB, ".claude", "skills", "cua-driver"), os.path.join(sk, "metacomputer"))
        p = go()
        check("Codex: links into this checkout's own skill folders (relative, or the wrong skill) are metacomputer's: "
              "put right, exit 0, nothing left unfinished", p.returncode == 0
              and os.readlink(os.path.join(sk, "metacomputer")) == os.path.join(LAB, "skills", "metacomputer")
              and os.readlink(os.path.join(sk, "cua-driver")) == os.path.join(LAB, ".claude", "skills", "cua-driver")
              and "codex" not in (incomplete() or []), (p.returncode, p.stdout[-400:], incomplete()))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_codex_config_edits():
    """The Codex step changes only metacomputer's own registration (F10: its command exactly this checkout's launcher, a
    path earlier versions registered under it, or ~/.local/bin/metacomputer; exactly ["mcp-lazy"]), read again whole
    right before the change, and never writes a config.toml it can't edit exactly. Anything else (a program under the
    checkout, a moved checkout's launcher) is left byte for byte, said without its arguments, with the command to
    remove it yourself, and the step counts as unfinished (exit 1). --uninstall removes only metacomputer's own, and
    keeps the command links while an entry that stays runs them (F11)."""
    if not shutil.which("codex"):
        print("SKIP the Codex config checks: no codex command on this Mac")
        return
    t = tempfile.mkdtemp(prefix="mcomp-codex-")
    try:
        import tomllib
        home, ch = os.path.join(t, "home"), os.path.join(t, "home", ".codex")
        os.makedirs(ch)
        env = dict(os.environ, HOME=home, CODEX_HOME=ch, MCOMP_LOCK_DIR=os.path.join(home, ".locks"))   # never the account's lock
        for k in ("MCOMP_CONFIG", "MCOMP_VM"):
            env.pop(k, None)
        cfg_path = os.path.join(ch, "config.toml")

        def go(*args, **extra):
            return subprocess.run([INSTALL, *args], env=dict(env, **extra), capture_output=True, text=True, timeout=180,
                                  stdin=subprocess.DEVNULL)
        legacy = os.path.join(LAB, "bin", "vc")          # a path earlier versions registered under this checkout
        tricky = ('developer_instructions = """\nAn example:\n[mcp_servers.metacomputer]\ncommand = "x"\n"""\n\n'
                  f'[mcp_servers."metacomputer"]\ncommand = "{legacy}"\nargs = ["mcp-lazy"]\n')
        write(cfg_path, tricky)
        p = go("--only-codex")
        check("Codex: metacomputer's own table it can't edit exactly (its header only inside a string) is left as it was, "
              "the install goes on, and the step counts as unfinished", p.returncode == 1
              and open(cfg_path).read() == tricky and "couldn't point" in p.stdout and "rules:" in p.stdout
              and "didn't finish" in p.stderr, (p.returncode, p.stdout[-400:], p.stderr[-300:]))
        mine = (f'[mcp_servers.metacomputer]\ncommand = "{legacy}"\nargs = ["mcp-lazy"]\n'
                'default_tools_approval_mode = "writes"\ndisabled_tools = ["kill_app"]\nenv = { A = "1" }\n')
        write(cfg_path, mine)
        p = go("--only-codex")
        srv = tomllib.loads(open(cfg_path).read())["mcp_servers"]["metacomputer"]
        check("Codex: a path earlier versions registered under this checkout now runs bin/metacomputer, and keeps what "
              "you set on it", p.returncode == 0 and srv["command"] == CLI and srv["default_tools_approval_mode"] == "writes"
              and srv["disabled_tools"] == ["kill_app"] and srv["env"] == {"A": "1"} and srv["tool_timeout_sec"] == 600,
              (srv, p.stdout[-300:]))
        # F10: foreign, whatever its path looks like: never rewritten or removed.
        token = "SYNTHETIC-TOKEN-4f9c2e71d0"
        for why, cmd, args in (("a program under the checkout that isn't its launcher", os.path.join(LAB, "tools", "unrelated-server"), ["mcp-lazy"]),
                               ("a moved checkout's launcher (gone)", "/gone/old/bin/metacomputer", ["mcp-lazy"]),
                               ("this checkout's launcher with other arguments", CLI, ["--token", token])):
            foreign = f'[mcp_servers.metacomputer]\ncommand = "{cmd}"\nargs = {json.dumps(args)}\n'
            write(cfg_path, foreign)
            p = go("--only-codex")
            out = p.stdout + p.stderr
            check(f"Codex: {why}: left byte for byte, said by its program's name only, with the command to remove it "
                  "yourself; unfinished (exit 1)", p.returncode == 1 and open(cfg_path).read() == foreign
                  and "isn't metacomputer's" in out and "codex mcp remove metacomputer, then ./install.sh --only-codex" in out
                  and f"with {len(args)} argument" in out and token not in out and "/gone/old" not in out
                  and os.path.join(LAB, "tools") not in out, (p.returncode, out[-500:]))
            p = go("--uninstall")
            check(f"…and --uninstall leaves it: {why}", open(cfg_path).read() == foreign and token not in p.stdout + p.stderr,
                  (p.returncode, p.stdout[-300:]))
        # The whole entry is read again right before the change: one that changes in between is left as it is.
        count = os.path.join(t, "count")
        shim = os.path.join(t, "python3-shim")
        write(shim, "#!/bin/sh\n"
                    'case " $* " in *" codex-entry "*)\n'
                    f'  n=$(cat "{count}" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "{count}"\n'
                    f'  [ "$n" != 2 ] || printf \'\\n[mcp_servers.metacomputer.env]\\nADDED_ELSEWHERE = "1"\\n\' >> "{cfg_path}" ;;\n'
                    f'esac\nexec "{sys.executable}" "$@"\n', 0o755)
        plain = f'[mcp_servers.metacomputer]\ncommand = "{legacy}"\nargs = ["mcp-lazy"]\n'
        write(cfg_path, plain)
        p = go("--only-codex", MCOMP_BREW_PYTHON=shim)
        srv = tomllib.loads(open(cfg_path).read())["mcp_servers"]["metacomputer"]
        check("Codex: metacomputer's own entry that changes right before its command is changed: left as it is (the "
              "change kept), said, exit 1", p.returncode == 1 and "changed since it was read" in p.stdout
              and srv["command"] == legacy and srv.get("env") == {"ADDED_ELSEWHERE": "1"}, (p.stdout[-400:], srv))
        # F11: a Codex entry of yours that runs ~/.local/bin/metacomputer --vm other mcp-lazy: --uninstall keeps it and the
        # command links it runs.
        os.remove(cfg_path)
        p = go("--only-codex")
        link = os.path.join(home, ".local", "bin", "metacomputer")
        custom = f'[mcp_servers.metacomputer]\ncommand = "{link}"\nargs = ["--vm", "other", "mcp-lazy"]\n'
        write(cfg_path, custom)
        p = go("--uninstall")
        check("--uninstall with a Codex entry of yours running ~/.local/bin/metacomputer --vm other mcp-lazy: the entry "
              "stays, and so do the command links it runs (said)", open(cfg_path).read() == custom
              and os.readlink(link) == CLI and os.readlink(os.path.join(home, ".local", "bin", "mcomp")) == CLI
              and "kept" in p.stdout, (p.returncode, p.stdout[-500:]))
        os.remove(cfg_path)
        p = go("--uninstall")
        check("…and without it, the links go", not os.path.lexists(link), p.stdout[-300:])
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_codex_config_file():
    """Codex's config.toml is yours: the Codex step puts a new one in its place only while it's still the file it read. One
    that is a link (kept with your dotfiles, say) stays one, with the lines to add said; what's saved in it meanwhile (a
    project Codex came to trust) isn't lost; and a step that fails leaves nothing beside it."""
    if not shutil.which("codex"):
        print("SKIP the Codex settings file's checks: no codex command on this Mac")
        return
    t = tempfile.mkdtemp(prefix="mcomp-codex-")
    try:
        home, ch, kept = os.path.join(t, "home"), os.path.join(t, "home", ".codex"), os.path.join(t, "dotfiles", "codex.toml")
        cfg = os.path.join(ch, "config.toml")
        env = dict(os.environ, HOME=home, CODEX_HOME=ch, MCOMP_LOCK_DIR=os.path.join(home, ".locks"))   # never the account's lock
        for k in ("MCOMP_CONFIG", "MCOMP_VM"):
            env.pop(k, None)

        def go(**extra):
            return subprocess.run([INSTALL, "--only-codex"], env=dict(env, **extra), capture_output=True, text=True,
                                  timeout=180, stdin=subprocess.DEVNULL)

        def warned(p, *words):
            return [x for x in p.stdout.splitlines() if x.startswith("  !") and all(w in x for w in words)]
        lines = ("tool_timeout_sec = 600", 'default_tools_approval_mode = "approve"')
        own = f'model = "mine"\n\n[mcp_servers.metacomputer]\ncommand = "{CLI}"\nargs = ["mcp-lazy"]\n'
        write(kept, own)
        os.makedirs(ch)
        os.symlink(kept, cfg)
        p = go()
        check("Codex: a config.toml that is a link stays one, the file it leads to as it was, and the lines to add are said",
              os.path.islink(cfg) and open(kept).read() == own and p.returncode == 0
              and len(warned(p, cfg, "is a link", *lines)) == 1, (os.path.islink(cfg), p.returncode, p.stdout[-700:]))
        os.path.islink(cfg) or (os.remove(cfg), os.symlink(kept, cfg))
        write(kept, own + "\n".join(lines) + "\n")
        p = go()
        check("...once you've added them, there's nothing more to say", os.path.islink(cfg) and p.returncode == 0
              and not warned(p, cfg) and "may take up to 600 s" in p.stdout, (p.returncode, p.stdout[-700:]))
        old = own.replace(CLI, os.path.join(LAB, "bin", "vc"))          # a path earlier versions registered
        write(kept, old)
        p = go()
        check("...and a registration in it that earlier versions made is left too, said, the step unfinished",
              os.path.islink(cfg) and open(kept).read() == old and p.returncode == 1 and warned(p, "couldn't point"),
              (os.path.islink(cfg), p.returncode, p.stdout[-700:]))
        os.remove(cfg)
        # The step's own Python, with something else happening once it has worked out the new file (before it writes that).
        shim, prelude = os.path.join(t, "python3-shim"), os.path.join(t, "prelude.py")
        write(shim, "#!/bin/sh\n"
                    f'case " $* " in "-I - "*" settings "*|" -I - "*" settings "*) shift 2; exec "{sys.executable}" "{prelude}" "$@" ;; esac\n'
                    f'exec "{sys.executable}" "$@"\n', 0o755)
        trust = '\n[projects."/tmp/a-project"]\ntrust_level = "trusted"\n'
        then = {"a change": f"open({cfg!r}, 'a').write({trust!r})", "a failure": "os.replace = full"}
        for what, do in then.items():
            write(prelude, "import os, sys, tomllib\n"
                           "real = tomllib.loads\n\n\n"
                           "def full(*a, **k):\n    raise OSError(28, 'No space left on device')\n\n\n"
                           "def loads(s):\n"
                           "    got = real(s)\n"
                           "    if 'tool_timeout_sec = ' in s:\n"
                           f"        {do}\n"
                           "    return got\n\n\n"
                           "tomllib.loads = loads\n"
                           "exec(compile(sys.stdin.read(), '<stdin>', 'exec'))\n")
            write(cfg, own)
            p = go(MCOMP_BREW_PYTHON=shim)
            if what == "a change":
                check("Codex: what it saves in config.toml while the step changes that isn't lost: the file is left, said, to "
                      "run again", open(cfg).read() == own + trust and len(warned(p, cfg, "changed", "./install.sh --only-codex")) == 1,
                      (open(cfg).read(), p.stdout[-700:]))
            else:
                check("Codex: a config.toml that can't be replaced stays as it was, and nothing is left beside it",
                      open(cfg).read() == own and len(warned(p, cfg, *lines)) == 1
                      and [n for n in os.listdir(ch) if "config.toml" in n] == ["config.toml"], (os.listdir(ch), p.stdout[-700:]))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_agent_choices():
    """Each run sets up the agents installed on this Mac (Claude Code, Codex), and remembers --no-claude / --no-codex
    until --claude / --codex; with neither installed, the command is still linked and it says how to add one later."""
    codex, claude = shutil.which("codex"), shutil.which("claude")
    if not codex:
        print("SKIP the agent choice checks: no codex command on this Mac")
        return
    t = tempfile.mkdtemp(prefix="mcomp-agents-")
    try:
        home = os.path.join(t, "home")
        os.makedirs(os.path.join(home, ".codex"))
        # install.sh's lock of its own: the account's made these runs wait and stop while another install.sh of this
        # account ran (another suite's, another session's)
        env = dict(os.environ, HOME=home, CODEX_HOME=os.path.join(home, ".codex"), MCOMP_LOCK_DIR=os.path.join(t, "locks"))
        for k in ("MCOMP_CONFIG", "MCOMP_VM", "CLAUDE_CONFIG_DIR", "CLAUDECODE"):
            env.pop(k, None)

        def go(*args, path=None):
            e = dict(env, PATH=path) if path else env
            return subprocess.run([INSTALL, "--only-agents", *args], env=e, capture_output=True, text=True, timeout=300,
                                  stdin=subprocess.DEVNULL)

        def codex_set_up():
            import tomllib
            try:
                cfg = tomllib.loads(open(os.path.join(home, ".codex", "config.toml")).read())
            except OSError:
                return False
            return "metacomputer" in cfg.get("mcp_servers", {})

        def choice():
            try:
                return json.load(open(os.path.join(home, ".local", "share", "metacomputer", "agents.json")))
            except (OSError, ValueError):
                return {}
        p = go("--no-claude")
        check("--only-agents sets up the agents installed here: Codex (Claude Code left alone with --no-claude)",
              p.returncode == 0 and codex_set_up() and "Claude Code: left alone (--no-claude;" in p.stdout
              and os.path.islink(os.path.join(home, ".local", "bin", "metacomputer")), (p.returncode, p.stdout[-500:]))
        old_skill = os.path.join(home, ".claude", "skills", "virtual-computer")
        os.makedirs(os.path.dirname(old_skill))
        os.symlink(os.path.join(t, "old-checkout", "skills", "virtual-computer"), old_skill)
        p = go("--no-claude")
        check("--no-claude leaves everything of Claude Code's alone, the old skill name's link included",
              p.returncode == 0 and os.path.islink(old_skill), p.stdout[-300:])
        os.remove(os.path.join(home, ".codex", "config.toml"))
        p = go("--no-codex")
        check("--no-codex leaves Codex alone and is remembered", p.returncode == 0 and not codex_set_up()
              and "Codex: left alone (--no-codex;" in p.stdout and choice().get("codex") == "off"
              and choice().get("claude") == "off", (p.stdout[-400:], choice()))
        p = go()
        check("...so a later run (an update) doesn't add it either, and says why", p.returncode == 0 and not codex_set_up()
              and "--no-codex in an earlier run" in p.stdout and "--no-claude in an earlier run" in p.stdout, p.stdout[-400:])
        other = os.path.join(t, "other")
        os.makedirs(os.path.join(other, "bin"))
        for f in ("install.sh", os.path.join("bin", "metacomputer")):
            with open(os.path.join(other, f), "w") as fh:
                fh.write("#!/bin/sh\n")
        link = os.path.join(home, ".local", "bin", "metacomputer")
        os.remove(link)
        os.symlink(os.path.join(other, "bin", "metacomputer"), link)
        p = go()
        check("with both agents left alone, a run still links the command, so moving it from another checkout is "
              "refused without --switch (no terminal to ask), the link unchanged",
              p.returncode != 0 and "runs another checkout" in p.stdout + p.stderr
              and os.readlink(link) == os.path.join(other, "bin", "metacomputer"), (p.returncode, (p.stdout + p.stderr)[-400:]))
        os.remove(link)
        p = go("--codex")
        check("--codex sets it up again and remembers that", p.returncode == 0 and codex_set_up()
              and choice().get("codex") == "on", (p.stdout[-400:], choice()))
        p = go(path="/usr/bin:/bin")
        check("with no agent on PATH: the command is linked, and it says how to add one later",
              p.returncode == 0 and "no coding agent is installed" in p.stdout
              and os.path.islink(os.path.join(home, ".local", "bin", "metacomputer")), p.stdout[-400:])
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_setup_in_checkout():
    t = tempfile.mkdtemp(prefix="mcomp-install-")
    try:
        conf = os.path.join(t, "none.env")
        env = {"HOME": os.path.join(t, "home"), "PATH": "/usr/bin:/bin", "MCOMP_CONFIG": conf}
        p = subprocess.run([CLI, "setup"], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        check("metacomputer setup in a checkout with no terminal and no --yes: explains, exit 3, install.sh not run",
              p.returncode == 3 and "setup --yes" in p.stderr and "==>" not in p.stdout, (p.returncode, p.stdout[-200:], p.stderr))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_build_vault_quiet():
    """scripts/build-vault.sh leaves out the linker's harmless "search path ... not found" warnings (Swift with
    only the Command Line Tools) and nothing else; a failed compile still fails the build."""
    t = tempfile.mkdtemp(prefix="mcomp-vaultbuild-")
    try:
        fb = os.path.join(t, "bin")
        # a stand-in swiftc: the warnings and other output on both streams, then a binary that passes the selftest
        write(os.path.join(fb, "swiftc"), "#!/bin/bash\n"
              "out=; while [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=\"$2\"; shift; done\n"
              "echo \"ld: warning: search path '/Library/Developer/CommandLineTools/Developer/usr/lib' not found\"\n"
              "echo 'warning: a compiler warning, kept'\n"
              "echo \"ld: warning: search path '/Library/Developer/CommandLineTools/Developer/Library/Frameworks' "
              "not found\" >&2\n"
              "echo 'ld: warning: another linker warning, kept' >&2\n"
              "[ -z \"${STUB_SWIFTC_FAIL:-}\" ] || { echo 'error: a compile error, kept' >&2; exit 1; }\n"
              "printf '#!/bin/sh\\nexit 0\\n' > \"$out\"; chmod +x \"$out\"\n", 0o755)
        write(os.path.join(fb, "codesign"), "#!/bin/sh\nexit 0\n", 0o755)
        env = dict(os.environ, PATH=fb + ":/usr/bin:/bin:/usr/sbin:/sbin", HOME=os.path.join(t, "home"))
        out = os.path.join(t, "out", "mcomp-vault")
        r = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--out", out], env=env,
                           capture_output=True, text=True, timeout=120)
        check("build-vault.sh: the linker's 'search path ... not found' warnings aren't shown",
              r.returncode == 0 and os.path.exists(out) and "search path" not in r.stdout + r.stderr,
              (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        check("...every other line is, on its own stream",
              "a compiler warning, kept" in r.stdout and "another linker warning, kept" in r.stderr
              and "built " in r.stdout, (r.stdout[-300:], r.stderr[-300:]))
        os.remove(out)
        r = subprocess.run([os.path.join(LAB, "scripts", "build-vault.sh"), "--out", out],
                           env=dict(env, STUB_SWIFTC_FAIL="1"), capture_output=True, text=True, timeout=120)
        check("...and a compile that fails still fails the build, its error shown",
              r.returncode != 0 and not os.path.exists(out) and "a compile error, kept" in r.stderr,
              (r.returncode, r.stderr[-300:]))
    finally:
        shutil.rmtree(t, ignore_errors=True)


def test_quiet_builds():
    """The builds of mcomp-vm, the host tools and the vault print hundreds of harmless lines (Swift's warnings, Go's
    downloads): install.sh sends all of it, both streams, to a log in its logs folder and shows one line, then a ✓
    naming the log; a build that fails shows the log's last lines (escaped) and its path, and ends as before (mcomp-vm
    and the tools stop the install with their advice and exit status, the vault only warns)."""
    noise = ('for i in $(seq 1 80); do echo "/src/Sources/File$i.swift:$i:5: warning: harmless thing $i"; '
             'echo "warning: on stderr $i" >&2; done\necho "go: downloading example.com/mod v1.0.$RANDOM" >&2\n')

    def logs(root, name):
        d = os.path.join(root, "logs")
        return [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.startswith(f"build-{name}-")] if os.path.isdir(d) else []

    def runner_box(exit_code):
        """install.sh that builds mcomp-vm (the stand-in source's install.sh prints NOISE, then exits EXIT_CODE) and
        whose host tools are out of date (the stand-in build prints Go's downloads)."""
        b = Box()
        root = install_root(b)
        commit = re.search(r"^MCOMP_VM_COMMIT=(\w+)", open(os.path.join(LAB, "config", "defaults.env")).read(), re.M).group(1)
        build = ('#!/bin/bash\n' + noise + ('echo "error: the last thing it said, \033]52;c;Zm9v\007 with an escape" >&2\n'
                                            f'exit {exit_code}\n' if exit_code else
                                            'mkdir -p "$HOME/.local/bin"; printf "#!/bin/sh\\n" > "$HOME/.local/bin/mcomp-vm"\n'
                                            'chmod +x "$HOME/.local/bin/mcomp-vm"\n'))
        write(os.path.join(b.t, "mcomp-vm-install.sh"), build, 0o755)
        write(os.path.join(b.stubs, "git"), STUB_HEAD +
              f'case "$*" in *clone*) for a; do d="$a"; done; mkdir -p "$d"; cp "{b.t}/mcomp-vm-install.sh" "$d/install.sh" ;;\n'
              f'  *rev-parse*) echo {commit} ;;\nesac\n', 0o755)
        write(os.path.join(root, "scripts", "build-tools.sh"),
              '#!/bin/bash\nif [ "$1" = --check ]; then exit 1; fi\n'
              'for i in $(seq 1 30); do echo "go: downloading example.com/dep$i v0.$i.0" >&2; done\necho "built the tools"\n', 0o755)
        return b, root

    b, root = runner_box(0)
    try:
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"])
        term = p.stdout + p.stderr
        vm_logs, tool_logs = logs(root, "mcomp-vm"), logs(root, "tools")
        vm_text = open(vm_logs[0]).read() if len(vm_logs) == 1 else ""
        check("mcomp-vm's build prints 160 warning lines and succeeds: none of them on the terminal, the install goes on",
              p.returncode == 0 and "warning" not in term and "harmless thing" not in term and "==> Done" in p.stdout, term[-600:])
        check("...its log in the install's logs folder has every line, from both streams",
              all(f"warning: harmless thing {i}\n" in vm_text and f"warning: on stderr {i}\n" in vm_text for i in range(1, 81)),
              (vm_logs, vm_text[:200]))
        check("...one progress line, then a ✓ line naming the log",
              "building mcomp-vm" in p.stdout and re.search(r"✓.* mcomp-vm built .*build-mcomp-vm-\d{8}-\d{6}\.log", p.stdout),
              p.stdout[-800:])
        check("the host tools' build: Go's 'go: downloading' lines only in its log, and a ✓ line naming it",
              "go: downloading" not in term and len(tool_logs) == 1 and open(tool_logs[0]).read().count("go: downloading") == 30
              and re.search(r"✓.*host tools .*build-tools-\d{8}-\d{6}\.log", p.stdout), (tool_logs, p.stdout[-600:]))
    finally:
        b.close()
    # A logs folder that exists but can't be written: the builds still run, their logs go to temporary files.
    b, root = runner_box(0)
    try:
        ro = os.path.join(root, "logs")
        os.makedirs(ro, exist_ok=True)
        os.chmod(ro, 0o500)
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"])
        check("an unwritable logs folder: the builds still run and the install goes on, logging to a temporary file",
              p.returncode == 0 and "==> Done" in p.stdout and "mcomp-build-mcomp-vm." in p.stdout
              and "warning" not in p.stdout + p.stderr, (p.returncode, (p.stdout + p.stderr)[-500:]))
        os.chmod(ro, 0o700)
    finally:
        b.close()
    b, root = runner_box(3)
    try:
        p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", "--no-build"])
        err = p.stderr
        vm_logs = logs(root, "mcomp-vm")
        check("mcomp-vm's build fails: install stops with the build's exit status (3), naming the stage and its advice",
              p.returncode == 3 and 'stopped in "Lume, the VM runner' in err and "mcomp-vm didn't build" in err
              and "--lume=standard" in err, (p.returncode, err[-600:]))
        check("...after the end of the build's log (its last lines, not the first) and the log's path",
              "error: the last thing it said" in err and "warning: on stderr 80" in err and "harmless thing 1\n" not in err
              and len(vm_logs) == 1 and os.path.basename(vm_logs[0]) in err,
              (vm_logs, err[-900:]))
        check("...the log's lines escaped on the terminal (no raw escape sequence), the log itself exact",
              "\033]52" not in p.stdout + err and "\\x1b]52" in err and "\033]52" in open(vm_logs[0]).read(), err[-400:])
        check("...in that order: the log's end, its path, then the install's own advice",
              err.find("the last thing it said") < err.find("the whole log:") < err.find("install: stopped"), err[-600:])
    finally:
        b.close()
    # The vault: a build that warns a lot and succeeds, then one that fails (the install only warns and goes on).
    for fails in (False, True):
        b, root = vm_box("mctest,mctest-baseline")
        try:
            write(os.path.join(root, "scripts", "build-vault.sh"), "#!/bin/bash\n" + noise
                  + ("echo 'error: the vault compile failed' >&2\nexit 1\n" if fails else "echo 'installed the vault'\n"), 0o755)
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude"])
            term = p.stdout + p.stderr
            v = logs(root, "vault")
            text = open(v[0]).read() if len(v) == 1 else ""
            if not fails:
                check("the vault's build prints 160 warning lines and succeeds: none on the terminal, all in its log, ✓ naming it",
                      p.returncode == 0 and "warning" not in term and text.count("warning:") == 160 and "installed the vault" in text
                      and re.search(r"✓.*secrets vault.*build-vault-\d{8}-\d{6}\.log", p.stdout), (term[-600:], v))
            else:
                check("the vault's build fails: only a warning (exit 0, the install goes on to the VM and Done), "
                      "after the end of its log and its path",
                      p.returncode == 0 and "the vault didn't build" in p.stdout and "error: the vault compile failed" in p.stderr
                      and len(v) == 1 and os.path.basename(v[0]) in p.stderr and "harmless thing 1\n" not in term
                      and "already built" in p.stdout and "==> Done" in p.stdout, (p.returncode, term[-700:]))
        finally:
            b.close()


def test_vm_build_footer():
    """The VM build's advice: --replace-vm and the VM left to look at only when the build began (its marker is there);
    a build that stopped before it began (a refusal, such as settings whose folders are another VM's) made and deleted
    no VM, so its advice says that instead; one that made its VM and couldn't take its snapshot says how to take it."""
    for began in (False, True, "built"):
        b, root = vm_box("")
        try:
            marker = os.path.join(root, ".run", "build-unfinished-mctest")
            write(os.path.join(root, "bin", "metacomputer"),
                  '#!/bin/bash\necho "not building mctest: refused by the test" >&2\n'
                  + (f'mkdir -p "{os.path.dirname(marker)}"; echo started=1 > "{marker}"\n' if began else "")
                  + (f'echo built=1 >> "{marker}"\n' if began == "built" else "") + "exit 1\n", 0o755)
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude"])
            err = p.stderr
            if began == "built":
                check("a VM build that made its VM but couldn't take its snapshot: the advice is metacomputer baseline, not to delete it",
                      p.returncode == 1 and "metacomputer baseline" in err and "--replace-vm" not in err and "provisioning" not in err,
                      err[-500:])
            elif began:
                check("a VM build that began and failed: the advice names --replace-vm and the VM left running to look at",
                      p.returncode == 1 and "--replace-vm" in err and "metacomputer ssh admin" in err, err[-500:])
            else:
                check("a VM build that stopped before it began: exit 1 as before, no --replace-vm or VM to look at, says no VM was made",
                      p.returncode == 1 and "--replace-vm" not in err and "provisioning" not in err
                      and "no VM was made or deleted" in err and "run ./install.sh again" in err, err[-500:])
        finally:
            b.close()


def test_hints_name_the_vm():
    """What install.sh says to run is for the VM it sets up. While another computer is the default one (config/default-vm),
    or which one is can't be read, a command that names none isn't: then it names the VM (scripts/lib.sh mc_cmd's rule)."""
    verbs = r"(start|status|view|baseline|reset|build|ssh admin)\b"
    cases = (("a VM without its snapshot", "mctest", None, (), None, 1, ("baseline",)),
             ("a VM whose build couldn't take its snapshot", "mctest", "built", (), None, 1, ("baseline",)),
             ("...with --no-build", "mctest", "built", ("--no-build",), None, 0, ("baseline", "start", "status", "view")),
             ("a snapshot without its VM", "mctest-baseline", None, (), None, 1, ("reset",)),
             ("...with --no-build", "mctest-baseline", None, ("--no-build",), None, 0, ("reset", "start", "status", "view")),
             ("no VM, with --no-build", "", None, ("--no-build",), None, 0, ("build", "start", "status", "view")),
             ("a build that failed", "", None, (), "started=1", 1, ("ssh admin",)),
             ("a build that failed at its snapshot", "", None, (), "built=1", 1, ("baseline",)),
             ("a VM that's there", "mctest,mctest-baseline", None, (), None, 0, ("start", "status", "view")))

    def go(vms, marker, args, fails, default, config=False):
        b, root = vm_box(vms, marker)
        try:
            if not config:
                os.rename(b.env.pop("MCOMP_CONFIG"), os.path.join(root, "config", "local.env"))
            if default:
                write(os.path.join(root, "config", "default-vm"), default)
            if fails:
                left = os.path.join(root, ".run", "build-unfinished-mctest")
                write(os.path.join(root, "bin", "metacomputer"),
                      f'#!/bin/bash\nmkdir -p "{os.path.dirname(left)}"; echo {fails} > "{left}"\nexit 1\n', 0o755)
            p, _ = b.run([os.path.join(root, "install.sh"), "--yes", "--no-claude", *args])
            said = (p.stdout + p.stderr).replace(os.path.realpath(b.t), "BOX")
            return p.returncode, re.findall(r"((?:MCOMP_CONFIG=\S+ )?metacomputer(?: --vm \S+)?) " + verbs, said), said
        finally:
            b.close()
    for what, vms, marker, args, fails, rc, want in cases:
        got, said, out = go(vms, marker, args, fails, "work\n")
        check(f"another computer is the default, {what}: what it says to run ({', '.join(want)}) names the VM",
              got == rc and {v for _, v in said} == set(want) and {c for c, _ in said} == {"metacomputer --vm mctest"},
              (got, said, out[-600:]))
    for what, default, words in (("no default computer", None, "metacomputer"), ("the VM is the default itself", "mctest\n", "metacomputer"),
                                 ("which is the default can't be read", "two words\n", "metacomputer --vm mctest")):
        got, said, out = go("mctest", "built", ("--no-build",), None, default)
        check(f"{what}: `{words} baseline`, and so for the others", got == 0 and {c for c, _ in said} == {words}
              and {v for _, v in said} == {"baseline", "start", "status", "view"}, (got, said, out[-600:]))
        if default is None:
            check("...the last lines as they were", "  metacomputer start      boot the VM (about 12 s)\n"
                  "  metacomputer status     check every layer; exit code 0 means ready\n"
                  "  metacomputer view       watch or take over the desktop\n"
                  "  metacomputer help       everything else\n" in out, out[-900:])
    # No Python yet but Apple's stand-in for one, which opens a dialog to install the tools: it isn't asked who the default is.
    src, t = open(os.path.join(LAB, "install.sh")).read(), tempfile.mkdtemp()
    try:
        write(os.path.join(t, "config", "default-vm"), "mctest\n")
        os.symlink(os.path.join(LAB, "lib"), os.path.join(t, "lib"))
        parts = [re.search(rf"^{f}\(\) \{{.*?\}}$", src, re.M | re.S).group(0) for f in ("clt_ok", "tool_ok", "own_cmd")]
        for tools, words in (("return 2", "metacomputer --vm mctest"), ("echo /Library/Developer/CommandLineTools", "metacomputer")):
            p = subprocess.run(["/bin/bash", "-c", "\n".join([f"xcode-select() {{ {tools}; }}", *parts, "own_cmd"])], text=True,
                               capture_output=True, env={"PATH": "/usr/bin:/bin", "ROOT": t, "VM_NAME": "mctest", "PY311": ""})
            check(f"no python3 but macOS's own, {'without' if 'return' in tools else 'with'} the Command Line Tools: `{words}`",
                  p.stdout == words, (p.stdout, p.stderr[-300:]))
    finally:
        shutil.rmtree(t)
    got, said, out = go("mctest", "built", (), None, "work\n", config=True)
    check("settings in a file of their own (MCOMP_CONFIG): it's named, as an absolute path",
          got == 1 and said == [("MCOMP_CONFIG=BOX/local.env metacomputer", "baseline")], (got, said, out[-600:]))


def test_no_machine_paths():
    """Nothing in the installers or the defaults names one person's machine or tools."""
    bad = re.compile(r"/Users/[a-z]|secret exec|cua-lab/VNC|taild[0-9a-f]{4}|/Volumes/Elements")
    hits = []
    for rel in ("get.sh", "install.sh", "config/defaults.env", "config/local.env.example", "scripts/build-vm.sh",
                "scripts/fetch-artifacts.sh", "scripts/lib.sh", "bin/metacomputer", "docs/install.md",
                "guests/ubuntu/build.sh"):
        p = os.path.join(LAB, rel)
        if os.path.exists(p):
            for n, line in enumerate(open(p), 1):
                if bad.search(line):
                    hits.append(f"{rel}:{n}: {line.strip()[:120]}")
    check("installers, defaults and docs/install.md name no one's machine (home folders, personal tools, hosts)", not hits, hits)


test_stub_log()
test_get_args()
test_get_refusals()
test_get_space()
test_get_dry_run()
test_get_full_offline()
test_git_from_any_folder()
test_every_git_goes_through()
test_get_from_any_folder()
test_get_health_kept_vm()
test_get_health_other_default()
test_get_homebrew_and_confirm()
test_questions_left_unanswered()
test_get_existing()
test_get_confirm_provenance()
test_get_confirm_local_state()
test_get_confirm_new_copy()
test_get_settings_as_bash_reads_them()
test_install_refusals()
test_install_runner_source()
test_install_vm_decisions()
test_install_own_values()
test_install_other_default()
test_printed_commands()
test_install_lock()
test_build_vm_locks()
test_lock_lifetime()
test_vm_mutation_locks()
test_build_held_in_handoff()
test_settings_checked_where_used()
test_build_settings_first()
test_build_tools_stamps()
test_install_existing()
test_uninstall_vault_program()
test_install_tools_and_space()
test_vm_dir()
test_vnc_password()
test_vnc_push_waits()
test_vnc_real_keychain()
test_setup_in_checkout()
test_codex_step()
test_codex_skill_links()
test_codex_config_edits()
test_codex_config_file()
test_agent_choices()
test_build_vault_quiet()
test_quiet_builds()
test_vm_build_footer()
test_hints_name_the_vm()
test_no_machine_paths()
print(f"\n{'FAILED: ' + ', '.join(FAILS) if FAILS else 'all passed'}")
sys.exit(1 if FAILS else 0)
