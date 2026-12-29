#!/usr/bin/env python3
"""Which program runs the VM (LUME): mcomp-vm, formerly lume-secure. No VM: a temporary
HOME holds fake runners, and install.sh runs from a temporary copy of the checkout with
a fake git.

    python3 tests/test_vm_runner.py

scripts/lib.sh: the default is ~/.local/bin/mcomp-vm; while the configured runner isn't
installed and ~/.local/bin/lume-secure is, it uses that and prints one notice (once per
command, on stderr); with neither, LUME stays as configured and the usual error appears.
install.sh: it builds mcomp-vm from MCOMP_VM_REPO at MCOMP_VM_TAG and checks the commit;
a local.env's LUME_SECURE_* pins still count, the new names win; --lume=secure is an
alias; an existing lume-secure is left alone; --uninstall names the runner in use.
vm_status: the runner's "stopped" while this VM's own run process (RUN_DIR/lume.pid) still runs is "unknown" (the
runner couldn't look: macOS's sandbox), and `start` then refuses to start it again; a VM that is stopped stays "stopped".
Nor is "unknown" taken for stopped by what deletes, copies or replaces the VM, or lets its gateway and storage go:
reset, restore, checkpoint, baseline, stop and start refuse before anything is changed (the real functions from
bin/metacomputer and scripts/lib.sh, under /bin/bash, with a stand-in runner and the VM's run process alive), and every
delete or copy of the working VM (bin/metacomputer, build-vm.sh --replace, vm delete) is checked to come after that check.
Nor is one look at the VM that gets no answer (a busy runner) taken for "not running": whichever of a command's looks it
is, the command does what it does for a running VM, or ends there.
"""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(LAB, "scripts", "lib.sh")
FAILS = []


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


def fake_runner(home, name):
    write(os.path.join(home, ".local", "bin", name),
          "#!/bin/sh\n"
          "case \"$1\" in\n"
          "  ls) echo '[]' ;;\n"
          "  run) echo '  --no-share-clipboard --no-share-audio --no-share-rosetta --no-host-sharing' ;;\n"
          "  *) exit 1 ;;\n"
          "esac\n", 0o755)


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    td = tempfile.mkdtemp(prefix="mcomp-runner-")
    try:
        lib_cases(td)
        state_cases(td)
        lifecycle_cases(td)
        checkpoint_cases(td)
        install_cases(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


# --- scripts/lib.sh ---------------------------------------------------------------
def lib_cases(td):
    n = [0]

    def resolve(have, lume_line="", script='printf "%s" "$LUME"', extra_env=None, drop=()):
        """Source lib.sh with a fresh HOME that has the runners in HAVE; returns (LUME, stderr)."""
        n[0] += 1
        home = os.path.join(td, f"home{n[0]}")
        os.makedirs(home)
        for r in have:
            fake_runner(home, r)
        cfg = os.path.join(home, "test.env")
        write(cfg, f'VM_NAME=fake-runner-vm\nRUN_DIR="{home}/run"\nLOG_DIR="{home}/logs"\n{lume_line}\n')
        env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_LUME_NOTICE", "LUME", *drop)}
        env.update(HOME=home, MCOMP_CONFIG=cfg, MCOMP_EVENTS_DIR=os.path.join(home, "events"), **(extra_env or {}))
        r = subprocess.run(["bash", "-c", f'. "{LIB}"; {script}'], env=env, capture_output=True, text=True, timeout=30)
        return home, r

    home, r = resolve(["mcomp-vm"])
    check("default: ~/.local/bin/mcomp-vm", r.stdout == f"{home}/.local/bin/mcomp-vm", r.stdout)
    check("...without a notice", r.stderr == "", r.stderr)

    home, r = resolve(["mcomp-vm", "lume-secure"])
    check("mcomp-vm and lume-secure both installed: mcomp-vm", r.stdout == f"{home}/.local/bin/mcomp-vm", r.stdout)
    check("...without a notice", r.stderr == "", r.stderr)

    home, r = resolve(["lume-secure"])
    lines = r.stderr.splitlines()
    check("only lume-secure installed: it's used", r.stdout == f"{home}/.local/bin/lume-secure", r.stdout)
    check("...with one notice line, on stderr", len(lines) == 1 and "mcomp-vm's former name" in r.stderr, r.stderr)
    check("...that names the missing runner and ./install.sh",
          f"{home}/.local/bin/mcomp-vm isn't installed" in r.stderr and "./install.sh installs mcomp-vm" in r.stderr,
          r.stderr)

    home, r = resolve(["lume-secure"], 'LUME="/nonexistent/mcomp-test/mcomp-vm"')
    check("a configured runner that's missing: lume-secure", r.stdout == f"{home}/.local/bin/lume-secure", r.stdout)
    check("...and the notice names the configured path", "/nonexistent/mcomp-test/mcomp-vm isn't installed" in r.stderr,
          r.stderr)

    home, r = resolve(["lume-secure"], script=f'bash -c \'. "{LIB}"; printf "%s" "$LUME"\'')
    check("a script the command runs uses lume-secure too", r.stdout == f"{home}/.local/bin/lume-secure", r.stdout)
    check("...and the notice appears once, not again", r.stderr.count("mcomp-vm's former name") == 1, r.stderr)

    home, r = resolve(["lume-secure", "mcomp-vm"], 'LUME="$HOME/.local/bin/lume-secure"')
    check("a local.env from before the rename (LUME=lume-secure): kept as set",
          r.stdout == f"{home}/.local/bin/lume-secure", r.stdout)
    check("...without a notice", r.stderr == "", r.stderr)

    home, r = resolve(["lume-secure", "lume"], 'LUME="$HOME/.local/bin/lume"')
    check("standard Lume as configured: kept", r.stdout == f"{home}/.local/bin/lume", r.stdout)
    check("...without a notice", r.stderr == "", r.stderr)

    home, r = resolve([])
    check("neither installed: LUME stays mcomp-vm", r.stdout == f"{home}/.local/bin/mcomp-vm", r.stdout)
    check("...without a notice", r.stderr == "", r.stderr)
    home, r = resolve([], script=f'"{LAB}/scripts/build-vm.sh"')
    check("...and build stops with the usual error",
          r.returncode != 0 and f"lume not found ({home}/.local/bin/mcomp-vm)" in r.stdout + r.stderr,
          (r.returncode, (r.stdout + r.stderr)[-300:]))

    # Python: 3.11 or later. Apple's /usr/bin/python3 is 3.9, where parts of metacomputer fail.
    pyd = os.path.join(td, "pybin")
    os.makedirs(pyd, exist_ok=True)
    old_py = os.path.join(pyd, "python3")   # a python3 that says it's 3.9 (fails the version check), else real
    write(old_py, '#!/bin/sh\nfor a; do case "$a" in *version_info*) exit 1 ;; esac; done\nexec ' + sys.executable + ' "$@"\n', 0o755)
    gone = os.path.join(td, "no-such-python3")
    keep = ("PY", "MCOMP_PY_CHECKED")
    home, r = resolve(["mcomp-vm"], script='printf "%s" "$PY"', drop=keep,
                      extra_env={"MCOMP_BREW_PYTHON": sys.executable})
    check("Python: Homebrew's (3.11 or later) is chosen", r.returncode == 0 and r.stdout == sys.executable, (r.stdout, r.stderr))
    home, r = resolve(["mcomp-vm"], script='printf "%s" "$PY"', drop=keep,
                      extra_env={"MCOMP_BREW_PYTHON": gone, "PATH": pyd + os.pathsep + "/usr/bin:/bin"})
    check("Python: only a python3 older than 3.11: stops and says to install it with Homebrew",
          r.returncode == 1 and "needs Python 3.11 or later" in r.stderr and "brew install python" in r.stderr, (r.returncode, r.stderr))
    home, r = resolve(["mcomp-vm"], script='printf "%s" "$PY"', drop=keep, extra_env={"PY": old_py})
    check("Python: PY set to one older than 3.11: stops and says so", r.returncode == 1 and f"PY={old_py} isn't Python 3.11" in r.stderr,
          (r.returncode, r.stderr))
    home, r = resolve(["mcomp-vm"], script=f'bash -c \'. "{LIB}"; printf "%s" "$PY"\'', drop=keep,
                      extra_env={"MCOMP_BREW_PYTHON": sys.executable})
    check("Python: a script the command runs inherits the choice", r.returncode == 0 and r.stdout == sys.executable, (r.stdout, r.stderr))
    # The benchmark run directly with a Python older than 3.11: one clear line, no traceback.
    old39 = "/usr/bin/python3"
    if os.path.exists(old39) and subprocess.run([old39, "-c", "import sys; sys.exit(sys.version_info >= (3, 11))"],
                                                capture_output=True).returncode == 0 and subprocess.run(
                                                    ["xcode-select", "-p"], capture_output=True).returncode == 0:
        r = subprocess.run([old39, "-B", os.path.join(LAB, "bench", "bench.py"), "--help"], capture_output=True, text=True, timeout=60)
        check("bench.py under Python 3.9: says it needs 3.11 and how to get it, no traceback",
              r.returncode != 0 and "needs Python 3.11 or later" in r.stderr and "Traceback" not in r.stderr, (r.returncode, r.stderr[-300:]))


# --- install.sh -------------------------------------------------------------------
NEW_REPO = "https://github.com/metavert-io/metacomputer-vm.git"
NEW_TAG = "v0.7.2-mcomp.4"
NEW_COMMIT = "eb8db37f5b44dbbe05177cff5a13a217d525ef2c"


# --- scripts/lib.sh vm_status: what the runner can't have seen ----------------------------------------------------
def state_cases(td):
    home = os.path.join(td, "state-home")
    os.makedirs(home)
    write(os.path.join(home, ".local", "bin", "mcomp-vm"),
          "#!/bin/sh\n"
          "case \"$1\" in\n"
          "  ls) echo '[{\"name\": \"fake-runner-vm\"}]' ;;\n"
          "  get) f=\"$HOME/answers\"; if [ -s \"$f\" ]; then FAKE_STATUS=\"$(head -1 \"$f\")\"; sed -i '' 1d \"$f\"; fi\n"
          "       [ \"$FAKE_STATUS\" != none ] || FAKE_STATUS=\n"
          "       printf '[{\"name\": \"%s\", \"status\": \"%s\", \"macAddress\": \"aa:bb:cc:dd:ee:01\"}]\\n' \"$2\" \"$FAKE_STATUS\" ;;\n"
          "  run) echo '  --no-share-clipboard --no-share-audio --no-share-rosetta --no-host-sharing' ;;\n"
          "  *) exit 1 ;;\n"
          "esac\n", 0o755)
    run_dir = os.path.join(home, "run")
    cfg = os.path.join(home, "test.env")
    write(cfg, f'VM_NAME=fake-runner-vm\nRUN_DIR="{run_dir}"\nLOG_DIR="{home}/logs"\n')
    os.makedirs(run_dir, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_LUME_NOTICE", "LUME")}
    env.update(HOME=home, MCOMP_CONFIG=cfg, MCOMP_EVENTS_DIR=os.path.join(home, "events"))

    def state(status, pid, script='vm_status fake-runner-vm', wrap=(), answers=()):
        """SCRIPT with the runner's answer STATUS (after ANSWERS, one a query; "none": no answer)."""
        write(os.path.join(home, "answers"), "".join(a + "\n" for a in answers))
        pidf = os.path.join(run_dir, "lume.pid")
        if pid is None:
            if os.path.exists(pidf):
                os.remove(pidf)
        else:
            write(pidf, f"{pid}\n")
        return subprocess.run([*wrap, "/bin/bash", "-c", f'. "{LIB}"; {script}'], env=dict(env, FAKE_STATUS=status),
                              capture_output=True, text=True, timeout=240)

    # The VM's run process, as vm_start leaves it in lume.pid: its command line is `LUME run NAME ...`.
    vm = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "run", "fake-runner-vm", "--display",
                           "none"])
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "run", "other-vm"])
    gone = subprocess.Popen(["/usr/bin/true"])
    gone.wait()
    try:
        r = state("stopped", None)
        check("vm_status: the runner's \"stopped\", with no run process of this VM's recorded: stopped",
              r.stdout.strip() == "stopped", (r.stdout, r.stderr[-200:]))
        r = state("stopped", gone.pid)
        check("...with its recorded run process gone: stopped", r.stdout.strip() == "stopped", (r.stdout, r.stderr[-200:]))
        r = state("stopped", other.pid)
        check("...with the pid now another VM's run process: stopped", r.stdout.strip() == "stopped", r.stdout)
        r = state("running", vm.pid)
        check("...the runner's \"running\": running", r.stdout.strip() == "running", r.stdout)
        r = state("stopped", vm.pid)
        check("...but \"stopped\" while this VM's own run process still runs (the runner couldn't look): unknown",
              r.stdout.strip() == "unknown", (r.stdout, r.stderr[-200:]))
        r = state("", vm.pid)
        check("...and so is no answer at all while it runs", r.stdout.strip() == "unknown", (r.stdout, r.stderr[-200:]))
        r = state("", None)
        check("...but no answer about a VM without one is no answer", r.returncode == 0 and r.stdout == "\n",
              (r.returncode, r.stdout, r.stderr[-200:]))
        r = state("stopped", vm.pid, 'vm_running fake-runner-vm && echo yes || echo no')
        check("...which is never running (whatever waits for running keeps waiting)", r.stdout.strip() == "no", r.stdout)
        for first in (["stopped", "stopped", "stopped"], ["none", "stopped", "none"]):
            r = state("running", vm.pid, 'vm_running fake-runner-vm && echo yes || echo no', answers=first)
            check(f"vm_running, the runner's first answers {', '.join(first)}: it asks again, and it runs",
                  r.stdout.strip() == "yes", (r.stdout, r.stderr[-200:]))
        r = state("running", vm.pid, 'vm_running fake-runner-vm 0 && echo yes || echo no', answers=["stopped"])
        check("...and with 0 seconds it's one look (vm_start's own loop asks again)", r.stdout.strip() == "no", r.stdout)
        r = state("running", vm.pid, 'MCOMP_VM_SETTLE_S=2; vm_running fake-runner-vm 0 && echo yes || echo no; '
                  'vm_running fake-runner-vm && echo yes || echo no', answers=["stopped", "stopped", "stopped"])
        check("...with MCOMP_VM_SETTLE_S set too, which says how long the others ask", r.stdout.split() == ["no", "yes"],
              (r.stdout, r.stderr[-200:]))
        r = state("stopped", vm.pid, 'vm_start fake-runner-vm')
        check("...and start refuses to start it again, saying it can't tell", r.returncode != 0
              and "can't tell whether the virtual computer is running" in r.stderr and "not starting it again" in r.stderr
              and str(vm.pid) in r.stderr, (r.returncode, r.stderr[-300:]))
        check("...and what can keep the runner from looking: a Mac too busy just then (try again), or macOS's sandbox",
              "too busy" in r.stderr and "try again in a moment" in r.stderr and "sandbox" in r.stderr, r.stderr[-500:])
        # Another answer isn't "stopped" either: starting the VM then would replace the gateway of one that runs, and the
        # record of its run process. (The gateway and the run are stand-ins, written down.)
        start = ('netgw_start() { echo GATEWAY-START; }; netgw_stop() { echo GATEWAY-STOP; }; runner_vnc_args() { MC_RUN_VNC=(-); }; '
                 'host_sharing_args() { :; }; daemonize() { echo RUN; /usr/bin/true & }; sleep() { :; }; mkdir -p "$LOG_DIR"; '
                 'vm_start fake-runner-vm; echo STARTED')
        for status in ("", "provisioning"):
            r = state(status, vm.pid, start)
            check(f"start, the runner's answer about the VM {status!r}: refused, and nothing of a VM that may be running is replaced",
                  r.returncode != 0 and re.search("can't tell whether the virtual computer( fake-runner-vm)? is running", r.stderr)
                  and r.stdout == "", (r.returncode, r.stdout, r.stderr[-300:]))
        # Once it's started: one "running" is enough, and only a VM that's stopped loses its gateway. (The first two answers
        # are the start's own: its state, its MAC address.)
        for what, answers, then, does, says in (
                ("runs, then the runner has no answer", ["stopped", "stopped", "running"], "", ["GATEWAY-START", "RUN", "STARTED"], ""),
                ("never runs and is never stopped, by the runner's answers", ["stopped", "stopped"], "provisioning",
                 ["GATEWAY-START", "RUN"], "can't tell whether VM fake-runner-vm started"),
                ("stays stopped", ["stopped", "stopped"], "stopped", ["GATEWAY-START", "RUN", "GATEWAY-STOP"], "did not start")):
            r = state(then, None, start, answers=answers)
            check(f"a VM that, started, {what}: {'started' if not says else 'the start fails, saying so'}, and its gateway "
                  f"{'ends' if does[-1] == 'GATEWAY-STOP' else 'stays'}", r.stdout.split() == does and says in r.stderr
                  and (r.returncode == 0) == (not says), (r.returncode, r.stdout, r.stderr[-300:]))
        sb = "/usr/bin/sandbox-exec"
        if os.path.exists(sb) and subprocess.run([sb, "-p", "(version 1)(allow default)", "/usr/bin/true"]).returncode == 0:
            r = state("stopped", vm.pid, wrap=(sb, "-p", "(version 1)(allow default)"))
            check("...the same under macOS's sandbox, where ps can't start (lib/procinfo.py reads the run process there)",
                  r.stdout.strip() == "unknown", (r.stdout, r.stderr[-200:]))
            r = state("stopped", None, wrap=(sb, "-p", "(version 1)(allow default)"))
            check("...and a stopped VM is stopped there too", r.stdout.strip() == "stopped", (r.stdout, r.stderr[-200:]))
    finally:
        for p in (vm, other):
            p.kill()
            p.wait()


# --- what deletes, copies, replaces or stops the VM: never on "unknown" --------------------------------------------
def bash_function(src, name):
    m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), src, re.S | re.M)
    return m.group(0) if m else f'{name}() {{ echo "NO FUNCTION {name}" >&2; return 99; }}\n'


LIFECYCLE_STUBS = r"""
# What changes the VM or the Mac's side of it, written down instead of done ($CALLS); the checks the commands make
# first (locks, owners, handoffs, the expected VM) pass.
note() { echo "$*" >> "$CALLS"; }
vm_lock_or_die() { :; }; vm_change_lock() { :; }; expect_guard() { :; }; owners_check() { :; }
handoff_hold_unless_override() { :; }; handoff_hold_unless_user() { :; }; emit_event() { note "EVENT $1 $2"; }
runner_delete() { note "DELETE $1"; }
sync_or_stop() { note "SYNC $1"; }
events_watcher_stop() { note "WATCHER-STOP"; }; events_watcher_start() { note "WATCHER-START"; }
hub_stop() { note "HUB-STOP"; }; netgw_stop() { note "GATEWAY-STOP"; }
netgw_alive() { [ "${FAKE_GATEWAY:-1}" = 1 ]; }; netgw_gone() { ! netgw_alive; }
# A stop ends the VM's run process and the runner says so; FAKE_STOP=running: it did nothing; =unknown: the runner says
# stopped while the run process is still there.
fake_stop() {
  case "${FAKE_STOP:-stopped}" in
    stopped) echo stopped > "$STATE"; rm -f "$RUN_DIR/lume.pid" ;;
    unknown) echo stopped > "$STATE" ;;
  esac
}
vm_stop() { note "VM-STOP $*"; fake_stop; }; vm_kill() { note "VM-KILL $*"; fake_stop; }
vm_start() { note "VM-START $*"; }
storage_release() { note "STORAGE-RELEASE"; }; storage_prepare() { note "STORAGE-PREPARE"; }; storage_started() { :; }
storage_py() { note "STORAGE $*"; }
do_record() { note "RECORD $*"; }; vm_answer() { return 1; }; gssh() { note "GSSH $*"; return 0; }
wait_ssh() { note "WAIT-SSH"; return 1; }; sleep() { :; }
"""


def lifecycle_cases(td):
    """reset, restore, checkpoint, baseline, stop and start with the VM's state unknown (the runner says stopped while its
    run process runs): each refuses before anything is changed, saying it can't tell; with the VM stopped (no run
    process) or running, the same harness shows them going ahead, so a refusal is the state's doing."""
    home = os.path.join(td, "life-home")
    os.makedirs(home)
    calls = os.path.join(home, "calls")
    # A stand-in runner: its VMs (the working one, unless FAKE_GONE, its baseline and a checkpoint); the working one's status is
    # FAKE_STATUS until a stop changes it ($STATE), but FAKE_WRONG_SAYS (stopped) at the first FAKE_WRONG looks at it, or at
    # every one from look FAKE_WRONG_FROM on, and none at look FAKE_NO_ANSWER; its copies' is FAKE_SRC_STATUS, but "stopped"
    # at the first FAKE_SRC_WRONG looks at them; clone, delete and stop written down. FAKE_NO_LIST: the list it's asked for that
    # many times, and from then on, isn't given; FAKE_NO_CLONE: it copies nothing.
    write(os.path.join(home, ".local", "bin", "mcomp-vm"),
          "#!/bin/sh\n"
          "case \"$1\" in\n"
          "  ls) echo ls >> \"$STATE.lists\"; [ $(wc -l < \"$STATE.lists\") -lt \"${FAKE_NO_LIST:-999}\" ] || exit 1\n"
          "      [ -n \"${FAKE_GONE:-}\" ] || vm='{\"name\": \"life-vm\"}, '\n"
          "      echo \"[$vm{\\\"name\\\": \\\"life-vm-baseline\\\"}, {\\\"name\\\": \\\"life-vm-ckpt-c1\\\"}]\" ;;\n"
          "  get) case \"$2\" in\n"
          "       life-vm) st=\"$FAKE_STATUS\"; [ ! -s \"$STATE\" ] || st=$(cat \"$STATE\")\n"
          "         echo look >> \"$STATE.looks\"; [ $(wc -l < \"$STATE.looks\") -gt \"${FAKE_WRONG:-0}\" ] || st=\"${FAKE_WRONG_SAYS-stopped}\"\n"
          "         [ $(wc -l < \"$STATE.looks\") -lt \"${FAKE_WRONG_FROM:-999}\" ] || st=\"${FAKE_WRONG_SAYS-stopped}\"\n"
          "         [ $(wc -l < \"$STATE.looks\") != \"${FAKE_NO_ANSWER:-0}\" ] || st='' ;;\n"
          "       *) st=\"${FAKE_SRC_STATUS-stopped}\"; echo look >> \"$STATE.copies\"\n"
          "         [ $(wc -l < \"$STATE.copies\") -gt \"${FAKE_SRC_WRONG:-0}\" ] || st=stopped ;; esac\n"
          "       printf '[{\"name\": \"%s\", \"status\": \"%s\"}]\\n' \"$2\" \"$st\" ;;\n"
          "  run) echo '  --no-share-clipboard --no-share-audio --no-share-rosetta --no-host-sharing' ;;\n"
          f"  clone|delete|stop) echo \"LUME $*\" >> '{calls}'; [ \"$1:${{FAKE_NO_CLONE:-}}\" != clone:1 ] ;;\n"
          "  *) exit 1 ;;\n"
          "esac\n", 0o755)
    run_dir = os.path.join(home, "run")
    os.makedirs(run_dir)
    cfg = os.path.join(home, "test.env")
    write(cfg, f'VM_NAME=life-vm\nBASELINE_NAME=life-vm-baseline\nRUN_DIR="{run_dir}"\nLOG_DIR="{home}/logs"\n')
    env = {k: v for k, v in os.environ.items() if k not in ("MCOMP_LUME_NOTICE", "LUME")}
    state_file = os.path.join(home, "state")
    env.update(HOME=home, MCOMP_CONFIG=cfg, MCOMP_EVENTS_DIR=os.path.join(home, "events"), CALLS=calls,
               STATE=state_file, MCOMP_VM_SETTLE_S="1")
    cli = open(os.path.join(LAB, "bin", "metacomputer")).read()
    funcs = "".join(bash_function(cli, f) for f in (
        "parse_flags", "confirm", "ckpt_name", "unsynced_note", "stopped_or_die", "finish_recording", "save_and_stop", "restore_from",
        "do_reset", "do_restore", "do_checkpoint", "do_checkpoints", "do_baseline", "do_stop", "do_start", "storage_abort", "do_recordings",
        "need_running", "vm_state_word", "do_task", "view_open"))
    # (do_security up to where it's done with the VM: what follows holds a program of its own)
    funcs += bash_function(cli, "do_security").split('  local req=""')[0] + "}\n"
    # A checkout of its own for what looks there (the recordings' copies; whether this Mac's screen can show a window).
    lab = os.path.join(home, "lab")
    write(os.path.join(lab, "lib", "liveview.py"), "")
    for f in glob.glob(os.path.join(LAB, "lib", "*.py")):                # (lib/recording.py, and what it reads)
        if os.path.basename(f) != "liveview.py":
            shutil.copy(f, os.path.join(lab, "lib"))
    vm = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "run", "life-vm", "--display", "none"])

    def run(body, status, pid, **extra):
        pidf = os.path.join(run_dir, "lume.pid")
        if pid is None:
            if os.path.exists(pidf):
                os.remove(pidf)
        else:
            write(pidf, f"{pid}\n")
        for f in (calls, state_file, state_file + ".looks", state_file + ".copies", state_file + ".lists"):
            if os.path.exists(f):
                os.remove(f)
        script = "\n".join(["set -Eeuo pipefail", f'. "{LIB}"', LIFECYCLE_STUBS, 'CKPT_PREFIX="$VM_NAME-ckpt-"',
                            "OVERRIDE=0; ASSUME_YES=0; DISCARD_UNSYNCED=0", funcs, body])
        r = subprocess.run(["/bin/bash", "-c", script], env=dict(env, FAKE_STATUS=status, **extra), capture_output=True,
                           text=True, timeout=120, stdin=subprocess.DEVNULL, start_new_session=True)    # (and no /dev/tty)
        done = open(calls).read().split("\n") if os.path.exists(calls) else []
        return r, [d for d in done if d]

    changes = ("DELETE", "LUME clone", "LUME delete", "LUME stop", "SYNC", "VM-STOP", "VM-START", "STORAGE",
               "GATEWAY-STOP", "HUB-STOP", "WATCHER-STOP", "RECORD", "GSSH")
    cases = (("reset", "do_reset --yes"), ("restore", "do_restore c1 --yes"),
             ("restore_from (what reset and restore run)", "restore_from life-vm-baseline baseline reset"),
             ("checkpoint", "do_checkpoint c2"), ("baseline", "do_baseline --yes"), ("stop", "do_stop"),
             ("start", "do_start"))
    try:
        st = subprocess.run(["/bin/bash", "-c", f'. "{LIB}"; vm_status life-vm'], env=dict(env, FAKE_STATUS="stopped"),
                            capture_output=True, text=True, timeout=60)
        write(os.path.join(run_dir, "lume.pid"), f"{vm.pid}\n")
        st = subprocess.run(["/bin/bash", "-c", f'. "{LIB}"; vm_status life-vm'], env=dict(env, FAKE_STATUS="stopped"),
                            capture_output=True, text=True, timeout=60)
        check("lifecycle: the runner says stopped while the VM's own run process runs: unknown",
              st.stdout.strip() == "unknown", (st.stdout, st.stderr[-200:]))
        for what, body in cases:
            r, done = run(body, "stopped", vm.pid)
            changed = [d for d in done if d.startswith(changes)]
            check(f"{what} with the VM's state unknown: refused before anything is changed, saying it can't tell "
                  "(never taken for stopped)",
                  r.returncode != 0 and "can't tell whether the virtual computer is running" in r.stderr
                  and "Nothing was changed" in r.stderr and not changed, (r.returncode, changed, r.stderr[-300:]))
        # What only needs it running (sh, put, record, handoff, ...) asks again for 3 s: a busy Mac's runner says "stopped"
        # of a VM that runs, now and then, and the next look sees it.
        needs = "need_running; echo \"GOES $(vm_state_word)\""
        r, done = run(needs, "running", vm.pid, FAKE_WRONG="4", MCOMP_VM_SETTLE_S="")
        check("a command that needs the VM running, whose runner says stopped four times first: it asks again and goes ahead",
              r.returncode == 0 and r.stdout.strip() == "GOES running", (r.returncode, r.stdout, r.stderr[-300:]))
        r, done = run(needs, "stopped", vm.pid)
        check("...one whose runner never sees it: refused, saying it can't tell (not that the VM is off)", r.returncode != 0
              and "can't tell whether the virtual computer is running" in r.stderr and "GOES" not in r.stdout,
              (r.returncode, r.stdout, r.stderr[-300:]))
        r, done = run("vm_state_word", "stopped", vm.pid)
        check("...and the word the Python commands get is unknown", r.stdout.strip() == "unknown", (r.stdout, r.stderr[-300:]))
        r, done = run("vm_state_word; need_running", "stopped", None, MCOMP_VM_SETTLE_S="")
        looks = open(state_file + ".looks").read().count("look")
        check("...while a VM that is off is off at the first look", r.returncode != 0 and r.stdout.strip() == "off"
              and "the virtual computer is off" in r.stderr and looks == 2, (r.returncode, looks, r.stdout, r.stderr[-300:]))
        # So do those that look by themselves; past that look they'd do these, which end the command.
        past = ('export_options() { :; }; mc_cmd() { echo metacomputer; }; capture_gate() { :; }; task_sync_stop() { :; }\n'
                'capture_excludes() { echo GOES; exit 0; }; sync_guest_options() { echo GOES; exit 0; }\n'
                'view_remember_decide() { echo GOES; exit 0; }; LAB_ROOT="$HOME/lab"\n')
        task = "mcomp-20261228-100000-demo"
        for what, body, goes in (("security apply", "do_security apply", False), ("view --open", "view_open", True),
                                 ("task finish", f"do_task finish {task}", False)):
            for word in ("stopped", ""):
                r, done = run(past + body, "running", vm.pid, FAKE_WRONG="4", FAKE_WRONG_SAYS=word, MCOMP_VM_SETTLE_S="")
                check(f"{what}, the runner's first four answers {word or 'none'!r}: it asks again and goes ahead",
                      r.returncode == 0 and r.stdout.strip() == "GOES", (r.returncode, r.stdout, r.stderr[-300:]))
            shutil.rmtree(os.path.join(lab, "results"), ignore_errors=True)      # (what a finish that goes ahead makes)
            r, done = run(past + body, "stopped", vm.pid)
            check(f"...{what} when the runner never sees it: "
                  + ("it goes ahead all the same (the VM's run process is there)" if goes else "refused, saying it can't tell"),
                  (r.returncode == 0 and r.stdout.strip() == "GOES") if goes else
                  (r.returncode != 0 and "can't tell whether the virtual computer is running" in r.stderr
                   and "GOES" not in r.stdout and "is off" not in r.stderr
                   and not os.path.exists(os.path.join(lab, "results", task))), (r.returncode, r.stdout, r.stderr[-300:]))
        # Each asks once and goes by that answer: a runner that sees the VM only after the wait (its first three looks, 1 s) or
        # stops seeing it right after changes nothing.
        for what, body, goes in (("security apply", "do_security apply", False), ("view --open", "view_open", True),
                                 ("task finish", f"do_task finish {task}", False)):
            r, done = run(past + body, "running", vm.pid, FAKE_WRONG="4")
            looks = open(state_file + ".looks").read().count("look")
            check(f"{what}, the runner sees the VM only once the command has given up asking: "
                  + ("it goes ahead" if goes else "refused, saying it can't tell, and nothing else"), looks == 3
                  and ((r.returncode == 0 and r.stdout.strip() == "GOES") if goes else
                       (r.returncode != 0 and "can't tell whether the virtual computer is running" in r.stderr
                        and "GOES" not in r.stdout and "over SSH" not in r.stderr)), (r.returncode, looks, r.stdout, r.stderr[-300:]))
            r, done = run(past + body, "running", vm.pid, FAKE_WRONG_FROM="2")
            check(f"...{what} when it sees the VM at the first look and never again: it goes ahead", r.returncode == 0
                  and r.stdout.strip() == "GOES", (r.returncode, r.stdout, r.stderr[-300:]))
            shutil.rmtree(os.path.join(lab, "results"), ignore_errors=True)
        # A finished task's own checks go by that answer too: `task verify` (this command, run again) asks for itself.
        write(os.path.join(home, "self"), "#!/bin/sh\necho \"SELF $*\"; mkdir -p \"$HOME/lab/results/$3/verdicts\"\n"
              "echo '{}' > \"$HOME/lab/results/$3/verdicts/001.json\"\n", 0o755)
        checked = (past + 'set +eE; export_options() { echo DONE; exit 0; }; capture_excludes() { return 1; }; SELF="$HOME/self"\n'
                   'tasks_py() { case "$1" in finishing) echo verify ;; *) echo "$*" ;; esac; }\n'
                   f'mkdir -p "$LAB_ROOT/results/{task}"; : > "$LAB_ROOT/results/{task}/task.json"; do_task finish {task}')
        for status, pid, more, how, says in (
                ("running", vm.pid, {}, "that runs", f"SELF task verify {task}"),
                ("running", vm.pid, {"FAKE_WRONG_FROM": "2"}, "its runner sees at the first look only", f"SELF task verify {task}"),
                ("stopped", None, {}, "that is off", f"not-run {task} --why off")):
            r, done = run(checked, status, pid, **more)
            check(f"task finish of a task with its own checks, on a VM {how}: " + ("they're run" if "SELF" in says else "not run, and noted"),
                  r.stdout.split("\n") == [says, "DONE", ""], (r.returncode, r.stdout, r.stderr[-300:]))
            shutil.rmtree(os.path.join(lab, "results"), ignore_errors=True)
        r, done = run(past + "do_security apply", "stopped", None)
        check("security apply of a VM that is off: refused, saying so", r.returncode != 0
              and "the virtual computer is off; start it" in r.stderr, (r.returncode, r.stderr[-300:]))
        for more, how in (({}, ""), ({"FAKE_WRONG_FROM": "2"}, ", its runner seeing it at the first look only")):
            r, done = run(past + "gssh() { return 1; }; do_security apply", "running", vm.pid, **more)
            check(f"...and of one that runs and doesn't answer over SSH{how}: refused, saying that, not that it's off",
                  r.returncode != 0 and "doesn't answer over SSH" in r.stderr and "is off" not in r.stderr, (r.returncode, r.stderr[-300:]))
        # The same harness, the VM stopped (no run process): they go ahead, so the refusals above are the state's.
        r, done = run("do_reset --yes", "stopped", None)
        check("...while a stopped VM is reset: deleted and cloned from its baseline",
              "DELETE life-vm" in done and "LUME clone life-vm-baseline life-vm" in done, (r.returncode, done, r.stderr[-300:]))
        r, done = run("do_restore c1 --yes", "stopped", None)
        check("...and restored from its checkpoint", "DELETE life-vm" in done and "LUME clone life-vm-ckpt-c1 life-vm" in done,
              (r.returncode, done, r.stderr[-300:]))
        # A checkpoint whose volumes can't be told (their list can't be read): nothing is deleted or replaced. (+e, as the
        # command itself runs.)
        unread = ("set +eE; mc_storage_need() { :; }\n"
                  'storage_py() { note "STORAGE $*"; [ "${2:-}" != list ] || { echo "metacomputer: its list is damaged" >&2; return 1; }; }\n')
        for what, body in (("restore", "do_restore c1 --yes"), ("checkpoint --delete", "do_checkpoint --delete c1 --yes")):
            r, done = run(unread + body, "stopped", None)
            check(f"{what} of a checkpoint whose list of volumes can't be read: refused, saying so, with nothing changed",
                  r.returncode != 0 and "its list is damaged" in r.stderr and "checkpoint 'c1' wasn't" in r.stderr.split("damaged", 1)[1]
                  and [d for d in done if d.startswith(changes)] == ["STORAGE checkpoint list c1"], (r.returncode, done, r.stderr[-300:]))
        r, done = run(unread + "do_checkpoints", "stopped", None)
        check("...while checkpoints still names it, and says that its volumes can't be told", r.stdout.startswith("c1 ")
              and "can't be told" in r.stdout and "its list is damaged" in r.stderr, (r.returncode, r.stdout, r.stderr[-300:]))
        # One that isn't whole (`checkpoint list` ends with 3, and says why): not restored, whatever volumes it names. checkpoints
        # says it, and its delete goes ahead.
        half = ("set +eE; mc_storage_need() { :; }\n"
                'storage_py() { note "STORAGE $*"; [ "${2:-}" != list ] || { echo "${FAKE_VOLUMES:-}"; echo "metacomputer: HALF" >&2; return 3; }; }\n')
        for vols in ("work", ""):
            r, done = run(half + "do_restore c1 --yes", "stopped", None, FAKE_VOLUMES=vols)
            check(f"restore of a checkpoint that isn't whole{', and names a volume' if vols else ''}: refused, saying so, with nothing "
                  "changed", r.returncode != 0 and "checkpoint 'c1' wasn't restored" in r.stderr.partition("HALF")[2]
                  and [d for d in done if d.startswith(changes)] == ["STORAGE checkpoint list c1"], (r.returncode, done, r.stderr[-300:]))
        r, done = run(half + "do_checkpoints", "stopped", None, FAKE_VOLUMES="work")
        check("...checkpoints says that it isn't whole", r.stdout.startswith("c1 ") and "not whole" in r.stdout and "HALF" in r.stderr,
              (r.returncode, r.stdout, r.stderr[-300:]))
        r, done = run(half + "do_checkpoint --delete c1 --yes", "stopped", None, FAKE_VOLUMES="work")
        check("...and it can be deleted", r.returncode == 0 and "DELETE life-vm-ckpt-c1" in done, (r.returncode, done, r.stderr[-300:]))
        # A restore with volumes: they're rolled back before the VM goes, and what stops it after that says so.
        back = ('set +eE\nstorage_py() { note "STORAGE $*"; [ "$2" != list ] || echo work; [ "$2" != "${FAKE_NO_STORAGE:-}" ]; }\n'
                'runner_delete() { note "DELETE $1"; [ -z "${FAKE_NO_DELETE:-}" ]; }\ndo_restore c1 --yes')
        roll, gone, copy = "STORAGE checkpoint restore c1", "DELETE life-vm", "LUME clone life-vm-ckpt-c1 life-vm"
        for how, extra, steps, says in (
                ("whose volumes can't be rolled back", {"FAKE_NO_STORAGE": "restore"}, [roll], "life-vm wasn't replaced"),
                ("whose VM can't be deleted then", {"FAKE_NO_DELETE": "1"}, [roll, gone], "The volumes are rolled back already"),
                ("whose VM can't be copied then", {"FAKE_NO_CLONE": "1"}, [roll, gone, copy], "The volumes are rolled back already")):
            r, done = run(back, "stopped", None, **extra)
            check(f"restore of a checkpoint with volumes, {how}: it ends there and says so ({says!r})",
                  [d for d in done if d.startswith(changes) and " list " not in d] == steps and r.returncode != 0
                  and says in r.stderr and "restored" not in r.stdout, (r.returncode, done, r.stdout, r.stderr[-400:]))
        # A checkpoint's delete: its volumes' snapshots first, and nothing goes while they can't; its list last, which says that it
        # isn't whole meanwhile. What a save that was killed, or an earlier version, left of one (its list, FAKE_LISTS, with no VM)
        # goes the same way, and checkpoints shows it. (+e as above.)
        drop = ('set +eE; mc_storage_need() { :; }\nstorage_py() {\n  note "STORAGE $*"\n'
                '  if [ "$1" = checkpoints ]; then echo "${FAKE_LISTS:-}"; [ -z "${FAKE_NO_LISTS:-}" ]; return; fi\n'
                '  [ "$2" != list ] || echo "${FAKE_VOLUMES:-}"; [ "$2" != "${FAKE_NO_STORAGE:-}" ]; }\n'
                'runner_delete() { note "DELETE $1"; [ -z "${FAKE_NO_DELETE:-}" ]; }\n')
        snaps, gone, last = "STORAGE checkpoint clear c%d", "DELETE life-vm-ckpt-c%d", "STORAGE checkpoint delete c%d"
        for what, body, extra, steps, says in (
                ("--delete", "do_checkpoint --delete c1 --yes", {}, [snaps % 1, gone % 1, last % 1], ""),
                ("--delete, its volumes' snapshots can't go", "do_checkpoint --delete c1 --yes", {"FAKE_NO_STORAGE": "clear"},
                 [snaps % 1], "checkpoint 'c1' wasn't deleted"),
                ("--delete, its list can't go", "do_checkpoint --delete c1 --yes", {"FAKE_NO_STORAGE": "delete"},
                 [snaps % 1, gone % 1, last % 1], "Run this again"),
                ("--delete, its VM can't go", "do_checkpoint --delete c1 --yes", {"FAKE_NO_DELETE": "1", "FAKE_VOLUMES": "work"},
                 [snaps % 1, gone % 1], "but the snapshots of its volumes are gone already"),
                ("--delete of one that something runs", "do_checkpoint --delete c1 --yes", {"FAKE_SRC_STATUS": "running", "FAKE_VOLUMES": "work"},
                 [], "life-vm-ckpt-c1 is still running"),
                ("--delete of one with volumes' snapshots and no VM", "do_checkpoint --delete c2 --yes",
                 {"FAKE_VOLUMES": "work", "FAKE_LISTS": "c2"}, [snaps % 2, last % 2], ""),
                ("--delete of one with a list that names no volume, and no VM", "do_checkpoint --delete c2 --yes", {"FAKE_LISTS": "c1 c2"},
                 [snaps % 2, last % 2], ""),
                ("--delete of one there's nothing of", "do_checkpoint --delete c2 --yes", {"FAKE_LISTS": "c1 c22"}, [], "no checkpoint 'c2'"),
                ("--delete of one that there may be a list of", "do_checkpoint --delete c2 --yes", {"FAKE_NO_LISTS": "1"}, [],
                 "can't tell whether there's a checkpoint 'c2'"),
                ("--delete, the runner giving no list of its VMs", "do_checkpoint --delete c1 --yes",
                 {"FAKE_NO_LIST": "1", "FAKE_VOLUMES": "work"}, [], "can't tell whether there's a checkpoint 'c1'"),
                ("without volumes, by a name whose old snapshots are still there", "do_checkpoint c2", {},
                 [snaps % 2, "LUME clone life-vm life-vm-ckpt-c2", last % 2], ""),
                ("without volumes, by a name whose old snapshots can't go", "do_checkpoint c2", {"FAKE_NO_STORAGE": "clear"},
                 [snaps % 2], "checkpoint 'c2' not saved"),
                ("--replace without volumes", "do_checkpoint c1 --replace", {},
                 [snaps % 1, gone % 1, "LUME clone life-vm life-vm-ckpt-c1", last % 1], ""),
                ("--replace without volumes, its list can't go", "do_checkpoint c1 --replace", {"FAKE_NO_STORAGE": "delete"},
                 [snaps % 1, gone % 1, "LUME clone life-vm life-vm-ckpt-c1", last % 1], "it can't be restored"),
                ("--replace without volumes, the old one's snapshots can't go", "do_checkpoint c1 --replace", {"FAKE_NO_STORAGE": "clear"},
                 [snaps % 1], "checkpoint 'c1' not replaced"),
                ("--replace without volumes, the VM can't be copied", "do_checkpoint c1 --replace", {"FAKE_NO_CLONE": "1"},
                 [snaps % 1, gone % 1, "LUME clone life-vm life-vm-ckpt-c1", last % 1], "there's no checkpoint 'c1' now")):
            r, done = run(drop + body, "stopped", None, **extra)
            check(f"checkpoint {what}: " + (f"it ends there and says so ({says!r})" if says else
                                            "the snapshots, then the VM's copy, and its list last"),
                  [d for d in done if d.startswith(changes) and " list " not in d and d != "STORAGE checkpoints"] == steps
                  and (says in r.stderr and r.returncode != 0 and "✓" not in r.stdout if says else r.returncode == 0 and "✓ checkpoint" in r.stdout), (r.returncode, done, r.stdout, r.stderr[-400:]))
        for how, extra, lines in (("", {}, 1), (" and what's left of another", {"FAKE_LISTS": "c1 c2"}, 2)):
            r, done = run(drop + "do_checkpoints", "stopped", None, **extra)
            shown = r.stdout.splitlines()
            check(f"checkpoints with one that's whole{how}: a line for each, saying which has no VM and what to do", r.returncode == 0
                  and len(shown) == lines and shown[0] == "c1" and all(s.startswith("c2 ") and "no VM" in s and "checkpoint --delete c2" in s
                                                                       for s in shown[1:]), (r.returncode, shown, r.stderr[-300:]))
        r, done = run(drop + "do_checkpoints", "stopped", None, FAKE_NO_LISTS="1")
        check("...and when what's left can't be told, it says so and calls nothing the whole list", r.returncode != 0
              and "checkpoints can't be listed" in r.stderr, (r.returncode, r.stdout, r.stderr[-300:]))
        r, done = run("do_reset --yes", "running", vm.pid)
        check("...and a running one is synced and stopped first, then replaced",
              done[:3] == ["SYNC reset", "WATCHER-STOP", "VM-STOP life-vm"] and "DELETE life-vm" in done
              and "LUME clone life-vm-baseline life-vm" in done, (r.returncode, done, r.stderr[-300:]))
        r, done = run("do_checkpoint c2", "stopped", None)
        check("...a stopped one's checkpoint is taken", "LUME clone life-vm life-vm-ckpt-c2" in done, (done, r.stderr[-300:]))
        # One with volumes is saved again: their snapshots first, then the VM's copy, and then its list says it's whole. What stops
        # it before that leaves the one there is as it was; what stops it after says what became of it, and leaves no snapshots
        # without a VM. (+e as above.)
        again = ('set +eE\nstorage_py() { note "STORAGE $*"; [ "$2" != "${FAKE_NO_STORAGE:-}" ]; }\n'
                 'runner_delete() { note "DELETE $1"; [ -z "${FAKE_NO_DELETE:-}" ]; }\ndo_checkpoint c1 --replace --with-volumes')
        save, gone, copy, whole = ("STORAGE checkpoint save c1", "DELETE life-vm-ckpt-c1", "LUME clone life-vm life-vm-ckpt-c1",
                                   "STORAGE checkpoint saved c1")
        for how, extra, steps, says in (
                ("whose volumes can't be snapshotted", {"FAKE_NO_STORAGE": "save"}, [save], "The one there is as it was"),
                ("that something runs", {"FAKE_SRC_STATUS": "running"}, [], "life-vm-ckpt-c1 is still running"),
                ("that the runner's list may or may not have (it gives none)", {"FAKE_NO_LIST": "2"}, [],
                 "can't tell whether there's a checkpoint 'c1'"),
                ("that can't be deleted", {"FAKE_NO_DELETE": "1"}, [save, gone], "it can't be restored"),
                ("whose VM can't be copied", {"FAKE_NO_CLONE": "1"}, [save, gone, copy, "STORAGE checkpoint delete c1"],
                 "there's no checkpoint 'c1' now"),
                ("whose list can't say that it's whole", {"FAKE_NO_STORAGE": "saved"}, [save, gone, copy, whole], "it can't be restored"),
                ("with nothing in its way", {}, [save, gone, copy, whole], "")):
            r, done = run(again, "stopped", None, **extra)
            check(f"checkpoint --replace --with-volumes of one {how}: " + (f"it ends there and says so ({says!r})" if says else
                  "the snapshots, then the copy"), [d for d in done if d.startswith(changes)] == steps
                  and (r.returncode != 0 and says in r.stderr and "saved with" not in r.stdout if says else
                       r.returncode == 0 and "saved with its volumes" in r.stdout), (r.returncode, done, r.stdout, r.stderr[-400:]))
        r, done = run("do_stop", "stopped", None)
        check("...and stopping a stopped one lets its gateway go", "GATEWAY-STOP" in done, (done, r.stderr[-300:]))
        # Codex's check of aeb1488: a state the runner doesn't give (its query failed: no answer, or one it doesn't
        # know) is no better than unknown, for the VM replaced and for the VM it's copied from.
        for status in ("", "provisioning"):
            r, done = run("restore_from life-vm-baseline baseline reset", status, None)
            changed = [d for d in done if d.startswith(changes)]
            check(f"restore_from with the VM runner's answer {status!r} (a failed query): refused before anything is "
                  "changed", r.returncode != 0 and "can't tell whether the virtual computer life-vm is running" in r.stderr
                  and not changed, (r.returncode, changed, r.stderr[-300:]))
        for status, why in (("", "whose state the runner doesn't give"), ("running", "that runs (its disk is changing)")):
            r, done = run("restore_from life-vm-baseline baseline reset", "stopped", None, FAKE_SRC_STATUS=status)
            changed = [d for d in done if d.startswith(changes)]
            check(f"restore_from a source {why}: refused before the VM is deleted or rolled back",
                  r.returncode != 0 and "life-vm-baseline" in r.stderr and not changed,
                  (r.returncode, changed, r.stderr[-300:]))
        # A runner too busy to look calls a VM that runs stopped, too, and nothing here knows a copy's run process.
        r, done = run("restore_from life-vm-baseline baseline reset", "stopped", None, FAKE_SRC_STATUS="running", FAKE_SRC_WRONG="1")
        changed = [d for d in done if d.startswith(changes)]
        check("restore_from a source that runs, and that the runner calls stopped once: refused the same",
              r.returncode != 0 and "life-vm-baseline is still running" in r.stderr and not changed,
              (r.returncode, changed, r.stderr[-300:]))
        # A stop that didn't work, or that can't be told to have: the command ends there. Its storage and gateway stay, the
        # event watcher it had ended comes back, and nothing is deleted, copied, rolled back, started or called stopped.
        touches = ("DELETE", "LUME clone", "LUME delete", "STORAGE", "GATEWAY-STOP", "VM-START", "EVENT")
        write(os.path.join(run_dir, "storage-state.json"), "{}")
        for what, body, extra in (
                ("stop", "do_stop", {}), ("stop --force", "do_stop --force", {}), ("reset", "do_reset --yes", {}),
                ("restore", "do_restore c1 --yes", {}),
                ("restore, with the checkpoint's volumes", "RESTORE_VOLUMES=c1 restore_from life-vm-ckpt-c1 c1 restored", {}),
                ("baseline", "do_baseline --yes", {}), ("a restart without its gateway", "do_start", {"FAKE_GATEWAY": "0"}),
                ("a start whose storage couldn't be attached", "storage_abort", {})):
            for how, says in (("running", "is still running"), ("unknown", "can't tell whether the virtual computer is running")):
                r, done = run(body, "running", vm.pid, FAKE_STOP=how, **extra)
                stops = [i for i, d in enumerate(done) if d.startswith(("VM-STOP", "VM-KILL"))]
                after = done[stops[0] + 1:] if stops else None
                check(f"{what}: the VM is {how} after its stop: nothing of its is let go, deleted, copied or started, and it "
                      "says so", stops and not [d for d in after if d.startswith(touches)] and says in r.stderr
                      and (r.returncode != 0 or body == "storage_abort") and "✓ stopped" not in r.stdout,
                      (r.returncode, done, r.stdout[-200:], r.stderr[-300:]))
                check(f"{what}, {how}: ...and the event watcher ended for the stop comes back",
                      ("WATCHER-STOP" in done) == ("WATCHER-START" in done), done)
        os.remove(os.path.join(run_dir, "storage-state.json"))
        r, done = run("do_stop", "running", vm.pid)
        check("...while a stop that worked lets its storage go and says so", "STORAGE-RELEASE" in done
              and "EVENT lifecycle stopped" in done and "stopped" in r.stdout and r.returncode == 0,
              (r.returncode, done, r.stdout, r.stderr[-300:]))
        r, done = run("do_baseline --yes", "running", vm.pid)
        check("...and a running VM's baseline is taken once it's stopped", "LUME clone life-vm life-vm-baseline" in done
              and done.index("VM-STOP life-vm") < done.index("STORAGE-RELEASE") < done.index("DELETE life-vm-baseline"),
              (r.returncode, done, r.stderr[-300:]))
        # A baseline is what a reset goes back to: with no VM to copy, the one there is stays; and a desktop recording that
        # runs is saved first, as reset and restore save it (the copy would hold half of it, then lose it).
        r, done = run("do_baseline --yes", "stopped", None, FAKE_GONE="1")
        check("baseline with no working VM: refused, saying so, and the baseline there is stays",
              r.returncode != 0 and "no VM 'life-vm'" in r.stderr and not [d for d in done if d.startswith(changes)],
              (r.returncode, done, r.stderr[-300:]))
        recording = os.path.join(run_dir, "manual-recording")
        for status, pid, first in (("running", vm.pid, "SYNC baseline"), ("stopped", None, "DELETE life-vm-baseline")):
            write(recording, "name=r1\nmode=host\n")
            r, done = run("do_baseline --yes", status, pid)
            check(f"baseline of a {status} VM whose desktop is being recorded: the recording is saved before anything else",
                  "RECORD stop" in done and first in done and done.index("RECORD stop") < done.index(first),
                  (r.returncode, done, r.stderr[-300:]))
        os.remove(recording)
        r, done = run("do_start", "running", vm.pid, FAKE_GATEWAY="0")
        check("...and one that ran without its gateway is started again", done[:3] == ["VM-STOP life-vm --force",
              "STORAGE-RELEASE", "STORAGE-PREPARE"] and "VM-START life-vm" in done, (r.returncode, done, r.stderr[-300:]))
        # One look at the running VM that gets no answer, whichever it is: the command does the same, or ends there. It never
        # goes on as if the VM were stopped (its recordings not copied, its storage prepared for a second start, its gateway
        # still missing, its apps closed without a word).
        window = f'. "{LAB}/guests/macos/cli.sh"; LAB_ROOT="{lab}"; wait_ssh() {{ :; }}; wait_session() {{ :; }}; MACOS_SETUP_HELP=type; '
        for what, body, extra in (
                ("stop", "do_stop", {}), ("reset", "do_reset --yes", {}), ("baseline", "do_baseline --yes", {}),
                ("start", "do_start", {}), ("start, without its gateway", "do_start", {"FAKE_GATEWAY": "0"}),
                ("a macOS VM started with its window", window + "gs_macos_start_window view", {}),
                ("a macOS VM's window, which asks first", window + "user_tty() { :; }; gs_macos_run_display() { echo none; }; "
                 "gs_macos_start_window() { note WINDOW; }; gs_macos_cli_view", {})):
            r, usual = run(body, "running", vm.pid, **extra)
            looks = len(open(state_file + ".looks").read().split())
            wrong = []
            for n in range(1, looks + 1):
                r, done = run(body, "running", vm.pid, FAKE_NO_ANSWER=str(n), **extra)
                before = [d for d in done if d != "WATCHER-START"]
                if (done != usual and (r.returncode == 0 or before != usual[:len(before)])) or "the VM is stopped" in r.stderr:
                    wrong.append((n, r.returncode, done, r.stderr[-300:]))
            check(f"{what}, the VM running and one of the {looks} looks at it unanswered: the same steps, or it ends there",
                  looks and not wrong, (usual, wrong))
        # The recordings' copy itself: only a VM that's stopped, or isn't there, has nothing to copy from.
        sync = (f'LAB_ROOT="{lab}"; GUEST_RUN_DIR=/x; capture_excludes() {{ CAPTURE_EXCLUDES=""; }}; capture_sweep_flag() {{ :; }}; '
                'capture_sweep() { :; }; vm_tar_copy() { note COPY; }; do_recordings --sync')
        for status, pid, extra, copies in (("running", vm.pid, {}, True), ("", vm.pid, {}, True), ("stopped", vm.pid, {}, True),
                                           ("stopped", None, {}, False), ("", None, {"FAKE_GONE": "1"}, False)):
            r, done = run(sync, status, pid, **extra)
            said = {"": "not answered about", "stopped": "stopped, its run process still there"}.get(status, status) if pid \
                else "not there" if extra else "stopped"
            check(f"recordings --sync with the VM {said}: {'the copy is tried' if copies else 'nothing to copy'}",
                  ("COPY" in done) == copies and ("nothing to sync" in r.stderr) == (not copies)
                  and (r.returncode == 0) == copies, (r.returncode, done, r.stdout[-200:], r.stderr[-300:]))
    finally:
        vm.kill()
        vm.wait()

    # Every delete or copy of the working VM comes after the check that it's stopped, in the same function (or build-vm.sh's
    # section); and after every stop of a VM, that check is what comes next: before its gateway or storage is let go, and
    # before anything of its is deleted, copied or started.
    sites, stops = [], []
    # (gs_macos_setup_open: the setup run itself, by its pid and start time; only a certain "gone" is a no. vm_may_run
    # with a warning: a copy that's being left, with nothing more done to it; only "stopped" is a no there.)
    checked = r'\b(?:vm_)?stopped_or_die\b|\bif gs_macos_setup_open\b|\bif vm_may_run "\$VM_NAME"; then warn\b'
    goes_on = (r'\bnetgw_stop\b|\bstorage_release\b|storage\.py" release|\brunner_delete\b|"\$LUME" (?:clone|delete)'
               r'|\bvm_start\b|\bdo_start\b|\bdo_baseline\b')
    guests = sorted(os.path.relpath(f, LAB) for f in glob.glob(os.path.join(LAB, "guests", "*", "*.sh")))
    for rel in ("bin/metacomputer", "scripts/build-vm.sh", "scripts/vm-commands.sh", "scripts/remote-build.sh", *guests):
        lines = [ln.split(" #", 1)[0] for ln in open(os.path.join(LAB, rel)).read().split("\n")]
        for i, code in enumerate(lines):
            if code.lstrip().startswith("#"):
                continue
            if re.search(r'runner_delete "\$(VM_NAME|vm)"|"\$LUME" clone "\$(VM_NAME|src)"', code):
                j = i
                while j > 0 and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*\(\) \{", lines[j]) \
                        and not lines[j].startswith("# ---"):
                    j -= 1
                sites.append((rel, i + 1, re.search(checked, "\n".join(lines[j:i])) is not None))
            for m in re.finditer(r"\bvm_(?:stop|kill|force_stop)\b(?!\(\))", code):
                rest = re.split(r"\n\}\n", code[m.end():] + "\n" + "\n".join(lines[i + 1:]))[0]
                ok, on = re.search(checked, rest), re.search(goes_on, rest)
                stops.append((rel, i + 1, bool(ok) and (not on or ok.start() < on.start())))
    check(f"every delete or copy of the working VM ({len(sites)}: reset/restore, checkpoint, baseline, build --replace and "
          "its baseline, vm delete) comes after the check that it's stopped", len(sites) >= 6
          and all(ok for _, _, ok in sites), [s for s in sites if not s[2]])
    check(f"after every stop of a VM ({len(stops)}), the check that it stopped comes before anything else is done with it",
          len(stops) >= 10 and all(ok for _, _, ok in stops), [s for s in stops if not s[2]])


def checkpoint_cases(td):
    """A checkpoint with a volume, by the commands themselves and lib/storage.py, on a runner (tests/test_multi_vm.py's) that doesn't
    delete the VM's copy it's told to, or doesn't copy: what's left beside that copy is never restored as one with it."""
    from test_multi_vm import Box, vm as runner_vm
    b = Box(td, "ckpt")
    try:
        b.settings("config/local.env", 'VM_NAME=ckptvm\nBASELINE_NAME=ckptvm-baseline\nBROWSERS="firefox"\nVOLUMES="work"\n')
        b.set_vms([runner_vm("ckptvm")])
        r = b.run("volume", "create", "work", "--size", "16M")
        data = os.path.join(b.home, ".local", "share", "metacomputer", "volumes")
        image, disk = os.path.join(data, "work.img"), os.path.join(b.storage, "ckptvm", "disk.img")
        check("(a volume for a computer whose runner is a stand-in)", r.returncode == 0 and os.path.exists(image), r.stderr[-300:])

        def now(text):
            """The computer and its volume, both of the day TEXT."""
            write(disk, text)
            with open(image, "r+b") as f:
                f.write(text.encode())

        def day():
            """The day the computer is of, and the volume."""
            with open(image, "rb") as f:
                return (open(disk).read() if os.path.exists(disk) else None), f.read(4).decode()

        def step(*args, **env):
            r = b.run(*args, env=b.env(**env))
            return r.returncode, r.stdout, r.stderr

        def left():
            """What there is of the checkpoint: the runner's copy, and the snapshots beside the volume's image."""
            return "ckptvm-ckpt-c1" in b.vms(), len([f for f in os.listdir(data) if ".ckpt-" in f])
        stays = {"FAKE_NO_DELETE": "ckptvm-ckpt-c1"}
        now("mon.")
        ok = step("checkpoint", "c1", "--with-volumes")
        now("fri.")
        back = step("restore", "c1", "--yes")
        check("a checkpoint with its volume takes the computer and the volume back to one day", ok[0] == 0 and day() == ("mon.", "mon."),
              (ok, back, day()))
        for what, args, says in (
                ("replaced with its volume", ("checkpoint", "c1", "--replace", "--with-volumes"), "it can't be restored"),
                ("replaced without volumes", ("checkpoint", "c1", "--replace"), "it can't be restored"),
                ("deleted", ("checkpoint", "--delete", "c1", "--yes"), "gone already")):
            now("mon.")
            ok = step("checkpoint", "c1", "--replace", "--with-volumes")
            now("fri.")
            half = step(*args, **stays)
            now("sat.")
            shown, back = step("checkpoints"), step("restore", "c1", "--yes")
            check(f"one that's {what}, its VM's copy staying: it says so, checkpoints calls it not whole, and a restore is refused with "
                  "nothing changed", ok[0] == 0 and half[0] != 0 and says in half[2] and "c1   (not whole" in shown[1]
                  and back[0] != 0 and "isn't whole" in back[2] and "checkpoint c1 --replace" in back[2] and day() == ("sat.", "sat."),
                  (ok, half, shown, back, day()))
            now("sun.")
            again = step(*args)
            check("...and run again it goes through" + (", and is whole" if args[1] == "c1" else ""), again[0] == 0
                  and left() == ((True, 1) if "--with-volumes" in args else (True, 0) if args[1] == "c1" else (False, 0))
                  and "not whole" not in step("checkpoints")[1], (again, left()))
        # A first save that's killed once it has made a snapshot: no VM's copy yet, and a list that names no volume of it.
        killed = ("import os, signal, sys, types\nsys.path.insert(0, sys.argv[1])\nimport storage\nreal = storage.clone_or_copy\n"
                  "def copy(*a, **kw):\n    real(*a, **kw)\n    os.kill(os.getpid(), signal.SIGKILL)\nstorage.clone_or_copy = copy\n"
                  "storage.cmd_checkpoint(types.SimpleNamespace(op='save', name='c2'))\n")
        subprocess.run([sys.executable, "-c", killed, os.path.join(b.co, "lib")], capture_output=True, stdin=subprocess.DEVNULL,
                       env=b.env(MCOMP_VM_NAME="ckptvm", MCOMP_VOLUMES="work"))
        was, shown, gone, after = left(), step("checkpoints"), step("checkpoint", "--delete", "c2", "--yes"), step("checkpoints")
        check("what a first save that was killed left: checkpoints shows it, and its delete removes it", was == (False, 1)
              and shown[1].startswith("c2 ") and "no VM" in shown[1] and gone[0] == 0 and left() == (False, 0)
              and after[1].startswith("no checkpoints"), (was, shown, gone, after, left()))
        now("mon.")
        ok = step("checkpoint", "c1", "--with-volumes", FAKE_NO_CLONE="1")
        check("one whose VM can't be copied leaves nothing", ok[0] != 0 and left() == (False, 0)
              and "no checkpoints" in step("checkpoints")[1], (ok, left()))
        # The disk is full while its snapshots go (there's room again once the old copy has): its list can't be changed then, so
        # the one that stays names them and doesn't say that it isn't whole.
        code, write_list = os.path.join(b.co, "lib", "storage.py"), "def atomic_json(path, obj, mode=0o600):\n"
        with open(code) as f:
            src = f.read()
        write(code, src.replace(write_list, write_list + "    if '/checkpoints/' in path and os.environ.get('FAKE_FULL') in sys.argv:\n"
                                "        raise OSError(errno.ENOSPC, 'No space left on device')\n"))
        full, again, delete = {"FAKE_FULL": "clear"}, ("checkpoint", "c1", "--replace"), ("checkpoint", "--delete", "c1", "--yes")
        now("mon.")
        ok, half, shown = step(*again, "--with-volumes"), step(*again, **full, **stays), step("checkpoints")
        now("sat.")
        back = step("restore", "c1", "--yes")
        check("on a full disk, one replaced without volumes, its VM's copy staying: it says so, and a restore is refused with nothing "
              "changed", src.count(write_list) == 1 and ok[0] == 0 and half[0] != 0 and "it can't be restored" in half[2]
              and shown[1] == "c1   (with volumes: work)\n" and left() == (True, 0) and back[0] != 0 and day() == ("sat.", "sat."),
              (ok, half, shown, left(), back, day()))
        now("mon.")
        ok = step(*again, "--with-volumes")
        now("tue.")
        new = step(*again, **full)
        now("fri.")
        shown, back = step("checkpoints"), step("restore", "c1", "--yes")
        check("...replaced without volumes: it's one without any then, and a restore takes back the computer alone", ok[0] == new[0] == 0
              and shown[1] == "c1\n" and left() == (True, 0) and "restored from checkpoint 'c1'" in back[1] and day() == ("tue.", "fri."),
              (new, shown, left(), back, day()))
        for what, args, env in (("deleted", delete, {}), ("replaced without volumes, its VM not copied", again, {"FAKE_NO_CLONE": "1"})):
            ok, new = step(*again, "--with-volumes"), step(*args, **full, **env)
            check(f"...{what}: nothing of it is left", ok[0] == 0 and (new[0] == 0) == (not env) and left() == (False, 0)
                  and "no checkpoints" in step("checkpoints")[1], (ok, new, left()))
    finally:
        b.close()


def install_cases(td):
    # A copy of what install.sh reads, with a stand-in vault build.
    root = os.path.join(td, "checkout")
    os.makedirs(os.path.join(root, "config"))
    shutil.copy(os.path.join(LAB, "install.sh"), root)
    for f in ("defaults.env", "local.env.example"):
        shutil.copy(os.path.join(LAB, "config", f), os.path.join(root, "config"))
    for f in ("scripts/safe-rmtree.sh", "scripts/lib.sh", "config/defaults.env", "lib/safedelete.py", "lib/vms.py", "lib/termsafe.py",
              "scripts/strictargs.sh", "lib/strictargs.py", "lib/cloud/providers.sh"):   # every recursive delete goes through it; the rules of its command lines
        os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
        shutil.copy2(os.path.join(LAB, f), os.path.join(root, f))
    for d in ("coding-agents", os.path.join("lib", "agentkit"),     # the agents' data and steps, which install.sh reads
              "guests", os.path.join("lib", "guestkit")):            # and the guests' (scripts/lib.sh, install.sh)
        shutil.copytree(os.path.join(LAB, d), os.path.join(root, d), ignore=shutil.ignore_patterns("__pycache__"))
    write(os.path.join(root, "scripts", "build-vault.sh"), "#!/bin/sh\necho 'vault: skipped by the test'\n", 0o755)
    write(os.path.join(root, "scripts", "build-tools.sh"), "#!/bin/sh\nexit 0\n", 0o755)   # host tools: up to date
    conf = os.path.join(root, "config", "local.env")
    # Fakes: git (clone writes an installer that makes $FAKE_RUNNER; rev-parse prints
    # $FAKE_HEAD), the Swift tools, the tools install.sh checks for, and claude.
    fakebin = os.path.join(td, "fakebin")
    calls = os.path.join(td, "git-calls")
    write(os.path.join(fakebin, "git"),
          "#!/bin/sh\n"
          f"echo \"$*\" >> '{calls}'\n"
          "case \" $* \" in\n"
          "  *\" clone \"*) for a; do dest=\"$a\"; done; mkdir -p \"$dest\"\n"
          "    printf '#!/bin/sh\\nmkdir -p \"$HOME/.local/bin\" \"$HOME/.local/share/%s\"\\n"
          "printf \"#!/bin/sh\\\\necho --no-host-sharing\\\\n\" > \"$HOME/.local/bin/%s\"\\n"
          "chmod +x \"$HOME/.local/bin/%s\"\\n"
          # what the build prints, and how it ends (a test's script, sourced last)
          "[ -z \"${FAKE_BUILD_OUTPUT:-}\" ] || . \"$FAKE_BUILD_OUTPUT\"\\n' \"$FAKE_RUNNER\" \"$FAKE_RUNNER\" \"$FAKE_RUNNER\" > \"$dest/install.sh\"\n"
          "    chmod +x \"$dest/install.sh\" ;;\n"
          "  *\" rev-parse \"*) echo \"$FAKE_HEAD\" ;;\n"
          "esac\n", 0o755)
    for t in ("xcode-select", "swift", "curl", "go", "gpg", "ffmpeg", "python3"):
        write(os.path.join(fakebin, t), "#!/bin/sh\necho /fake\n", 0o755)
    write(os.path.join(fakebin, "claude"), "#!/bin/sh\nexit 1\n", 0o755)
    n = [0]

    def install(args, local_env=None, have=(), head=NEW_COMMIT, runner="mcomp-vm", build_info=False,
                build_version="0.7.2-mcomp.4", extra_env=None):
        n[0] += 1
        home = os.path.join(td, f"ihome{n[0]}")
        os.makedirs(home)
        for r in have:
            fake_runner(home, r)
        if build_info:
            write(os.path.join(home, ".local", "share", "mcomp-vm", "BUILD_INFO"),
                  (f"version={build_version}\n" if build_version else "") + "upstream=lume-v0.7.2 f30fbc0\n")
        if local_env is None:
            if os.path.exists(conf):
                os.remove(conf)
        else:
            write(conf, local_env)
        if os.path.exists(calls):
            os.remove(calls)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MCOMP_", "LUME"))}
        env.update(HOME=home, PATH=fakebin + ":/usr/bin:/bin:/usr/sbin:/sbin", FAKE_HEAD=head, FAKE_RUNNER=runner,
                   MCOMP_LOCK_DIR=os.path.join(home, ".locks"),   # install.sh's lock: never the real per-user folder
                   MCOMP_SESSIONS_DIR=os.path.join(home, ".sessions"))   # lib/sessionvm.py's records: nor its folder
        env.update(extra_env or {})
        r = subprocess.run([os.path.join(root, "install.sh")] + args, env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        clone = open(calls).read().splitlines()[0] if os.path.exists(calls) else ""
        lume = [ln for ln in open(conf).read().splitlines() if ln.startswith("LUME=")] if os.path.exists(conf) else []
        return home, r, clone, lume

    flags = ["--no-build", "--no-claude", "--yes"]

    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n", have=["lume-secure"])
    out = r.stdout + r.stderr
    check("install --lume=mcomp-vm: finishes", r.returncode == 0, out[-400:])
    check("...clones metacomputer-vm at the pinned tag", clone.endswith(f"--branch {NEW_TAG} {NEW_REPO} {root}/.cache/mcomp-vm"),
          clone)
    check("...installs ~/.local/bin/mcomp-vm", os.access(os.path.join(home, ".local", "bin", "mcomp-vm"), os.X_OK))
    check("...and points LUME there", lume == ['LUME="$HOME/.local/bin/mcomp-vm"'], lume)
    ref = os.path.join(td, "ref-home")
    fake_runner(ref, "lume-secure")
    check("...leaves lume-secure as it was",
          digest(os.path.join(home, ".local", "bin", "lume-secure")) == digest(os.path.join(ref, ".local", "bin", "lume-secure")))
    check("...and says it stays", "lume-secure, its former name, stays installed" in out, out[-400:])

    home, r, clone, lume = install(["--lume=secure"] + flags, "BROWSERS=firefox\n")
    check("--lume=secure still works and means mcomp-vm",
          r.returncode == 0 and NEW_TAG in clone and lume == ['LUME="$HOME/.local/bin/mcomp-vm"'], (clone, lume))

    old = ("LUME_SECURE_REPO=https://example.invalid/old.git\nLUME_SECURE_TAG=v0.0.1-old\n"
           "LUME_SECURE_COMMIT=1111111111111111111111111111111111111111\n")
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, old, head="1111111111111111111111111111111111111111")
    check("pins under the former names in local.env still count",
          r.returncode == 0 and clone.endswith(f"--branch v0.0.1-old https://example.invalid/old.git {root}/.cache/mcomp-vm"),
          (r.returncode, clone, (r.stdout + r.stderr)[-300:]))

    new = ("MCOMP_VM_REPO=https://example.invalid/new.git\nMCOMP_VM_TAG=v9.9.9-new\n"
           "MCOMP_VM_COMMIT=2222222222222222222222222222222222222222\n")
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, old + new, head="2222222222222222222222222222222222222222")
    check("...and the new names win when both are set",
          r.returncode == 0 and clone.endswith(f"--branch v9.9.9-new https://example.invalid/new.git {root}/.cache/mcomp-vm"),
          (r.returncode, clone))

    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, old, head="1111111111111111111111111111111111111111",
                                   runner="lume-secure")
    check("an old tag that installs lume-secure: LUME points at lume-secure",
          r.returncode == 0 and lume == ['LUME="$HOME/.local/bin/lume-secure"'], (lume, (r.stdout + r.stderr)[-300:]))

    before = 'BROWSERS=firefox\nLUME="$HOME/.local/bin/lume-secure"\n'
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, before, head="3333333333333333333333333333333333333333")
    out = r.stdout + r.stderr
    check("a clone that isn't the pinned commit is refused",
          r.returncode != 0 and f"mcomp-vm {NEW_TAG} isn't the pinned commit {NEW_COMMIT}" in out, out[-400:])
    check("...nothing is installed and local.env is unchanged",
          not os.path.exists(os.path.join(home, ".local", "bin", "mcomp-vm")) and open(conf).read() == before)

    home, r, clone, lume = install(flags, before, have=["lume-secure"])
    out = r.stdout + r.stderr
    check("no --lume, local.env says lume-secure: keeps the choice as mcomp-vm",
          r.returncode == 0 and "keeping your choice: mcomp-vm (formerly lume-secure)" in out and NEW_TAG in clone,
          (clone, out[-300:]))
    check("...and LUME now points at mcomp-vm", lume == ['LUME="$HOME/.local/bin/mcomp-vm"'], lume)

    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n", have=["mcomp-vm"], build_info=True)
    check("mcomp-vm already installed: says so and clones nothing",
          r.returncode == 0 and f"already installed: {home}/.local/bin/mcomp-vm" in r.stdout and clone == "",
          (clone, (r.stdout + r.stderr)[-300:]))
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n", have=["mcomp-vm"], build_info=True,
                                   build_version=None)
    check("an older mcomp-vm build (no version= line) is rebuilt from the pinned release",
          r.returncode == 0 and NEW_TAG in clone and "already installed" not in r.stdout, (clone, (r.stdout + r.stderr)[-300:]))
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n", have=["mcomp-vm"], build_info=True,
                                   build_version="0.7.2-mcomp.1")
    check("...and so is a build of an earlier release", r.returncode == 0 and NEW_TAG in clone, (clone, (r.stdout + r.stderr)[-300:]))

    # What the build prints (the harmless linker warnings "search path ... not found", from Swift with only the
    # Command Line Tools, among the rest) goes to its log, not the terminal; a build that fails shows the log's end.
    def build_logs():
        d = os.path.join(root, "logs")
        return [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.startswith("build-mcomp-vm-")] if os.path.isdir(d) else []

    def clear_build_logs():
        for f in build_logs():
            os.remove(f)
    noise = os.path.join(td, "build-output.sh")
    write(noise, "echo 'Building for production...'\n"
                 "echo \"/tmp/x/Package.swift: lume-product: ld: warning: search path "
                 "'/Library/Developer/CommandLineTools/Developer/usr/lib' not found\"\n"
                 "echo 'ld: warning: another linker warning, kept'\n"
                 "echo \"ld: warning: search path '/Library/Developer/CommandLineTools/Developer/Library/Frameworks' "
                 "not found\" >&2\n"
                 "echo 'error: something the build says on stderr, kept' >&2\n"
                 "exit \"${FAKE_BUILD_EXIT:-0}\"\n")
    clear_build_logs()
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n",
                                   extra_env={"FAKE_BUILD_OUTPUT": noise})
    out = r.stdout + r.stderr
    logs = build_logs()
    text = open(logs[0]).read() if len(logs) == 1 else ""
    check("mcomp-vm's build: nothing it prints is shown, the linker's 'search path ... not found' warnings included",
          r.returncode == 0 and "search path" not in out and "Building for production" not in out
          and "another linker warning" not in out and "says on stderr" not in out, out[-500:])
    check("...every line of it, from both streams, is in its log, which the ✓ line names",
          "search path" in text and "Building for production" in text and "another linker warning, kept" in text
          and "something the build says on stderr, kept" in text and "mcomp-vm built" in r.stdout
          and os.path.basename(logs[0]) in r.stdout, (logs, text[-300:], r.stdout[-300:]))
    clear_build_logs()
    home, r, clone, lume = install(["--lume=mcomp-vm"] + flags, "BROWSERS=firefox\n",
                                   extra_env={"FAKE_BUILD_OUTPUT": noise, "FAKE_BUILD_EXIT": "3"})
    out = r.stdout + r.stderr
    logs = build_logs()
    check("...and a build that fails still stops the install (its exit status), once, with its advice, the end of its log and its path",
          r.returncode == 3 and out.count("install: stopped") == 1 and "mcomp-vm didn't build" in out
          and "something the build says on stderr, kept" in r.stderr and len(logs) == 1
          and os.path.basename(logs[0]) in r.stderr, (r.returncode, out[-500:]))

    # --uninstall names the runner in use.
    def uninstall(local_env, have):
        h, r, _, _ = install(["--uninstall"], local_env, have=have)
        return h, r.stdout + r.stderr

    h, out = uninstall('LUME="$HOME/.local/bin/mcomp-vm"\n', ["mcomp-vm"])
    check("uninstall with mcomp-vm: names it",
          f"with the runner that made it ({h}/.local/bin/mcomp-vm)" in out
          and "rm -rf ~/.local/share/mcomp-vm ~/.local/bin/mcomp-vm" in out and "lume-secure" not in out, out[-500:])
    h, out = uninstall('LUME="$HOME/.local/bin/mcomp-vm"\n', ["mcomp-vm", "lume-secure"])
    check("...and mentions lume-secure when that's installed too",
          f"({h}/.local/bin/mcomp-vm)" in out and "rm -rf ~/.local/share/lume-secure ~/.local/bin/lume-secure" in out,
          out[-500:])
    h, out = uninstall("BROWSERS=firefox\n", ["lume-secure"])
    check("uninstall when only lume-secure is installed: names lume-secure",
          f"({h}/.local/bin/lume-secure)" in out and "rm -rf ~/.local/share/lume-secure ~/.local/bin/lume-secure" in out
          and "mcomp-vm's former name, is installed too" not in out, out[-500:])
    h, out = uninstall('LUME="$HOME/.local/bin/lume"\n', ["lume"])
    check("uninstall with standard Lume: names lume",
          f"({h}/.local/bin/lume)" in out and "rm -rf ~/.local/share/lume ~/.local/bin/lume)" in out, out[-500:])
    # The runner takes a bare name to the first of its storage locations that has it.
    for where in ("external", ""):
        h, out = uninstall('LUME="$HOME/.local/bin/mcomp-vm"\nVM_NAME=mine\nBASELINE_NAME=mine-clean\n' + (f"VM_STORAGE={where}\n" if where else ""),
                           ["mcomp-vm"])
        runner, at = f"{h}/.local/bin/mcomp-vm", f" --storage {where}" if where else ""
        check(f"uninstall {'of a VM kept in a storage location of its own' if where else 'without one'}: the runner's commands it "
              f"says to run name {'that location' if where else 'none'}, each of them",
              f"  {runner} delete mine{at} && {runner} delete mine-clean{at}\n" in out and f"'{runner} ls{at}'" in out
              and out.count("--storage") == 3 * bool(where), out[-900:])


if __name__ == "__main__":
    sys.exit(main())
