#!/usr/bin/env python3
"""vm_stop and vm_force_stop (scripts/lib.sh) under the build's strict shell settings. No VM.

    python3 tests/test_vm_stop.py

scripts/build-vm.sh runs with `set -Eeuo pipefail` and an ERR trap. vm_stop and
vm_force_stop end a background helper with `kill` and `wait`; when that helper has
already exited, or exits non-zero, those commands fail, and without `|| true` the
ERR trap stopped every VM build at its last step ("stopping and cloning the clean
baseline"). This runs the real functions from lib.sh, with stand-ins for the VM,
under /bin/bash (macOS's bash 3.2, which the build uses). A VM that didn't stop keeps
its network gateway, and vm_stopped_or_die, what every command asks after a stop,
passes only for a VM the runner says is stopped.

The runner can't always say what a VM does: on a busy Mac a running one can come back
as "stopped" with its run process still there (vm_status "unknown"), as no answer, or
as a word lib.sh doesn't know. Such an answer, at the first look, in the middle of the
wait or right after it, is never taken for stopped: the guest is asked to power off,
once, its request isn't cut off, and what doesn't power off is forced. A VM that isn't
there, or a runner that isn't installed, is nothing to wait for. And before a VM whose run
process nothing here knows (a copy, one started by hand) is deleted, copied or replaced,
one "stopped" isn't enough: the runner says so twice, a second apart.
"""
import os
import re
import subprocess
import sys
import tempfile

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def function(src, name):
    m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(name), src, re.S | re.M)
    return m.group(0) if m else f'{name}() {{ echo "NO FUNCTION {name}" >&2; return 99; }}\n'


def functions(*more):
    src = open(os.path.join(LAB, "scripts", "lib.sh")).read()
    # (mc_sa: the runner's --storage for the VM's own names; none here, as no VM_STORAGE is set)
    return "".join(function(src, f) for f in (
        "vm_stop", "vm_force_stop", "vm_kill", "vm_gateway_end", "vm_may_run", "vm_wait_stopped", "mc_sa",
        "vm_settled_status", "vm_state_die", "vm_stopped_or_die", "vm_unknown_says", "vm_absent", *more))


def run(case):
    funcs = functions()
    td = tempfile.mkdtemp(prefix="mcomp-vmstop-")
    # Stand-ins: the VM is "running" for the first few checks, then stops.
    stub = f'''
set -Eeuo pipefail
trap 'echo ERR-TRAP-FIRED; exit 97' ERR
STATE={td}/state; echo 0 > "$STATE"
vm_running() {{ n=$(cat "$STATE"); echo $((n+1)) > "$STATE"; [ "$n" -lt {case["running_checks"]} ]; }}
vm_status() {{ if vm_running "$1"; then echo running; else echo "{case.get("then", "stopped")}"; fi; }}
MCOMP_VM_SETTLE_S=1 VM_NAME=mcvm
vm_run_pid() {{ echo 4242; }}; mc_cmd() {{ echo metacomputer; }}; vm_lookup() {{ echo present; }}
gssh() {{ {case["gssh"]}; }}
warn() {{ :; }}; die() {{ echo "DIE $*" >&2; exit 1; }}; export_options() {{ :; }}; LAB_ROOT={td} PY=/usr/bin/true
sleep() {{ /bin/sleep 0.02; }}      # the waits for a VM that never stops, kept short
netgw_stop() {{ echo GATEWAY-STOP; }}
LUME={td}/lume
printf '#!/bin/sh\\n{case["lume"]}\\n' > "$LUME"; chmod +x "$LUME"
MCOMP_STOP_DEADLINE=3
{funcs}
{case["call"]}
echo DONE
'''
    script = os.path.join(td, "t.sh")
    open(script, "w").write(stub)
    r = subprocess.run(["/bin/bash", script], capture_output=True, text=True, timeout=120)
    return r


CASES = [
    ("vm_stop: the guest's poweroff helper has already exited (kill fails)",
     dict(running_checks=2, gssh="return 0", lume="exit 0", call="vm_stop mcvm")),
    ("vm_stop: the poweroff helper fails (wait returns non-zero)",
     dict(running_checks=2, gssh="return 255", lume="exit 0", call="vm_stop mcvm")),
    ("vm_stop: the guest never powers off, so it's forced",
     dict(running_checks=1000, gssh="sleep 30", lume="exit 1", call="vm_stop mcvm")),
    ("vm_force_stop: Lume's stop fails",
     dict(running_checks=0, gssh="return 0", lume="exit 1", call="vm_force_stop mcvm")),
    ("vm_stop: the VM isn't running",
     dict(running_checks=0, gssh="return 0", lume="exit 0", call="vm_stop mcvm")),
    ("vm_kill: Lume's stop fails",
     dict(running_checks=1000, gssh="return 0", lume="exit 1", call="vm_kill mcvm")),
]
# What the gateway and the check after a stop do, by what the VM is then: (its state, the function, whether its gateway
# ends, whether vm_stopped_or_die passes, what it says otherwise).
AFTER = [("stopped", 2, "stopped", True, ""), ("running", 100000, "", False, "is still running"),
         ("unknown", 2, "unknown", False, "can't tell whether the virtual computer is running"),
         ("not told", 2, "", False, "can't tell whether the virtual computer mcvm is running"),
         ("a word it doesn't know", 2, "provisioning", False, "can't tell whether the virtual computer mcvm is running")]


# What the runner says about a running VM when it can't look: nothing, "stopped" while the run process is there (vm_status's
# "unknown"), or a word lib.sh doesn't know.
ODD = ("", "unknown", "provisioning")


def odd(word, after, looks=1, call="vm_stop mcvm", obeys=True, deadline=60, lookup="echo present", runner=True, pid=True,
        real=False):
    """CALL with a VM that runs until its guest, once asked, has powered off (two seconds of waiting later; OBEYS False: never)
    or the runner has forced it off. The runner's answer about it is WORD for LOOKS looks, from AFTER seconds of waiting
    on. LOOKUP is what its list says, RUNNER whether it's installed, PID whether the VM's run process is there; REAL:
    vm_status and what it reads are lib.sh's own, and the runner knows no VM. Returns what happened."""
    td = tempfile.mkdtemp(prefix="mcomp-vmodd-")
    lume = os.path.join(td, "lume")
    if runner:
        with open(lume, "w") as f:
            f.write(f"#!/bin/sh\ncase \"$1\" in stop) echo forced >> '{td}/forced' ;; ls) echo '[]' ;; *) exit 1 ;; esac\n")
        os.chmod(lume, 0o755)
    for name in ("asked", "cut", "waits", "err"):
        open(os.path.join(td, name), "w").close()
    with open(os.path.join(td, "odd"), "w") as f:
        f.write(f"{looks}\n")
    status = f'''
vm_status() {{
  local n; n="$(cat "$D/odd")"
  if [ "$(waited)" -ge {after} ] && [ "$n" -gt 0 ]; then echo $((n-1)) > "$D/odd"; echo "{word}"; return 0; fi
  if off; then echo stopped; else echo running; fi
}}
vm_running() {{ [ "$(vm_status "$1")" = running ]; }}
vm_lookup() {{ {lookup}; }}; vm_run_pid() {{ {"echo 4242" if pid else "return 1"}; }}
'''
    stub = f'''
set -Eeuo pipefail
D={td}; trap 'echo "$BASH_COMMAND" >> "$D/err"; exit 97' ERR
waited() {{ wc -l < "$D/waits"; }}      # whole seconds waited so far
off() {{ [ -e "$D/forced" ] || {{ [ -s "$D/asked" ] && [ {int(obeys)} = 1 ] && [ "$(waited)" -ge 2 ]; }}; }}
# The guest's shutdown takes its SSH connection along; one that is ended before that was cut off.
gssh() {{ echo asked >> "$D/asked"; trap 'off || echo cut >> "$D/cut"; exit 1' TERM; while ! off; do /bin/sleep 0.01; done; }}
sleep() {{                               # a second of a wait is counted, not slept; the first gives the request time to arrive
  if [ "$1" != 1 ]; then /bin/sleep 0.01; return 0; fi
  echo . >> "$D/waits"; /bin/sleep 0.01
  if [ "$(waited)" -eq 1 ]; then for _ in $(seq 200); do [ ! -s "$D/asked" ] || break; /bin/sleep 0.02; done; fi
}}
netgw_stop() {{ if off; then echo GATEWAY-ENDED; else echo GATEWAY-ENDED-WHILE-IT-RUNS; fi; }}
MCOMP_VM_SETTLE_S=1 VM_NAME=mcvm RUN_DIR="$D" LAB_ROOT="$D" LUME="{lume}" MCOMP_STOP_DEADLINE={deadline}
PY={sys.executable if real else "/usr/bin/true"}
mc_cmd() {{ echo metacomputer; }}; warn() {{ echo "WARN $*"; }}; die() {{ echo "DIE $*" >&2; exit 1; }}; export_options() {{ :; }}
{functions(*(("vm_status", "vm_running", "lume_field", "lume_json", "vm_lookup", "vm_run_pid", "proc_field") if real else ()))}
{"" if real else status}
{call}
echo DONE
( vm_stopped_or_die mcvm "deleting it" ) && echo STOPPED || echo REFUSED
'''
    script = os.path.join(td, "t.sh")
    with open(script, "w") as f:
        f.write(stub)
    r = subprocess.run(["/bin/bash", script], capture_output=True, text=True, timeout=300)

    def lines(name):
        try:
            return len(open(os.path.join(td, name)).read().split("\n")) - 1
        except OSError:
            return 0
    return {"asked": lines("asked"), "cut": lines("cut"), "forced": lines("forced"), "waited": lines("waits"),
            "trap": open(os.path.join(td, "err")).read(), "out": r.stdout, "err": r.stderr[-300:], "rc": r.returncode}


def odd_answers():
    for word in ODD:
        said = f"{word!r}" if word else "nothing"
        for when, after in (("at the first look", 0), ("in the middle of the wait", 1)):
            got = odd(word, after)
            check(f"vm_stop, the runner's answer {said} {when}, the VM running: its guest is asked to power off, once, the "
                  "request isn't cut off, and nothing is forced", got["rc"] == 0 and (got["asked"], got["cut"], got["forced"]) == (1, 0, 0), got)
            check("...its gateway ends once it's stopped, and only then",
                  got["out"].count("GATEWAY-ENDED\n") == 1 and "WHILE-IT-RUNS" not in got["out"] and "STOPPED" in got["out"], got)
        got = odd(word, 3, looks=3, obeys=False, deadline=3)
        check(f"vm_stop, a guest that doesn't power off, the runner's answer {said} right after the wait: it's forced, and says so",
              got["rc"] == 0 and (got["asked"], got["forced"]) == (1, 1) and "forcing" in got["out"], got)
        check("...its gateway ends once it's stopped, and only then",
              got["out"].count("GATEWAY-ENDED\n") == 1 and "WHILE-IT-RUNS" not in got["out"] and "STOPPED" in got["out"], got)
        for call, asked in (("vm_stop mcvm --force", 0), ("vm_kill mcvm", 0)):
            got = odd(word, 0, call=call)
            check(f"{call}, the runner's answer {said} at the first look: powered off from the Mac, its guest not asked",
                  got["rc"] == 0 and (got["asked"], got["forced"]) == (asked, 1) and got["out"].count("GATEWAY-ENDED\n") == 1, got)
    # Never "stopped", never "running": the runner has the VM (or can't list what it has), and says nothing about it.
    for what, lookup in (("lists it", "echo present"), ("can't list its VMs", "return 1")):
        got = odd("", 0, looks=10 ** 6, obeys=False, deadline=3, lookup=lookup)
        check(f"vm_stop, a runner that {what} and never says how it is: asked, then forced, and its gateway stays",
              got["rc"] == 0 and (got["asked"], got["forced"]) == (1, 1) and "GATEWAY" not in got["out"] and "REFUSED" in got["out"], got)
    # Nothing to stop, and nothing to wait for.
    for what, args in (("a VM that isn't there", dict(lookup="echo absent")),
                       ("a runner that isn't installed", dict(lookup="return 1", runner=False, pid=False))):
        for call in ("vm_stop mcvm", "vm_stop mcvm --force", "vm_kill mcvm"):
            got = odd("", 0, looks=10 ** 6, call=call, **args)
            check(f"{call}, {what}: nothing is asked or forced, without a wait",
                  got["rc"] == 0 and "DONE" in got["out"] and (got["asked"], got["forced"], got["waited"]) == (0, 0, 0), got)
    got = odd("", 0, looks=10 ** 6, obeys=False, deadline=3, lookup="return 1", runner=False)
    check("vm_stop, a runner that isn't installed any more, the VM's run process still there: its guest is asked, and its "
          "gateway stays", got["rc"] == 0 and got["asked"] == 1 and "GATEWAY" not in got["out"], got)
    # With lib.sh's own reading of the runner, whose every failed query is a failed command: no ERR trap of the caller's.
    for call in ("vm_stop mcvm", "vm_stop mcvm --force", "vm_kill mcvm"):
        for runner in (True, False):
            got = odd("", 0, call=call, runner=runner, real=True)
            check(f"{call}, a VM {'the runner has not' if runner else 'without a runner'}, read by lib.sh itself: it finishes, no "
                  "failed query trips the caller's ERR trap", got["rc"] == 0 and "DONE" in got["out"] and not got["trap"]
                  and got["waited"] == 0, got)


def second_look():
    """vm_stopped_or_die (the harness asks it last) with a runner that calls a running VM stopped, once."""
    got = odd("stopped", 0, call=":", pid=False)
    check("a running VM whose run process isn't known here, called stopped once: not believed, it's refused as running",
          got["rc"] == 0 and "REFUSED" in got["out"] and "is still running" in got["err"], got)
    check("...saying only that: no run process to name isn't a failed step of the caller's (no ERR trap)", not got["trap"], got)
    got = odd("stopped", 0, call="vm_stop mcvm", pid=False)
    check("...so is one that a stop took for stopped, at its first look: its gateway stays, and it's refused",
          got["rc"] == 0 and got["forced"] == 0 and "GATEWAY" not in got["out"] and "is still running" in got["err"], got)
    off = 'echo by-hand >> "$D/forced"'
    got = odd("", 0, looks=0, call=off, pid=False)
    check("one that has stopped passes, after a second look a second later", got["rc"] == 0 and "STOPPED" in got["out"]
          and got["waited"] == 1, got)
    got = odd("", 0, looks=0, call=off + '; vm_stopped_or_die mcvm "copying it"', pid=False)
    check("...once for each VM in a command, however often it asks", got["rc"] == 0 and "STOPPED" in got["out"]
          and got["waited"] == 1, got)
    got = odd("", 0, looks=0)
    check("a VM whose run process the stop saw: once that's gone and the runner says stopped, no second look",
          got["rc"] == 0 and "STOPPED" in got["out"] and got["waited"] == 2, got)      # (the two its guest takes to go off)


def main():
    for name, case in CASES:
        r = run(case)
        ok = r.returncode == 0 and "DONE" in r.stdout and "ERR-TRAP-FIRED" not in r.stdout
        check(name + ": finishes without tripping set -E / the ERR trap", ok, (r.returncode, r.stdout[-200:], r.stderr[-200:]))
    for call in ("vm_stop mcvm", "vm_stop mcvm --force", "vm_kill mcvm"):
        for state, n, then, stopped, says in AFTER:
            r = run(dict(running_checks=n, then=then, gssh="return 0", lume="exit 1",
                         call=call + '\necho CHECK\n( vm_stopped_or_die mcvm "deleting it" "Nothing was deleted" ) && echo STOPPED'
                                     ' || echo REFUSED'))
            before, _, after = r.stdout.partition("CHECK")
            check(f"{call}, the VM {state} after it: its gateway {'ends' if stopped else 'stays'}",
                  "CHECK" in r.stdout and ("GATEWAY-STOP" in before) == stopped, (r.returncode, r.stdout, r.stderr[-300:]))
            check(f"...and vm_stopped_or_die {'passes' if stopped else 'refuses, saying why and what was done'}",
                  ("STOPPED" in after) == stopped and (stopped or (says in r.stderr and "Not deleting it" in r.stderr
                                                                   and "Nothing was deleted" in r.stderr)),
                  (r.stdout, r.stderr[-300:]))
    odd_answers()
    second_look()
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
