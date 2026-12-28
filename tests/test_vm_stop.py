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


def run(case):
    src = open(os.path.join(LAB, "scripts", "lib.sh")).read()
    # (mc_sa: the runner's --storage for the VM's own names; none here, as no VM_STORAGE is set)
    funcs = "".join(function(src, f) for f in ("vm_stop", "vm_force_stop", "vm_kill", "vm_gateway_end", "mc_sa",
                                               "vm_settled_status", "vm_state_die", "vm_stopped_or_die", "vm_unknown_says"))
    td = tempfile.mkdtemp(prefix="mcomp-vmstop-")
    # Stand-ins: the VM is "running" for the first few checks, then stops.
    stub = f'''
set -Eeuo pipefail
trap 'echo ERR-TRAP-FIRED; exit 97' ERR
STATE={td}/state; echo 0 > "$STATE"
vm_running() {{ n=$(cat "$STATE"); echo $((n+1)) > "$STATE"; [ "$n" -lt {case["running_checks"]} ]; }}
vm_status() {{ if vm_running "$1"; then echo running; else echo "{case.get("then", "stopped")}"; fi; }}
MCOMP_VM_SETTLE_S=1 VM_NAME=mcvm
vm_run_pid() {{ echo 4242; }}; mc_cmd() {{ echo metacomputer; }}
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
    print(f"\n{'all passed' if not FAILS else str(len(FAILS)) + ' failed'}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
