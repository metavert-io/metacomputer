"""Amazon EC2's part of lib/remote.py (called with it as R): its EC2 Mac hosts (providers/aws/machost.py).

    mac_host(R, args)    lib/remote.py mac-host pick|end: a Mac host for vm create, or one ended
    sweep(R, a)          before a command that asks EC2 (in its computer's region): setups cut off, ended; what got no
                         answer looked for again; dedicated hosts past their 24 hours with nothing on them, released
    status_extra(R, a)   cloud status aws: this checkout's records of its EC2 Mac hosts (when a kept one can be released,
                         what's unresolved)
    teardown_extra(R, a, args)
                         cloud teardown aws: the same sweep, said; --forget OP for a record of an allocation or a launch
                         that got no answer, once nothing of it shows. Credentials that may not list dedicated hosts (a
                         policy without the EC2 Mac statements) don't stop a teardown: it says so and goes on
    host_billing(R, name) what a host this checkout made bills, for a VM on it (lib/hostkit/computer.py)"""
import sys

from cloud.adapter import AdapterError

from . import adapter as A
from . import machost


def mac_host(R, args):
    return machost.main(R, args)


def sweep(R, a):
    return machost.sweep(R, a)


def status_extra(R, a):
    return {"mac_hosts_here": machost.kept(R, a.api.region)}


def teardown_extra(R, a, args):
    out = {}
    op = getattr(args, "forget", None)
    if op:
        try:
            name = machost.forget(R, a, op)
        except machost.Refused as e:
            raise R.Refused(str(e)) from None
        if name:
            out["mac_host_records_forgotten"] = [name]
    try:
        done = machost.sweep(R, a)
        released = {d[0] for d in done if d[1]}
        kept = [h for h in a.api.hosts() if h["id"] not in released]
    except AdapterError as e:
        out["dedicated_hosts_unlisted"] = (("these credentials may not list dedicated hosts (no EC2 Mac statements in "
                                            "the policy, docs/aws.md): " if A.host_denied(e) or getattr(e, "quiet", False)
                                            else "") + R.no_creds(str(e))[:300])
        print(f"metacomputer: couldn't look for EC2 Mac dedicated hosts to release ({out['dedicated_hosts_unlisted']}); "
              "the teardown goes on", file=sys.stderr)
        return out
    out.update({"dedicated_hosts_released": sorted(released),
                "dedicated_hosts_kept": [{"id": h["id"], "state": h["state"], "instances": h["instances"],
                                          "release_after": h["release_after"]} for h in kept]})
    return out


def host_billing(R, name):
    return machost.host_billing(R, name)
