"""Amazon EC2's part of lib/remote.py (called with it as R): its EC2 Mac hosts (providers/aws/machost.py).

    mac_host(R, args)    lib/remote.py mac-host pick|end: a Mac host for vm create, or one ended
    sweep(R, a)          before a command that asks EC2 (in its computer's region, and in every other one a Mac host's
                         record here names): setups cut off, ended; what got no answer looked for again; dedicated hosts
                         past their 24 hours with nothing on them, released
    regions_here(R)      the regions this checkout's records of its EC2 Mac hosts name: `cloud status` and `cloud
                         teardown` cover them, whatever region the command works in
    status_extra(R, a)   cloud status aws: this checkout's records of its EC2 Mac hosts, each with its region (when a kept
                         one can be released, what's unresolved, what isn't found with these credentials)
    teardown_extra(R, a, args)
                         cloud teardown aws: the same sweep, said, and the hosts that stay, each with its region; --forget
                         OP for a record of an allocation or a launch that got no answer, or of a host that isn't found,
                         once nothing of it shows. Credentials that may not list dedicated hosts (a policy without the EC2
                         Mac statements) don't stop a teardown: it says so and goes on
    host_billing(R, name) what a host this checkout made bills, for a VM on it (lib/hostkit/computer.py)"""
import sys

from cloud.adapter import AdapterError

from . import adapter as A
from . import machost


def mac_host(R, args):
    return machost.main(R, args)


def sweep(R, a):
    return machost.sweep(R, a)


def regions_here(R):
    return machost.regions(R)


def status_extra(R, a):
    return {"mac_hosts_here": machost.kept(R)}


def teardown_extra(R, a, args):
    out = {}
    op = getattr(args, "forget", None)
    here = a.api_region()
    regions = [here, *(r for r in machost.regions(R) if r != here)]     # read first: a record goes with its host
    if op:
        try:
            name = machost.forget(R, op)
        except machost.Refused as e:
            raise R.Refused(str(e)) from None
        if name:
            out["mac_host_records_forgotten"] = [name]
    for row in machost.kept(R):
        if row["state"] == "unreadable":
            machost.say("WARNING: " + row["note"])
    released, kept, unlisted = [], [], []
    for region in regions:
        try:
            ad = a if region == here else machost.api_for(R, region)
            done = machost.sweep_region(R, ad, again=True)
            gone = {d[0] for d in done if d[1]}
            kept += [{"id": h["id"], "region": region, "state": h["state"], "instances": h["instances"],
                      "release_after": h["release_after"]} for h in ad.api.hosts() if h["id"] not in gone]
            released += sorted(gone)
            machost.tell(machost.placed(done, region))      # now: a teardown refused after this prints no answer
        except (AdapterError, machost.Refused) as e:
            why = (("these credentials may not list dedicated hosts (no EC2 Mac statements in the policy, docs/aws.md): "
                    if A.host_denied(e) or getattr(e, "quiet", False) else "") + R.no_creds(str(e))[:300])
            unlisted.append(why if region == here else f"in {region}: {why}")
            print(f"metacomputer: couldn't look for EC2 Mac dedicated hosts to release ({unlisted[-1]}); the teardown "
                  "goes on", file=sys.stderr)
    if unlisted:
        out["dedicated_hosts_unlisted"] = "; ".join(unlisted)
    if len(unlisted) < len(regions):
        out.update({"dedicated_hosts_released": released, "dedicated_hosts_kept": kept})
    return out


def host_billing(R, name):
    return machost.host_billing(R, name)
