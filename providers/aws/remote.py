"""Amazon EC2's part of lib/remote.py (called with it as R): its EC2 Mac hosts (providers/aws/machost.py).

    mac_host(R, args)   lib/remote.py mac-host pick|end: a Mac host for vm create, or one ended
    sweep(R, a)         before a command that asks EC2: dedicated hosts past their 24 hours with nothing on them, released
    status_extra(R, a)  cloud status aws: this checkout's records of its EC2 Mac hosts (when a kept one can be released)
    teardown_extra(R, a) cloud teardown aws: the same release, said"""
from . import machost


def mac_host(R, args):
    return machost.main(R, args)


def sweep(R, a):
    return machost.sweep(R, a)


def status_extra(R, a):
    return {"mac_hosts_here": machost.kept(R, a.api.region)}


def teardown_extra(R, a):
    done = machost.sweep(R, a)
    kept = [h for h in a.api.hosts() if h["id"] not in {d[0] for d in done if d[1]}]
    return {"dedicated_hosts_released": [d[0] for d in done if d[1]],
            "dedicated_hosts_kept": [{"id": h["id"], "state": h["state"], "instances": h["instances"],
                                      "release_after": h["release_after"]} for h in kept]}
