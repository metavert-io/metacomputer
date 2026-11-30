#!/usr/bin/env python3
"""This Mac's own commands' side of the VMs it keeps for controlling Macs (docs/hosts.md): after this Mac's `vm delete`
of one (its settings said whose it was: the line vm create wrote, scripts/vm-commands.sh), what the agent's own delete
would also remove goes too: its entry in that controller's list (.hosted/ID/vms.json: that name and that id only) and
its keys folder (~/.ssh/metacomputer-ID-NAME: this Mac's own keys for it and the controller's public ones).

    hosted.py forget --vm ID-NAME --controller ID --id VMID

Exit 0 done (or nothing was left), 1 refused or failed (one line on stderr says why)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from hostkit import agent, words as W  # noqa: E402


def main(argv=None):
    import strictargs
    ap = strictargs.Parser(prog="hosted.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("forget")
    p.add_argument("--vm", required=True)
    p.add_argument("--controller", required=True)
    p.add_argument("--id", required=True)
    a = ap.parse_args(argv)
    try:
        if not W.CONTROLLER_ID.fullmatch(a.controller) or not W.VM_ID.fullmatch(a.id):
            raise agent.Refused("--controller ID --id VMID: a controller's id and the host's id for its VM")
        agent.forget_vm(a.controller, a.vm, a.id)
    except (agent.Refused, W.Refused, OSError) as e:
        print(f"metacomputer: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
