"""Mac hosts you control (docs/hosts.md): another Mac that runs metacomputer and keeps VMs for this one.

    words.py     what both sides agree on: the protocol's name, the names (hosts, controllers, VMs, checkpoints), the
                 keys a controller gives, the forced command's line; pure, nothing touches a file
    agent.py     the host's side: `lib/hostkit/agent.py --controller ID`, the one command a controller's key runs
                 there (its authorized_keys line forces it, after env -i, in an isolated python3): a fixed set of
                 operations on the VMs it keeps for that controller, each one's words checked, nothing else,
                 everything logged on the host
    hosts.py     this Mac's side: the hosts it controls (config/hosts/NAME.env, their keys and pinned host keys), the
                 ssh command that reaches a host's agent, `metacomputer host add|list|status|remove`
    computer.py  a VM on a host, as lib/remote.py and scripts/remote-build.sh see it: its build (the agent's create,
                 with this Mac's keys), start, stop, delete, status, checkpoints, and the transport that carries its
                 SSH (and the vault's) through the agent

The VMs live on the host, behind the host's own gateway (no host LAN, tailnet or host services); the hub, the vault,
recordings and the CLI stay on this Mac. Works under any python3 (macOS's 3.9 included): the agent runs under the
python3 its key line names (--python at host add)."""
