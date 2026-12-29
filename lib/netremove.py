"""What `net remove` may take off a network allowlist, and what it answers when it takes off nothing. For the list that
this Mac's gateway enforces (lib/netpolicy.py cmd_remove), and for the lists that computers elsewhere have at their
provider (providers/*/remote.py cmd_allow).

A name that isn't on the list (a typo, or a subdomain of a name that is) and a name that a wildcard left on it covers would
be as reachable as before, so neither is ever answered as taken off.
"""
import netpolicy


def left(have, named, cmd):
    """The allowlist `have` without each name in `named` (a name: its patterns, itself first), and why nothing may change:
    "" when every name was on it and no pattern left on it covers one. For one that stays covered, the command to run takes off
    all that lets it out, its own entries too. cmd: how a command for this computer begins."""
    rest = [p for p in have if not any(p in patterns for patterns in named)]
    missing, why = [], []
    for patterns in named:
        lets = [p for p in have if any(netpolicy.covered(x, [p]) for x in patterns)]      # all that let it out now
        if any(p in rest for p in lets):
            over, own = [p for p in lets if p not in patterns], [p for p in lets if p in patterns]
            off = list(dict.fromkeys(p[2:] if p.startswith("*.") else p for p in over + own))
            on, take = ("is on the list and covers", "that") if len(over) == 1 else ("are on the list and cover", "them")
            why.append(f"{patterns[0]} can still be reached: {' and '.join(over)} {on} it. To close it, take {take} off"
                       f"{' too' if own else ''}: {cmd} net remove {' '.join(off)} ({' and '.join(off)} with "
                       f"{'its' if len(off) == 1 else 'their'} subdomains).")
        elif not any(x in have for x in patterns):
            missing.append(patterns[0])
    if missing:
        why.insert(0, f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'}n't on the list ({cmd} net status).")
    return rest, " ".join(why + ["Nothing changed"]) if why else ""
