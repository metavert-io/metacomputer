"""What `net remove` may take off a network allowlist, and what it answers when it takes off nothing. For the lists that
computers elsewhere have at their provider (providers/*/remote.py cmd_allow).

A name that isn't on the list (a typo, or a subdomain of a name that is) and a name that a wildcard left on it covers would
be as reachable as before, so neither is ever answered as taken off.
"""
import netpolicy


def left(have, named, cmd):
    """The allowlist `have` without each name in `named` (a name: its patterns, itself first), and why nothing may change:
    "" when every name was on it and no pattern left on it covers one. cmd: how a command for this computer begins."""
    rest = [p for p in have if not any(p in patterns for patterns in named)]
    missing, why = [], []
    for patterns in named:
        over = [p for p in rest if any(netpolicy.covered(x, [p]) for x in patterns)]
        if over:
            one, bases = len(over) == 1, [p[2:] for p in over]
            on, take = ("is on the list and covers", "that") if one else ("are on the list and cover", "them")
            why.append(f"{patterns[0]} can still be reached: {' and '.join(over)} {on} it. To close it, take {take} off: "
                       f"{cmd} net remove {' '.join(bases)} ({' and '.join(bases)} with {'its' if one else 'their'} "
                       "subdomains).")
        elif not any(x in have for x in patterns):
            missing.append(patterns[0])
    if missing:
        why.insert(0, f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'}n't on the list ({cmd} net status).")
    return rest, " ".join(why + ["Nothing changed"]) if why else ""
