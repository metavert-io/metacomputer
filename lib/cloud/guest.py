"""What a VM reached over the internet is given before metacomputer first signs in: the key lists every such VM gets
(here; your own server gets the same lists through its guest's bootstrap, run over your own SSH connection), and what a
VM a provider makes is given at its first boot, which is its guest operating system's (guests/<os>/guest.py
user_data, called with this module as G; guests/README.md).

That first-boot data does three things and no more: it pins the SSH host key generated on this Mac for this computer
(so the first connection is already checked: no trust on first use), it makes no default account (the provider's
usual one, with passwordless sudo, never exists), and it runs the guest's bootstrap, which loads the guest firewall
(with the computer's EGRESS) and then makes the two accounts metacomputer signs in with. Everything else (the desktop,
Cua Driver, the firewall) is the setup over SSH that your own server gets too (lib/remote.py), so both are set up the
same way.

The host's private key is in it, which the provider keeps with the instance and serves to it through its metadata
service: the guest firewall refuses that service to every account once the setup has run, the first-boot program is
turned off (the guest's finalize step), and its cached copy is deleted. Pure functions: nothing here touches a file,
the network or a program."""
import re
import sys

from .adapter import check_name

MAX_USER_DATA = 32000           # bytes, base64-encoded: the largest instance metadata the big providers all take
KEY_LINE = re.compile(r"(?:[a-z0-9-]+(?:=\"[^\"\n]*\")?(?:,[a-z0-9-]+(?:=\"[^\"\n]*\")?)* )?"
                      r"(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]{20,2000}(?: \S{1,100})?")


def key_lists(keys):
    """The authorized_keys lines for the two accounts, from the public keys made for this computer (a dict: ops,
    mcp, view, admin -> "ssh-ed25519 AAAA... comment"). Each key may do only its own job:
        ops    the desktop user's shell (sh, put, get, record): a PTY, no forwarding
        mcp    Cua Driver's MCP server and nothing else (driver-mcp is forced)
        view   one local forward, to the live view on 127.0.0.1:5900, and a short sleep (no shell)
        admin  maintenance (cuaadmin): a PTY, no forwarding"""
    def one(k):
        line = " ".join((keys.get(k) or "").split()[:2])
        if not KEY_LINE.fullmatch(line):
            raise ValueError(f"the {k} key isn't an SSH public key")
        return line
    guest = "\n".join([
        "restrict,pty " + one("ops"),
        'restrict,command="/opt/metacomputer/bin/driver-mcp" ' + one("mcp"),
        'restrict,port-forwarding,permitopen="127.0.0.1:5900",command="/usr/bin/sleep 20" ' + one("view"),
    ]) + "\n"
    admin = "restrict,pty " + one("admin") + "\n"
    return guest, admin


def user_data(name, host_private, host_public, keys, bootstrap, firewall, egress="internet", hostname="metacomputer",
              timezone=None, guest=None):
    """What a VM a provider makes is given at its first boot (module docstring): its guest's (`guest`, a registered
    guest operating system; lib/guestkit/registry.py, its DEFAULT when None) guests/<os>/guest.py user_data. ValueError
    when something isn't what it should be (a key, the host name), when it's larger than a provider takes, or when the
    guest has no such step."""
    from guestkit import registry          # lib/guestkit: the guests' folders
    g = registry.hooks(guest or registry.DEFAULT, "guest")
    if g is None or not hasattr(g, "user_data"):
        raise ValueError(f"the guest {guest or registry.DEFAULT} has no first-boot data for a VM a provider makes")
    return g.user_data(sys.modules[__name__], name, host_private, host_public, keys, bootstrap, firewall, egress=egress,
                       hostname=hostname, timezone=timezone)
