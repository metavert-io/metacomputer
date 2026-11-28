"""Ubuntu's Python hooks (lib/guestkit; guests/README.md): what a VM a provider makes is given at its first boot.

user_data(G, ...) is called by lib/cloud/guest.py, which passes itself as G (check_name, key_lists, MAX_USER_DATA).
It's cloud-init's #cloud-config: the host key made on the Mac pinned (ssh_keys), no default account (users: []), and
remote/bootstrap.sh run with the key lists, the computer's EGRESS and the guest firewall beside it (write_files,
runcmd); finalize.sh later turns cloud-init off and deletes its cached copy. Pure functions: nothing here touches a
file, the network or a program."""
import base64
import gzip
import json
import re


def _q(s):
    return json.dumps(s)        # a JSON string is a valid YAML scalar


def user_data(G, name, host_private, host_public, keys, bootstrap, firewall, egress="internet",
              hostname="metacomputer", timezone=None):
    """The #cloud-config for a VM a provider makes (module docstring). ValueError when something isn't what it
    should be (a key, the host name), or when it's larger than a provider takes."""
    G.check_name(name)
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", hostname or ""):
        raise ValueError(f"{hostname!r} isn't a host name")
    if "OPENSSH PRIVATE KEY" not in (host_private or "") or not (host_public or "").startswith("ssh-ed25519 "):
        raise ValueError("the host key isn't an ed25519 key pair")
    if timezone is not None and not re.fullmatch(r"[A-Za-z0-9_+/-]{1,64}", timezone):
        raise ValueError(f"{timezone!r} isn't a time zone")
    if egress not in ("internet", "off"):
        raise ValueError(f"{egress!r} isn't an EGRESS setting")
    if not (firewall or "").startswith("#!/bin/sh"):
        raise ValueError("the guest firewall isn't the script it should be")
    guest, admin = G.key_lists(keys)
    files = {"keys-guest": guest, "keys-admin": admin, "egress": egress + "\n", "guest-firewall": firewall,
             "bootstrap.sh": bootstrap}
    lines = ["#cloud-config",
             f"# metacomputer {name}: the host key pinned on the Mac, no default account, then bootstrap.sh",
             f"hostname: {hostname}", "manage_etc_hosts: true", "ssh_pwauth: false", "disable_root: true",
             "ssh_deletekeys: true", "ssh_genkeytypes: [ed25519]", "users: []", "ssh_keys:", "  ed25519_private: |"]
    lines += [f"    {ln}" for ln in host_private.strip().splitlines()]
    lines += [f"  ed25519_public: {_q(' '.join(host_public.split()[:2]))}"]
    if timezone:
        lines += [f"timezone: {_q(timezone)}"]
    lines += ["write_files:"]
    for fname, body in files.items():
        lines += [f"  - path: /run/metacomputer-bootstrap/{fname}", "    owner: root:root",
                  f"    permissions: {_q('0700' if fname in ('bootstrap.sh', 'guest-firewall') else '0600')}",
                  "    encoding: gz+b64",
                  f"    content: {base64.b64encode(gzip.compress(body.encode(), mtime=0)).decode()}"]
    lines += ["runcmd:",
              '  - [bash, /run/metacomputer-bootstrap/bootstrap.sh, /run/metacomputer-bootstrap, "", "22"]',
              '  - [rm, -rf, /run/metacomputer-bootstrap]']
    text = "\n".join(lines) + "\n"
    if len(base64.b64encode(text.encode())) > G.MAX_USER_DATA:
        raise ValueError(f"the user-data is {len(text)} bytes: more than a provider takes")
    return text
