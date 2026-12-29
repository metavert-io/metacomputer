#!/usr/bin/env python3
"""A VM on a Mac host this Mac controls (docs/hosts.md), as this Mac sees it: a computer reached over SSH (its settings
PLACE=HOST, PROVIDER=mac-host, TRANSPORT=host, SSH_HOST=HOST), whose SSH (the hub's, sh/put/get, recordings, the
vault's fill and API-proxy accounts) is carried by the host's agent, end to end: every key for the VM is made here and
only its public half goes to the host; the VM's host key is pinned here (mcomp-NAME). The host relays bytes; it can't
sign in as this Mac.

    computer.py build --vm NAME      the hosted build (scripts/remote-build.sh runs it): this Mac's keys for the VM,
                                     the agent's create with their public halves, then the VM's host key pinned, its
                                     record (RUN_DIR/remote.json: the host's id for it) and its identity (the vault's
                                     binding must match it)
    computer.py approved --vm NAME   after its owner approved it here (its guest's approval command, through its live view): the
                                     agent's `approved NAME`, which checks the approvals on the host itself and only
                                     then takes the VM's baseline there, kept as approved
    computer.py view-relay --vm NAME --port P [--wait S]
                                     the live view (bin/metacomputer view, for a VM whose guest has one: its VNC, or
                                     its runner's loopback live view on the host): this Mac's
                                     127.0.0.1:P, each connection carried by its own ssh to the host's agent (`view
                                     NAME`, its relay to the VM's gateway there); it ends S seconds (20) after the
                                     last connection, or when none comes

lib/remote.py hands every command for such a computer to command() here: start (wake), stop (sleep), delete, status,
state, its checkpoints, its plan; what a provider's computer has and a hosted one doesn't (exec, allow, resolvers,
outside egress rules) is refused, saying so. transport.py's `host` opener is endpoint() here, and the vault's binding of
it (lib/remote.py tunnel) is tunnel(): ssh (lib/hostkit/vault-tunnel) with this Mac's key for the host, the request
`ssh NAME`, and the host's id for the VM, which the vault asks for (`id NAME`) before every connection: a VM made again under the name, or
one on another host, has another id (and another host key), and gets nothing."""
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.dirname(HERE)
sys.path.insert(0, LIB)
from hostkit import hosts, words as W  # noqa: E402

PROVIDER = "mac-host"        # a computer's settings: PROVIDER=mac-host (not a provider package: lib/hostkit)
TRANSPORT = "host"           # and TRANSPORT=host (lib/cloud/transport.py's opener for it is endpoint() here)
CREATE_TIMEOUT_S = 3 * 3600 + 600
STEP_TIMEOUT_S = 1800 + 120


class Refused(ValueError):
    """What can't be done for a hosted computer, in words (lib/remote.py says it as it says its own refusals)."""


def host_of(s):
    """The host a hosted computer is on (its settings' SSH_HOST, which is its PLACE), read from config/hosts/."""
    name = s.get("SSH_HOST") or ""
    if s.get("PLACE") not in (None, "", name):
        raise Refused(f"{s.get('VM_NAME')}'s settings name the host {W.shown(name, 30)} but the place "
                      f"{W.shown(s.get('PLACE'), 30)}")
    try:
        return hosts.read_host(name)
    except hosts.Refused as e:
        raise Refused(str(e)) from None


def host_billing(R, s):
    """What a hosted computer's host bills: None for a Mac you control; for a host a provider made for this Mac (its
    HOST_PROVIDER), that provider's own words and hourly estimate (its hook, host_billing: {per_hour, currency, note}),
    or, when it has none, that the provider bills it."""
    try:
        p = host_of(s).get("HOST_PROVIDER")
    except Refused:
        return None
    if not p:
        return None
    h = R.hooks_for(p, "host_billing")
    b = h.host_billing(R, s.get("SSH_HOST") or "") if h is not None else None
    return b or {"per_hour": None, "currency": "USD",
                 "note": f"the host {s.get('SSH_HOST')} is {hosts.made_label(p)}'s, billed by it while it's allocated"}


def vm_name(s):
    vm = s.get("VM_NAME") or ""
    if not W.vm_name_ok(vm):
        raise Refused(f"{W.shown(vm, 30)} can't be on a Mac host: a hosted VM's name is up to {W.VM_NAME_MAX} lowercase "
                      "letters, digits and dashes")
    return vm


# --- the transport --------------------------------------------------------------------------------------------------
def endpoint(settings, state=None):
    """lib/cloud/transport.py's `host` opener: ssh's ProxyCommand is this Mac's ssh to the host's agent, asking it to
    relay the VM's SSH (`mchost/1 ssh NAME`); what the outer ssh connects to is only a name (the proxy carries it)."""
    try:
        h, vm = host_of(settings), vm_name(settings)
    except Refused as e:
        from cloud.transport import TransportError
        raise TransportError(str(e)) from None
    return {"host": f"mcomp-{vm}", "port": 22, "proxy": hosts.ssh_argv(h, W.command("ssh", vm))}


VAULT_TUNNEL = os.path.join(HERE, "vault-tunnel")       # the program the vault pins for a hosted computer (tunnel)


def tunnel(R, args, ep):
    """The vault's binding (lib/remote.py cmd_tunnel): the relay's program and words, the host's id for the VM (its
    record here, from its create) and how the same program asks the host for it now (`id NAME`)."""
    st = R.read_state(args.run_dir) if args.run_dir else {}
    vid = st.get("instance")
    if not isinstance(vid, str) or not W.VM_ID.fullmatch(vid):
        raise R.Refused(f"{args.vm} has no id from its host on record (it isn't made yet): nothing to bind")
    h = host_of({"SSH_HOST": args.host, "VM_NAME": args.vm})
    # The vault runs a pinned copy of its tunnel program from its own folder, and macOS kills a copy of its own ssh run
    # from anywhere else: the program it pins is lib/hostkit/vault-tunnel (the system's ssh at its own path), with the
    # same words.
    prog = VAULT_TUNNEL
    return ([prog, *ep["proxy"][1:]], hosts.ssh_argv(h, W.command("id", args.vm), program=prog), vid)


def probe(args, ep):
    """lib/remote.py probe for a hosted computer: what its host's agent says of it (reachable: it runs there; stopped;
    absent), asked within a few seconds; "unknown" when the host doesn't answer in time."""
    try:
        h = host_of({"SSH_HOST": args.host, "VM_NAME": args.vm})
        rc, ans, _err = hosts.ask(h, "status", vm_name({"VM_NAME": args.vm}), timeout=max(5.0, float(args.timeout) * 3))
    except Exception:  # noqa: BLE001  (a host that can't be asked: its state can't be told)
        return "unknown"
    st = (ans or {}).get("state") if rc == 0 else None
    return {"running": "reachable", "stopped": "stopped", "absent": "absent"}.get(st, "unknown")


# --- asking the host --------------------------------------------------------------------------------------------------
def ask(s, op, *words, stdin=None, timeout=120, stream=False):
    h = host_of(s)
    try:
        rc, ans, err = hosts.ask(h, op, *words, stdin=stdin, timeout=timeout,
                                 stream=sys.stderr.buffer if stream else None)
    except hosts.Refused as e:
        raise Refused(str(e)) from None
    if rc != 0 or ans is None:
        raise Refused(hosts.why(rc, err, h["name"]))
    return ans


def need_features(s, needs, doing):
    """Refused, saying to update the host first, unless its agent's hello names every one of NEEDS (words.FEATURES):
    an older agent would refuse what this Mac is about to send, in its own words."""
    if not needs:
        return
    ans = ask(s, "hello", timeout=60)
    has = ans.get("features") if isinstance(ans.get("features"), list) else []
    missing = [f for f in needs if f not in has]
    if missing:
        raise Refused(f"{where(s)} runs an older metacomputer, whose agent can't {doing} ({', '.join(missing)}): update "
                      f"it first (on the host: metacomputer update), then run this again; nothing was changed")


def where(s):
    return f"the host {s.get('SSH_HOST')}"


# --- the build --------------------------------------------------------------------------------------------------------
def build(R, s):
    """Make the computer on its host (module docstring). A computer the host has made already isn't made again: its
    record names it (vm delete, then vm create again)."""
    from guestkit import about, manifests, registry as guests
    vm, h = vm_name(s), host_of(s)
    rd, ssh_dir = R.run_dir(s), s["SSH_DIR"]
    st = R.read_state(rd)
    if st.get("instance"):
        raise Refused(f"{vm} is made on {where(s)} already (its record names it): metacomputer vm delete {vm}, then "
                      "vm create again")
    guest = guests.of_computer(s)
    src = s.get("HOST_FROM") or ""
    if src and not W.vm_name_ok(src):
        raise Refused(f"HOST_FROM={W.shown(src, 30)} isn't a hosted VM's name")
    # What an older host's agent would refuse (a macOS VM's live view and setup admin's password): asked first.
    need_features(s, [f for f in ("runner_vnc", "admin_password") if manifests.has(guest, f)
                      and not (f == "admin_password" and src)], f"make a {manifests.label(guest)} VM")
    hosts.own_dir(ssh_dir)
    for r in W.ROLES:
        hosts.make_key(os.path.join(ssh_dir, r), f"mcomp-{vm}-{r}")
    keys = {r: hosts.public_key(os.path.join(ssh_dir, r + ".pub")) for r in W.ROLES}
    doc = {"keys": keys}
    if manifests.has(guest, "guest_vnc") or manifests.has(guest, "runner_vnc"):
        # The live view's password: made here, kept here (SSH_DIR/vnc-pass, as VNC_PASSWORD_STORE=file keeps it), and
        # given to the host, whose build sets it in the VM (guest_vnc), or whose runner serves the VM's live view with it
        # (runner_vnc, on the host's 127.0.0.1 only).
        # (8 letters and digits, as bin/metacomputer new_vnc_password makes them: VNC's own password is 8 at most)
        pw = read_password(ssh_dir) or "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
                                               for _ in range(8))
        write_private(ssh_dir, "vnc-pass", pw)
        doc["view_password"] = pw
    if manifests.has(guest, "admin_password") and not src:
        # The setup admin's typeable password (the guest's own hook makes it): kept here (SSH_DIR/admin-password, 0600,
        # until the guest's own after-build step moves it into the login Keychain) and given to the host, whose build
        # takes it as it is. So this Mac can type it into the VM's approvals through its live view (macos approve).
        # A copy has its source's.
        hook = guests.hooks(guest, "guest")
        apw = read_admin_password(ssh_dir) or (hook.admin_password() if hook else None)
        if apw:
            write_private(ssh_dir, "admin-password", apw)
            doc["admin_password"] = apw
    R.write_state(rd, {"provider": PROVIDER, "on": h["name"], "launching": R.now()})
    print(f"metacomputer: making {vm} on {where(s)} ({h['HOST_SSH']}): {manifests.label(guest)}"
          + (f", a copy of {src} there" if src else "") + "; the host's own build follows", file=sys.stderr)
    t0 = time.time()
    ans = ask(s, "create", vm, guest, *([f"from={src}"] if src else []), stdin=json.dumps(doc).encode(),
              timeout=CREATE_TIMEOUT_S, stream=True)
    vid, hk = ans.get("id"), ans.get("host_key")
    if not (isinstance(vid, str) and W.VM_ID.fullmatch(vid)) or not (isinstance(hk, str) and W.KEY.fullmatch(hk)):
        raise Refused(f"{where(s)} made {vm} but didn't say its id and host key: metacomputer vm delete {vm}")
    write_private(ssh_dir, "known_hosts", f"mcomp-{vm} {hk}\n")
    rec = {"os": guest, "os_version": manifests.manifest(guest)["version"], "built_at": time.time(),
           "built_on": h["name"]}
    v, b, arch = ans.get("os_version"), ans.get("os_build"), about.arch_word(ans.get("arch"))
    if isinstance(v, str) and about.VERSION.fullmatch(v):
        rec.update(os_version=v, os_reported=True)
        if isinstance(b, str) and about.BUILD.fullmatch(b):
            rec["os_build"] = b
    if arch:
        rec["arch"] = arch
    R.write_state(rd, rec, "vm-build.json")
    hv = ans.get("host_vm") if isinstance(ans.get("host_vm"), str) and len(ans["host_vm"]) <= 64 else None
    R.write_state(rd, {"provider": PROVIDER, "on": h["name"], "instance": vid, "host_vm": hv, "created": R.now(),
                       "arch": arch, "made_by_build": True})
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):         # (it prints the identity's hash; the vault reads the file)
        R.cmd_identity(s, type("A", (), {"remove": False})())
    print(f"metacomputer: {vm} is made on {where(s)} ({int(time.time() - t0)} s): its host key pinned "
          f"({hosts.fingerprint(hk)}), there it's {W.shown(hv or '?', 40)}", file=sys.stderr)
    step = ans.get("owner_step")
    if isinstance(step, str) and len(step) <= 120 and all(c.isalnum() or c in " -_." for c in step):
        here = f"metacomputer --vm {vm} {guest} approve"
        print(f"metacomputer: next, its approvals, once: from here, through its live view (in Terminal on this Mac's "
              f"screen: {here}), or by the host's owner on the host's own screen ({step})", file=sys.stderr)
    return 0


def read_admin_password(ssh_dir):
    try:
        fd = os.open(os.path.join(ssh_dir, "admin-password"), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd) as f:
        pw = f.read(80).strip()
    return pw if W.ADMIN_PASSWORD.fullmatch(pw) else None


def read_password(ssh_dir):
    try:
        fd = os.open(os.path.join(ssh_dir, "vnc-pass"), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd) as f:
        pw = f.read(80).strip()
    return pw if W.VNC_PASSWORD.fullmatch(pw) else None


def write_private(folder, name, text):
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=folder)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, os.path.join(folder, name))


# --- lib/remote.py's commands, for a hosted computer ---------------------------------------------------------------------
STATE = {"running": "awake", "stopped": "stopped", "absent": "absent", "starting": "starting", "stopping": "stopping"}
PLAN = ("kind=made\narch={arch}\nlabel={label}\nidle_stop=off\negress={egress}\noutside=yes\nbilling_stopped=none\n"
        "soft_stop=api\nprovider=mac-host\nresolvers=no\ntarget=host\nsystemd=no\ncloud_init=no\nguest_firewall=no\n"
        "keep_awake=no")


def command(R, s, a):
    """lib/remote.py's subcommand a.cmd for the hosted computer with settings s (module docstring)."""
    vm = vm_name(s)
    rd = R.run_dir(s)
    st = R.read_state(rd)
    c = a.cmd
    if c == "state":
        try:
            print(STATE.get(ask(s, "status", vm, timeout=60).get("state"), "unknown"))
        except Refused:
            print("unknown")
        return 0
    if c == "status":
        b = host_billing(R, s)
        out = {"name": vm, "place": s.get("SSH_HOST"), "where": f"{where(s)} ({host_of(s)['HOST_SSH']})",
               "provider": PROVIDER, "state": None, "host": s.get("SSH_HOST"), "egress": "the host's gateway",
               "idle_stop": "off", "arch": st.get("arch"),
               "billing": b["note"] if b else "runs on a Mac you control: nothing is billed"}
        if not getattr(a, "offline", False):
            ans = ask(s, "status", vm, timeout=60)
            out.update(state=STATE.get(ans.get("state"), "unknown"), host_vm=W.shown(ans.get("host_vm") or "", 40))
            if ans.get("id") != st.get("instance"):
                out["note"] = (f"the host's id for {vm} isn't the one recorded here: it was made again there since "
                               f"(metacomputer vm delete {vm}, then vm create again)")
        if a.json:
            print(json.dumps(out, sort_keys=True))
        else:
            for k in ("where", "state", "host_vm", "arch", "egress", "billing", "note"):
                if out.get(k) is not None:
                    print(f"{k}: {out[k]}")
        return 0
    if c == "plan":
        print(PLAN.format(arch=st.get("arch") or "arm64", label=where(s), egress=s.get("EGRESS") or "internet"))
        return 0
    if c == "rates":
        b = host_billing(R, s)
        if b:
            # The host bills, whatever this VM does (awake or not): its rate, shared by the VMs on it.
            r = {"awake_per_hour": b["per_hour"], "asleep_per_hour": b["per_hour"], "currency": b.get("currency") or "USD",
                 "note": b["note"]}
            rate = f"${b['per_hour']}/h" if b["per_hour"] is not None else "rate unknown"
            print(json.dumps(r) if a.json else f"{rate} (the host's, awake or not): {r['note']}")
            return 0
        r = {"awake_per_hour": 0.0, "asleep_per_hour": 0.0, "currency": "USD",
             "note": f"runs on {where(s)}, a Mac you control: metacomputer bills nothing"}
        print(json.dumps(r) if a.json else f"$0/h: {r['note']}")
        return 0
    if c == "identity":
        return R.cmd_identity(s, a)
    if c == "wake":
        ans = ask(s, "start", vm, timeout=STEP_TIMEOUT_S, stream=True)
        st["woken"] = R.now()
        R.write_state(rd, st)
        print(STATE.get(ans.get("state"), "unknown"))
        return 0
    if c == "sleep":
        ans = ask(s, "stop", vm, *(["force"] if a.force else []), timeout=STEP_TIMEOUT_S, stream=True)
        R.say_stopped(vm, STATE.get(ans.get("state")), where(s))
        return 0
    if c == "delete":
        try:
            ans = ask(s, "delete", vm, timeout=STEP_TIMEOUT_S, stream=True)
            print(f"deleted on {where(s)}: {', '.join(W.shown(x, 60) for x in ans.get('gone') or [])}", file=sys.stderr)
        except Refused as e:
            if "there's no VM" not in str(e):
                raise
            print(f"{where(s)} has nothing of {vm}'s (its create never got that far, or it was deleted there)",
                  file=sys.stderr)
        st.pop("instance", None)
        st.pop("launching", None)
        st["deleted"] = R.now()
        R.write_state(rd, st)
        return 0
    if c == "checkpoint":
        action = {"create": "save"}.get(a.action, a.action)
        if a.action != "list" and not a.label:
            raise Refused(f"checkpoint {a.action} needs a checkpoint's name")
        if getattr(a, "replace", False):
            raise Refused(f"a checkpoint on {where(s)} isn't replaced: delete it first (metacomputer --vm {vm} "
                          "checkpoint --delete NAME)")
        ans = ask(s, "checkpoint", vm, action, *([a.label] if a.action != "list" else []),
                  timeout=STEP_TIMEOUT_S, stream=action != "list")
        if action == "restore":
            R.recordings_gone(s)
        if a.action == "list":
            names = [W.shown(n, 40) for n in ans.get("checkpoints") or []]
            print(json.dumps({"checkpoints": names}) if a.json else
                  ("\n".join(names) if names else "no checkpoints (metacomputer checkpoint NAME, with the computer stopped)"))
        else:
            print(f"checkpoint {a.label}: {action} done on {where(s)}")
        return 0
    if c == "egress":
        if a.set:
            raise Refused(f"{vm}'s network is {where(s)}'s gateway (no host LAN, tailnet or host services, whatever its "
                          "setting): its egress is set there, by the host's owner")
        print("the host's gateway")
        return 0
    if c in ("create", "abort"):
        if c == "abort":
            return 0
        raise Refused(f"{vm} is made by its build on {where(s)} (metacomputer --vm {vm} build)")
    raise Refused(f"{c} isn't available for {vm}, a VM on {where(s)}")


def approved(s):
    """After its owner approved the VM here, through its live view (its guest's own approval command): the
    host's agent checks the approvals itself and, only when they're all on, takes the VM's baseline there and keeps it
    as approved (`approved NAME`). Prints what the host said (escaped); 0 when it's done."""
    vm = vm_name(s)
    need_features(s, ["approved"], "take an approved VM's baseline")
    ans = ask(s, "approved", vm, timeout=STEP_TIMEOUT_S, stream=True)
    if ans.get("approved") is not True:
        raise Refused(f"{where(s)} didn't say {vm}'s baseline was taken")
    print(f"metacomputer: {vm}'s baseline is taken on {where(s)}, with its approvals: a copy (vm create NAME --on "
          f"{s.get('SSH_HOST')} --from {vm}) and a reset there keep them", file=sys.stderr)
    return 0


def view_request(s):
    """The ssh (its argv and environment) that asks the host's agent for the VM's live view (`view NAME`), with this
    Mac's key for the host and the host's pinned key: its stdin and stdout are the live view's bytes."""
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "LOGNAME", "PATH", "TMPDIR", "LANG")}
    return hosts.ssh_argv(host_of(s), W.command("view", vm_name(s))), env


def view_channel(vm):
    """VM's live view on its host as a connected socket here, with no listener on this Mac: one end of a socket pair
    whose other end is the stdin and stdout of the ssh view_request() makes (the host's agent relays it to the VM's own
    runner, checked there). Returns (the socket, the ssh process); closing the socket ends the ssh. lib/rfb.py type
    uses it, so nothing that takes a port here can take the live view's place."""
    import socket
    import subprocess
    import remote as R
    try:
        s = R.settings_for(vm)
    except R.Refused as e:
        raise Refused(str(e)) from None
    if s.get("PROVIDER") != PROVIDER:
        raise Refused(f"{W.shown(vm, 64)} isn't a VM on a Mac host")
    argv, env = view_request(s)
    mine, its = socket.socketpair()
    try:
        ssh = subprocess.Popen(argv, stdin=its.fileno(), stdout=its.fileno(), stderr=subprocess.DEVNULL, env=env,
                               close_fds=True)
    except OSError as e:
        mine.close()
        raise Refused(f"couldn't ask {where(s)} for {vm}'s live view ({e.strerror})") from None
    finally:
        its.close()
    return mine, ssh


def view_relay(s, port, wait):
    """The live view's relay (module docstring): a listener on this Mac's 127.0.0.1:PORT only, each connection handed to
    an ssh of its own (its stdin and stdout are the connection) that asks the host's agent for `view NAME`."""
    import signal
    import socket
    import subprocess
    argv, env = view_request(s)
    kids, last = [], [time.time()]
    # Another view of the same computer while this one is open uses it again (bin/metacomputer hosted_view_relay):
    # SIGUSR1 counts its WAIT seconds afresh. (Set before it listens: until then the signal would end it.)
    signal.signal(signal.SIGUSR1, lambda *_: last.__setitem__(0, time.time()))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)    # the port again at once after the last one closed
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(1.0)
    while True:
        kids = [k for k in kids if k.poll() is None]
        if kids:
            last[0] = time.time()
        elif time.time() - last[0] > wait:
            return 0
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            kids.append(subprocess.Popen(argv, stdin=conn.fileno(), stdout=conn.fileno(), stderr=subprocess.DEVNULL,
                                         env=env, close_fds=True))
        last[0] = time.time()


def main(argv=None):
    import strictargs
    ap = strictargs.Parser(prog="computer.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build")
    p.add_argument("--vm", required=True)
    p = sub.add_parser("view-relay")
    p.add_argument("--vm", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--wait", type=float, default=20.0)
    p = sub.add_parser("approved")
    p.add_argument("--vm", required=True)
    a = ap.parse_args(argv)
    import re
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", a.vm):
        print(f"metacomputer: {W.shown(a.vm, 64)!r} isn't a computer's name; nothing was done", file=sys.stderr)
        return 2
    if a.cmd in ("build", "approved"):
        # It makes the computer (on its host), or replaces its baseline there: while the user has it (a handoff), it
        # waits (lib/handoff_gate.py), but at their own terminal or under the hold of what runs it
        # (scripts/remote-build.sh holds it for the whole build; macos approve holds it for its sitting).
        import handoff_gate
        handoff_gate.wait_or_hold(os.path.join(os.path.dirname(LIB), ".run-vms", a.vm, "owners"))
    import remote as R
    try:
        s = R.settings_for(a.vm)
        if s.get("PROVIDER") != PROVIDER:
            raise Refused(f"{a.vm} isn't a VM on a Mac host")
        if a.cmd == "view-relay":
            if not 1024 <= a.port <= 65535 or not 1 <= a.wait <= 600:
                raise Refused("view-relay: --port 1024-65535, --wait 1-600 seconds")
            return view_relay(s, a.port, a.wait)
        if a.cmd == "approved":
            return approved(s)
        return build(R, s)
    except (Refused, R.Refused, W.Refused, hosts.Refused) as e:
        print(f"metacomputer: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
