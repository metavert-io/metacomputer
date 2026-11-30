"""EC2 Mac hosts: an EC2 Mac dedicated host, Amazon's macOS image launched on it, set up as a Mac host you control
(docs/hosts.md), for `vm create NAME --on aws --os macos` (and an Ubuntu VM with --mac-host). Called by lib/remote.py
(`mac-host`, through providers/aws/remote.py), the one program that holds the credentials, with it as R. Not yet tested
live (docs/aws.md, "macOS: an EC2 Mac host").

    pick   a host of this checkout's there with room (VMS_PER_HOST), or one made now: a dedicated host reused when
           metacomputer has one free there (no new charge), else allocated only with --allocate-host (EC2 bills it 24
           hours at least: the estimate is said first, and nothing is sent without the flag, --yes or not)
    end    a host of this checkout's that keeps no computer of this checkout's: its instance terminated, its network
           parts deleted, its settings and keys here forgotten; its dedicated host released once its 24 hours are over
           (before then it's kept, and the record here says when: the next command that asks EC2, or cloud teardown
           aws, releases it)
    sweep  every dedicated host of metacomputer's with no instance and past its 24 hours, released (best effort)

A host's setup, in order, each step checked before the next (a failure ends its instance and deletes its parts, and
says what's kept):
  1. its network parts, as a computer's (adapter.py: its own security group, SSH in only; its own network ACL, every
     private range refused both ways; its own /28 subnet, in the dedicated host's zone);
  2. three keys made here: its SSH host key (pinned here as mchost-NAME before anything connects: no trust on first
     use), a setup key (for its own account, until the setup ends) and this Mac's controller key (docs/hosts.md);
  3. the instance, on the host: Amazon's macOS image, a 300 GB encrypted disk, no key pair, no instance profile, IMDSv2
     required with a hop limit of 1 (the host's VMs are a hop further: no token reaches them), and first-boot data
     (user_data) that ec2-macos-init runs once as root: the host key, the setup key, a mark that it's done;
  4. over SSH as its account, with the setup key and the pinned host key (mac-host-setup.zsh, a step at a time):
     FileVault off and SIP on checked; this checkout's commit sent as a git bundle and cloned; ./install.sh --yes
     --no-build (the runner and the gateway); then the only root step: the Local Network allow-list for the VMs'
     networks (Apple TN3179), automatic login with a password made there and never sent anywhere (Virtualization
     needs its login keychain unlocked), that keychain made with it and never locking, and the account's sudo made to
     ask for that password (so no root without it from then on); a restart;
  5. after the restart, checked again: its console user, its keychain unlocked, sudo refused, FileVault off, SIP on;
  6. its authorized_keys replaced by the one restricted line (the host agent's forced command, docs/hosts.md): the
     setup key stops working, and its private half here is deleted; the agent's hello checked as host add checks it;
  7. its metadata service turned off from outside and read back (the first boot was all that needed it).
The host is then config/hosts/NAME.env (HOST_PROVIDER=aws) and its record .run-hosts/NAME/remote.json (0600)."""
import datetime
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

from cloud.adapter import AdapterError
from cloud.vps import LaunchUnknown, ProviderError

from . import adapter as A
from .manifest import HOST_MINIMUM_HOURS, MAC_DEFAULT_SIZE, MAC_SIZES, VMS_PER_HOST

PROVIDER = "aws"
ACCOUNT = "ec2-user"                        # Amazon's macOS image's own account: the host's account
HOME = f"/Users/{ACCOUNT}"
CHECKOUT = f"{HOME}/metacomputer"
PYTHON = "/opt/homebrew/bin/python3"        # install.sh installs Homebrew's python3 there
BOOT_MARK = "/var/db/.metacomputer-first-boot"
SETUP_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mac-host-setup.zsh")
HOST_NAME = re.compile(r"ec2-mac-[1-9][0-9]{0,2}")
RECORDS = ".run-hosts"
GP3_GB_MONTH = A.GP3_GB_MONTH
# How long each part may take (AWS: an EC2 Mac is ready 6 to 20 minutes after its launch).
RUNNING_S, SSH_S, BOOT_S, INSTALL_S, RESTART_S, TERMINATE_S = 2400, 1800, 900, 5400, 1200, 2400
FACT = re.compile(r"([a-z_]+)=([A-Za-z0-9._ -]{0,64})")

# What tests replace: how a step reaches the host (argv, stdin bytes, timeout) -> (rc, stdout bytes, stderr text), how
# the agent's hello is checked (hostkit.hosts.check_agent), and the wall clock and sleep between looks.
RUN = None
CHECK_AGENT = None
SLEEP = time.sleep
NOW = None


class Refused(Exception):
    """Something that stops a host's pick, setup or end, in words; exit 3 when it's the person's to change (a flag)."""

    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


def now():
    return NOW() if NOW is not None else datetime.datetime.now(datetime.timezone.utc)


def say(*lines):
    for ln in lines:
        print(f"metacomputer: {ln}", file=sys.stderr)


# --- records ---------------------------------------------------------------------------------------------------------
def record_dir(R, name):
    if not HOST_NAME.fullmatch(name or ""):
        raise Refused(f"{str(name)[:30]!r} isn't the name of a Mac host metacomputer made at Amazon EC2")
    return os.path.join(R.LAB, RECORDS, name)


def read_rec(R, name):
    return R.read_state(record_dir(R, name))


def write_rec(R, name, rec):
    R.write_state(record_dir(R, name), rec)


def records(R):
    """{name: record} of every EC2 Mac host this checkout made (whatever its state)."""
    root = os.path.join(R.LAB, RECORDS)
    try:
        names = sorted(n for n in os.listdir(root) if HOST_NAME.fullmatch(n))
    except FileNotFoundError:
        return {}
    out = {}
    for n in names:
        try:
            rec = read_rec(R, n)
        except Exception:      # noqa: BLE001  (one that can't be read is said by cloud status, never acted on)
            rec = {"unreadable": True}
        if rec:
            out[n] = rec
    return out


def drop_rec(R, name):
    """The record of a host whose dedicated host is released (or gone): its file and its folder, nothing else."""
    d = record_dir(R, name)
    for f in ("remote.json",):
        try:
            os.remove(os.path.join(d, f))
        except FileNotFoundError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass


def computers_on(R, name):
    """This checkout's computers on host NAME (config/vms/ files whose PLACE is it)."""
    import labconfig
    try:
        return sorted(c["name"] for c in labconfig.computers(R.LAB) if c.get("place") == name)
    except Exception as e:  # noqa: BLE001
        raise Refused(f"couldn't read this checkout's computers' settings ({e})") from None


def new_name(R):
    """The first ec2-mac-N that's no host's, record's, computer's or place's here."""
    from hostkit import hosts as H
    import placement
    taken = set(H.names()) | set(records(R))
    try:
        import labconfig
        taken |= {c["name"] for c in labconfig.computers(R.LAB)}
    except Exception:  # noqa: BLE001
        pass
    for n in range(1, 1000):
        name = f"ec2-mac-{n}"
        if name not in taken and not placement.place_name(name, providers=placement.PROVIDERS, hosts={}):
            return name
    raise Refused("no free name for another EC2 Mac host here")


# --- the words ---------------------------------------------------------------------------------------------------------
def cost_words(size, region, new):
    rate = MAC_SIZES[size][4]
    disk_day = MAC_SIZES[size][3] * GP3_GB_MONTH / 730 * 24
    base = (f"an EC2 Mac dedicated host ({size}, {region}): USD {rate:.2f} an hour (AWS's on-demand list price, read "
            f"2026-11-30: an estimate, your bill is AWS's), billed while it's allocated, whatever runs on it, plus its "
            f"{MAC_SIZES[size][3]} GB disk (about USD {disk_day:.2f} a day) while its instance runs")
    if new:
        return (f"This allocates {base}. EC2 bills a Mac dedicated host for {HOST_MINIMUM_HOURS} hours at least from "
                f"its allocation and won't release it before: about USD {rate * HOST_MINIMUM_HOURS:.2f} however soon you "
                "delete it (an estimate)")
    return (f"This uses {base}, already allocated (no new charge: its first {HOST_MINIMUM_HOURS} hours are billed "
            "already; after them, by the second)")


def release_words(h):
    return (f"its dedicated host {h['id']} stays allocated (and billed) until {h.get('release_after') or 'its 24 hours end'}"
            ": EC2 doesn't release one sooner. The first metacomputer command for Amazon EC2 after then (or metacomputer "
            "cloud teardown aws) releases it; until then a new macOS VM there uses it with no new charge (metacomputer "
            "cloud status aws says when)")


# --- reaching the host over SSH ----------------------------------------------------------------------------------------
def ssh_argv(kdir, name, address, key, command):
    """ssh to the host's account with KEY, only the host key pinned as mchost-NAME, nothing forwarded, no config file."""
    return ["/usr/bin/ssh", "-F/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes", f"-oIdentityFile={key}",
            f"-oUserKnownHostsFile={os.path.join(kdir, 'known_hosts')}", "-oGlobalKnownHostsFile=/dev/null",
            "-oStrictHostKeyChecking=yes", f"-oHostKeyAlias=mchost-{name}", "-oHostKeyAlgorithms=ssh-ed25519",
            "-oConnectTimeout=15", "-oServerAliveInterval=15", "-oClearAllForwardings=yes", "-oForwardAgent=no",
            "-oControlPath=none", "-oPermitLocalCommand=no", "-p22", f"{ACCOUNT}@{address}", command]


def run(argv, stdin=b"", timeout=600, env=None):
    if RUN is not None:
        return RUN(argv, stdin, timeout)
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, b"", "it didn't end in time"
    return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")


def zq(v):
    """A value for the setup script's header, single-quoted for zsh."""
    return "'" + str(v).replace("'", "'\\''") + "'"


class Box:
    """The host being set up: its name, address and keys folder; step() runs one step of the setup script there."""

    def __init__(self, R, name, address, kdir):
        self.R, self.name, self.address, self.kdir = R, name, address, kdir
        self.key = os.path.join(kdir, "setup")

    def ssh(self, command, stdin=b"", timeout=600):
        return run(ssh_argv(self.kdir, self.name, self.address, self.key, command), stdin, timeout,
                   env=self.R.child_env())

    def step(self, step, timeout=600, ok_rc=(0,), **values):
        """Runs STEP of mac-host-setup.zsh in the host's account (the script on stdin, its values in a header, never on
        the command line). Its facts (key=value lines), or Refused saying what it said."""
        with open(SETUP_SCRIPT, encoding="utf-8") as f:
            script = f.read()
        head = "".join(f"MC_{k.upper()}={zq(v)}\n" for k, v in sorted(dict(values, step=step).items()))
        rc, out, err = self.ssh("/bin/zsh -s", (head + script).encode(), timeout)
        if rc not in ok_rc:
            import termsafe
            tail = termsafe.escape_for_terminal(" | ".join([*(out.decode("utf-8", "replace").splitlines()[-2:]),
                                                            *err.splitlines()[-2:]])[:400])
            raise Refused(f"the host's setup step {step} failed (exit {rc}): {tail or 'nothing said'}")
        facts = {}
        for ln in out.decode("utf-8", "replace").splitlines():
            m = FACT.fullmatch(ln.strip())
            if m:
                facts[m.group(1)] = m.group(2)
        return facts

    def wait_ssh(self, timeout):
        """Until the host's sshd answers with the pinned key and lets the setup key in (each look a fresh connection: one
        that offers another host key is refused by ssh itself, and looked at again)."""
        waited = 0
        while True:
            rc, out, _err = self.ssh("echo mcomp-ready", timeout=60)
            if rc == 0 and b"mcomp-ready" in out:
                return
            if waited >= timeout:
                raise Refused(f"the host didn't answer over SSH with its pinned key in {timeout // 60} minutes")
            SLEEP(15)
            waited += 15


def check_facts(f, after_restart=False):
    """What the setup's facts must say, before and after the restart; Refused naming the first that doesn't."""
    if f.get("filevault") != "off":
        raise Refused("FileVault isn't off on the host (AWS: an EC2 Mac with FileVault on doesn't boot): nothing more "
                      "was set up")
    if f.get("sip") != "enabled":
        raise Refused("System Integrity Protection isn't on on the host: metacomputer sets up a Mac host only with it on")
    if f.get("arch") != "arm64":
        raise Refused(f"the host isn't Apple silicon ({f.get('arch') or 'unknown'})")
    ver = A.mac_version(f"amzn-ec2-macos-{f.get('macos') or ''}")
    if ver is None or ver < A.MAC_MIN_VERSION:
        raise Refused(f"the host runs macOS {f.get('macos') or 'unknown'}: an M4 Mac instance needs "
                      f"{A.MAC_MIN_VERSION[0]}.{A.MAC_MIN_VERSION[1]} or later")
    if after_restart:
        if f.get("console") != ACCOUNT:
            raise Refused(f"after its restart the host's screen isn't {ACCOUNT}'s logged-in session ("
                          f"{f.get('console') or 'nobody'}): its VMs need it (Virtualization)")
        if f.get("keychain") != "unlocked":
            raise Refused("after its restart the host's login keychain isn't unlocked: its VMs need it (Virtualization)")
        if f.get("sudo") != "no":
            raise Refused("after its setup the host's account still has sudo without a password: nothing more was set up")


# --- the first boot -----------------------------------------------------------------------------------------------------
def user_data(host_private, host_public, setup_public):
    """What ec2-macos-init runs once, as root, at the host's first boot (it runs first-boot data that starts with #!):
    the SSH host key made on this Mac (pinned there already), the setup key for its account, and a mark the setup waits
    for. Nothing else is done as root here."""
    for k, what in ((host_public, "host"), (setup_public, "setup")):
        if not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", k):
            raise AdapterError(f"the {what} key isn't an ed25519 public key")
    if not re.fullmatch(r"-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]{100,2000}-----END OPENSSH PRIVATE KEY-----\n?",
                        host_private):
        raise AdapterError("the host key isn't an OpenSSH private key")
    return "\n".join([
        "#!/bin/zsh",
        "# metacomputer: an EC2 Mac host's first boot (providers/aws/machost.py user_data), run once by ec2-macos-init "
        "as root.",
        "set -eu",
        "umask 077",
        "# Its SSH host key, made on the controlling Mac, which pinned it before connecting: no trust on first use.",
        "cat > /etc/ssh/ssh_host_ed25519_key.mcomp <<'MCOMPKEY'",
        host_private.rstrip("\n"),
        "MCOMPKEY",
        f"print -r -- {zq(host_public + ' metacomputer-host')} > /etc/ssh/ssh_host_ed25519_key.pub.mcomp",
        "chown root:wheel /etc/ssh/ssh_host_ed25519_key.mcomp /etc/ssh/ssh_host_ed25519_key.pub.mcomp",
        "chmod 600 /etc/ssh/ssh_host_ed25519_key.mcomp; chmod 644 /etc/ssh/ssh_host_ed25519_key.pub.mcomp",
        "mv -f /etc/ssh/ssh_host_ed25519_key.mcomp /etc/ssh/ssh_host_ed25519_key",
        "mv -f /etc/ssh/ssh_host_ed25519_key.pub.mcomp /etc/ssh/ssh_host_ed25519_key.pub",
        f"# The setup key, for {ACCOUNT}, until the setup ends (it then puts the host agent's restricted line in its "
        "place).",
        f"install -d -m 700 -o {ACCOUNT} -g staff {HOME}/.ssh",
        f"print -r -- {zq('no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc ' + setup_public + ' metacomputer-setup')}"
        f" >> {HOME}/.ssh/authorized_keys",
        f"chown {ACCOUNT}:staff {HOME}/.ssh/authorized_keys; chmod 600 {HOME}/.ssh/authorized_keys",
        f"touch {BOOT_MARK}",
        ""])


def make_keys(kdir, name, cid):
    """The host's SSH host key (its private half only in the first-boot data, then removed here), the setup key and
    this Mac's controller key, in the host's keys folder; the host key pinned as mchost-NAME. (host_private, host_public,
    setup_public)."""
    from hostkit import hosts as H
    H.own_dir(os.path.dirname(H.keys_root()))
    H.own_dir(H.keys_root())
    H.own_dir(kdir)
    H.make_key(os.path.join(kdir, "controller"), f"metacomputer-controller-{cid}")
    H.make_key(os.path.join(kdir, "setup"), f"metacomputer-setup-{name}")
    hk = os.path.join(kdir, "hostkey")
    H.make_key(hk, f"metacomputer-host-{name}")
    with open(hk, encoding="utf-8") as f:
        private = f.read()
    public = H.public_key(hk + ".pub")
    fd, tmp = tempfile.mkstemp(prefix=".known_hosts.", dir=kdir)
    with os.fdopen(fd, "w") as f:
        f.write(f"{H.ALIAS_PREFIX}{name} {public}\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, os.path.join(kdir, "known_hosts"))
    for p in (hk, hk + ".pub"):
        os.remove(p)
    return private, public, H.public_key(os.path.join(kdir, "setup.pub"))


def drop_setup_key(kdir):
    for f in ("setup", "setup.pub", "hostkey", "hostkey.pub"):
        try:
            os.remove(os.path.join(kdir, f))
        except FileNotFoundError:
            pass


# --- pick: a host with room, or one made now ---------------------------------------------------------------------------
def api_for(R, region):
    import cloud
    kw = R.provider_kw(PROVIDER)
    if "env" in kw:
        kw["env"] = dict(kw["env"], AWS_REGION=region)
    a = cloud.adapter(PROVIDER, **kw)
    if a.api.region != region:
        raise Refused(f"this command works in {a.api.region}, not {region}")
    return a


def ready_hosts(R, region, size):
    """This checkout's EC2 Mac hosts in REGION, ready, of SIZE, with the number of computers it keeps there."""
    from hostkit import hosts as H
    out = []
    for name, h in sorted(H.hosts().items()):
        if h.get("HOST_PROVIDER") != PROVIDER or not HOST_NAME.fullmatch(name):
            continue
        rec = read_rec(R, name)
        if rec.get("state") == "ready" and rec.get("region") == region and rec.get("size") == size:
            out.append((name, rec, len(computers_on(R, name))))
    return out


def cmd_pick(R, a):
    region = A.AWS.region_of(a.region)
    size = a.size or MAC_DEFAULT_SIZE
    if size not in MAC_SIZES:
        raise Refused(f"--size {str(size)[:40]}: EC2 Mac hosts come in {', '.join(MAC_SIZES)}", 2)
    making = [n for n, r in records(R).items() if r.get("state") == "making" and r.get("region") == region]
    for name, rec, n in ready_hosts(R, region, size):
        if n < VMS_PER_HOST:
            ad = api_for(R, region)
            cur = ad.api.instance(rec.get("instance") or "") if rec.get("instance") else None
            if cur is None or cur["state"] != "RUNNING" or cur["name"] != name or cur["op"] != rec.get("op"):
                say(f"the host {name} isn't running at Amazon EC2 as it was made ({cur and cur['state'] or 'gone'}): "
                    "it isn't used (metacomputer cloud status aws; metacomputer host remove " + name + " ends it)")
                continue
            say(f"the new VM goes on the EC2 Mac host {name} ({n} of {VMS_PER_HOST} VMs there): no new charge")
            swept(ad, ())
            return {"host": name, "made": False}
    if making:
        raise Refused(f"an EC2 Mac host is being set up already ({', '.join(making)}): run this again when its setup has "
                      "ended (or failed), so it's used rather than another allocated")
    ad = api_for(R, region)
    api = ad.api
    mine = api.hosts()
    free = sorted((h for h in mine if h["state"] == "available" and not h["instances"] and h["size"] == size),
                  key=lambda h: h.get("allocated") or "", reverse=True)
    pending = [h for h in mine if h["state"] == "pending" and not h["instances"] and h["size"] == size]
    reuse = free[0] if free else None
    if reuse is None and not a.allocate_host:
        lines = [cost_words(size, region, True) + "."]
        if pending:
            lines.append(f"Metacomputer's dedicated host {pending[0]['id']} there is being scrubbed by AWS after its last "
                         "instance (up to 4.5 hours on Apple silicon); run this again once it's done and it's used, with "
                         "no new charge.")
        lines.append("Nothing was allocated or sent. To allocate one, add --allocate-host (never implied by --yes), at "
                     "your own terminal.")
        raise Refused(" ".join(lines), 3)
    if reuse is None:
        import owners
        if not owners.at_user_terminal((0,)):
            raise Refused(f"{cost_words(size, region, True)}. Allocating it is yours to start, at your own terminal (not "
                          "through an agent or a script), --allocate-host too: a flag an agent can type isn't your OK "
                          "to spend. Nothing was allocated or sent", 3)
    print(f"metacomputer: {cost_words(size, region, reuse is None)}.", file=sys.stderr)
    if reuse is not None:
        print(f"metacomputer: the dedicated host {reuse['id']} ({reuse['zone']}), allocated {reuse['allocated']}; "
              f"its first {HOST_MINIMUM_HOURS} hours end {reuse['release_after']}.", file=sys.stderr)
    print("metacomputer: setting it up takes about an hour (its first boot, metacomputer's install, a restart), then "
          "the VM's own build there.", file=sys.stderr)
    if not a.yes:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            raise Refused("there's no terminal here to ask on: add --yes to set the host up (and --allocate-host for a "
                          "new one); nothing was sent", 3)
        sys.stderr.write("Set up the EC2 Mac host now? [y/N] ")
        sys.stderr.flush()
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            raise Refused("not set up; nothing was allocated or sent", 3)
    name = new_name(R)
    swept(ad, (reuse["id"],) if reuse else ())
    return setup(R, ad, name, region, size, reuse)


def swept(ad, keep):
    """The other dedicated hosts past their 24 hours with nothing on them, released (never one in KEEP); said."""
    try:
        for hid, ok, why in ad.api.sweep_hosts(keep=keep):
            say(f"{'released' if ok else 'kept'} the dedicated host {hid} ({why})")
    except AdapterError as e:
        say(f"couldn't look for dedicated hosts to release ({e})")


# --- the setup ------------------------------------------------------------------------------------------------------
def setup(R, ad, name, region, size, reuse):
    """The host NAME, made (module docstring). The record is written before anything is sent and after each step that
    makes something; a failure abandons what this setup made (abandon) and raises."""
    from hostkit import hosts as H
    from hostkit import words as W
    api = ad.api
    op = uuid.uuid4().hex
    rec = {"provider": PROVIDER, "region": region, "size": size, "op": op, "state": "making", "made_at": R.now()}
    with R.mac_lock("aws-mac-hosts"):
        if [n for n, r in records(R).items() if r.get("state") == "making" and r.get("region") == region]:
            raise Refused("another EC2 Mac host's setup started meanwhile: run this again when it has ended")
        write_rec(R, name, rec)
    kdir = H.key_dir(name)
    try:
        with R.network_lock(PROVIDER):
            if reuse is None:
                zones = api.availability_zones(size)
                if not zones:
                    raise Refused(f"no availability zone in {region} offers {size}")
                rec["host_state"] = "sent"
                write_rec(R, name, rec)
                try:
                    hid = api.allocate_host(size, zones[0], op)
                except (LaunchUnknown, ProviderError) as e:
                    if isinstance(e, ProviderError) and e.definitive:
                        rec["host_state"] = "refused"
                    raise
                rec.update(host=hid, host_state="allocated", allocated_here=True)
            else:
                again = api.dedicated_host(reuse["id"])
                if again is None or again["state"] != "available" or again["instances"]:
                    raise Refused(f"the dedicated host {reuse['id']} isn't free any more: nothing was set up")
                rec.update(host=reuse["id"], host_state="reused", allocated_here=False)
            write_rec(R, name, rec)
            h = api.dedicated_host(rec["host"])
            if h is None:
                raise Refused(f"the dedicated host {rec['host']} isn't listed by Amazon EC2")
            rec["release_after"] = h["release_after"]
            new_net = api.network() is None
            net = api.make_network()
            if new_net:
                rec["made_network"] = net["vpc"]
            sg = api.make_nsg(name, "internet", op=op, on_made=lambda gid: (rec.update(nsg=gid), write_rec(R, name, rec)),
                              vpc=net["vpc"])
            sub = api.make_subnet(name, op, net, h["zone"])
            rec.update(nsg=sg, subnet=sub["subnet"], nacl=sub["nacl"], vpc=net["vpc"], zone=h["zone"])
            write_rec(R, name, rec)
        cid = secrets.choice("abcdefghijklmnopqrstuvwxyz") + "".join(
            secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(5))
        private, public, setup_pub = make_keys(kdir, name, cid)
        data = user_data(private, public, setup_pub)
        del private
        image = api.mac_image()
        rec.update(image=image["name"], launch_state="sent", controller=cid)
        write_rec(R, name, rec)
        try:
            iid = api.launch(name, size, sub["subnet"], sg, image, data, op, host=rec["host"],
                             disk_gb=MAC_SIZES[size][3])
        except ProviderError as e:
            if e.definitive:
                rec["launch_state"] = "refused"
            raise
        rec.update(instance=iid, launch_state="made")
        write_rec(R, name, rec)
        say(f"the instance {iid} is on the dedicated host {rec['host']}; an EC2 Mac takes 6 to 20 minutes to start")
        api.wait_state(iid, "RUNNING", timeout=RUNNING_S)
        address = api.public_ip(iid)
        if not address:
            raise Refused("the instance has no public address")
        rec["address"] = address
        write_rec(R, name, rec)
        box = Box(R, name, address, kdir)
        box.wait_ssh(SSH_S)
        say("its first boot has answered over SSH with the pinned host key; waiting for the first-boot step to end")
        box.step("boot", timeout=BOOT_S + 60, boot_mark=BOOT_MARK, wait=BOOT_S)
        check_facts(box.step("facts"))
        bundle = git_bundle(R)
        rc, _o, err = box.ssh("/bin/zsh -c 'umask 077; cat > \"$HOME/.metacomputer-checkout.bundle\"'", bundle, 900)
        if rc != 0:
            raise Refused(f"couldn't send this checkout's commit to the host (exit {rc})")
        box.step("checkout", checkout=CHECKOUT, origin="https://github.com/metavert-io/metacomputer.git")
        say("installing metacomputer there (./install.sh --yes --no-build: the runner and the gateway); this takes a while")
        box.step("install", timeout=INSTALL_S, checkout=CHECKOUT)
        box.step("root", timeout=900, checkout=CHECKOUT, python=PYTHON, account=ACCOUNT)
        rec["restarted"] = True
        write_rec(R, name, rec)
        SLEEP(90)
        box.wait_ssh(RESTART_S)
        check_facts(box.step("facts"), after_restart=True)
        line = W.key_line(PYTHON, CHECKOUT, cid, H.public_key(os.path.join(kdir, "controller.pub")))
        box.step("key-line", line=line)
        drop_setup_key(kdir)
        H.write_host(name, {"HOST_SSH": f"{ACCOUNT}@{address}", "HOST_PORT": "22", "HOST_CONTROLLER": cid,
                            "HOST_PYTHON": PYTHON, "HOST_CHECKOUT": CHECKOUT, "HOST_PROVIDER": PROVIDER})
        v = (CHECK_AGENT or H.check_agent)(H.read_host(name))
        if v["verdict"] != "ok":
            raise Refused(f"the host's agent doesn't answer as it should ({v['verdict']}: {v['why']})")
        api.metadata_off(iid)
        rec.update(state="ready", metadata="off", ready_at=R.now())
        write_rec(R, name, rec)
    except BaseException as e:
        words = abandon(R, ad, name, rec)
        if isinstance(e, (Refused, AdapterError)):
            raise Refused(f"{e}. {words}") from None
        say(words)
        raise
    say(f"the EC2 Mac host {name} is ready: {H.describe(v['answer'])}")
    return {"host": name, "made": True}


def git_bundle(R):
    """This checkout's commit (HEAD) as a git bundle: what the host installs (the same code as this Mac's)."""
    with tempfile.TemporaryDirectory(prefix="mcomp-bundle-") as td:
        p = os.path.join(td, "checkout.bundle")
        r = subprocess.run(["git", "-C", R.LAB, "bundle", "create", "--quiet", p, "HEAD"], capture_output=True,
                           env=R.child_env(), timeout=300)
        if r.returncode != 0:
            raise Refused("couldn't bundle this checkout's commit (git bundle)")
        with open(p, "rb") as f:
            return f.read()


def clean_up(api, name, rec, wait):
    """What setup NAME's operation made at EC2 but its dedicated host: its instance (found by the record's id and its
    operation's tags, terminated; waited for when WAIT), then its security group, subnet and network ACL (each read by its
    id and tags first). Words for what went; raises when something can't go yet."""
    gone, left = [], []
    for i in ([api.instance(rec["instance"])] if rec.get("instance") else []) + (
            api.instances(name, op=rec["op"]) if rec.get("op") else []):
        if i is None or i["id"] in gone:
            continue
        if i["name"] != name or i["op"] != rec.get("op"):
            raise AdapterError(f"the instance {i['id']} isn't tagged for {name} and its operation: left alone")
        api.terminate(i["id"])
        if wait:
            api.wait_state(i["id"], "TERMINATED", timeout=TERMINATE_S)
        elif api.instance(i["id"]) is not None:
            left.append(i["id"])
        gone.append(i["id"])
    if left:
        raise AdapterError(f"its instance {', '.join(left)} is still ending")
    words = [f"its instance {x}" for x in gone]
    if rec.get("nsg") and api.delete_nsg_by_id(rec["nsg"], name, rec.get("op")):
        words.append("its security group, subnet and network ACL")
    if rec.get("op"):
        api.delete_parts(name, rec["op"])
    return words


def abandon(R, ad, name, rec):
    """What a failed setup made, ended: its instance terminated, its network parts deleted, its settings and keys
    here forgotten. Its dedicated host is kept (EC2 bills it 24 hours anyway): released once that's over. Words."""
    from hostkit import hosts as H
    api = ad.api
    gone = []
    try:
        gone = clean_up(api, name, rec, wait=True)
    except Exception as e:      # noqa: BLE001  (said, kept in the record: the next sweep tries again)
        rec["abandon_error"] = str(e)[:300]
    drop_setup_key(H.key_dir(name))
    H.forget_host(name)
    words = "no dedicated host was allocated or kept for it" if not rec.get("host") else release_words(
        {"id": rec["host"], "release_after": rec.get("release_after")})
    rec.update(state="ended", ended_at=R.now())
    if rec.get("host") or rec.get("abandon_error") or rec.get("host_state") == "sent":
        write_rec(R, name, rec)      # kept: a dedicated host (or one whose allocation got no answer) to release later
    else:
        drop_rec(R, name)
    if rec.get("abandon_error"):
        return (f"Its clean-up didn't finish ({rec['abandon_error']}): the next metacomputer command that asks Amazon "
                "EC2 (or metacomputer cloud teardown aws) tries again. " + words)
    return (f"Ended what it made ({', '.join(gone) or 'nothing had been launched'}); {words}")


# --- end: the last VM gone ------------------------------------------------------------------------------------------
def cmd_end(R, a):
    name = a.host
    rec = read_rec(R, name)
    if not rec:
        raise Refused(f"there's no EC2 Mac host called {name} that this checkout made (metacomputer host list)")
    on = computers_on(R, name)
    if on:
        raise Refused(f"the host {name} keeps {', '.join(on)} for this Mac: metacomputer vm delete NAME for each first "
                      "(the last one's delete ends the host)")
    ad = api_for(R, rec["region"])
    api = ad.api
    if rec.get("state") != "ended":
        say(f"ending the host {name}: its instance (macOS, and everything on its disk) and its network parts")
        try:
            clean_up(api, name, rec, wait=True)
        except AdapterError as e:
            raise Refused(f"the host {name} wasn't ended ({e}); its settings here stay, so this can run again") from None
        if rec.get("vpc"):
            api.delete_network_by_id(rec["vpc"])
        from hostkit import hosts as H
        drop_setup_key(H.key_dir(name))
        H.forget_host(name)
        rec.update(state="ended", ended_at=R.now())
        write_rec(R, name, rec)
    out = {"host": name, "instance": "terminated" if rec.get("instance") else None, "dedicated_host": None}
    if rec.get("host"):
        ok, why = api.release_host(rec["host"])
        if ok:
            drop_rec(R, name)
            out["dedicated_host"] = "released"
            say(f"the dedicated host {rec['host']} is released ({why}): nothing of {name} bills now")
        else:
            h = api.dedicated_host(rec["host"]) or {"id": rec["host"], "release_after": rec.get("release_after")}
            rec["release_after"] = h.get("release_after") or rec.get("release_after")
            write_rec(R, name, rec)
            out.update(dedicated_host="kept", release_after=rec["release_after"], why=why)
            say(f"{name}'s instance is ended; {release_words(h)}")
    else:
        drop_rec(R, name)
    return out


# --- sweep: hosts past their 24 hours with nothing on them --------------------------------------------------------
def sweep(R, ad):
    """Releases every dedicated host of metacomputer's in the adapter's region with no instance and past its 24 hours,
    and drops the records here of ended hosts whose dedicated host is released or gone. [(id, released, why)]."""
    api = ad.api
    done = api.sweep_hosts()
    ops = None
    for name, rec in records(R).items():
        if rec.get("state") != "ended" or rec.get("region") != api.region:
            continue
        if rec.get("abandon_error"):
            try:
                clean_up(api, name, rec, wait=False)
            except Exception as e:      # noqa: BLE001  (best effort: the next one tries again)
                rec["abandon_error"] = str(e)[:300]
            else:
                rec.pop("abandon_error")
            write_rec(R, name, rec)
            continue
        if rec.get("host"):
            if api.dedicated_host(rec["host"]) is None:
                drop_rec(R, name)
        else:       # an allocation that got no answer: kept until no host of metacomputer's carries its operation
            ops = ops if ops is not None else {h["op"] for h in api.hosts()}
            if rec.get("op") not in ops:
                drop_rec(R, name)
    return done


def kept(R, region):
    """This checkout's records of hosts in REGION, as cloud status shows them (no credentials, no keys)."""
    out = []
    for name, rec in records(R).items():
        if rec.get("region") == region:
            out.append({"name": name, "state": rec.get("state"), "dedicated_host": rec.get("host"),
                        "instance": rec.get("instance"), "release_after": rec.get("release_after")})
    return out


def main(R, a):
    """lib/remote.py mac-host ACTION: pick, end. Prints its answer as JSON (one line)."""
    try:
        out = {"pick": cmd_pick, "end": cmd_end}[a.action](R, a)
    except Refused as e:
        print(f"metacomputer: {R.no_creds(str(e))}", file=sys.stderr)
        return e.code
    print(json.dumps(out, sort_keys=True))
    return 0

