"""EC2 Mac hosts: an EC2 Mac dedicated host, Amazon's macOS image launched on it, set up as a Mac host you control
(docs/hosts.md), for `vm create NAME --on aws --os macos` (and an Ubuntu VM with --mac-host). Called by lib/remote.py
(`mac-host`, through providers/aws/remote.py), the one program that holds the credentials, with it as R. Not yet tested
live (docs/aws.md, "Not yet tested live").

    pick   a host of this checkout's there with room (VMS_PER_HOST, counted under the lock with the places picks have
           just given VMs whose settings aren't written yet), or one made now: a dedicated host reused when metacomputer
           has one free there (no new charge), else allocated only with --allocate-host (EC2 bills it 24 hours at least:
           the estimate is said first, and nothing is sent without the flag, --yes or not)
    end    a host of this checkout's that keeps no computer of this checkout's and no other create's place (checked
           under the lock picks take, after --vm-name's own place is let go of: a create that failed): its instance
           terminated, its network parts deleted, its settings and keys here forgotten; its dedicated host released once
           its 24 hours are over (before then it's kept, and the record here says when: the next command that asks EC2,
           or cloud teardown aws, releases it). A setup whose process is gone (cut off) is ended the same way
    unreserve  a failed create's place on a host let go of (--vm-name)
    sweep  in the command's region and in every other one a record here names: setups whose process is gone, ended;
           clean-ups that didn't finish, and an allocation or a launch that got no answer, looked at again (by their
           tags); every dedicated host of metacomputer's with no instance, no live claim and past its 24 hours, released
           (best effort)

A record is written before anything is sent, with the setup's process (its pid, when it started, and this Mac): a setup
cut off (a dropped terminal, a kill) leaves it "making", and pick, sweep and end take one whose process is gone for
abandoned. What got no answer (AllocateHosts, RunInstances: each carries the operation in its ClientToken and its tags) is
never taken for nothing: it stays unresolved in the record, which keeps its region, until its tags show what it made (or,
for a launch, its dedicated host is gone: an instance on a host keeps it from being released). A host that isn't found,
with nothing else of it found either (known_here), may be in another account, where it bills: its record stays too, and
only `cloud teardown aws --forget OP`, in the person's own terminal, drops it; one released from here isn't in doubt, for
its record says so (note_released), and goes. A dedicated host is claimed before it's launched on (adapter.py CLAIM_TAG),
so two setups, here or on two Macs, never take one, and no sweep releases one under a setup.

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
from cloud.vps import Capacity, ProviderError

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
# After the restart: how long the facts step waits for the login session's own reading of its keychain (KEYCHAIN_FILE).
KEYCHAIN_WAIT_S = 300
FACT = re.compile(r"([a-z_]+)=([A-Za-z0-9._ -]{0,64})")
# An allocation or a launch that got no answer: looked for by its operation's tags this many times more, this far apart
# (EC2's listings can lag behind what was just made), before it's left unresolved.
LOOKS, LOOK_GAP_S = 6, 10
# A VM's place on a host, given by a pick, kept for that vm create until its settings are written (then they count it).
RESERVE_S = 1200
LOCK = "aws-mac-hosts"                      # lib/remote.py mac_lock: records' names and VMs' places, one at a time
SSH_DROPPED = 255                           # ssh's own exit when the connection ends under it (the restart)

# What tests replace: how a step reaches the host (argv, stdin bytes, timeout) -> (rc, stdout bytes, stderr text), how
# the agent's hello is checked (hostkit.hosts.check_agent), and the wall clock and sleep between looks.
RUN = None
CHECK_AGENT = None
SLEEP = time.sleep
NOW = None
MAC_ID = None                               # tests: this Mac's identity (else its hardware UUID, read once)


class Refused(Exception):
    """Something that stops a host's pick, setup or end, in words; exit 3 when it's the person's to change (a flag)."""

    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


class Unseen(AdapterError):
    """A host's instance, dedicated host or parts aren't found, and neither is anything else recorded for it: gone, or in
    another account, where they bill. Nothing was acted on, and the record stays."""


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


def regions(R):
    """The regions this checkout's records of its EC2 Mac hosts name."""
    return sorted({r["region"] for r in records(R).values() if isinstance(r.get("region"), str) and r["region"]})


REC_FILE = re.compile(r"remote\.json")


def drop_rec(R, name):
    """The record of a host whose dedicated host is released (or gone): its file (safedelete.remove_records: this
    program's own record, the folder checked, never through a link) and its folder once it's empty, nothing else."""
    import safedelete
    d = record_dir(R, name)
    safedelete.remove_records(d, ["remote.json"], REC_FILE)
    try:
        os.rmdir(d)
    except OSError:
        pass


_MAC = []


def this_mac():
    """This Mac's identity (its hardware UUID, IOPlatformUUID), or "" when it can't be read: a setup's process is told
    apart only on the Mac that ran it."""
    if MAC_ID is not None:
        return MAC_ID
    if not _MAC:
        try:
            r = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True,
                               text=True, timeout=10, stdin=subprocess.DEVNULL)
            m = re.search(r'"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"', r.stdout)
            _MAC.append(m.group(1) if m else "")
        except (OSError, subprocess.SubprocessError):
            _MAC.append("")
    return _MAC[0]


def owner_mark():
    """The setup's own process, for its record: its pid, when it started (as ps says it) and this Mac."""
    import storage
    pid = os.getpid()
    return {"pid": pid, "pstart": storage.proc_start(pid), "mac": this_mac()}


def owner_state(rec):
    """Whether a "making" record's setup process is "alive", "dead" or "unknown": dead only when that's certain (its pid
    names no process, or one that started at another time: lib/storage.py holder_state), and only on the Mac that ran
    it; anything this Mac can't tell is unknown."""
    import storage
    me = this_mac()
    if not me or rec.get("mac") != me:
        return "unknown"
    return storage.holder_state({"pid": rec.get("pid"), "pstart": rec.get("pstart")})


def unresolved(rec):
    """What of a record's setup got no answer and doesn't show yet: "allocation" (AllocateHosts) and "launch"
    (RunInstances), each looked for again by its operation's tags."""
    out = []
    if rec.get("host_state") == "sent" and not rec.get("host"):
        out.append("allocation")
    if rec.get("launch_state") == "sent" and not rec.get("instance"):
        out.append("launch")
    return out


def note_released(R, region, hid):
    """EC2 took the release of the dedicated host `hid`, or shows it released: every record here that names it (a host set
    up again within its 24 hours is in two) says so from now on (is_released), read and written again under LOCK. EC2 shows
    a released host only for a while, and after that nothing there tells it from one in another account. A launch on it that
    got no answer is settled: EC2 releases no host with an instance on it."""
    with R.mac_lock(LOCK):
        for name, rec in records(R).items():
            if rec.get("host") == hid and rec.get("region") == region:
                if "launch" in unresolved(rec):
                    rec["launch_state"] = "settled"
                rec["host_state"] = "released"
                write_rec(R, name, rec)


def is_released(rec):
    """Whether the record says that its dedicated host was released (note_released): nothing of that host bills."""
    return rec.get("host_state") == "released"


def release_due(R, api, keep=()):
    """The region's dedicated hosts past their 24 hours with nothing on them and no live claim, released (never one in
    KEEP), each noted in its records here as it goes: [(id, released, why)]."""
    return api.sweep_hosts(keep=keep, released=lambda hid: note_released(R, api.region, hid))


def computers_on(R, name):
    """This checkout's computers on host NAME (config/vms/ files whose PLACE is it)."""
    import labconfig
    try:
        return sorted(c["name"] for c in labconfig.computers(R.LAB) if c.get("place") == name)
    except Exception as e:  # noqa: BLE001
        raise Refused(f"couldn't read this checkout's computers' settings ({e})") from None


def new_name(R):
    """The first ec2-mac-N that's no host's, record's (in any region, whatever its state), computer's, place's or
    unresolved launch's here, and has no keys folder: chosen under LOCK, right before its record is written."""
    from hostkit import hosts as H
    import placement
    taken = set(H.names()) | set(os.listdir(os.path.join(R.LAB, RECORDS)) if os.path.isdir(
        os.path.join(R.LAB, RECORDS)) else ()) | set(records(R))
    taken |= {e.get("computer") for e in R.unresolved_launches() if e.get("provider") == PROVIDER}
    import labconfig
    try:
        taken |= {c["name"] for c in labconfig.computers(R.LAB)}
    except Exception as e:  # noqa: BLE001
        raise Refused(f"couldn't read this checkout's computers' settings ({e}), so no host name can be chosen") from None
    for n in range(1, 1000):
        name = f"ec2-mac-{n}"
        if name not in taken and not os.path.lexists(H.key_dir(name)) and not placement.place_name(
                name, providers=placement.PROVIDERS, hosts={}):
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


def release_words(h, region):
    return (f"its dedicated host {h['id']} in {region} stays allocated (and billed) until "
            f"{h.get('release_after') or 'its 24 hours end'}: EC2 doesn't release one sooner. The first metacomputer "
            "command for Amazon EC2 after then (or metacomputer cloud teardown aws) releases it, whatever region it "
            f"works in; until then a new macOS VM in {region} uses it with no new charge (metacomputer cloud status aws "
            "says when)")


def allocation_words(rec):
    """What an allocation that got no answer may have left: never "no host was allocated"."""
    region, op = rec.get("region") or "its region", rec.get("op") or "?"
    return (f"Amazon EC2 didn't answer the allocation of its dedicated host (operation {op}), and no host with that "
            f"operation's tag shows yet: ONE MAY HAVE BEEN ALLOCATED, AND BILL ({HOST_MINIMUM_HOURS} hours at least). "
            f"Look for it: metacomputer cloud status aws (dedicated hosts), or the EC2 console in {region} (Dedicated "
            f"Hosts, tag metacomputer-op = {op}). The next metacomputer command that asks Amazon EC2 (or metacomputer "
            f"cloud teardown aws) looks for it in {region} again by that tag and records it, then releases it once its "
            f"{HOST_MINIMUM_HOURS} hours are over (metacomputer cloud teardown aws --forget {op} drops this record once "
            "nothing shows)")


def launch_words(rec):
    host, op, region = rec.get("host") or "?", rec.get("op") or "?", rec.get("region") or "its region"
    return (f"its launch (operation {op}) got no answer from Amazon EC2 and no instance shows with its tags yet: one may "
            f"be on the dedicated host {host} in {region}, and bill. The next metacomputer command that asks Amazon EC2 "
            "(or metacomputer cloud teardown aws) looks again and ends it; it's settled once the host is released (EC2 "
            "releases none with an instance on it)")


def unseen_words(name, rec):
    """What "not found" says of host NAME when nothing of it is found (known_here), and how to go on."""
    done = is_released(rec)
    what = (f"what {name}'s setup made besides its dedicated host" if done else
            f"{name}'s dedicated host {rec['host']}" if rec.get("host") else
            f"{name}'s instance {rec['instance']}" if rec.get("instance") else f"what {name}'s setup made")
    account = f" (it was made in the AWS account {rec['account']})" if rec.get("account") else ""
    bills = f"{account}; its dedicated host was released, so nothing of it bills" if done else (
        f", where it would still bill{account}")
    return (f"{what} isn't found at Amazon EC2 in {rec.get('region') or 'its region'} with these credentials, and "
            f"neither is anything else recorded for {name}, so nothing here can tell whether it's gone or in another "
            f"account{bills}. Its record stays. Run this again with the credentials it was "
            "made with. If you've looked at Amazon EC2 and nothing of it is there: metacomputer cloud teardown aws "
            f"--forget {rec.get('op')}, in your own terminal")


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

    def step(self, step, timeout=600, restarts=False, **values):
        """Runs STEP of mac-host-setup.zsh in the host's account (the script on stdin, its values in a header, never on
        the command line). Its facts (key=value lines), or Refused saying what it said. A step that ends by restarting
        the host (`restarts`) is done when it printed STEP=done and its session then ended, cleanly or dropped by the
        restart (ssh's own exit 255); anything else (no STEP=done, another exit) failed. Any other step: exit 0."""
        with open(SETUP_SCRIPT, encoding="utf-8") as f:
            script = f.read()
        head = "".join(f"MC_{k.upper()}={zq(v)}\n" for k, v in sorted(dict(values, step=step).items()))
        rc, out, err = self.ssh("/bin/zsh -s", (head + script).encode(), timeout)
        facts = {}
        for ln in out.decode("utf-8", "replace").splitlines():
            m = FACT.fullmatch(ln.strip())
            if m:
                facts[m.group(1)] = m.group(2)
        done = facts.get(step.replace("-", "_")) == "done"
        ok = (done and rc in (0, SSH_DROPPED)) if restarts else rc == 0
        if not ok:
            import termsafe
            tail = termsafe.escape_for_terminal(" | ".join([*(out.decode("utf-8", "replace").splitlines()[-2:]),
                                                            *err.splitlines()[-2:]])[:400])
            raise Refused(f"the host's setup step {step} failed (exit {rc}"
                          + (", before it said it was done" if restarts and not done else "")
                          + f"): {tail or 'nothing said'}")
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
        if f.get("sudo") != "no":
            raise Refused("after its setup the host's account still has sudo without a password: nothing more was set up")
        # Its login keychain's state (f["keychain"]) isn't one of these: it's read in the logged-in session by a step only
        # a live EC2 Mac can try, so what it says is recorded and said (keychain_words), never by itself the end of a
        # paid host; the VM's own build there is what settles it.


def keychain_words(name, state):
    """What's said when the login session's reading of its keychain (mac-host-setup.zsh, KEYCHAIN_FILE) isn't
    "unlocked"; None when it is."""
    if state == "unlocked":
        return None
    read = {"locked": "read LOCKED", "unknown": "couldn't be read (Security answered with an error)"}.get(
        state, "wasn't read: the session's one-time check left no answer after the restart")
    return (f"the host {name}'s login keychain {read} in its logged-in session after the restart. Virtualization needs "
            "it unlocked, so the first VM's build there is the test (the host is otherwise ready: this setup doesn't end "
            f"a paid host on this reading alone). If that build fails: metacomputer --vm NAME build tries it again, and "
            f"metacomputer vm delete NAME, then metacomputer host remove {name} if it's still listed, ends the host")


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


def reserved_live(R, rec, on):
    """The VMs a pick gave a place on this host whose settings aren't written yet (not among ON, this checkout's
    computers there), for RESERVE_S from the pick: {vm: when}."""
    out = {}
    for vm, at in (rec.get("reserved") or {}).items():
        try:
            t = datetime.datetime.fromisoformat(str(at))
        except ValueError:
            continue
        if vm not in on and now() - t < datetime.timedelta(seconds=RESERVE_S):
            out[vm] = at
    return out


def idle_words(R, name, rec):
    """What to say of a host here that may bill for nothing until someone acts: one whose end hasn't finished (cut off, or
    still going on), or one that's ready with none of this checkout's computers on it and no create's place (the last
    create failed, or was killed before its VM's settings were written). "" for any other, and when that can't be told."""
    size = MAC_SIZES.get(rec.get("size"))
    rate = f" (about USD {size[4]:.2f} an hour)" if size else ""
    if rec.get("state") == "ending":
        return (f"ending the EC2 Mac host {name} hasn't finished, and it may go on billing{rate}: unless that command still "
                f"runs, metacomputer host remove {name} goes on with it")
    if rec.get("state") != "ready":
        return ""
    try:
        on = computers_on(R, name)
    except Refused:
        return ""
    if on or reserved_live(R, rec, on):
        return ""
    return (f"the EC2 Mac host {name} keeps no VM of yours now, and Amazon EC2 goes on billing it{rate}: metacomputer host "
            f"remove {name} ends it")


def ready_hosts(R, region, size, vm=""):
    """This checkout's EC2 Mac hosts in REGION, ready, of SIZE: (name, record, the other VMs it keeps there, whether VM
    has a place there already). The VMs counted are its computers there and the places picks gave VMs whose settings
    aren't written yet, but VM's own (a create of VM tried again is given its place back, never counted against
    itself). Taken under LOCK."""
    from hostkit import hosts as H
    out = []
    for name, h in sorted(H.hosts().items()):
        if h.get("HOST_PROVIDER") != PROVIDER or not HOST_NAME.fullmatch(name):
            continue
        rec = read_rec(R, name)
        if rec.get("state") == "ready" and rec.get("region") == region and rec.get("size") == size:
            on = computers_on(R, name)
            res = reserved_live(R, rec, on)
            out.append((name, rec, len((set(on) | set(res)) - {vm}), bool(vm) and vm in res))
    return out


def reserve(R, name, vm):
    """VM's place on host NAME, kept in its record (under LOCK) until its settings are written; a place it had on another
    host of this checkout's let go of."""
    if not vm:
        return
    for other, orec in records(R).items():
        if other != name and vm in (orec.get("reserved") or {}):
            orec["reserved"] = {k: v for k, v in orec["reserved"].items() if k != vm}
            write_rec(R, other, orec)
    rec = read_rec(R, name)
    rec["reserved"] = dict(reserved_live(R, rec, computers_on(R, name)), **{vm: now().isoformat()})
    write_rec(R, name, rec)


def unreserve(R, name, vm):
    """VM's place on host NAME let go of (under LOCK): its create failed before its settings were written. True when it
    had one."""
    rec = read_rec(R, name)
    if not vm or vm not in (rec.get("reserved") or {}):
        return False
    rec["reserved"] = {k: v for k, v in rec["reserved"].items() if k != vm}
    write_rec(R, name, rec)
    return True


def check_vm_name(vm):
    if vm and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,23}", vm):
        raise Refused(f"--vm-name {str(vm)[:30]!r} isn't a VM's name", 2)
    return vm or ""


def end_cut_off(R, ad, name, rec, again=False):
    """A setup whose process is gone (cut off: a dropped terminal, a kill), ended as a failed one is (abandon: what it
    made ended, the dedicated host kept until its 24 hours are over; what got no answer stays unresolved), and said. One
    nothing of which is found may be another account's: it stays as it was, here too (unseen)."""
    pid = rec.get("pid")
    try:
        words = abandon(R, ad, name, rec, wait=False, cut_off=True)
    except Unseen:
        return unseen(R, name, rec, again)
    say(f"the setup of the EC2 Mac host {name} was cut off (its process, {pid}, is gone)", words)


def reap(R, ad, region):
    """This region's setups that were cut off, ended (end_cut_off)."""
    for name, rec in records(R).items():
        if rec.get("state") == "making" and rec.get("region") == region and owner_state(rec) == "dead":
            end_cut_off(R, ad, name, rec)


def cmd_pick(R, a):
    region = A.AWS.region_of(a.region)
    size = a.size or MAC_DEFAULT_SIZE
    if size not in MAC_SIZES:
        raise Refused(f"--size {str(size)[:40]}: EC2 Mac hosts come in {', '.join(MAC_SIZES)}", 2)
    vm = check_vm_name(getattr(a, "vm_name", ""))
    ad = api_for(R, region)
    api = ad.api
    reap(R, ad, region)
    chosen = None
    with R.mac_lock(LOCK):          # the VMs on each host counted, and this VM's place taken, by one pick at a time
        # A host where this VM has a place already (its create tried again) first.
        for name, rec, n, _mine in sorted(ready_hosts(R, region, size, vm), key=lambda x: not x[3]):
            if n >= VMS_PER_HOST:
                continue
            cur = api.instance(rec.get("instance") or "") if rec.get("instance") else None
            if cur is None or cur["state"] != "RUNNING" or cur["name"] != name or cur["op"] != rec.get("op"):
                say(f"the host {name} isn't running at Amazon EC2 as it was made ("
                    f"{cur['state'] if cur else 'not found with these credentials'}): it isn't used (metacomputer cloud "
                    f"status aws; metacomputer host remove {name} ends it)")
                continue
            reserve(R, name, vm)
            chosen = (name, n)
            break
    if chosen:
        say(f"the new VM goes on the EC2 Mac host {chosen[0]} ({chosen[1]} of {VMS_PER_HOST} VMs there): no new charge")
        swept(R, ad, ())
        tell(sweep_others(R, region))
        return {"host": chosen[0], "made": False}
    making = [n for n, r in records(R).items() if r.get("state") == "making" and r.get("region") == region
              and owner_state(r) != "dead"]       # (one cut off that these credentials don't find is no setup of theirs)
    if making:
        raise Refused(f"an EC2 Mac host is being set up already ({', '.join(making)}): run this again when its setup has "
                      "ended (or failed), so it's used rather than another allocated")
    mine = api.hosts()
    free = sorted((h for h in mine if h["state"] == "available" and not h["instances"] and h["size"] == size
                   and not api.claimed(h)), key=lambda h: h.get("allocated") or "", reverse=True)
    pending = [h for h in mine if h["state"] == "pending" and not h["instances"] and h["size"] == size]
    claimed = [h for h in mine if h["state"] == "available" and not h["instances"] and h["size"] == size
               and api.claimed(h)]
    reuse = free[0] if free else None
    if reuse is None and not a.allocate_host:
        lines = [cost_words(size, region, True) + "."]
        if claimed:
            lines.append(f"Metacomputer's dedicated host {claimed[0]['id']} there is claimed by another setup (since "
                         f"{claimed[0]['claim_at']}, on this Mac or another); if that setup doesn't use it, it's free "
                         f"again {A.CLAIM_S // 60} minutes after that, with no new charge.")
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
    swept(R, ad, (reuse["id"],) if reuse else ())
    tell(sweep_others(R, region))
    return setup(R, ad, region, size, reuse, vm)


def swept(R, ad, keep):
    """The other dedicated hosts that are due, released (release_due: never one in KEEP); said."""
    try:
        tell(release_due(R, ad.api, keep))
    except AdapterError as e:
        say(f"couldn't look for dedicated hosts to release ({e})")


def placed(done, region):
    """A sweep's [(id, released, why)] with its region in the words."""
    return [(hid, ok, f"in {region}" if ok else f"{why}, in {region}") for hid, ok, why in done]


def tell(done):
    for hid, ok, why in done:
        say(f"{'released' if ok else 'kept'} the dedicated host {hid} ({why})")


def found_host(api, op):
    """The dedicated host operation `op` allocated, found by its tag (an allocation whose answer was lost), looked for
    LOOKS times more LOOK_GAP_S apart; its id, or None."""
    for i in range(LOOKS + 1):
        hs = api.hosts_of_op(op)
        if hs:
            return hs[0]["id"]
        if i < LOOKS:
            SLEEP(LOOK_GAP_S)
    return None


def allocate_in_zones(api, size, zones, op, region, rec):
    """A dedicated host of `size` for operation `op`, tried in each of `zones` in turn: EC2 often has no Mac host free
    in one zone while another has one. Only a capacity refusal (InsufficientHostCapacity) moves on to the next zone,
    and only after the operation's tag, looked for as after a lost answer (found_host: EC2 sends that refusal as a
    500, which proves nothing, and DescribeHosts can lag an allocation), shows no host: one EC2 did allocate is used,
    never a second. A look that fails stops there: no other zone is asked (a second allocation is worse than a
    retry later), and the allocation stays unresolved in the record ("sent", no host), as after a lost answer, until
    its tag shows what it made; the capacity refusal is said. Any other answer ends it as before: a quota or definite refusal is said; a
    lost or unsure answer is resolved by the tag. Every zone full: Capacity naming the region and its zones. Each
    zone's request carries its own ClientToken (the adapter's), so a request for the next zone is never taken as a
    repeat of the last. Its id."""
    full = []
    for zone in zones:
        try:
            return api.allocate_host(size, zone, op)
        except A.NotAllocated:
            rec["host_state"] = "refused"
            raise
        except Capacity as e:
            try:
                hid = found_host(api, op)
            except AdapterError:
                raise e from None           # unsure what it made: host_state stays "sent" (unresolved)
            if hid is not None:
                return hid
            full.append(zone)
            last = e
        except ProviderError as e:
            if e.definitive:
                rec["host_state"] = "refused"
                raise
            hid = found_host(api, op)       # EC2 said nothing sure: what it allocated shows by its tag, if anything
            if hid is None:
                raise
            return hid
        except AdapterError:
            hid = found_host(api, op)       # no answer: the same
            if hid is None:
                raise
            return hid
    rec["host_state"] = "refused"
    raise Capacity("Amazon EC2", last.status, last.code,
                   f"no {size} host free in {region} ({', '.join(full)}) now: try again later, or another region "
                   "(--region). Nothing was allocated")


# --- the setup ------------------------------------------------------------------------------------------------------
def setup(R, ad, region, size, reuse, vm=""):
    """A host made (module docstring), named under LOCK. The record is written before anything is sent and after each
    step that makes something; a failure abandons what this setup made (abandon) and raises."""
    from hostkit import hosts as H
    from hostkit import words as W
    api = ad.api
    op = uuid.uuid4().hex
    rec = {"provider": PROVIDER, "region": region, "size": size, "op": op, "state": "making", "made_at": R.now(),
           **owner_mark()}
    with R.mac_lock(LOCK):
        if [n for n, r in records(R).items() if r.get("state") == "making" and r.get("region") == region
                and owner_state(r) != "dead"]:
            raise Refused("another EC2 Mac host's setup started meanwhile: run this again when it has ended")
        name = new_name(R)          # under the lock, checked against every region's records: no two setups share one
        write_rec(R, name, rec)
    kdir = H.key_dir(name)
    keychain = None
    try:
        if reuse is None:
            zones = api.availability_zones(size)
            if not zones:
                raise Refused(f"no availability zone in {region} offers {size}")
            rec["host_state"] = "sent"
            write_rec(R, name, rec)
            hid = allocate_in_zones(api, size, zones, op, region, rec)
            rec.update(host=hid, host_state="allocated", allocated_here=True)
        else:
            # Claimed first (a tag every Mac reads), so no other setup takes it and no sweep releases it meanwhile.
            if not api.claim_host(reuse["id"], op):
                raise Refused(f"the dedicated host {reuse['id']} isn't free any more (another setup, here or on another "
                              "Mac, claimed it or launched on it): nothing was set up on it")
            rec.update(host=reuse["id"], host_state="reused", allocated_here=False)
        write_rec(R, name, rec)
        h = api.dedicated_host(rec["host"])
        if h is None:
            raise Refused(f"the dedicated host {rec['host']} isn't listed by Amazon EC2")
        rec["release_after"] = h["release_after"]
        if h.get("account"):
            rec["account"] = h["account"]       # a number, to say whose credentials it takes: never a credential
        with R.network_lock(PROVIDER):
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
        # The claim read again right before the launch: the host must still be this setup's to launch on.
        if not api.holds_claim(rec["host"], op):
            raise Refused(f"the dedicated host {rec['host']} isn't this setup's any more (another setup claimed it, or "
                          "something was launched on it): nothing was launched")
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
        # The one root step ends by restarting the host: its session closing, or dropped by the restart, is how it ends.
        box.step("root", timeout=900, restarts=True, checkout=CHECKOUT, python=PYTHON, account=ACCOUNT)
        rec["restarted"] = True
        write_rec(R, name, rec)
        SLEEP(90)
        box.wait_ssh(RESTART_S)
        facts = box.step("facts", timeout=KEYCHAIN_WAIT_S + 300, keychain_wait=KEYCHAIN_WAIT_S)
        check_facts(facts, after_restart=True)
        keychain = facts.get("keychain") or "unread"
        rec["keychain"] = keychain
        line = W.key_line(PYTHON, CHECKOUT, cid, H.public_key(os.path.join(kdir, "controller.pub")))
        box.step("key-line", line=line)
        drop_setup_key(kdir)
        H.write_host(name, {"HOST_SSH": f"{ACCOUNT}@{address}", "HOST_PORT": "22", "HOST_CONTROLLER": cid,
                            "HOST_PYTHON": PYTHON, "HOST_CHECKOUT": CHECKOUT, "HOST_PROVIDER": PROVIDER})
        v = agent_check(name)
        if v["verdict"] != "ok":
            raise Refused(f"the host's agent doesn't answer as it should ({v['verdict']}: {v['why']})")
        api.metadata_off(iid)
        with R.mac_lock(LOCK):
            for k in ("pid", "pstart", "mac"):
                rec.pop(k, None)
            rec.update(state="ready", metadata="off", ready_at=R.now(), reserved={vm: now().isoformat()} if vm else {})
            write_rec(R, name, rec)
    except BaseException as e:
        words = abandon(R, ad, name, rec)
        if isinstance(e, (Refused, AdapterError)):
            raise Refused(f"{e}. {words}") from None
        say(words)
        raise
    say(f"the EC2 Mac host {name} is ready: {H.describe(v['answer'])}")
    kw = keychain_words(name, keychain)
    if kw:
        say("WARNING: " + kw)
    return {"host": name, "made": True}


def agent_check(name):
    """What answers this Mac's key on host NAME (lib/hostkit/hosts.py check_agent), asked again, LOOKS times more
    LOOK_GAP_S apart, while it proves nothing either way: a connection that drops once is no reason to end a host paid
    for 24 hours."""
    from hostkit import hosts as H
    for i in range(LOOKS + 1):
        v = (CHECK_AGENT or H.check_agent)(H.read_host(name))
        if v["verdict"] not in ("pending", "again") or i == LOOKS:
            return v
        SLEEP(LOOK_GAP_S)


def git_bundle(R):
    """This checkout's commit (HEAD) as a git bundle: what the host installs (the same code as this Mac's). Without the
    caller's GIT_* variables: GIT_DIR alone would make it another repository's commit."""
    env = {k: v for k, v in R.child_env().items() if not k.startswith("GIT_")}
    with tempfile.TemporaryDirectory(prefix="mcomp-bundle-") as td:
        p = os.path.join(td, "checkout.bundle")
        r = subprocess.run(["git", "-C", R.LAB, "bundle", "create", "--quiet", p, "HEAD"], capture_output=True,
                           env=env, timeout=300)
        if r.returncode != 0:
            raise Refused("couldn't bundle this checkout's commit (git bundle)")
        with open(p, "rb") as f:
            return f.read()


def known_here(api, name, rec):
    """Whether something recorded of host NAME is found with these credentials, in the region its record names: its
    dedicated host or its instance (EC2 shows one for a while after it ended), its security group, or the network it was
    made in. Each is in one account only, so what else of it isn't found is gone then. False says nothing: all of it
    gone, or these credentials are another account's."""
    return bool((rec.get("host") and api.host_shown(rec["host"]) is not None)
                or (rec.get("instance") and api.shown(rec["instance"]))
                or (rec.get("nsg") and api.nsg_owner(rec["nsg"]) == (name, rec.get("op")))
                or (rec.get("vpc") and api.network_by_id(rec["vpc"]) is not None))


def clean_up(R, api, name, rec, wait):
    """What setup NAME's operation made at EC2 but its dedicated host: its instance (found by the record's id, its
    operation's tags and the dedicated host's own list, each read by its id; terminated, and waited for when WAIT), then,
    under the network lock creates take, its security group, subnet and network ACL (each read by its id and tags
    first). A launch that got no answer and shows nowhere stays unresolved (raised: looked for again later) until its
    dedicated host is gone. Words for what went; raises when something can't go yet, and Unseen when nothing recorded of
    it is found at all (known_here)."""
    op = rec.get("op")
    lost = rec.get("launch_state") == "sent" and not rec.get("instance")

    def look():
        out = [api.instance(rec["instance"])] if rec.get("instance") else []
        out += api.instances(name, op=op) if op else []
        if lost and rec.get("host"):
            h = api.dedicated_host(rec["host"])
            for iid in (h or {}).get("instances") or []:
                i = api.instance(iid)
                if i is not None and i["name"] == name and i["op"] == op:
                    out.append(i)       # (one that isn't this name's and operation's is left alone, unseen here)
        return [i for i in out if i is not None]
    found = look()
    if lost and not found and wait:
        for _ in range(LOOKS):
            SLEEP(LOOK_GAP_S)
            found = look()
            if found:
                break
    if not found and (rec.get("instance") or lost or rec.get("nsg")) and not known_here(api, name, rec):
        raise Unseen(unseen_words(name, rec))
    gone, left = [], []
    for i in found:
        if i["id"] in gone:
            continue
        if i["name"] != name or i["op"] != op:
            raise AdapterError(f"the instance {i['id']} isn't tagged for {name} and its operation: left alone")
        api.terminate(i["id"])
        if wait:
            api.wait_state(i["id"], "TERMINATED", timeout=TERMINATE_S)
        elif api.instance(i["id"]) is not None:
            left.append(i["id"])
        gone.append(i["id"])
    if lost:
        if gone:
            rec.update(instance=gone[0], launch_state="made")
        elif rec.get("host") and api.dedicated_host(rec["host"]) is not None:
            raise AdapterError(launch_words(rec))
        else:
            rec["launch_state"] = "settled"      # its dedicated host is gone: no instance of it can be anywhere
    if left:
        raise AdapterError(f"its instance {', '.join(left)} is still ending")
    words = [f"its instance {x}" for x in gone]
    with R.network_lock(PROVIDER):
        if rec.get("nsg") and api.delete_nsg_by_id(rec["nsg"], name, op):
            words.append("its security group, subnet and network ACL")
        if op:
            api.delete_parts(name, op)
    return words


def end_network(R, api, rec):
    """The network this host's setup made (its record's made_network, and only that), deleted under the network lock once
    no instance of metacomputer's is left in the region (delete_network_by_id also keeps it while any computer's subnet,
    security group or network ACL is in it). Best effort, after the record is saved: an error is said, never raised."""
    vpc = rec.get("made_network")
    if not vpc:
        return
    try:
        with R.network_lock(PROVIDER):
            if api.instances():
                return
            if api.delete_network_by_id(vpc):
                say(f"deleted the network this host's setup made at Amazon EC2 ({vpc}): nothing uses it now")
    except Exception as e:      # noqa: BLE001  (it costs nothing; said)
        # (its region named: once the host's record is gone, nothing here tells a teardown to look there)
        say(f"the network this host's setup made ({vpc}) wasn't deleted ({R.no_creds(e)}); it costs nothing: "
            f"{api.cloud('teardown')} deletes it once nothing uses it")


def abandon(R, ad, name, rec, wait=True, cut_off=False):
    """What a failed (or cut-off) setup made, ended: its instance terminated, its network parts deleted, its settings
    and keys here forgotten, the record saved as ended. Its dedicated host is kept (EC2 bills it 24 hours anyway):
    released once that's over. What got no answer stays unresolved in the record. Then its network, if it made it and
    nothing uses it. Words. With CUT_OFF these may not be the credentials it was made with: nothing of it found at all is
    raised (Unseen), everything here left as it was."""
    from hostkit import hosts as H
    api = ad.api
    gone = []
    rec.pop("abandon_error", None)
    try:
        gone = clean_up(R, api, name, rec, wait=wait)
    except Exception as e:      # noqa: BLE001  (said, kept in the record: the next sweep tries again)
        if cut_off and isinstance(e, Unseen):
            raise
        rec["abandon_error"] = R.no_creds(str(e))[:600]
    drop_setup_key(H.key_dir(name))
    H.forget_host(name)
    if rec.get("host") and not rec.get("abandon_error"):
        api.unclaim_host(rec["host"], rec.get("op"))     # free for the next setup at once (its instance is gone)
    lost_alloc = "allocation" in unresolved(rec)
    if is_released(rec):
        words = f"its dedicated host {rec['host']} was released already"
    elif rec.get("host") and rec.get("abandon_error"):
        words = f"Its dedicated host {rec['host']} in {rec['region']} bills until that's done, and for its 24 hours at least"
    elif rec.get("host"):
        words = release_words({"id": rec["host"], "release_after": rec.get("release_after")}, rec["region"])
    elif lost_alloc:
        words = allocation_words(rec)
    else:
        words = "no dedicated host was allocated or kept for it"
    rec.update(state="ended", ended_at=R.now())
    for k in ("pid", "pstart", "mac", "reserved"):
        rec.pop(k, None)
    if rec.get("host") or rec.get("abandon_error") or lost_alloc:
        write_rec(R, name, rec)      # kept: a dedicated host (or one whose allocation got no answer) to release later
    else:
        drop_rec(R, name)
    if not rec.get("abandon_error"):
        end_network(R, api, rec)
    if rec.get("abandon_error"):
        return (f"Its clean-up didn't finish ({rec['abandon_error']}): the next metacomputer command that asks Amazon "
                "EC2 (or metacomputer cloud teardown aws) tries again. " + words)
    return (f"Ended what it made ({', '.join(gone) or 'nothing had been launched'}); {words}")


# --- end: the last VM gone ------------------------------------------------------------------------------------------
def release(R, api, name, rec, out):
    """The record's dedicated host released if it's due (else kept and said, the record saying when); an allocation
    that got no answer looked for by its tag first. The record goes once nothing of it is left to look after (never while
    its clean-up isn't done); one whose host isn't found, nor anything else of it (known_here), stays: refused, with
    why."""
    if not rec.get("host") and "allocation" in unresolved(rec):
        hs = api.hosts_of_op(rec["op"])
        if not hs:
            write_rec(R, name, rec)
            out.update(dedicated_host="unresolved")
            say(allocation_words(rec))
            return
        rec.update(host=hs[0]["id"], host_state="allocated", release_after=hs[0]["release_after"])
        write_rec(R, name, rec)
    if not rec.get("host"):
        if not rec.get("abandon_error"):
            drop_rec(R, name)
        return
    ok, why = (True, "released already") if is_released(rec) else api.release_host(rec["host"], op=rec.get("op"))
    if not ok and api.host_shown(rec["host"]) is None:
        if not known_here(api, name, rec):
            raise Refused(unseen_words(name, rec))
        ok, why = True, "gone already"
    if ok:
        note_released(R, api.region, rec["host"])       # (another record may name it too)
        rec["host_state"] = "released"
        if "launch" in unresolved(rec):
            rec["launch_state"] = "settled"     # released: EC2 releases no host with an instance on it
        if rec.get("abandon_error"):
            write_rec(R, name, rec)             # what else it made (its network parts): the next sweep deletes it
        else:
            drop_rec(R, name)
        out["dedicated_host"] = "released"
        say(f"the dedicated host {rec['host']} is released ({why}): nothing of {name} bills now")
    else:
        h = api.dedicated_host(rec["host"]) or {"id": rec["host"], "release_after": rec.get("release_after")}
        rec["release_after"] = h.get("release_after") or rec.get("release_after")
        write_rec(R, name, rec)
        out.update(dedicated_host="kept", release_after=rec["release_after"], why=why)
        if not rec.get("abandon_error") and why.startswith(A.NOT_DUE):
            say(f"{name}'s instance is ended; {release_words(h, api.region)}")
        else:
            say(f"{name}'s dedicated host {rec['host']} in {api.region} isn't released, and bills ({why}): the next "
                "metacomputer command for Amazon EC2 (or metacomputer cloud teardown aws) tries again")


def cmd_unreserve(R, a):
    """mac-host unreserve --host NAME --vm-name VM: VM's place on the host let go of (its create failed before its
    settings were written); nothing else changes. A host that keeps no VM then is said (idle_words)."""
    vm = check_vm_name(getattr(a, "vm_name", ""))
    if not vm:
        raise Refused("mac-host unreserve needs --vm-name VM", 2)
    record_dir(R, a.host)
    with R.mac_lock(LOCK):
        had = unreserve(R, a.host, vm)
        idle = idle_words(R, a.host, read_rec(R, a.host))
    if idle:
        say(idle)
    return {"host": a.host, "vm": vm, "unreserved": had}


def cmd_end(R, a):
    from hostkit import hosts as H
    name = a.host
    vm = check_vm_name(getattr(a, "vm_name", ""))
    # Under the lock picks take: VM's own place let go of (its create failed: --vm-name), then the host ended only when
    # no computer of this checkout's and no other create's place is on it; from then on no pick gives it a place.
    with R.mac_lock(LOCK):
        rec = read_rec(R, name)
        if not rec:
            raise Refused(f"there's no EC2 Mac host called {name} that this checkout made (metacomputer host list)")
        unreserve(R, name, vm)
        rec = read_rec(R, name)
        on = computers_on(R, name)
        if on:
            raise Refused(f"the host {name} keeps {', '.join(on)} for this Mac: metacomputer vm delete NAME for each "
                          "first (the last one's delete ends the host)")
        others = reserved_live(R, rec, on)
        if others:
            until = max(datetime.datetime.fromisoformat(str(t)) for t in others.values()) + datetime.timedelta(
                seconds=RESERVE_S)
            raise Refused(f"the host {name} is kept, and bills: {', '.join(sorted(others))} was given a place on it "
                          f"moments ago (a vm create still under way, which uses it). If that create has stopped, its "
                          f"place lapses at {until.isoformat(timespec='seconds')}: metacomputer host remove {name} "
                          "then ends the host", 3)
        ad = api_for(R, rec["region"])      # refused here with no credentials, before the record says it's ending
        ready = rec.get("state") == "ready"
        if ready:
            rec["state"] = "ending"         # no pick gives it a place from now on
            write_rec(R, name, rec)
    api = ad.api
    out = {"host": name, "instance": None, "dedicated_host": None}
    if rec.get("state") == "making":
        st = owner_state(rec)
        if st != "dead":
            raise Refused(f"the host {name} is being set up (its process {rec.get('pid')}"
                          + (" is running" if st == "alive" else ", which this Mac can't tell is gone: another Mac's, or "
                             "one ps can't read") + "): a setup that fails ends what it made itself. Run this again once "
                          "it has ended")
        say(f"the setup of {name} was cut off (its process, {rec.get('pid')}, is gone): ending what it made")
        try:
            say(abandon(R, ad, name, rec, wait=True, cut_off=True))
        except Unseen as e:
            raise Refused(str(e)) from None
        rec = read_rec(R, name)
        if not rec:
            return out
    elif rec.get("state") != "ended":
        say(f"ending the host {name}: its instance (macOS, and everything on its disk) and its network parts")
        try:
            clean_up(R, api, name, rec, wait=True)
        except AdapterError as e:
            if ready and isinstance(e, Unseen):     # nothing was asked of it: it may be running, for other credentials
                rec["state"] = "ready"
                write_rec(R, name, rec)
            raise Refused(f"the host {name} wasn't ended ({e}); its settings here stay, so this can run again") from None
        drop_setup_key(H.key_dir(name))
        H.forget_host(name)
        rec.update(state="ended", ended_at=R.now())
        rec.pop("reserved", None)
        write_rec(R, name, rec)
        if rec.get("host"):
            api.unclaim_host(rec["host"], rec.get("op"))
    elif rec.get("abandon_error") or "launch" in unresolved(rec):
        try:
            clean_up(R, api, name, rec, wait=True)
        except AdapterError as e:
            rec["abandon_error"] = R.no_creds(str(e))[:600]
            write_rec(R, name, rec)
            say(f"what {name}'s setup made isn't all ended yet ({rec['abandon_error']})")
        else:
            rec.pop("abandon_error", None)
            write_rec(R, name, rec)
    out["instance"] = "terminated" if rec.get("instance") else None
    release(R, api, name, rec, out)
    end_network(R, api, rec)            # after the record is saved and the host released or kept: never before
    swept(R, ad, ())
    tell(sweep_others(R, api.region))
    if rec.get("abandon_error") and out["dedicated_host"] != "released":
        raise Refused(f"the host {name} isn't all ended (above)"
                      + (", and what's left of it may still run, and bill" if rec.get("host") else "")
                      + ". Its record stays, so this can run again")
    return out


# --- sweep: hosts past their 24 hours with nothing on them --------------------------------------------------------
class Unlisted(AdapterError):
    """These credentials may not list dedicated hosts (no EC2 Mac statements in the policy) and this checkout has no
    record of one in the region: nothing of its own to look after there (said only where it's asked for)."""
    quiet = True


def sweep(R, ad):
    """Before a command that asks EC2, whatever region it works in: the adapter's region swept (sweep_region), then every
    other one a record here names (sweep_others). An error in the adapter's own is raised once the others are done.
    [(id, released, why)]."""
    done, failed = [], None
    try:
        done += sweep_region(R, ad)
    except AdapterError as e:
        failed = e
    done += sweep_others(R, ad.api.region)
    if failed is not None:
        raise failed
    return done


def sweep_others(R, here):
    """Every region but `here` that a record here names, swept, so a host is looked after whatever region the commands
    work in. An error in one is said, and stops nothing. [(id, released, why)], why naming the region."""
    done = []
    for region in regions(R):
        if region != here:
            try:
                done += placed(sweep_region(R, api_for(R, region)), region)
            except (AdapterError, Refused) as e:
                say(f"couldn't look after the EC2 Mac hosts recorded here in {region} ({R.no_creds(str(e))}); the "
                    "command goes on")
    return done


def sweep_region(R, ad, again=False):
    """In the adapter's region: setups whose process is gone, ended (abandon); clean-ups that didn't finish tried again;
    an allocation or a launch that got no answer looked for by its tags (found: recorded, ended); every dedicated host
    of metacomputer's with no instance, no live claim and past its 24 hours, released; one here that may bill for nothing
    until someone acts, said (idle_words); then the records here of ended hosts whose dedicated host is released (now, or
    before: is_released) or gone (and nothing unresolved) dropped. One that isn't found, nor anything else of it
    (known_here), keeps its record: said the first time, and each time with `again` (a teardown). [(id, released, why)]."""
    api = ad.api
    mine = {n: r for n, r in records(R).items() if r.get("region") == api.region and not r.get("unreadable")}
    try:
        for name, rec in mine.items():
            if rec.get("state") == "making" and owner_state(rec) == "dead":
                end_cut_off(R, ad, name, rec, again)
                rec = mine[name] = read_rec(R, name)
            if rec.get("state") != "ended":
                idle = idle_words(R, name, rec)
                if idle:
                    say(idle)
                continue
            if "allocation" in unresolved(rec):
                hs = api.hosts_of_op(rec["op"])
                if hs:
                    rec.update(host=hs[0]["id"], host_state="allocated", release_after=hs[0]["release_after"])
                    write_rec(R, name, rec)
                    say(f"found the dedicated host {hs[0]['id']} that {name}'s allocation made (its answer was lost): "
                        + release_words(hs[0], api.region))
            if rec.get("abandon_error") or "launch" in unresolved(rec):
                try:
                    clean_up(R, api, name, rec, wait=False)
                except Exception as e:      # noqa: BLE001  (best effort: the next one tries again)
                    rec["abandon_error"] = R.no_creds(str(e))[:600]
                else:
                    rec.pop("abandon_error", None)
                write_rec(R, name, rec)
        done = release_due(R, api)
        for name in mine:
            rec = read_rec(R, name)
            if rec.get("state") != "ended" or "allocation" in unresolved(rec):
                continue
            if rec.get("host") and not is_released(rec):
                if api.dedicated_host(rec["host"]) is not None:
                    if rec.pop("not_found_since", None):
                        write_rec(R, name, rec)
                    continue            # kept until its 24 hours are over (and nothing is on it)
                if not known_here(api, name, rec):
                    unseen(R, name, rec, again)
                    continue            # gone, or in another account: its record stays
            # Its dedicated host is released or gone (no instance can be on it now): what's left of its clean-up is
            # finished, then the record goes.
            if rec.get("abandon_error") or unresolved(rec):
                try:
                    clean_up(R, api, name, rec, wait=False)
                except Exception as e:      # noqa: BLE001  (best effort: the next one tries again)
                    rec["abandon_error"] = R.no_creds(str(e))[:600]
                    write_rec(R, name, rec)
                    continue
            drop_rec(R, name)
    except AdapterError as e:
        if A.host_denied(e) and not mine:
            raise Unlisted(f"these credentials may not list Amazon EC2's dedicated hosts in {api.region} ({e}), and this "
                           "checkout has no EC2 Mac host there") from None
        raise
    return done


def unseen(R, name, rec, again):
    """Marks the record of a host that isn't found, nor anything else of it, and says so: the first time, or each time
    with `again`."""
    first = not rec.get("not_found_since")
    if first:
        rec["not_found_since"] = R.now()
        write_rec(R, name, rec)
    if first or again:
        say("WARNING: " + unseen_words(name, rec))


def kept(R):
    """This checkout's records of its EC2 Mac hosts, whatever region each is in, as cloud status shows them (no
    credentials, no keys); one that can't be read with its file, for the person to look at."""
    out = []
    for name, rec in records(R).items():
        if rec.get("unreadable"):
            out.append({"name": name, "state": "unreadable", "record": os.path.join(RECORDS, name, "remote.json"),
                        "note": unreadable_words(name)})
            continue
        row = {"name": name, "region": rec.get("region"), "state": rec.get("state"), "dedicated_host": rec.get("host"),
               "instance": rec.get("instance"), "release_after": rec.get("release_after"),
               "operation": rec.get("op"), "unresolved": unresolved(rec), "clean_up": rec.get("abandon_error"),
               "keychain": rec.get("keychain")}
        if is_released(rec):
            row["dedicated_host_released"] = True
        if rec.get("state") == "making":
            row["setup"] = {"alive": "running", "dead": "cut off"}.get(owner_state(rec), "can't tell")
        if rec.get("not_found_since"):
            row.update(not_found_since=rec["not_found_since"], note=unseen_words(name, rec))
        out.append(row)
    return out


def unreadable_words(name):
    return (f"the record of the EC2 Mac host {name} ({os.path.join(RECORDS, name, 'remote.json')}) can't be read, so "
            "nothing here looks after it, and its dedicated host may bill: look for it in the EC2 console, in the region "
            "it was made in (Dedicated Hosts, tag metacomputer)")


def forget(R, op):
    """cloud teardown aws --forget OP for a record of this checkout's, looked for in the region it names whatever region
    the command works in: an allocation or a launch that got no answer, or a host that isn't found with these credentials
    (the person has looked). Dropped, with what's here of its host, only when nothing of it shows: its dedicated host and
    its instance by the ids recorded, and whatever has its operation's tags. None when no record here has that operation;
    refused while something shows."""
    from hostkit import hosts as H
    for name, rec in records(R).items():
        if rec.get("op") != op:
            continue
        if rec.get("state") == "making" and owner_state(rec) != "dead":
            raise Refused(f"the host {name} (operation {op}) is being set up, or this Mac can't tell that its setup has "
                          "stopped: it isn't forgotten")
        on = computers_on(R, name)
        if on:
            raise Refused(f"the host {name} (operation {op}) keeps {', '.join(on)} for this Mac: it isn't forgotten. "
                          "metacomputer vm delete NAME for each first")
        api = api_for(R, rec["region"]).api
        shown = [x for look, x in ((api.dedicated_host, rec.get("host")), (api.instance, rec.get("instance")))
                 if x and look(x) is not None]
        shown += [h["id"] for h in api.hosts_of_op(op)] + [i["id"] for i in api.instances(name, op=op)]
        if shown:
            raise Refused(f"operation {op} ({name}) has {', '.join(dict.fromkeys(shown))} at Amazon EC2 in {api.region} "
                          "now: it isn't forgotten while one shows. " + (
                              f"metacomputer host remove {name} ends it" if rec.get("state") != "ended" else
                              "metacomputer cloud teardown aws (without --forget) ends it"))
        if not is_released(rec) and not known_here(api, name, rec):
            say(f"WARNING: nothing of {name} (operation {op}) is found at Amazon EC2 in {api.region} with these "
                "credentials, so its record is forgotten, as you asked. If they aren't for the account it was made in"
                + (f" ({rec['account']})" if rec.get("account") else "")
                + ", its dedicated host may still be there, and bill")
        drop_setup_key(H.key_dir(name))
        H.forget_host(name)
        drop_rec(R, name)
        return name
    return None


def host_billing(R, name):
    """What host NAME (one this checkout made) bills, for a VM on it (lib/hostkit/computer.py status and rates): the
    dedicated host's hourly estimate from the manifest, billed whatever its VMs do."""
    rec = read_rec(R, name) if HOST_NAME.fullmatch(name or "") else {}
    size = rec.get("size") if rec.get("size") in MAC_SIZES else MAC_DEFAULT_SIZE
    rate = MAC_SIZES[size][4]
    return {"per_hour": rate, "currency": "USD", "note": (
        f"the host {name} is an EC2 Mac dedicated host ({size}) Amazon EC2 bills by the hour while it's allocated, "
        f"whatever its VMs do: about USD {rate:.2f} an hour (AWS's on-demand list price, read 2026-11-30: an estimate, "
        f"your bill is AWS's), {HOST_MINIMUM_HOURS} hours at least from its allocation, shared by the up to "
        f"{VMS_PER_HOST} VMs on it; deleting its last VM ends its instance, and the host is released once its "
        f"{HOST_MINIMUM_HOURS} hours are over")}


def main(R, a):
    """lib/remote.py mac-host ACTION: pick, end, unreserve. Prints its answer as JSON (one line)."""
    try:
        out = {"pick": cmd_pick, "end": cmd_end, "unreserve": cmd_unreserve}[a.action](R, a)
    except Refused as e:
        print(f"metacomputer: {R.no_creds(str(e))}", file=sys.stderr)
        return e.code
    print(json.dumps(out, sort_keys=True))
    return 0
