#!/usr/bin/env python3
"""A computer that isn't a Lume VM on this Mac: a VM reached over SSH, set up with its guest operating system
(guests/<os>/; your own server, or one a provider made). bin/metacomputer and scripts/remote-build.sh call this for
what needs the provider or the computer's record; everything that talks to the computer itself goes through
scripts/lib.sh's ssh_base, whose remote half asks `target` here (lib/cloud/transport.py) once per command.

    remote.py target --vm NAME --run-dir DIR --role ROLE --user USER --transport T --host H --port P [--setting K=V]...
        the ssh options and destination for that computer, NUL-separated (scripts/lib.sh ssh_base); --setting: the
        settings a provider's transport reads (its manifest's transport_settings)
    remote.py create --vm NAME                 a provider's computer: its instance (and the provider's network);
                                               a launch whose record was lost (by its operation tag) is deleted
    remote.py egress --vm NAME --set internet|off   the provider's outside rules for EGRESS (where it has them)
    remote.py resolvers --vm NAME --first-boot --set ADDRESS... | --pinned   the provider's DNS resolver, let through
                                               its firewall where it's on the private network (its adapter's
                                               RESOLVER_EXCEPTION): read once at the first boot, checked and pinned;
                                               never read again
    remote.py identity --vm NAME --write|--remove   the computer's identity (its instance, or this setup of your own
                                               server, and its host key), beside its keys: the vault's binding must
                                               match it
    remote.py user-data --vm NAME              print the first-boot data (user-data) a new instance gets
    remote.py after-first-boot --vm NAME       the provider's step once the computer's first boot has reported in
                                               (its adapter's after_first_boot: what the first boot needed and the
                                               rest of its life mustn't have, turned off from outside), recorded;
                                               "nothing" where the provider has none
    remote.py wake | sleep | delete --vm NAME  through the provider (your own server: refused, with why); delete
                                               refuses a launch that got no answer and shows nowhere, and a server that
                                               isn't found where nothing shows it was made, unless --checked-provider
                                               (at your own terminal; it stays listed by cloud status)
    remote.py status --vm NAME [--json]        the provider's view of it (and the address, when it runs)
    remote.py state --vm NAME                  one word: awake, stopped, starting, stopping, absent, unknown
    remote.py rates --vm NAME [--json]         what it costs awake and asleep
    remote.py cloud status|doctor|setup|teardown PROVIDER [--json] [--forget OP] [its own options]
        what metacomputer has made at a provider (tagged), checks, the provider's network, and removing it; a
        provider's own options are its manifest's cloud_options
    remote.py mac-host pick|end|unreserve --provider P [--region R] [--size S] [--vm-name VM] [--allocate-host] [--yes]
                       [--host NAME]
                                               a Mac host the provider makes for this Mac (its manifest's
                                               mac_host_os: providers/<name>/remote.py mac_host): pick one with room
                                               for a new VM, or make one (what it bills is said first, and allocated
                                               only with --allocate-host); end one this checkout's computers left
                                               (--vm-name: that create's own place let go of first; one another
                                               create has a place on is kept, exit 3); unreserve: a failed create's
                                               place let go of
    remote.py exec --vm NAME [--stdin] -- ARGV...   a command in the computer through its provider's own
                                               authenticated channel (the setup's first step: before its own SSH
                                               exists), where the provider has one
    remote.py checkpoint --vm NAME list|create|restore|delete [LABEL]   a provider's snapshots, where it has them
    remote.py allow --vm NAME [--exact] [--remove] NAME... | --clear | --show   an allowlist of DNS names as its
                                               provider's network policy, where it has one (--clear: back to EGRESS)
    remote.py tunnel ... (target's options)    the vault's binding of a computer behind a provider's tunnel, one
                                               argument a line: the tunnel, its arguments, the provider's id and how
                                               to ask about it, all or a refusal; nothing for one SSH reaches straight

What a provider does differently is its own (providers/<name>/remote.py, called with this module: hooks_for); what
it has, the words it's shown with and its credentials are its manifest's (lib/cloud/manifests.py).

The computer's settings are its settings file (config/vms/NAME.env, read through lib/labconfig.py, as every
helper reads them); what its provider made (the instance, its address) is RUN_DIR/remote.json, written only here,
0600. Provider credentials come only from the environment (PROVIDER_ENV: each provider's manifest names its own).
Nothing here prints one, and none is written down; which account, project or region they're for is (made_in), where the
credentials say: names and numbers, so that a later command with another one's is refused."""
import argparse
import contextlib
import datetime
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time

LIB = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(LIB)
sys.path.insert(0, LIB)
import cloud  # noqa: E402
from cloud import guest as cloud_guest  # noqa: E402
from cloud import manifests  # noqa: E402
from cloud import transport  # noqa: E402
from cloud.adapter import AdapterError, LeftAlone  # noqa: E402
from guestkit import manifests as guest_manifests, registry as guests  # noqa: E402
from termsafe import escape_for_terminal  # noqa: E402

STATE_FILE = "remote.json"
ROLES = ("admin", "ops", "mcp", "view")
WRAPPER = (sys.executable, os.path.join(LIB, "proxywrap.py"))


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strictargs  # noqa: E402  (argparse that refuses what a command wouldn't use)


class Refused(Exception):
    pass


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


# --- the provider's credentials ---------------------------------------------------------------------------
# metacomputer starts this program with them in its environment (scripts/lib.sh remote_py) and nothing else. They
# leave this process's environment before anything else runs, and go to the provider's adapter as a value: no child
# this program starts (getconf, the settings resolver's bash, ssh) can inherit them.
PROVIDER_ENV = manifests.credentials()      # every provider's, as its manifest names them (lib/cloud/manifests.py)
CREDS = {}


NOT_SECRET = manifests.not_secret()       # a credential's part that isn't one (a region's name is in ordinary messages)


def cred_values():
    """What no message may show: each credential this program was given (PROVIDER_ENV, longest first), and each line
    of a multi-line one (an API key's PEM, whose lines a provider could echo one at a time). The only credentials this
    process reads; a provider whose own command keeps its sign-in has none here (this program never sees it), and what
    that command says is scrubbed of anything credential-shaped where it becomes a message (its facade's job)."""
    out = set()
    for k, v in CREDS.items():
        if not v or k in NOT_SECRET:
            continue
        out.add(v)
        out.update(ln.strip() for ln in v.splitlines() if len(ln.strip()) >= 16 and not ln.startswith("-----"))
    return sorted((v for v in out if len(v) >= 8), key=len, reverse=True)


def no_creds(text):
    """Text this program prints, with no credential it was given in it (whatever a provider echoed back into a message;
    lib/cloud/vps.py scrub_exception scrubs what leaves a provider's facade, and this is the last look). Everything
    this program prints passes it: main() puts NoCreds over its standard output and error."""
    out = str(text)
    for v in cred_values():
        out = out.replace(v, "[redacted]")
    return out


def no_creds_bytes(data):
    out = bytes(data)
    for v in cred_values():
        out = out.replace(v.encode(), b"[redacted]")
    return out


class NoCreds:
    """A stream every write of which goes through no_creds (no_creds_bytes for its .buffer): whatever this program
    prints, a note, a warning or an error, never shows a credential it was given. `words`: a stream people read
    (standard error), where what a provider said can't move the cursor, rewrite the screen or set the clipboard either
    (lib/termsafe.py). Standard output stays exact: other programs read it."""

    def __init__(self, stream, binary=False, words=False):
        self._stream, self._binary, self._words = stream, binary, words

    def write(self, data):
        if self._binary:
            return self._stream.write(no_creds_bytes(data))
        data = no_creds(data)
        return self._stream.write(escape_for_terminal(data) if self._words else data)

    @property
    def buffer(self):
        return NoCreds(self._stream.buffer, binary=True)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def shown(text, cap=100):
    """A name a provider gives (its image's, a zone's), as it goes into a message: escaped, on one line, cut to `cap`."""
    out = escape_for_terminal(str(text)).replace("\n", "\\n")
    return out if len(out) <= cap else out[:cap - 3] + "..."


def take_credentials(environ=None):
    environ = os.environ if environ is None else environ
    for k in PROVIDER_ENV:
        v = environ.pop(k, None)
        if v is not None:
            CREDS[k] = v
    return CREDS


def child_env(extra=None):
    """The environment of a program this one starts: this one's (the credentials are gone from it already), and never
    one of the provider's variables even if something put them back."""
    env = {k: v for k, v in os.environ.items() if k not in PROVIDER_ENV}
    env.update(extra or {})
    return env


# --- the computer's record ---------------------------------------------------------------------------
def settings_for(vm):
    """The settings of the computer `vm` (its config/vms/NAME.env), as every helper reads them."""
    import labconfig
    env = dict(os.environ)
    env["MCOMP_VM"] = vm
    env.pop("MCOMP_CONFIG", None)
    env.pop("MCOMP_NO_DEFAULT_VM", None)
    s = labconfig.load(env)
    if s.get("VM_NAME") != vm:
        raise Refused(f"the settings for {vm} name {s.get('VM_NAME')!r}")
    if (s.get("PLACE") or "local") in ("local", "mac"):     # this Mac's place (mac: its former name)
        raise Refused(f"{vm} is a VM on this Mac, not one reached over SSH")
    # Its folders are fixed by its name (scripts/lib.sh mc_vm_default; a config/vms/ file can't set them). When
    # metacomputer runs this for that computer, its own values come along and must be the same folders.
    fixed = {"SSH_DIR": os.path.join(os.environ.get("HOME", os.path.expanduser("~")), ".ssh", f"metacomputer-{vm}"),
             "RUN_DIR": os.path.join(LAB, ".run-vms", vm), "LOG_DIR": os.path.join(LAB, "logs-vms", vm)}
    if os.environ.get("MCOMP_VM_NAME") == vm:
        for k, e in (("SSH_DIR", "MCOMP_SSH_DIR"), ("RUN_DIR", "MCOMP_RUN_DIR"), ("LOG_DIR", "MCOMP_LOG_DIR")):
            v = os.environ.get(e)
            if v and os.path.realpath(v) != os.path.realpath(fixed[k]):
                raise Refused(f"{e} ({v}) isn't {vm}'s own folder ({fixed[k]})")
    s.update(fixed)
    return s


def run_dir(s):
    return s.get("RUN_DIR") or os.path.join(LAB, ".run-vms", s["VM_NAME"])


def read_state(rd, name=STATE_FILE):
    p = os.path.join(rd, name)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise Refused(f"can't read {p}: {e.strerror}") from None
    with os.fdopen(fd) as f:
        data = f.read(65536)
    try:
        d = json.loads(data)
    except ValueError:
        raise Refused(f"{p} isn't the record this program writes; look at it, then remove it") from None
    if not isinstance(d, dict):
        raise Refused(f"{p} isn't the record this program writes")
    return d


def write_state(rd, d, name=STATE_FILE):
    """The record, replaced whole and durable: its contents reach the disk (F_FULLFSYNC on macOS, which plain fsync
    doesn't promise there) before it takes the old one's place, and the folder's entry after, so a crash or a power
    cut never loses a launch's journal once the launch could have started."""
    os.makedirs(rd, mode=0o700, exist_ok=True)
    p = os.path.join(rd, name)
    fd, tmp = tempfile.mkstemp(prefix=".remote.", dir=rd)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        durable(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    dfd = os.open(rd, os.O_RDONLY)
    try:
        durable(dfd)
    finally:
        os.close(dfd)


def durable(fd):
    """What's written to fd is on the disk when this returns (macOS: F_FULLFSYNC; elsewhere, fsync). Only a file
    system that doesn't support F_FULLFSYNC falls back to fsync; any other error (an I/O error) is raised: a journal
    that may not be on the disk refuses the launch."""
    import errno
    import fcntl
    if hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as e:
            if e.errno not in (errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP), errno.ENOTTY, errno.EINVAL):
                raise
    os.fsync(fd)


# Tests hand in a stand-in for the provider's SDK facade (a callable that returns one); never set otherwise.
API_FACTORY = None


@contextlib.contextmanager
def mac_lock(name):
    """One process of this account's at a time holds NAME (in scripts/lib.sh's lock folder: MCOMP_LOCK_DIR, or the
    per-user temporary folder's metacomputer-locks); the others wait for it."""
    import fcntl
    d = os.environ.get("MCOMP_LOCK_DIR") or ""
    if not d:
        try:
            t = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True,
                               timeout=10, env=child_env()).stdout.strip().rstrip("/")
        except (OSError, subprocess.SubprocessError):
            t = ""
        d = os.path.join(t or f"/tmp/mcomp-{os.getuid()}", "metacomputer-locks")
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Refused(f"the lock folder {d} isn't a folder of this account's own")
    fd = os.open(os.path.join(d, name + ".lock"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def makes(a):
    """Whether the adapter's provider makes (and starts, stops, deletes) its computers: not your own server."""
    return a.manifest["sleep_wake"]["kind"] != "none"


def stop_start(a):
    """Whether the provider's computers are stopped and started (its manifest's sleep_wake): their adapters take what
    the guest's SSH says (guest_up) and --force; one that sleeps by itself takes neither."""
    return a.manifest["sleep_wake"]["kind"] == "stop-start"


def still_there(a, found, skip=()):
    """The instances of a listing the provider still has, asked one by one by id (a provider's listings can lag behind
    a delete), less those in `skip`."""
    return [i for i in found if i["id"] not in skip and a.api.instance(i["id"]) is not None]


def network_lock(prov):
    """The lock a provider's shared resources (a shared network; a computer's firewall and key) are changed under."""
    return mac_lock(f"{prov}-network")


def own_parts(st):
    """The record `st` with its instance's firewall and first-boot key under their own names (nsg, key). One kept after a
    launch that never finished here (cmd_abort --keep) has them only in its journal, as what that launch's operation made
    (made_nsg, made_key), and so has every such record an earlier version wrote, which can still name an earlier
    operation's as its own. The journal is cleared when another operation starts, which needs a record with no instance:
    what it names is this instance's."""
    out = dict(st)
    for own, made in (("nsg", "made_nsg"), ("key", "made_key")):
        if out.get("instance") and isinstance(out.get(made), str):
            out[own] = out[made]
    return out


def adapter_for(s, state=None, asks="computer"):
    """The adapter of the computer's provider, with its settings and its record. `asks` is what the command asks there:
    "computer" (about this computer: its power, its rules), "account" (what the account has: a create, a clean-up, a
    delete) or None (nothing: a price, a plan, the record alone). One that asks is refused here when its credentials are
    for another account, project or region than the computer was made in (check_account); a computer that answers for
    itself, at the address recorded for it, whatever account the command is for (its adapter's ANSWERS_ITSELF), is
    checked only where the account is asked."""
    prov = s.get("PROVIDER") or ""
    if prov not in cloud.ADAPTERS or prov in ("local-lume", "fake"):
        raise Refused(f"PROVIDER={prov or '(none)'} isn't a provider of computers reached over SSH "
                      f"({', '.join(sorted(set(cloud.ADAPTERS) - {'local-lume', 'fake'}))})")
    cls = cloud.ADAPTERS[prov]
    if cls.manifest["place"] != (s.get("PLACE") or ""):
        raise Refused(f"PLACE={s.get('PLACE')} isn't {prov}'s place ({cls.manifest['place']})")
    if asks == "account" or (asks == "computer" and not getattr(cls, "ANSWERS_ITSELF", False)):
        check_account(s["VM_NAME"], cls, state or {})
    return cloud.adapter(prov, computers={s["VM_NAME"]: s}, states={s["VM_NAME"]: own_parts(state or {})},
                         **provider_kw(prov, s))


def hooks_for(prov, need=None):
    """The provider's own part of this program (providers/<name>/remote.py), or None: given `need`, only when it has
    that hook. It's called with this module (R) for the records, refusals and locks here."""
    h = cloud.registry.hooks(prov) if prov in cloud.registry.PROVIDERS else None
    if h is None or (need is not None and not hasattr(h, need)):
        return None
    return h


def provider_kw(prov, s=None):
    """What a provider's adapter is made with here: its credentials (a value, not the environment), the way to its
    REST API (lib/provider_http.py, for an adapter that says REST_API; an SDK has its own) and the lock its shared
    network, or a computer's firewall and key, are changed under; or what its own hook makes it with (a provider
    whose command keeps its own sign-in: the facade of that command)."""
    h = hooks_for(prov, "provider_kw")
    if h is not None:
        return h.provider_kw(sys.modules[__name__], s)
    cls = cloud.ADAPTERS.get(prov)
    if cls is None or cls.test_only or cls.manifest["sleep_wake"]["kind"] == "none" or prov == "local-lume":
        return {}
    kw = {"api": API_FACTORY()} if API_FACTORY is not None else {"env": dict(CREDS)}
    if getattr(cls, "REST_API", False) and API_FACTORY is None:
        import provider_http
        kw["http"] = provider_http.send
    kw["network_lock"] = lambda: network_lock(prov)
    return kw


# --- whose account it is --------------------------------------------------------------------------------
# A provider answers "not found" the same way for a server that's gone and for one that runs, and bills, in another
# account, project or region, so that answer alone ends nothing here. Where a command's settings say which account
# they're for (its provider's manifest names them: lib/cloud/manifests.py `account`), a computer's record keeps them
# from its launch on (made_in; `region`, at a provider asked one region at a time), and a command with others is refused
# before the provider is asked anything (check_account). Where they don't (a token that belongs to one project), or the
# record is from before they were kept, a server that isn't found is gone only if something else recorded for the same
# computer is still found with the same credentials (gone_here). Else nothing here can tell (CantTell): nothing is
# deleted, there or here, until the right credentials come or the person says they've looked (vm delete
# --checked-provider: let_go).
ACCOUNT_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}")


class CantTell(Refused):
    """A server isn't found, and nothing shows these credentials are for where it was made: gone, or running and billed
    somewhere else. Nothing was acted on, and the record stays."""


def account_settings(prov):
    """The settings that say it, by the provider's manifest (none for your own servers, which are at no provider)."""
    return manifests.cli(prov)["account"] if prov in cloud.registry.PROVIDERS else ()


def account_now(prov):
    """Which account, project or region this command's credentials are for, as far as its settings say:
    {setting: value}. Names and numbers the provider gives, never a secret."""
    here = {k: (CREDS.get(k) or "").strip() for k in account_settings(prov)}
    return {k: v for k, v in here.items() if ACCOUNT_WORD.fullmatch(v)}


def recorded_account(d):
    """The same, as the record, the journal or the listed launch `d` keeps it: {} for one from before it was kept."""
    m = d.get("made_in") if isinstance(d.get("made_in"), dict) else {}
    return {k: v for k, v in m.items() if isinstance(v, str) and ACCOUNT_WORD.fullmatch(v)}


def other_account(prov, d):
    """Which of this command's settings say another account, project or region than the one `d` was made in, each with
    what it was then: {setting: value}. (One this command doesn't have is for the adapter to ask for.)"""
    here = {k: (CREDS.get(k) or "").strip() for k in account_settings(prov)}
    return {k: v for k, v in recorded_account(d).items() if here.get(k) and here[k] != v}


def same_account(prov, d):
    """Whether every setting that says whose account it is, is the one `d` was made with: one that isn't recorded, or
    isn't here, is no match."""
    names, was, here = account_settings(prov), recorded_account(d), account_now(prov)
    return bool(names) and all(k in was and was[k] == here.get(k) for k in names)


def account_words(was):
    """Settings and what they were, for a message: NAME=what it was. A value this command also has as another of its
    credentials (which no message shows: no_creds) is named by that setting."""
    out = []
    for k, v in was.items():
        twin = next((o for o, x in CREDS.items() if o != k and x.strip() == v), None)
        out.append(f"{k}=the value of {twin}" if twin else f"{k}={v}")
    return " and ".join(out)


def check_account(name, cls, d):
    """Refused when this command's settings say another account, project or region than computer `name`'s record does."""
    was = other_account(cls.name, d)
    if was:
        raise Refused(f"{name} was made at {cls.manifest['label']} with {account_words(was)}, and this command has "
                      f"{'another' if len(was) == 1 else 'others'}: nothing was asked or changed there, and its settings "
                      f"and record here stay. Set {' and '.join(was)} back to that, then run this again")


def where_made(a):
    """What a record keeps, from the launch on, of where this command makes things."""
    out = {"made_in": account_now(a.name)} if account_now(a.name) else {}
    if getattr(a, "REGIONAL_API", False):
        out["region"] = a.api_region()
    return out


def gone_here(s, st, a, iid=None):
    """Whether "not found" means gone, for the computer's recorded server `iid` (None: for a launch that got no answer,
    that it made nothing): this Mac saw it end (`ended`); or this command works in the very account, project and region
    the record names, and may list what's there (a provider can give the same answer for what these credentials may not
    see); or something else recorded for the computer is still found with these credentials (its adapter's witness). A
    look that fails raises: it says nothing."""
    if iid is not None and iid in (st.get("ended") or []):
        return True
    if same_account(a.name, st):
        if hasattr(a.api, "instances"):
            a.api.instances(s["VM_NAME"])
        return True
    return bool(a.witness(s["VM_NAME"], st))


def not_found_words(s, a, iid):
    """What "not found" says of the computer's server (iid None: of a launch that got no answer), and what it doesn't."""
    name, label, thing = s["VM_NAME"], a.manifest["label"], getattr(a, "thing", "instance")
    if iid is None:
        return (f"{name}'s launch got no answer, and nothing it made is found at {label} with these credentials, so "
                f"nothing here can tell whether it made nothing, or made its {thing} in another account, project or "
                f"region, where it would bill")
    return (f"{name}'s {thing} {iid} isn't found at {label} with these credentials, and neither is anything else "
            f"recorded for {name}, so nothing here can tell whether it's gone or in another account, project or region, "
            f"where it would still bill")


def credentials_for(s, a):
    """The credentials it takes, by their settings' names, and the account they're for where the provider's answer to the
    launch gave its number (the record's `account`)."""
    account = (a.states.get(s["VM_NAME"]) or {}).get("account")
    return manifests.cli(a.name)["credential_words"] + (f", for account {account}" if account else "")


def cant_tell(s, a, iid=None):
    """The refusal for it: why, and how to go on."""
    name, label = s["VM_NAME"], a.manifest["label"]
    return CantTell(f"{not_found_words(s, a, iid)}. Nothing was changed, there or here. Run this again with the "
                    f"credentials {name} was made with ({credentials_for(s, a)}). If you've looked at {label} and "
                    f"nothing of it is there: metacomputer vm delete {name} --checked-provider, in your own terminal")


def told(s, st, a, out):
    """A status as it may be said: "absent" only for a server that's gone (gone_here); for one that merely isn't found,
    and for an unfinished build's launch that nothing has settled since it was sent (reconcile), "unknown", and why."""
    op, made = st.get("launching"), st.get("made_instance")
    if out.get("state") == "absent" and op and made not in (st.get("ended") or []):
        if st.get("unresolved"):
            return dict(out, state="unknown", note=unresolved_words(s, a, op, made))
        if st.get("launch_state") in ("sent", "made"):
            return dict(out, state="unknown", note=(
                f"its build hasn't finished: it sent a launch (operation {op}) to {a.manifest['label']}, so a server may "
                f"be there, and bill. Unless that build is still running, metacomputer vm delete {s['VM_NAME']} (or "
                f"another build) looks for the server and deletes it"))
    if (out.get("state") != "absent" or out.get("provider_state") or not st.get("instance")
            or getattr(a, "ANSWERS_ITSELF", False) or gone_here(s, st, a, st["instance"])):
        return out
    why = (f"{not_found_words(s, a, st['instance'])}: ask again with the credentials it was made with "
           f"({credentials_for(s, a)})")
    return dict(out, state="unknown", note="; ".join(x for x in (out.get("note"), why) if x))


def end_instance(rd, a, iid, cur):
    """Deletes the server `iid` (`cur`: as it was just read and checked, owned) and waits until it's gone, which the
    record then says (`ended`): a delete that's cut off after this is finished by the next, though it finds nothing."""
    if cur.get("state") not in ("TERMINATING", "TERMINATED"):
        a.api.terminate(iid)
    a.api.wait_state(iid, "TERMINATED", timeout=900)       # read by its id until it's gone
    note_ended(rd, iid, cur.get("op"))


def note_ended(rd, iid, op=None):
    """The record says from now on that this Mac saw the server `iid` end. When it's what the launch in the journal made
    (its operation `op`), and that launch's answer was lost, the journal names it too: what it made is known, and gone,
    so nothing looks for a server it may have made."""
    st = read_state(rd)
    if op and st.get("launching") == op and not st.get("made_instance"):
        st["made_instance"] = iid
    write_state(rd, dict(st, ended=[*(x for x in st.get("ended") or [] if x != iid), iid][-8:]))


def let_go(s, a, rd, st, iid=None, drop=("instance", "launching")):
    """vm delete --checked-provider for a server nothing here can tell about: the person has looked at the provider. Its
    record here lets go of it, and nothing at all is deleted there (what these credentials show under the computer's
    name may be another's). Where a teardown can still find it, by its operation's mark, it stays listed."""
    name, label = s["VM_NAME"], a.manifest["label"]
    op = st.get("op") if st.get("instance") else st.get("launching")
    after = f"If it was there after all, delete it at {label} yourself."
    if not no_teardown(a.name):
        remember_unresolved(s, a, op, iid)
        after = (f"Its operation {op} stays listed by metacomputer cloud status {a.name}: if it was there after all, "
                 f"metacomputer cloud teardown {a.name} deletes it, with the credentials it was made with; if it's "
                 f"gone, cloud teardown {a.name} --forget {op} takes it off the list. Both in your own terminal.")
    print(f"metacomputer: warning: {not_found_words(s, a, iid)}. You said you've checked: this Mac's settings and "
          f"records of {name} go, and nothing at {label} was deleted. {after}", file=sys.stderr)
    st = {k: v for k, v in st.items() if k not in (*drop, "made_in", "ended")}
    write_state(rd, dict(st, let_go=now()))
    return 0


# --- what metacomputer does there -----------------------------------------------------------------------
def key_text(ssh_dir, name):
    with open(os.path.join(ssh_dir, name)) as f:
        return f.read()


def user_data(s):
    ssh_dir = s["SSH_DIR"]
    keys = {k: key_text(ssh_dir, f"{k}.pub") for k in ("ops", "mcp", "view", "admin")}
    g = guests.of_computer(s)
    with open(guest_manifests.part(g, "bootstrap")) as f:
        bootstrap = f.read()
    tz = None
    try:
        tz = os.readlink("/etc/localtime").split("zoneinfo/", 1)[1]
    except (OSError, IndexError):
        pass
    with open(guest_manifests.part(g, "firewall")) as f:
        firewall = f.read()
    return cloud_guest.user_data(s["VM_NAME"], key_text(ssh_dir, "hostkey"), key_text(ssh_dir, "hostkey.pub"), keys,
                                 bootstrap, firewall, egress=(s.get("EGRESS") or "internet").strip().lower(),
                                 hostname=s.get("VM_HOSTNAME") or "metacomputer", timezone=tz, guest=g)


OP_RE = __import__("re").compile(r"[0-9a-f]{32}")


def cmd_create(s, args):
    """Launch the computer's instance. The launch is journaled first (an operation id in the record, the same id as a
    tag on the instance), so an instance whose record was lost is found and deleted by the next try; an instance
    that can't be recorded is deleted at once. Nothing billed is ever left without a record here. The build names
    the operation (--op), so a failed build deletes only what that operation made (cmd_abort)."""
    import uuid
    op = getattr(args, "op", None) or uuid.uuid4().hex
    if not OP_RE.fullmatch(op):
        raise Refused("--op must be 32 hex digits")
    rd = run_dir(s)
    st = read_state(rd)
    if st.get("instance"):
        raise Refused(f"{s['VM_NAME']} has an instance already ({st.get('provider')}); metacomputer --vm "
                      f"{s['VM_NAME']} status shows it")
    a = adapter_for(s, st, asks="account")
    if a.manifest["sleep_wake"]["kind"] == "none":
        raise Refused(f"{a.manifest['label']}: there's nothing to make (you bring the server)")
    h = hooks_for(a.name, "create")
    if h is not None:
        return h.create(sys.modules[__name__], s, a, rd, st, op)
    if st.get("launching"):
        # An earlier operation that never finished: what it launched is found by the ids it journaled (asked one by
        # one) and its mark, and deleted, with what it made; one whose launch got no answer and shows nowhere yet
        # blocks a new launch under this name (it could make a second server).
        prev = st["launching"]
        found, unresolved = reconcile(s, st, a, prev)
        for iid, cur in found.items():
            print(f"metacomputer: an earlier launch of {s['VM_NAME']} left an instance it never finished: deleting it",
                  file=sys.stderr)
            end_instance(rd, a, iid, cur)
        if unresolved:
            write_state(rd, dict(st, unresolved=now()))
            raise Refused(unresolved_words(s, a, prev, st.get("made_instance"))
                          + " No new one is made under this name until then.")
        delete_op_parts(s, st, a, prev, still_there(a, a.api.instances(s["VM_NAME"])))
        st = read_state(rd)
        a = adapter_for(s, {}, asks="account")      # the new launch goes where the settings say, not where that one was
    ud = user_data(s)
    t0 = time.time()
    # Every operation started for this computer stays named in its record (`ops`), so what one of them made and couldn't
    # delete (its firewall, its key) is found by its mark again at vm delete, never by the computer's name. Nothing else
    # that an earlier one left there is kept: what this journal names, this operation made.
    ops = [o for o in (st.get("ops") or []) if isinstance(o, str) and OP_RE.fullmatch(o) and o != op][-(MAX_OPS - 1):] + [op]
    try:
        # The journal, durable before anything is billed: the operation, and whose account it launches in.
        write_state(rd, dict(provider=a.name, launching=op, ops=ops, **where_made(a)))
    except OSError as e:
        raise Refused(f"couldn't make the launch's journal durable ({e.strerror or e}): nothing was launched") from None

    def made_here(what, rid):
        # Called the moment this operation makes the network, the computer's group (its firewall), its first-boot
        # key or its instance (made_instance), with its id, and when its launch is sent, refused, or shown by a read
        # (launch_state: sent, refused, made): only those exact resources are ever this operation's to delete
        # (cmd_abort), and a launch that nothing has shown yet is known to be one.
        cur = read_state(rd)
        if cur.get("launching") == op:
            write_state(rd, dict(cur, **{what: rid}))
    print(f"metacomputer: making {s['VM_NAME']} on {a.manifest['label']} ({s.get('SIZE') or 'the default size'})",
          file=sys.stderr)
    kw = {}
    if a.manifest["regions"]:
        kw["region"] = s.get("REGION") or None
    if getattr(a, "takes_key", False):
        # The provider makes a server without a root password only when it's given a key: the admin key's public
        # half, for the first boot only (bootstrap.sh takes it off root again).
        kw["public_key"] = key_text(s["SSH_DIR"], "admin.pub")
    made = a.create(s["VM_NAME"], size=s.get("SIZE") or None, persist=s.get("PERSIST") or "auto", user_data=ud,
                    egress="internet", op=op,    # public addresses while it's set up: remote-build.sh sets EGRESS after
                    made=made_here, **kw)
    wait_shown(a, made["instance"], s["VM_NAME"], op)
    mine = read_state(rd)
    st = {"provider": a.name, "created": now(), "launch_started": t0, "op": op, "made_by_build": True,
          "made_network": mine.get("made_network"), "made_nsg": mine.get("made_nsg"),
          "made_key": mine.get("made_key"), "launch_state": "made", "ops": mine.get("ops") or [op],
          **where_made(a), **made}
    try:
        write_state(rd, st)                  # the instance is recorded before anything else can fail
    except OSError as e:
        left = a.end_launched(made["instance"], s["VM_NAME"], op, made_here)
        if left:
            raise Refused(f"couldn't record the {getattr(a, 'thing', 'instance')} it made ({e.strerror}), and it wasn't "
                          f"deleted: {left}. It may be running, and billing. Look for it: "
                          f"{look_for(a, s['VM_NAME'], op)}") from None
        raise Refused(f"couldn't record the instance it made ({e.strerror}), so it was deleted again; nothing is left "
                      "billing") from None
    print(f"  {getattr(a, 'thing', 'instance')} launched in {shown(str(made['ad']).split(':')[-1])} "
          f"({shown(made['shape'])}, {shown(made['image'])})", file=sys.stderr)
    a.api.wait_state(made["instance"], "RUNNING")
    host = None
    for _ in range(60):
        host = a.api.public_ip(made["instance"])
        if host:
            host = given_address(a, s["VM_NAME"], host)
            break
        time.sleep(5)
    if not host:
        raise Refused("the instance runs but has no public address; metacomputer vm delete removes it")
    st.update(host=host, running_at=time.time())
    write_state(rd, st)
    print(f"  running at {host} after {int(time.time() - t0)} s", file=sys.stderr)
    return 0


FIRST_LOOKS_S = (0, 1, 2, 4, 8, 15, 30)     # a server that was just made: how long before each look for it


def wait_shown(a, iid, name, op):
    """Waits, a minute at most, until the provider shows the server that computer `name`'s launch was just answered with,
    read by its id and checked (owned): its reads can lag behind what it just made. Until one shows it, the journal says
    "sent", and "not found" isn't taken for gone (reconcile)."""
    for gap in FIRST_LOOKS_S:
        time.sleep(gap)
        if owned(a, iid, name, op) is not None or shown_ended(a, iid):
            return
    raise Refused(f"{a.manifest['label']} answered the launch with {getattr(a, 'thing', 'instance')} {iid}, but doesn't "
                  "show it")


def shown_ended(a, iid):
    """Whether the provider shows that server `iid` ended, where its API shows one for a while after that (`ended`)."""
    return hasattr(a.api, "ended") and a.api.ended(iid)


MAX_OPS = 64               # operations a computer's record keeps naming (ops)
LOST_LAUNCH_LOOKS = 6       # a launch that nothing has shown yet: what it made is looked for this many times more,
LOST_LAUNCH_GAP_S = 10      # this far apart (a listing can lag behind what was just made: one provider's did)


class NotOwned(Refused):
    """An instance this Mac was about to act on doesn't carry, now, the computer's name and the operation recorded for
    it: nothing is acted on, and the record stays."""


def given_address(a, name, host):
    """The address the provider gives for computer `name`, once it is one (transport.check_host): it's recorded, shown and
    given to ssh. Refused otherwise, without its text."""
    try:
        return transport.check_host(host)
    except AdapterError:
        raise Refused(f"{a.manifest['label']} gives an address for {name} that isn't a computer's own: it isn't recorded, "
                      "and nothing connects to it") from None


def said(a, text, cap=64):
    """What the provider said (an instance's name or mark), fit to go into a message here."""
    scrub = getattr(a.api, "scrub", None)
    return scrub(text, cap) if callable(scrub) else str(text)[:cap]


def owned(a, iid, name, op, why="journaled"):
    """THE check before anything here deletes, stops, starts or forgets an instance (a failed build's clean-up and
    --keep, a create's recovery of an unfinished one, vm delete, start, stop, cloud teardown): the instance read now
    by its own id, never taken from a listing's row, must carry computer `name` and operation `op`, as this Mac
    recorded them. Returns it, or None when it's gone. Anything else raises NotOwned: nothing is acted on, and the
    record (the journal, the registry of unresolved launches) stays."""
    label, thing = a.manifest["label"], getattr(a, "thing", "instance")
    if not isinstance(op, str) or not op:
        raise NotOwned(f"{name}'s record names no operation for {label}'s {thing} {iid}, so nothing here can tell it's "
                       "the one this Mac made: nothing was deleted or stopped, and the record stays")
    cur = a.api.instance(iid)
    if cur is None:
        return None
    if cur.get("name") != name or cur.get("op") != op:
        raise NotOwned(f"{label}'s {thing} {iid}, {why} by {name}'s operation {op[:12]}, is now marked for "
                       f"{said(a, cur.get('name'))!r}'s operation {said(a, str(cur.get('op') or 'none')[:12])}: nothing was "
                       f"deleted or stopped, and the record stays. Look at it: {look_for(a, name, op)}")
    return cur


def owned_all(a, ids, name, op, why="journaled"):
    """owned() for every candidate (the ids journaled, a listing's rows), all of them checked before any is acted on:
    {id: instance} of those that are there."""
    out = {}
    for iid in dict.fromkeys(i for i in ids if i):
        cur = owned(a, iid, name, op, why)
        if cur is not None:
            out[iid] = cur
    return out


def reconcile(s, st, a, op):
    """What operation `op` launched: the instances it journaled, each asked for by its own id (never inferred from a
    listing, which can lag behind or miss what was just made), and any its mark shows in the provider's listing, each
    of those read again by its own id too (a listing's row is only a candidate: owned). Returns ({id: instance},
    unresolved). unresolved: its launch was sent, and nothing shows what it made even after looking again, whether no
    answer named it or no read has shown the one an answer named: a server may exist, and bill. A read that fails, an
    instance that doesn't carry this computer's name and this operation now, or a journaled one that a read did show and
    that isn't found where nothing shows it was made (gone_here: CantTell), raises: nothing is assumed, and nothing is
    acted on."""
    name = s["VM_NAME"]
    mine = st.get("op") == op or st.get("launching") == op
    recorded = [x for x in dict.fromkeys((st.get("instance"), st.get("made_instance"))) if x] if mine else []
    found = {}

    def look():
        found.update(owned_all(a, recorded, name, op, "journaled"))
        rows = [i["id"] for i in a.api.instances(name, op=op) if i["id"] not in found]
        found.update(owned_all(a, rows, name, op, "listed for"))
    look()
    # (one this Mac saw end was made by a launch without an answer: note_ended)
    lost = (st.get("launching") == op and st.get("launch_state") == "sent"
            and not any(i in (st.get("ended") or []) for i in recorded))
    for looks in range(LOST_LAUNCH_LOOKS + 1 if lost else 0):
        if looks:
            time.sleep(LOST_LAUNCH_GAP_S)
            look()
        lost = not found and not any(shown_ended(a, i) for i in recorded)
        if not lost:
            break
    missing = [i for i in recorded if i not in found]
    if missing and not found and not lost and not gone_here(s, st, a, missing[0]):
        raise cant_tell(s, a, missing[0])
    return found, lost


def look_for(a, name, op):
    """Where the person looks for what operation `op` may have made: the provider's console and API, exactly."""
    return a.look_for(name, op) if hasattr(a, "look_for") else f"metacomputer cloud status {a.name}"


def unresolved_words(s, a, op, iid=None):
    """What's said of a launch that couldn't be settled (reconcile): it got no answer, or it was answered with server
    `iid`, which no read has shown."""
    name, label = s["VM_NAME"], a.manifest["label"]
    what = (f"was answered by {label} with {getattr(a, 'thing', 'instance')} {iid}, which doesn't show there yet (with "
            f"these credentials): it may still come up, and bill" if iid else
            f"got no answer from {label}, and no server from it shows there yet: one may exist, and bill, that nothing "
            f"here can name")
    return (f"{name}'s launch (operation {op}) {what}. Look for it: {look_for(a, name, op)} (or metacomputer cloud "
            f"status {a.name}); once it shows, metacomputer vm delete {name} (or another build) deletes it.")


UNRESOLVED_FILE = "unresolved-launches.json"   # beside every computer's runtime folder: vm delete never removes it


def unresolved_dir():
    return os.path.join(LAB, ".run-vms")


def unresolved_launches():
    """Launches whose answer was lost and that showed nowhere when their computer was deleted anyway (vm delete
    --checked-provider), and servers let go of there because nothing could tell whether they were gone (let_go):
    [{provider, computer, op, since, look, instance (its id, where one was recorded), made_in (whose account it was
    made in, where its record says), region (at a provider asked one region at a time), ended (the ids of its servers a
    teardown went on to delete, until it's done with the rest)}]. Kept until a teardown finds
    and deletes what they made, or the person forgets one by its operation (cloud teardown PROVIDER --forget OP)."""
    d = read_state(unresolved_dir(), UNRESOLVED_FILE)
    return [e for e in d.get("launches") or [] if isinstance(e, dict) and OP_RE.fullmatch(str(e.get("op") or ""))]


REGISTRY_LOCK = "unresolved-launches"        # one lock for the registry, whichever provider or computer changes it


def update_unresolved(change):
    """The registry's only writer: read, changed (`change`: entries -> entries) and written again under one lock that
    every process of this account's takes for it, so two changes at once (two vm deletes, a teardown and a vm delete)
    never lose each other's. Returns what it wrote."""
    with mac_lock(REGISTRY_LOCK):
        entries = change(unresolved_launches())
        write_state(unresolved_dir(), {"launches": entries}, UNRESOLVED_FILE)
        return entries


def forget_parts(a, computer, op):
    """What an unresolved launch's operation made besides its server (its firewall, its key), deleted once the launch
    is settled: by the operation's mark, never by the computer's name (its record here is gone already)."""
    if hasattr(a.api, "nsgs_of_op"):
        for g in a.api.nsgs_of_op(computer, op):
            delete_group(a, g, computer, op)
        delete_op_leftovers(a, computer, op)
        for k in (a.api.keys_of_op(computer, op) if hasattr(a.api, "keys_of_op") else ()):
            a.api.delete_key_by_id(k, computer)


def delete_group(a, gid, name, op):
    """Deletes the security group (firewall) `gid` of computer `name`'s operation `op`: only while, read by its id, it's
    marked for that computer and that operation."""
    return a.api.delete_nsg_by_id(gid, name, op)


def delete_op_leftovers(a, name, op):
    """What operation `op` made with its security group besides it, where the provider's API makes such parts (its
    `delete_parts`: a subnet and a network ACL), by the operation's tags: deleted whether or not the group is still there
    (one whose group went by hand, or whose create answer was lost, would be left otherwise)."""
    if hasattr(a.api, "delete_parts"):
        a.api.delete_parts(name, op)


def parts_show(a, e):
    """Whether something unresolved launch `e` made besides its server is found with these credentials, by its operation's
    mark (its firewall, its key): then a server of it that isn't found is gone, not in another account."""
    looks = (getattr(a.api, n, None) for n in ("nsgs_of_op", "keys_of_op"))
    return any(look(e["computer"], e["op"]) for look in looks if look)


def by_its_id(a, e):
    """The id of the server that unresolved launch `e` was answered with, in a list, while that server is there and carries
    the launch's marks: it can be in no listing yet. One marked for something else since isn't this launch's to delete,
    nor one that the provider's adapter leaves alone: the launch stays listed. A look that fails raises: it says nothing."""
    with contextlib.suppress(LeftAlone):
        cur = a.api.instance(e["instance"]) if e.get("instance") else None
        if cur is not None and (cur.get("name"), cur.get("op")) == (e["computer"], e["op"]):
            return [e["instance"]]
    return []


def remember_unresolved(s, a, op, iid=None):
    entry = {"provider": a.name, "computer": s["VM_NAME"], "op": op, "since": now(), "look": look_for(a, s["VM_NAME"], op)}
    if iid:
        entry["instance"] = iid
    # Whose account it was made in, as the computer's record says (never this command's own, if it doesn't say).
    st = a.states.get(s["VM_NAME"]) or {}
    entry.update({k: v for k, v in (("made_in", recorded_account(st)), ("account", st.get("account"))) if v})
    if getattr(a, "REGIONAL_API", False):
        # A provider whose API answers for one region at a time: where it was made, so it's looked for there again
        # (cloud teardown), whatever region a later command works in.
        entry["region"] = a.api_region()
    update_unresolved(lambda entries: [e for e in entries if e.get("op") != op] + [entry])


def where_launched(a, e, forget):
    """The adapter that looks where unresolved launch `e` was made. A provider whose API answers for one region at a
    time (its adapter's REGIONAL_API) looks in the region the entry recorded (in_region), never only in the command's.
    An older entry with no region is looked for in the command's region; forgetting one (`forget`) is refused unless the
    command named that region itself (region_stated), so the region checked is the one the person chose."""
    if not getattr(a, "REGIONAL_API", False):
        return a
    if e.get("region"):
        return a.in_region(e["region"])
    if forget and not a.region_stated():
        raise Refused(f"the record of operation {e['op']} ({e['computer']}) names no region (an older one), so nothing "
                      f"here can tell where its launch was made, and {a.manifest['label']} is asked one region at a "
                      f"time: nothing was forgotten. Name the region its computer was in (its REGION setting) with "
                      f"{a.REGION_FROM} and run this again: {a.REGION_FROM}=REGION metacomputer cloud teardown {a.name} "
                      f"--forget {e['op']} (it's looked for there first)")
    return a


def delete_op_parts(s, st, a, op, others):
    """The firewall (security group), first-boot key and network operation `op` made: by the ids it journaled as it
    made them, and by its mark (one whose create answer was lost), under the network lock creates and `cloud
    setup|teardown` take: never whichever group or network exists now (one made since is someone else's). A record
    from before ids were kept (True) deletes nothing. What costs nothing and can't be deleted is said, not failed.
    Returns the ids of those it deleted, or None when not every one of them could be looked for and deleted."""
    made_nsg, made_net, made_key = st.get("made_nsg"), st.get("made_network"), st.get("made_key")
    name, gone = s["VM_NAME"], []
    try:
        with network_lock(a.name):
            groups = [made_nsg] if isinstance(made_nsg, str) else []
            keys = [made_key] if isinstance(made_key, str) else []
            if hasattr(a.api, "nsgs_of_op"):
                groups += [g for g in a.api.nsgs_of_op(name, op) if g not in groups]
            if hasattr(a.api, "keys_of_op"):
                keys += [k for k in a.api.keys_of_op(name, op) if k not in keys]
            for g in groups:
                if not others and delete_group(a, g, name, op):
                    gone.append(g)
                    print(f"deleted the security group (firewall) this build made ({a.manifest['label']})",
                          file=sys.stderr)
            if not others:
                delete_op_leftovers(a, name, op)
            for k in keys:              # its first-boot key: needed only to make the server
                if a.api.delete_key_by_id(k, name):
                    gone.append(k)
                    print(f"deleted the SSH key this build gave {a.manifest['label']}", file=sys.stderr)
            if isinstance(made_net, str) and not a.api.instances() and a.api.delete_network_by_id(made_net):
                gone.append(made_net)
                print(f"deleted the network this build made at {a.manifest['label']} (nothing uses it now)",
                      file=sys.stderr)
    except Exception as e:  # noqa: BLE001  (nothing billed is left: say so, don't fail)
        print(f"what this build made of metacomputer's network, firewall or key wasn't all deleted ({no_creds(e)}); it costs "
              f"nothing: metacomputer cloud status {a.name} lists it, metacomputer vm delete {name} deletes it",
              file=sys.stderr)
        return None
    return gone


def marked_for(who, name, op):
    """Whether a firewall's marks, as its API's nsg_owner read them now (`who`; None: it isn't there), are computer
    `name`'s and operation `op`'s (or that one's first digits, where the provider keeps only those)."""
    comp, mark = who or (None, None)
    return comp == name and bool(mark) and op.startswith(str(mark))


def put_firewall_on(s, st, a):
    """A kept instance's firewall, put on it where the provider does that after the launch (its API's attach_firewall): a
    launch that never finished here never got that far. Only while it's still marked for this computer and operation, as
    before any change to one (check_firewall). An instance whose firewall can't be put on it is stopped all the same:
    said."""
    if not hasattr(a.api, "attach_firewall"):
        return
    name, label, fw = s["VM_NAME"], a.manifest["label"], st["nsg"]
    do = f"Before you start it, apply firewall {fw} to it in {label}'s console, or delete it"
    try:
        if fw in (a.api.instance_nsgs(st["instance"], [fw]) or ()):
            return      # on it already: it came with the launch
        if marked_for(a.api.nsg_owner(fw), name, st["op"]):
            a.api.attach_firewall(fw, st["instance"], name, st["op"])
            return
        why, do = f"firewall {fw} isn't there any more, or is marked for something else now", "Delete it"
    except Exception as e:  # noqa: BLE001  (whatever it was, the instance is still to be stopped)
        why = no_creds(e)
    print(f"metacomputer: {name}'s own firewall couldn't be put on it at {label} ({why}): nothing outside {name} holds what "
          f"goes in or out of it. {do}: metacomputer vm delete {name}", file=sys.stderr)


def cmd_abort(s, args):
    """A failed build's clean-up: deletes only what its own operation made (`--op`, the tag its launch carried and
    the journal kept): its instances, found by the ids it journaled (each read by id) and by its mark, then the
    computer's security group, key and network only if that operation made them and nothing else uses them. An
    instance it didn't make, of this name or any other, is never touched. A launch that nothing shows yet, answered or
    not, leaves the journal as it is, says so and fails (exit 3): never "nothing is left"; so does one whose instance
    isn't found where nothing shows it was made (reconcile: CantTell). --keep stops this operation's instance instead
    (its disk stays)."""
    op = args.op
    if not OP_RE.fullmatch(op or ""):
        raise Refused("--op must be 32 hex digits")
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st, asks="account")
    if a.manifest["sleep_wake"]["kind"] == "none":
        return 0
    mine = st.get("op") == op or st.get("launching") == op
    if not mine:
        print(f"metacomputer: nothing of {s['VM_NAME']} was made by this build; nothing deleted", file=sys.stderr)
        return 0
    h = hooks_for(a.name, "abort")
    if h is not None:
        return h.abort(sys.modules[__name__], s, a, rd, st, op, args.keep)
    found, unresolved = reconcile(s, st, a, op)
    if unresolved:
        write_state(rd, dict(st, unresolved=now()))      # the journal stays, so the next try looks again
        print(f"metacomputer: {unresolved_words(s, a, op, st.get('made_instance'))} Its firewall and key are kept for it.",
              file=sys.stderr)
        return 3
    if args.keep:
        if found:
            # Recorded first, durably: this operation's instance, kept, with its firewall and key. A launch whose answer
            # was lost is only in the journal as `launching`; left so, the next try would take it for a lost launch and
            # delete it.
            finished = st.get("launching") != op
            st = {k: v for k, v in st.items() if k != "launching"}
            st.update(instance=next(iter(found)), op=op, kept=now(), provider=a.name)
            st = own_parts(st)
            write_state(rd, st)
            if st.get("nsg") and not finished:
                put_firewall_on(s, st, a)
        for iid, i in found.items():
            if i.get("state") not in ("STOPPED", "STOPPING"):
                a.api.action(iid, "STOP")
            a.api.wait_state(iid, "STOPPED", timeout=getattr(a, "STOP_WAIT_S", 1080))
        print("stopped" if found else "nothing to stop")
        return 0
    gone = []
    for iid, cur in found.items():
        end_instance(rd, a, iid, cur)
        gone.append(iid)
    if gone:
        print(f"deleted the {getattr(a, 'thing', 'instance')} this build made, and its disk ({a.manifest['label']})",
              file=sys.stderr)
    others = still_there(a, a.api.instances(s["VM_NAME"]), skip=gone)
    parts = dict(st)
    st = {k: v for k, v in st.items() if k not in ("instance", "launching", "host", "op", "made_instance",
                                                   "launch_state", "unresolved")}
    st["aborted"] = now()
    write_state(rd, st)
    deleted = delete_op_parts(s, parts, a, op, others)
    if deleted is not None:             # (what's left of it is where it was made: made_in stays then)
        write_state(rd, {k: v for k, v in st.items() if k != "made_in" and v not in deleted})
    if others:
        print(f"left alone: {len(others)} instance(s) of {s['VM_NAME']} this build didn't make "
              f"(metacomputer cloud status {a.name})", file=sys.stderr)
    return 0


def guest_up(s, st, tries=3, wait=5.0):
    """Whether the computer's SSH answers (a few tries: a busy guest can be slow); None when it can't be told
    (a provider's tunnel, or no address on record to ask it at)."""
    try:
        ep = transport.endpoint(s, {"host": st.get("host")} if st.get("host") else None)
    except AdapterError:
        return None
    if ep["proxy"] is not None:
        return None
    for i in range(tries):
        if probe_once(ep["host"], ep["port"], 4.0):
            return True
        if i + 1 < tries:
            time.sleep(wait)
    return False


def probe_once(host, port, timeout):
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout) as c:
            c.settimeout(timeout)
            return c.recv(4).startswith(b"SSH-")
    except OSError:
        return False


def check_recorded(s, st, a):
    """Before a start or a stop: the computer's recorded instance still carries its name and its operation (owned). One
    that isn't found is only called gone where it was made (gone_here), else CantTell; a computer that answers for
    itself (ANSWERS_ITSELF) says that whatever the credentials are."""
    if stop_start(a) and st.get("instance"):
        cur = owned(a, st["instance"], s["VM_NAME"], st.get("op"), "recorded")
        if cur is None and not getattr(a, "ANSWERS_ITSELF", False) and not gone_here(s, st, a, st["instance"]):
            raise cant_tell(s, a, st["instance"])


def check_firewall(s, st, a):
    """Before any rule outside the computer changes (net egress, the resolver's exception): its recorded instance is
    still its (owned: name and operation), and the firewall is the one recorded for it, read by its own id, marked now
    for this computer and this operation (its labels, or its name's operation part, where the provider has one), and on
    it: the rules of one that was taken off hold nothing. NotOwned otherwise: no rule is changed."""
    if not stop_start(a) or not st.get("instance"):
        return
    st, name, op = own_parts(st), s["VM_NAME"], st.get("op")
    owned(a, st["instance"], name, op, "recorded")
    if not hasattr(a.api, "nsg_owner"):
        return
    label, fw = a.manifest["label"], st.get("nsg")
    if not fw:
        raise NotOwned(f"{name}'s record names no firewall of its own at {label}: no rule was changed")
    who = a.api.nsg_owner(fw)
    if who is None:
        raise NotOwned(f"{name}'s firewall {fw} isn't found at {label} with these credentials: no rule was changed. If "
                       f"they're the ones {name} was made with, its firewall was deleted there: delete {name} and make "
                       f"it again (metacomputer --vm {name} status)")
    comp, mark = who
    if comp == name and not mark:
        raise NotOwned(f"{name}'s firewall {fw} at {label} was made by an earlier version of metacomputer and carries no "
                       f"operation, so nothing here can tell it's still this computer's: no rule was changed (delete "
                       f"it and make it again: metacomputer vm delete {name})")
    if not marked_for(who, name, op):
        raise NotOwned(f"{label}'s firewall {fw}, recorded for {name}'s operation {op[:12]}, is now marked for "
                       f"{said(a, comp)!r}'s operation {said(a, str(mark or 'none')[:12])}: no rule was changed, and the "
                       f"record stays. Look at it: {look_for(a, name, op)}")
    if fw not in (a.api.instance_nsgs(st["instance"], [fw]) or ()):
        raise NotOwned(f"{name}'s own firewall {fw} isn't on it at {label}, so its rules hold nothing there: no rule was "
                       f"changed. Put it back on it in {label}'s console, or delete {name} (metacomputer vm delete {name}) "
                       "and make it again")


def cmd_wake(s, args):
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st)
    h = hooks_for(a.name, "wake")
    if h is not None:
        # A provider whose start is more than its API's (a session started, then what the computer needs started in
        # it, then the provider's own transport): its hook, which checks the record first as below.
        return h.wake(sys.modules[__name__], s, a, rd, st)
    check_recorded(s, st, a)
    up = None
    if stop_start(a) and a.status(s["VM_NAME"]).get("provider_state") == "RUNNING":
        up = guest_up(s, st)
        if up is False and getattr(a, "CONSOLE_POWEROFF", False):
            print(f"metacomputer: {s['VM_NAME']} runs at {a.manifest['label']} but doesn't answer: checking its "
                  "console for a power-off", file=sys.stderr)
    out = a.wake(s["VM_NAME"], guest_up=up) if stop_start(a) else a.wake(s["VM_NAME"])
    if out.get("woke_in_s") is not None:
        print(f"answered in {out['woke_in_s']} s", file=sys.stderr)
    if out.get("host") and out["host"] != st.get("host"):
        st["host"] = given_address(a, s["VM_NAME"], out["host"])
        write_state(rd, st)
    st["woken"] = now()
    write_state(rd, st)
    print(out.get("state", "?"))
    return 0


def say_stopped(name, state, where):
    """What a stop leaves, printed: the state the computer has now, as its provider (or its host) says it after the stop.
    Refused unless that's stopped (or gone, or asleep, for one that sleeps by itself): a stop that was taken isn't a
    computer that stopped."""
    if state in ("stopped", "asleep", "absent"):
        print(state)
        return
    at = {"awake": "still running", "starting": "still starting", "stopping": "still stopping"}.get(state)
    raise Refused((f"{name} hasn't stopped: {where} says it's {at}" if at else
                   f"whether {name} stopped can't be told: {where} didn't say what state it's in")
                  + f". See metacomputer --vm {name} status; metacomputer --vm {name} stop --force powers it off at once")


def cmd_sleep(s, args):
    st = read_state(run_dir(s))
    a = adapter_for(s, st)
    check_recorded(s, st, a)
    if stop_start(a) and getattr(a, "SOFT_STOP", "api") == "guest" and not args.force:
        # The provider can't ask the guest to shut down: the CLI asked it over SSH (--asked). Only the provider's own
        # state can then say it's off; SSH going quiet proves nothing, and nothing is halted on it (adapter.sleep).
        if not args.asked:
            raise Refused(f"{a.manifest['label']} has no call that asks the guest to shut down: metacomputer --vm "
                          f"{s['VM_NAME']} stop asks it over SSH first (or stop --force halts it at once)")
        out = a.sleep(s["VM_NAME"], guest_up=None, force=False, asked=True)
    elif stop_start(a):
        out = a.sleep(s["VM_NAME"], guest_up=guest_up(s, st, tries=2), force=args.force)
    else:
        out = a.sleep(s["VM_NAME"])
    say_stopped(s["VM_NAME"], out.get("state"), a.manifest["label"])
    return 0


def cmd_delete(s, args):
    """vm delete's part at the provider: the computer's instance, with what was made for it, and then its record here.
    A server that isn't found is taken for gone only where it was made (gone_here). Where nothing can tell, nothing is
    deleted, there or here, unless the person has looked and says so (--checked-provider: let_go)."""
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st, asks="account")
    if a.manifest["sleep_wake"]["kind"] == "none":
        print("nothing to delete at the provider: it's your own server", file=sys.stderr)
        return 0
    h = hooks_for(a.name, "delete")
    if h is not None:
        return h.delete(sys.modules[__name__], s, a, rd, st, args)
    unresolved_op = None
    name, label, thing = s["VM_NAME"], a.manifest["label"], getattr(a, "thing", "instance")
    # What this deletes is decided, and checked, before anything is deleted: each instance read by its own id must
    # carry this computer's name and the operation recorded for it (owned), and one of its name that this Mac didn't
    # make (another operation's) stops it here, with nothing deleted and the record kept.
    targets, recorded = {}, None
    if st.get("instance"):
        recorded = owned(a, st["instance"], name, st.get("op"), "recorded")
        if recorded is None and not gone_here(s, st, a, st["instance"]):
            if not getattr(args, "checked_provider", False):
                raise cant_tell(s, a, st["instance"])
            return let_go(s, a, rd, st, st["instance"])
    elif st.get("launching"):
        # An operation that never finished: what it launched, by its journaled ids and its mark.
        try:
            found, unresolved = reconcile(s, st, a, st["launching"])
        except CantTell:
            if not getattr(args, "checked_provider", False):
                raise
            return let_go(s, a, rd, st, st.get("made_instance"))
        targets.update(found)
        if unresolved:
            # Never forgotten silently: refused (the journal stays) until the person says they've looked; then the
            # operation stays listed by `cloud status`, with where to look.
            if not getattr(args, "checked_provider", False):
                write_state(rd, dict(st, unresolved=now()))
                raise Refused(f"{unresolved_words(s, a, st['launching'], st.get('made_instance'))} Nothing was deleted "
                              f"and its record stays. "
                              f"Once you've looked: metacomputer vm delete {name} --checked-provider, in your own "
                              f"terminal (its operation stays listed by metacomputer cloud status {a.name})")
            unresolved_op = st["launching"]
    ops = {o for o in (st.get("op"), st.get("launching")) if o}
    foreign = []
    for i in a.api.instances(name):
        if i["id"] in targets or i["id"] == st.get("instance"):
            continue
        cur = a.api.instance(i["id"])           # a listing's row is only a candidate: read by its id
        if cur is None or cur.get("name") != name:
            continue
        if cur.get("op") in ops:
            targets.update(owned_all(a, [i["id"]], name, cur["op"], "listed for"))
        else:
            foreign.append(cur)
    if foreign:
        which = ", ".join(f"{c['id']} (operation {said(a, str(c.get('op') or 'none')[:12])})" for c in foreign)
        raise NotOwned(f"{label} has {len(foreign)} {thing}(s) named for {name} that this Mac's record of it didn't "
                       f"make ({which}): "
                       f"nothing was deleted, and the record stays. If one is yours (a build whose record was lost), "
                       f"delete it at {label} ({look_for(a, name, foreign[0].get('op') or '')}), then metacomputer vm "
                       f"delete {name} again")
    if unresolved_op is not None:
        iid = st.get("made_instance")
        remember_unresolved(s, a, unresolved_op, iid)
        print(f"metacomputer: warning: {unresolved_words(s, a, unresolved_op, iid)} You said you've checked: this "
              f"Mac's settings and records go, and operation {unresolved_op} stays listed by metacomputer cloud "
              f"status {a.name}, with its firewall and key kept for it, until a teardown finds and deletes what it "
              f"made (or cloud teardown {a.name} --forget {unresolved_op}, in your own terminal).", file=sys.stderr)
    for iid, cur in targets.items():    # first, so the recorded one's delete finds nothing of theirs in use
        print(f"deleting an instance an unfinished build of {name} launched", file=sys.stderr)
        end_instance(rd, a, iid, cur)
    if recorded is not None:
        end_instance(rd, a, st["instance"], recorded)
    if st.get("instance"):
        a.delete(name)          # what was made for the recorded one: its firewall and its key
        print(f"deleted the {thing} and its disk ({label})" if recorded is not None else
              f"its {thing} was gone already at {label}", file=sys.stderr)
    if unresolved_op is None and not st.get("instance"):
        # Only the firewalls and keys its record names (the ids it recorded, and the marks of the operations this Mac
        # started for it), each read by its id: never one found by its name (another Mac's computer of the same name, or
        # one being made, is left as it is). delete() did it with a recorded instance: never twice.
        a.delete_groups(name, st)
    # else: the firewall and key a server that may exist would be using stay, with the record (cloud teardown)
    left = still_there(a, a.api.instances(s["VM_NAME"]))
    if left:
        raise Refused(f"{a.manifest['label']} still has an instance for {s['VM_NAME']}: {left}")
    st = {k: v for k, v in st.items() if k not in ("instance", "launching", "made_in", "ended")}
    st["deleted"] = now()
    write_state(rd, st)
    if args.network_too:
        # Under the lock creates make the network with: never while another computer is being made (its group is
        # there before its instance) or has an instance.
        try:
            with network_lock(a.name):
                if not a.api.instances() and not a.api.nsg_names() and a.api.delete_network():
                    print(f"deleted metacomputer's network at {a.manifest['label']} (no computer uses it now)",
                          file=sys.stderr)
        except Exception as e:  # the instance is gone; a network left over costs nothing (say so, don't fail)
            print(f"{s['VM_NAME']}'s instance is deleted, but metacomputer's network wasn't ({no_creds(e)}); a network costs "
                  f"nothing at {a.manifest['label']}: {cloud_command(a, 'teardown')} deletes it", file=sys.stderr)
    return 0


def cmd_status(s, args):
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st, asks=None if args.offline else "computer")
    if a.manifest["sleep_wake"]["kind"] == "none":
        out = {"name": s["VM_NAME"], "place": a.manifest["place"], "state": "unknown",
               "host": s.get("SSH_HOST"), "note": "your own server: metacomputer reaches it over SSH"}
    elif args.offline:
        out = {"name": s["VM_NAME"], "place": a.manifest["place"], "state": None, "host": st.get("host"),
               "note": "its provider was not asked (no credentials in this command)"}
    else:
        out = told(s, st, a, a.status(s["VM_NAME"]))
        if out.get("host") and out["host"] != st.get("host"):
            try:
                out["host"] = st["host"] = given_address(a, s["VM_NAME"], out["host"])
                write_state(rd, st)
            except Refused as e:
                out.update(host=None, note=str(e))
        out["host"] = out.get("host") or st.get("host")
        if out.get("provider_state") == "RUNNING" and guest_up(s, st, tries=1) is False:
            if getattr(a, "CONSOLE_POWEROFF", False):
                note = ("it doesn't answer: if it powered itself off (unused for IDLE_STOP minutes), the provider "
                        "still counts it as running, and bills a billed size, until metacomputer stop (start does it "
                        "when its console shows the power-off)")
            elif getattr(a, "SEES_GUEST_POWEROFF", True):
                note = (f"it doesn't answer, though {a.manifest['label']} says it runs: it may be starting, busy "
                        "or cut off")
            else:
                note = (f"it doesn't answer, though {a.manifest['label']} says it runs: {a.manifest['label']} "
                        "doesn't see a guest that powered itself off (the idle stop does that), so it may be off; "
                        f"or busy or cut off. To restart it: metacomputer --vm {s['VM_NAME']} stop --force, then start")
            out["note"] = "; ".join(x for x in (out.get("note"), note) if x)
    if makes(a):
        out["billing"] = a.manifest["billing"]["note"]
    out.update(provider=a.name, where=a.manifest["label"], size=s.get("SIZE") or st.get("size"),
               arch=st.get("arch") or s.get("GUEST_ARCH"), egress=s.get("EGRESS") or "internet",
               idle_stop=s.get("IDLE_STOP") or ("off" if a.manifest["sleep_wake"]["kind"] == "none" else "15"))
    if a.manifest["sleep_wake"]["kind"] == "auto-sleep":
        out["idle_stop"] = "n/a: it sleeps by itself about 10 s after nothing is connected"
        out["arch"] = out.get("arch") or "x86_64"
    if not a.manifest["input"]["background"]:
        out["input"] = "foreground only: " + a.manifest["input"]["note"]
    if args.json:
        print(json.dumps(out, sort_keys=True))
    else:
        for k in ("where", "state", "host", "size", "arch", "egress", "idle_stop", "input", "billing"):
            if out.get(k) is not None:
                print(f"{k}: {escape_for_terminal(out[k])}")
    return 0


def cmd_state(s, args):
    try:
        st = read_state(run_dir(s))
        a = adapter_for(s, st)
        if a.manifest["sleep_wake"]["kind"] == "none":
            print("unknown")
            return 0
        print(told(s, st, a, a.status(s["VM_NAME"])).get("state", "unknown"))
    except (AdapterError, Refused):
        print("unknown")
    return 0


def cmd_rates(s, args):
    a = adapter_for(s, read_state(run_dir(s)), asks=None)
    r = a.rates(s.get("SIZE") or None) if makes(a) else a.rates()
    asleep = "asleep" if a.manifest["sleep_wake"]["kind"] == "auto-sleep" else "stopped"
    print(json.dumps(r) if args.json else f"${r['awake_per_hour']}/h awake, ${r['asleep_per_hour']:.6f}/h {asleep}: {r['note']}")
    return 0


def cmd_resolvers(s, args):
    """The DNS resolver let through a computer's firewall at a provider whose resolver is on its private network
    (RESOLVER_EXCEPTION): exactly that, port 53. --first-boot --set ADDRESS...: what the computer named at its first
    boot (the build reads it before anything but its first-boot program and bootstrap has run in it), each checked to
    be the provider's own resolver for its network, and pinned: taken once, never again. --pinned: the pinned ones (a build
    that sets the computer up again, and `net egress`, never read the computer). With none pinned, or none named at the
    first boot (its list is still empty), the provider's documented resolver. Prints them (or "none")."""
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st)
    if not getattr(a, "RESOLVER_EXCEPTION", False):
        print("none")
        return 0
    if args.first_boot == args.pinned:
        raise Refused("resolvers: --first-boot --set ADDRESS... (once, at its first boot) or --pinned")
    if args.first_boot and st.get("resolvers") is not None:
        raise Refused(f"{s['VM_NAME']}'s resolver was pinned at its first boot; it's never read from the computer again "
                      f"(--pinned uses it)")
    check_firewall(s, st, a)
    named = " ".join(args.set or []).split()        # (the build gives the computer's whole list as one word)
    hosts = a.set_resolvers(s["VM_NAME"], named if args.first_boot and named else None)
    write_state(rd, dict(read_state(rd), resolvers=hosts))
    print(" ".join(hosts) or "none")
    return 0


def cmd_plan(s, args):
    """What the build and the CLI need to know, one KEY=VALUE per line: kind (made: a provider makes it; own: your
    server; provider: the provider's own first steps, providers/<name>/build.sh), arch (from the size, for a
    provider's; else GUEST_ARCH or "detect"), label, idle_stop, egress, outside (yes: the provider holds EGRESS outside
    the computer too), billing_stopped (what a stopped computer still bills: storage, full, unknown), soft_stop (api:
    the provider asks the guest to shut down; guest: the CLI asks it over SSH), provider (the adapter's name),
    resolvers, and how the guest is set up there: target (MCOMP_TARGET: remote, or the provider's own), systemd,
    cloud_init, guest_firewall (its own firewall is a layer there), keep_awake (a connection held open while it's set
    up: a computer that sleeps by itself)."""
    a = adapter_for(s, read_state(run_dir(s)), asks=None)
    made = makes(a)
    arch = "detect"
    common = (f"outside={'yes' if a.manifest['outside_egress']['enforced'] else 'no'}\n"
              f"billing_stopped={a.manifest['billing']['stopped']}\nsoft_stop={getattr(a, 'SOFT_STOP', 'api')}\n"
              f"provider={a.name}\nresolvers={'yes' if getattr(a, 'RESOLVER_EXCEPTION', False) else 'no'}")
    h = hooks_for(a.name, "plan")
    if h is not None:
        print(h.plan(sys.modules[__name__], s, a, common))
        return 0
    if made:
        arch = a.arch(s.get("SIZE") or None)
    elif s.get("GUEST_ARCH"):
        from cloud import ubuntu_vm
        arch = ubuntu_vm.check_arch(s["GUEST_ARCH"])
    idle = (s.get("IDLE_STOP") or "15").strip().lower() if made else "off"
    if idle not in ("off", "0") and not idle.isdigit():
        raise Refused(f"IDLE_STOP={idle}: minutes, or off")
    from cloud import ubuntu_vm
    print(f"kind={'made' if made else 'own'}\narch={arch}\nlabel={a.manifest['label']}\nidle_stop={idle}\n"
          f"egress={ubuntu_vm.check_egress(s.get('EGRESS'))}\n{common}\n"
          "target=remote\nsystemd=yes\ncloud_init=yes\nguest_firewall=yes\nkeep_awake=no")
    return 0


def cmd_key_lists(s, args):
    """The two accounts' key lists (lib/cloud/guest.py key_lists), into DIR: keys-guest and keys-admin."""
    ssh_dir = s["SSH_DIR"]
    guest, admin = cloud_guest.key_lists({k: key_text(ssh_dir, f"{k}.pub") for k in ("ops", "mcp", "view", "admin")})
    for name, body in (("keys-guest", guest), ("keys-admin", admin)):
        with open(os.path.join(args.dir, name), "w") as f:
            f.write(body)
    return 0


def cmd_user_data(s, args):
    sys.stdout.write(user_data(s))
    return 0


def cmd_after_first_boot(s, args):
    """The provider's own step once the computer's first boot has reported in (scripts/remote-build.sh runs it as soon
    as the computer's SSH answers, on every build of it): its adapter's after_first_boot, which turns off from outside
    what only the first boot needed (a provider whose first-boot data is served by its metadata service: that service),
    reads it back and says what it did ({WHAT: "off"}). Recorded in the computer's record (after_first_boot), checked
    against the recorded instance first (owned). Prints each WHAT: STATE, or "nothing" where the provider has no such
    step. Doing it again changes nothing."""
    rd = run_dir(s)
    st = read_state(rd)
    a = adapter_for(s, st)
    step = getattr(a, "after_first_boot", None)
    if step is None or not st.get("instance"):
        print("nothing")
        return 0
    check_recorded(s, st, a)
    out = step(s["VM_NAME"])
    write_state(rd, dict(read_state(rd), after_first_boot=dict(out, at=now())))
    print("\n".join(f"{k}: {v}" for k, v in sorted(out.items())) or "nothing")
    return 0


def cloud_command(a, what):
    """`metacomputer cloud WHAT PROVIDER` as the person types it to work where this adapter does: at a provider asked one
    region at a time it names the region, which may not be the one their own settings name."""
    region = f"{a.REGION_FROM}={a.api_region()} " if getattr(a, "REGIONAL_API", False) else ""
    return f"{region}metacomputer cloud {what} {a.name}"


def other_regions(a):
    """At a provider asked one region at a time: the regions, besides the one this command works in, that something
    recorded here was made in: a computer of this checkout's, a launch that stays listed, or what the provider's own hook
    keeps (regions_here). `cloud status` and `cloud teardown` cover them too, whatever region the command names. Returns
    (regions, what couldn't be read: it may name another)."""
    if not getattr(a, "REGIONAL_API", False):
        return [], []
    import labconfig
    found, unread = [e.get("region") for e in unresolved_launches() if e.get("provider") == a.name], []
    h = hooks_for(a.name, "regions_here")
    if h is not None:
        found += h.regions_here(sys.modules[__name__])
    try:
        comps = labconfig.computers(LAB)
    except Exception as e:      # noqa: BLE001
        comps = []
        unread.append(f"this checkout's computers' settings ({e})")
    for c in comps:
        if c["provider"] == a.name and c["run_dir"]:
            try:
                found.append(read_state(c["run_dir"]).get("region"))
            except Refused as e:
                unread.append(f"the record of {c['name']} ({e})")
    return sorted({r for r in found if isinstance(r, str) and r} - {a.api_region()}), unread


def not_asked(a, region, what, e):
    """A region (WHAT: why the command asks it) that couldn't be asked, as the answer has it: {region, error}. Said on
    standard error too."""
    print(f"metacomputer: {a.manifest['label']} couldn't be asked in {region}, {what} ({e}): what's there isn't known",
          file=sys.stderr)
    return {"region": region, "error": no_creds(str(e))}


def in_regions(a, regions, fn):
    """fn(an adapter working there) for each of these regions: [{region, ...}]. One that can't be asked says why (error),
    on standard error too, and stops none of the others."""
    rows = []
    for region in regions:
        try:
            rows.append(dict(fn(a.in_region(region)), region=region))
        except (AdapterError, Refused) as e:
            rows.append(not_asked(a, region, "where something recorded here was made", e))
    return rows


def own_region(a, regions, fn):
    """fn(a), in the region the command works in. When that one can't be asked and something is recorded in others
    (REGIONS), it's said as in_regions says one of them, so the command can still say what's there. With none recorded the
    error ends the command."""
    a.api               # without credentials: refused here, once, not for each region
    try:
        return fn(a)
    except (AdapterError, Refused) as e:
        if not regions:
            raise
        return not_asked(a, a.api_region(), "the region this command works in", e)


def what_is_there(a):
    """`cloud status`'s look at what metacomputer has at a provider (in the region the adapter works in)."""
    if hasattr(a.api, "inventory"):
        return {"instances": a.list(), **a.api.inventory()}
    return {"instances": a.list(), "network": a.api.network(), "boot_volumes": a.api.boot_volumes()}


def delete_shared(a):
    """`cloud teardown`'s last step, once no computer has it or is being made in it: the network computers share, and any
    first-boot keys left by a clean-up that didn't finish (no firewall is there without its server)."""
    out = {"network_deleted": a.api.delete_network()}
    if hasattr(a.api, "keys"):
        gone = []
        for k in a.api.keys():
            m = re.fullmatch(r"metacomputer-(.+)-[0-9a-f]{12}", k.get("name") or "")
            if m and a.api.delete_key_by_id(k["id"], m.group(1)):
                gone.append(k["name"])
        out["keys_deleted"] = gone
    return out


def delete_shared_unused(a):
    """The same in another region than the command's, where a computer that's still there is no reason to refuse the
    command: what it uses stays, and it's named."""
    there = sorted({i["name"] for i in a.list()} | set(a.api.nsg_names()))
    if there:
        print(f"metacomputer: {a.manifest['label']} still has something of {', '.join(map(shown, there))} in "
              f"{a.api_region()}: its network there stays", file=sys.stderr)
        return {"network_deleted": False, "still_there": there}
    return delete_shared(a)


def teardown_stopped(a, regions, here):
    """`cloud teardown` when the region it works in can't be asked (HERE says why): nothing is deleted or forgotten in any,
    and what's in the others is listed as `cloud status` lists it, with the command for one alone. (its answer, the
    others')."""
    rest = in_regions(a, regions, what_is_there)
    can = [r["region"] for r in rest if "error" not in r]
    print("metacomputer: the teardown stopped there: nothing else was deleted or forgotten" + (
        f". To tear down {' or '.join(can)} on its own now: "
        + " or ".join(cloud_command(a.in_region(r), "teardown") for r in can) if can else ""), file=sys.stderr)
    return {"provider": a.name, **here, "network_deleted": False, "unresolved_settled": [],
            "unresolved_left": [e["op"] for e in unresolved_launches() if e.get("provider") == a.name]}, rest


def cloud_answer(args, out, here, rest, unread):
    """Prints a `cloud` command's answer, with the other regions' (REST). Returns its exit status: 1 when one of them, or
    the command's own (HERE), couldn't be asked, or when something here that may name another couldn't be read."""
    if rest:
        out["other_regions"] = rest
    if unread:
        out["not_read"] = unread
        print(f"metacomputer: couldn't read {'; '.join(unread)}: if it names a region of its own, that one isn't covered "
              "here", file=sys.stderr)
    print(json.dumps(out, indent=None if args.json else 2, sort_keys=True, default=str))
    return 1 if unread or any("error" in r for r in (here, *rest)) else 0


def cmd_cloud(args):
    if args.provider not in cloud.ADAPTERS or args.provider in ("local-lume", "fake"):
        raise Refused(f"no provider called {args.provider} ({', '.join(sorted(cloud.providers().values()))})")
    h = hooks_for(args.provider, "cloud")
    if h is not None:
        return h.cloud(sys.modules[__name__], args)
    a = cloud.adapter(args.provider, **provider_kw(args.provider))
    regions, unread, rest, here = [], [], [], {}
    if args.action in ("status", "teardown"):
        regions, unread = other_regions(a)      # read before anything is settled: a record goes with what it names
    if args.action == "status":
        if a.name == "ubuntu-vm":
            out = {"provider": a.name, "note": "your own servers are listed by metacomputer list --on server"}
        else:
            here = own_region(a, regions, what_is_there)
            out = {"provider": a.name, **here,
                   "unresolved_launches": [e for e in unresolved_launches() if e.get("provider") == a.name]}
            rest = in_regions(a, regions, what_is_there)
        h = hooks_for(a.name, "status_extra")
        if h is not None:
            out.update(h.status_extra(sys.modules[__name__], a))
    elif args.action == "doctor":
        out = {"provider": a.name, "checks": a.doctor()}
    elif args.action == "setup":
        out = a.setup()
    else:   # teardown: the network, only when no computer of metacomputer's has it, or is being made in it
        if a.name == "ubuntu-vm":
            raise Refused("nothing to tear down for your own servers")
        # Under the lock a build makes the network and its computer's group with: a group without an instance yet
        # is a computer being made (or one whose setup was cut off), and the network stays for it.
        h = hooks_for(a.name, "teardown_extra")
        extra = h.teardown_extra(sys.modules[__name__], a, args) if h is not None else {}
        if regions:     # the region it works in answers, or nothing is deleted or forgotten: asked first
            here = own_region(a, regions, lambda x: {"instances": x.list(), "groups": x.api.nsg_names()})
            if "error" in here:
                out, rest = teardown_stopped(a, regions, here)
                return cloud_answer(args, {**out, **extra}, here, rest, unread)
        with network_lock(a.name):
            # Launches a vm delete left unresolved, first. What shows now under their mark is only a candidate: each
            # is read by its own id and must carry the entry's computer and operation (owned), all of them checked
            # before anything is deleted; any that doesn't stops the teardown, with nothing deleted and the registry
            # as it was. An entry goes once what it made is deleted, or when it's forgotten on purpose (--forget OP,
            # which nothing that shows under its mark lets happen). The registry is changed under its own lock
            # (update_unresolved), dropping only the entries settled here: one added meanwhile stays.
            mine = [e for e in unresolved_launches() if e.get("provider") == a.name]
            forget = getattr(args, "forget", None)
            if forget and extra.get("mac_host_records_forgotten"):
                forget = None       # a record the provider's own hook keeps (its Mac hosts'): forgotten there
            elif forget and not [e for e in mine if e["op"] == forget]:
                raise Refused(f"no unresolved launch of operation {forget} at {a.manifest['label']} "
                              f"(metacomputer cloud status {a.name} lists them): nothing was forgotten")
            # One made in another account, project or region than this command's settings say isn't looked for with
            # them: it stays listed, whatever they show.
            for e in list(mine):
                was = other_account(a.name, e)
                if was and e["op"] == forget:
                    raise Refused(f"operation {forget} ({e['computer']}) was launched with {account_words(was)}, and "
                                  f"this command has {'another' if len(was) == 1 else 'others'}: nothing was forgotten. "
                                  f"Set {' and '.join(was)} back to that, then run this again (it's looked for there "
                                  "first)")
                if was:
                    mine.remove(e)
                    print(f"metacomputer: operation {e['op']} ({e['computer']}) was launched with {account_words(was)}: "
                          f"it wasn't looked for with this command's, and stays listed. To look there: metacomputer "
                          f"cloud teardown {a.name} with that", file=sys.stderr)
            # Each is looked for where it was made (where_launched: its own region, at a provider asked one region at a
            # time), for the guard and the delete alike.
            plan, unasked = [], {}
            for e in mine:
                try:
                    ea = where_launched(a, e, forget == e["op"])
                    rows = [i["id"] for i in ea.api.instances(e["computer"], op=e["op"])] + by_its_id(ea, e)
                    shown = owned_all(ea, rows, e["computer"], e["op"], "listed for")
                    ended = not shown and (e.get("ended") and (same_account(a.name, e) or parts_show(ea, e))
                                           or e.get("instance") and shown_ended(ea, e["instance"]))
                except AdapterError as err:
                    if forget == e["op"] or e.get("region") not in regions:
                        raise
                    # Another region, which couldn't be asked now: the launch stays listed, the network there stays for
                    # it, and that region's row says why, even if it answers a moment later.
                    unasked[e["region"]] = not_asked(a, e["region"], f"where operation {e['op']} ({e['computer']}) was "
                                                     "launched, which stays listed", err)
                    continue
                there = [i for i, x in shown.items() if x.get("state") != "TERMINATED"]     # (one that ended can show on)
                if forget == e["op"] and there:
                    raise Refused(f"operation {e['op']} has {len(there)} {getattr(a, 'thing', 'instance')}(s) at "
                                  f"{a.manifest['label']}{' in ' + e['region'] if e.get('region') else ''} now "
                                  f"({', '.join(there)}): it isn't forgotten while one shows. "
                                  f"metacomputer cloud teardown {a.name} (without --forget) deletes it")
                if forget == e["op"] and not shown and not ended and not same_account(a.name, e):
                    print(f"metacomputer: warning: nothing of operation {forget} is found at {a.manifest['label']} "
                          f"with these credentials, so it's forgotten, as you asked. If they aren't for the account or "
                          f"project {e['computer']} was made in{' (' + e['account'] + ')' if e.get('account') else ''}, "
                          f"its {getattr(a, 'thing', 'instance')} may still be there, and bill", file=sys.stderr)
                if shown or ended or forget == e["op"]:
                    plan.append((e, ea, shown, ended))
            settled = []
            for e, ea, shown, ended in plan:
                if shown or ended and not e.get("ended"):       # first: a teardown cut off from here on is finished by the
                    ids = [*shown] or [e["instance"]]           # next, though these show nowhere
                    update_unresolved(lambda entries: [dict(x, ended=ids) if x.get("op") == e["op"] else x
                                                       for x in entries])
                for iid, x in shown.items():
                    if x.get("state") not in ("TERMINATING", "TERMINATED"):     # (a provider can refuse that for one that ended)
                        ea.api.terminate(iid)
                for iid in shown or e.get("ended") or ():
                    ea.api.wait_state(iid, "TERMINATED", timeout=900)       # read by its id until it's gone
                forget_parts(ea, e["computer"], e["op"])
                update_unresolved(lambda entries: [x for x in entries if x.get("op") != e["op"]])
                settled.append(e["op"])
            kept = [e for e in unresolved_launches() if e.get("provider") == a.name]
            left = a.list()
            if left:
                raise Refused(f"{a.manifest['label']} still has metacomputer's instances: "
                              f"{', '.join(i['name'] for i in left)} (metacomputer vm delete NAME first; for a Mac host "
                              "it made, metacomputer host remove NAME once no computer of yours is on it)")
            pending = a.api.nsg_names()
            if pending:
                raise Refused(f"a computer is being made in metacomputer's network at {a.manifest['label']} (its "
                              f"security group is there): {', '.join(sorted(pending))}. When its build has ended, or "
                              "if it was cut off: metacomputer vm delete NAME, then this again. A group no computer's "
                              "record on this Mac names (another Mac's, or one whose record is gone) "
                              f"is never deleted on its name: delete it in {a.manifest['label']}'s console "
                              f"({a.GROUPS_IN_CONSOLE}) once you know it's no one's")
            out = {"provider": a.name, **delete_shared(a), "unresolved_settled": settled,
                   "unresolved_left": [e["op"] for e in kept], **extra}
            if getattr(a, "REGIONAL_API", False):
                out["region"] = a.api_region()
            rest = [unasked.get(r) or in_regions(a, [r], delete_shared_unused)[0] for r in regions]
    return cloud_answer(args, out, here, rest, unread)


def cmd_target(args):
    """scripts/lib.sh ssh_base: the transport's options and destination, NUL-separated, from the values bash loaded
    (no second reading of the settings) and the provider's record (the address it gave)."""
    ep = target_endpoint(args)
    wrapper = WRAPPER
    h = transport_hooks(ep["transport"], "connect_wrapper")
    if h is not None:
        # A provider's tunnel: every connection goes to the computer's own, or none, checked now and again by the
        # ProxyCommand right before each connection's tunnel starts (lib/proxywrap.py --id), so arguments a caller
        # keeps (scripts/lib.sh keeps them for the rest of its command, the hub for its life) never reach one made
        # again under the name.
        wrapper = (*WRAPPER, *h.connect_wrapper(sys.modules[__name__], args, ep))
    out = transport.ssh_target(ep, args.user, wrapper=wrapper)
    sys.stdout.write("\0".join(out) + "\0")
    return 0


def transport_hooks(name, need):
    """The hooks of the provider whose transport `name` is (its manifest's transport), when it has `need`; else None."""
    prov = manifests.by_transport(name)
    return hooks_for(prov, need) if prov else None


def transport_settings(args):
    """The settings a provider's transport reads (--setting KEY=VALUE, each a name its manifest's transport_settings
    lists, given once): {KEY: VALUE}; Refused otherwise."""
    allowed, out = set(manifests.transport_settings()), {}
    for kv in getattr(args, "setting", None) or []:
        k, eq, v = kv.partition("=")
        if not eq or k not in allowed or k in out:
            raise Refused(f"--setting {k[:64]!r}: not a setting of a provider's transport, or given twice")
        out[k] = v
    return out


def setting(args, key):
    """One of the transport's settings (transport_settings), or "" when it wasn't given."""
    return transport_settings(args).get(key, "")


def target_endpoint(args):
    """The endpoint from the values bash loaded (target, tunnel, probe) and the provider's record."""
    state = read_state(args.run_dir) if args.run_dir else {}
    settings = {"VM_NAME": args.vm, "TRANSPORT": args.transport, "SSH_HOST": args.host, "SSH_HOST_PORT": args.port,
                **{k: "" for k in manifests.transport_settings()}, **transport_settings(args)}
    return transport.endpoint(settings, {"host": state.get("host")} if state.get("host") else None)


def cmd_tunnel(args):
    """What the vault's binding pins for a computer behind a provider's tunnel, as `metacomputer secrets bind` hands it
    to the vault, one argument a line: --tunnel PROGRAM and --tunnel-arg=ARG for each of its arguments (the program
    that carries its SSH: lib/cloud/transport.py endpoint's proxy), --tunnel-id ID (the provider's own id for it,
    recorded when it was made) and --tunnel-check-arg=ARG for each argument with which the same program asks the
    provider about it (an answer in JSON whose "id" must be that one). All of them together, from one look at the
    computer's own (its provider's tunnel hook checks it), each checked to be a word the vault takes, or nothing and
    a refusal: never a binding of the name as an address. Nothing for a computer reached straight over SSH. --program:
    only that program's path, from the computer's settings alone (lib/update.py: did an update change it?)."""
    ep = target_endpoint(args)
    if not ep["proxy"]:
        return 0
    if args.program:
        from hostkit import computer
        print(computer.VAULT_TUNNEL if ep["transport"] == "host" else ep["proxy"][0])
        return 0
    if ep["transport"] == "host":
        # A VM on a Mac host you control: the host agent's relay, and the host's own id for the VM (lib/hostkit).
        from hostkit import computer
        proxy, chk, tid = computer.tunnel(sys.modules[__name__], args, ep)
    else:
        h = transport_hooks(ep["transport"], "tunnel")
        if h is None:
            raise Refused(f"the {ep['transport']} transport gives the vault no provider id to check: nothing to bind")
        proxy, chk, tid = h.tunnel(sys.modules[__name__], args, ep)
    word = re.compile(r"[A-Za-z0-9._:/@=+_-]{1,200}")       # vault/Store.swift validTunnelArg
    if not (proxy and proxy[0].startswith("/") and all(word.fullmatch(x) for x in proxy)
            and len(chk) > 1 and chk[0] == proxy[0] and all(word.fullmatch(x) for x in chk)
            and isinstance(tid, str) and re.fullmatch(r"[A-Za-z0-9_-]{4,80}", tid)):
        raise Refused(f"{args.vm}'s tunnel, or the provider's id for it, isn't one the vault can pin: nothing to bind")
    out = ["--tunnel", proxy[0], *[f"--tunnel-arg={x}" for x in proxy[1:]], "--tunnel-id", tid,
           *[f"--tunnel-check-arg={x}" for x in chk[1:]]]
    sys.stdout.write("\n".join(out) + "\n")
    return 0


def cmd_probe(args):
    """Whether the computer's SSH port answers (a TCP connection, a few seconds at most): reachable or unreachable.
    A computer reached through its provider's tunnel can't be probed this way: unknown."""
    import socket
    try:
        ep = target_endpoint(args)
    except (AdapterError, Refused):     # a refusal (its settings) can't be told either
        print("unknown")
        return 0
    if ep["proxy"] is not None and ep["transport"] == "host":
        # A VM on a Mac host you control: its host's agent says (lib/hostkit), within the timeout or "unknown".
        from hostkit import computer
        print(computer.probe(args, ep))
        return 0
    if ep["proxy"] is not None:
        # A connection through a provider's tunnel would wake (and bill) a computer that sleeps: a provider's own API
        # may say asleep or awake instead, without waking it (its transport's probe hook); any other can't be told.
        h = transport_hooks(args.transport, "probe")
        print(h.probe(sys.modules[__name__], args, ep) if h is not None else "unknown")
        return 0
    try:
        with socket.create_connection((ep["host"], ep["port"]), timeout=args.timeout) as c:
            c.settimeout(args.timeout)
            ok = c.recv(4).startswith(b"SSH-")
    except OSError:
        ok = False
    print("reachable" if ok else "unreachable")
    return 0


def cmd_setup_done(s, args):
    """The build's end: this computer is set up, so the setup's exception to the network policy's rule (require_narrowing)
    is over for good."""
    rd = run_dir(s)
    st = read_state(rd)
    if not st.get("instance"):
        raise Refused(f"{s['VM_NAME']} has no instance on record")
    write_state(rd, dict(st, setup_done=now()))
    return 0


def cmd_egress(s, args):
    """EGRESS outside the computer (its provider's rules); the guest's own firewall is set over SSH by the CLI."""
    st = read_state(run_dir(s))
    a = adapter_for(s, st)
    if not a.manifest["outside_egress"]["enforced"]:
        print("none: nothing outside the computer enforces its egress here (only its own firewall)")
        return 0
    if args.set:
        h, net = hooks_for(a.name, "egress_check"), None
        if h is not None:
            import netpolicy
            net = netpolicy.Elsewhere(run_dir(s), s["VM_NAME"], st.get("instance"), a)
            net.read()                          # an allowlist of names may be in force there, and this ends it
            h.egress_check(sys.modules[__name__], s, a, st, args)
        check_firewall(s, st, a)

        def change():
            return a.apply_egress(s["VM_NAME"], args.set)
        out = net.change(change, ended=True, setup=args.setup) if net else change()
    else:
        out = a.egress(s["VM_NAME"])
    outside, why = out.get("outside") or "unknown", out.get("why")   # (why: when the adapter can tell)
    if why and args.set:            # what set it reads one word back
        print(f"metacomputer: {s['VM_NAME']}'s egress outside it reads back as {outside}: {why}", file=sys.stderr)
    print(f"{outside}: {escape_for_terminal(why)}" if why and not args.set else outside)
    return 0


def identity_text(s, st):
    """What the computer is: its provider's instance (or, for your own server, the setup that pinned it) and its
    pinned host key, hashed. The vault's binding of it must name the same; a computer deleted, or made again under
    the same name, has another."""
    import hashlib
    with open(os.path.join(s["SSH_DIR"], "known_hosts")) as f:
        line = next((ln.strip() for ln in f if ln.startswith(f"mcomp-{s['VM_NAME']} ")), "")
    if not line:
        raise Refused("its host key isn't pinned yet")
    basis = st.get("instance") or st.get("setup_id")
    if not basis:
        raise Refused("it has no instance or setup on record")
    return hashlib.sha256(f"{s['VM_NAME']}\0{basis}\0{line}".encode()).hexdigest()


def cmd_identity(s, args):
    rd = run_dir(s)
    st = read_state(rd)
    p = os.path.join(s["SSH_DIR"], "computer-id")
    if args.remove:
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
        return 0
    if not st.get("instance") and not st.get("setup_id"):
        import uuid
        st["setup_id"] = uuid.uuid4().hex        # your own server: this setup of it (vm delete forgets it)
        write_state(rd, st)
    ident = identity_text(s, st)
    fd, tmp = tempfile.mkstemp(prefix=".computer-id.", dir=s["SSH_DIR"])
    with os.fdopen(fd, "w") as f:
        f.write(ident + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    print(ident)
    return 0


def recordings_gone(s):
    """The computer was just put back to a checkpoint: its provider, or its Mac host, said so. It doesn't have the
    recordings it had any more, and that's noted at once, before a later step can fail (lib/recording.py vm_gone, as
    scripts/lib.sh recordings_gone does for a VM on this Mac). What it means for one that wasn't finished is said. A note
    that can't be made isn't the restore's failure."""
    import recording
    import secretmask
    try:
        words = recording.vm_gone(os.path.join(run_dir(s), secretmask.RECORDING_STATE), os.path.join(LAB, "recordings", "guest-runs"),
                                  {**os.environ, "MCOMP_VM_NAME": s["VM_NAME"]})
    except Exception as e:      # noqa: BLE001
        words = f"couldn't note that {s['VM_NAME']} doesn't have its recordings any more ({type(e).__name__})"
    if words:
        print(f"metacomputer: {words}", file=sys.stderr)


def provider_command(s, args):
    """A command only some providers have (exec, checkpoint, allow): run by the computer's provider's own hook
    (providers/<name>/remote.py COMMANDS), or refused, naming the providers that have it."""
    st = read_state(run_dir(s))
    a = adapter_for(s, st)
    h = hooks_for(a.name, "COMMANDS")
    if h is None or args.cmd not in h.COMMANDS:
        have = [n for n in cloud.registry.PROVIDERS if args.cmd in getattr(hooks_for(n, "COMMANDS"), "COMMANDS", {})]
        what = next((getattr(hooks_for(n), "COMMANDS")[args.cmd][0] for n in have), args.cmd)
        labels = manifests.labels_where(lambda m: m["name"] in have) or "no provider here"
        raise Refused(f"{what} is for a computer on {labels}; {s['VM_NAME']} is on {a.manifest['label']}")
    try:
        return h.COMMANDS[args.cmd][1](sys.modules[__name__], s, a, st, args)
    except AdapterError as e:
        if e.replaced:
            recordings_gone(s)
        raise


def cmd_missing(args):
    """Why a feature can't be done on this provider's computers (lib/cloud/capabilities.py's feature map)."""
    from cloud import capabilities
    cls = cloud.ADAPTERS.get(args.provider)
    if cls is None:
        raise Refused(f"no provider {args.provider}")
    feature = {"baseline": "reset", "checkpoints": "checkpoint"}.get(args.feature, args.feature)
    if feature not in capabilities.FEATURES:
        raise Refused(f"no feature {args.feature}")
    print(capabilities.missing(cls.manifest, feature) or "")
    return 0


VM_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")     # a computer's name (scripts/lib.sh mc_valid_vm_name)
# The subcommands that change a computer (its power, disks, checkpoints, network rules, what runs in it, or whether it
# exists), and the forms of the others that do: tests/acting.py's table names the same.
CHANGES = ("exec", "create", "wake", "sleep", "delete", "abort", "resolvers", "after-first-boot")


def changes_computer(a):
    if a.cmd in CHANGES:
        return True
    if a.cmd == "checkpoint":
        return a.action != "list"
    if a.cmd == "allow":
        return not a.show
    if a.cmd == "egress":
        return bool(a.set)
    return False


def shared_network_computers(a):
    """For `cloud setup PROVIDER` and `create --vm NAME`: this checkout's computers at that provider (config/vms/, by
    their PROVIDER) when its adapter's setup and creates rewrite a network they share; [] otherwise."""
    if not ((a.cmd == "cloud" and a.action == "setup") or a.cmd == "create" or (a.cmd == "mac-host" and a.action == "pick")):
        return []
    import labconfig
    try:
        comps = [c for c in labconfig.computers(LAB) if c["file"].startswith(os.path.join(LAB, "config", "vms") + os.sep)]
    except Exception as e:      # noqa: BLE001  (settings that can't be read: which computers share it can't be told)
        import handoff_gate
        handoff_gate.refuse(f"couldn't read this checkout's computers' settings ({e}), so the handoffs of the computers "
                            "that share the provider's network can't be checked; nothing was done")
    prov = a.provider if a.cmd in ("cloud", "mac-host") else next((c["provider"] for c in comps if c["name"] == a.vm), "")
    cls = cloud.ADAPTERS.get(prov)
    if not cls or not getattr(cls, "SHARED_NETWORK_CHANGES", False):
        return []
    return [c for c in comps if c["provider"] == prov or hosted_by(c, prov)]


def hosted_by(c, prov):
    """Whether computer c is a VM on a Mac host that provider `prov` made for this Mac (PROVIDER=mac-host, its host's
    HOST_PROVIDER: the host sits in that provider's network). A host whose settings can't be read counts: its computers'
    handoffs are waited for, never fewer than may be needed."""
    if c.get("provider") != "mac-host":
        return False
    from hostkit import hosts as H
    try:
        return H.read_host(c.get("place") or "").get("HOST_PROVIDER") == prov
    except H.Refused:
        return True


def cmd_mac_host(args):
    """A Mac host the provider makes for this Mac (its manifest's mac_host_os; its own hook does it)."""
    if args.provider not in cloud.registry.PROVIDERS or not manifests.cli(args.provider)["mac_host_os"]:
        raise Refused(f"{args.provider[:40]} doesn't make Mac hosts")
    h = hooks_for(args.provider, "mac_host")
    if h is None:
        raise Refused(f"{args.provider} has no Mac host step")
    if args.action in ("end", "unreserve") and not args.host:
        raise Refused(f"mac-host {args.action} needs --host NAME")
    return h.mac_host(sys.modules[__name__], args)


# The commands that ask a provider anything, before which its own sweep runs (its hook: what it left billing for
# nothing, past its minimum, released; best effort, never the command's failure, and said when it fails): not those run
# for every connection. `mac-host` sweeps itself, in its host's own region (a pick after it has chosen, so a free host
# is used, never released under it; an end once the host is ended); `cloud teardown` says its own.
SWEEP_BEFORE = ("create", "wake", "sleep", "delete", "status", "cloud")


def sweep_first(a):
    if a.cmd not in SWEEP_BEFORE or (a.cmd == "cloud" and a.action == "teardown") or getattr(a, "offline", False):
        return
    prov = None
    try:
        if a.cmd == "cloud":
            prov, s = a.provider, None
        else:
            s = settings_for(a.vm)
            prov = s.get("PROVIDER")
        h = hooks_for(prov, "sweep") if prov in cloud.registry.PROVIDERS else None
        if h is None or (API_FACTORY is None and not any(CREDS.get(k) for k in manifests.cli(prov)["ask_needs"])):
            return
        # The computer's own adapter (its settings: its region), as every command for it makes it; `cloud`'s works where
        # the command does.
        ad = adapter_for(s) if s is not None else cloud.adapter(prov, **provider_kw(prov))
        done = h.sweep(sys.modules[__name__], ad)
    except Exception as e:      # noqa: BLE001  (best effort: the command itself goes on; said, never swallowed)
        if not getattr(e, "quiet", False):
            label = cloud.ADAPTERS[prov].manifest["label"] if prov in cloud.ADAPTERS else (prov or "the provider")
            print(no_creds(f"metacomputer: couldn't look for what metacomputer left at {label} billing for nothing "
                           f"({e}); the command goes on"), file=sys.stderr)
        return
    for hid, ok, why in done or []:
        print(no_creds(f"metacomputer: {'released' if ok else 'kept'} {hid} ({why})"), file=sys.stderr)


def no_teardown(prov):
    """Whether `cloud teardown PROVIDER` has nothing to remove there (its manifest says so)."""
    return prov in cloud.registry.PROVIDERS and not manifests.cli(prov)["teardown"]


def unexpected(e):
    """An error nothing here expects, for the person: what the system says of a file or a connection; of any other, its
    kind and where in metacomputer it came up, never its own text, which can quote what a provider sent."""
    if isinstance(e, OSError):
        from cloud.vps import static_scrub
        return f"{e.strerror}: {e.filename}" if e.strerror and e.filename else e.strerror or static_scrub(e)
    import traceback
    frames = traceback.extract_tb(e.__traceback__)
    f = next((x for x in reversed(frames) if x.filename.startswith(LAB + os.sep)), frames[-1])
    return (f"this stopped at an error it doesn't know: {type(e).__name__} at {os.path.relpath(f.filename, LAB)}:{f.lineno} "
            f"({f.name}). What the error says isn't shown, since it can quote what the provider sent. If it happens "
            "again, please report this line")


def main(argv=None):
    """The command line. Everything it prints, on standard output and error, passes no_creds (NoCreds): the errors nothing
    here expects too, which Python would print after this, past that filter."""
    real = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = NoCreds(real[0]), NoCreds(real[1], words=True)
    try:
        return run(argv)
    except Exception as e:      # noqa: BLE001
        print(f"metacomputer: {unexpected(e)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        raise KeyboardInterrupt from None       # Python says it was stopped, and not what it was handling then
    finally:
        sys.stdout, sys.stderr = real


def run(argv=None):
    ap = strictargs.Parser(prog="remote.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("target", "tunnel", "probe"):
        p = sub.add_parser(name)
        p.add_argument("--vm", required=True)
        p.add_argument("--user", required=name == "target", default="")
        p.add_argument("--run-dir", default="")
        p.add_argument("--transport", default="ssh")
        p.add_argument("--host", default="")
        p.add_argument("--port", default="22")
        p.add_argument("--setting", action="append", default=[], help="KEY=VALUE: a setting the provider's transport "
                       "reads (its manifest's transport_settings)")
        if name == "probe":
            p.add_argument("--timeout", type=float, default=4.0)
        if name == "tunnel":
            p.add_argument("--program", action="store_true", help="only the path of the program the vault pins")
    p = sub.add_parser("exec")
    p.add_argument("--vm", required=True)
    p.add_argument("--timeout", type=float, default=3600)
    p.add_argument("--max-output", type=int, default=1 << 20, help="bytes of output at most (the command is ended past it)")
    p.add_argument("--stdin", action="store_true", help="pass this command's standard input on (else none)")
    p.add_argument("argv", nargs=argparse.REMAINDER)
    p = sub.add_parser("checkpoint")
    p.add_argument("--vm", required=True)
    p.add_argument("--json", action="store_true")
    p.add_argument("action", choices=("list", "create", "restore", "delete"))
    p.add_argument("label", nargs="?")
    p.add_argument("--replace", action="store_true", help="create: then delete the older checkpoints of that name")
    p = sub.add_parser("allow")
    p.add_argument("--vm", required=True)
    p.add_argument("--exact", action="store_true")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--remove", action="store_true")
    g.add_argument("--clear", action="store_true")
    g.add_argument("--show", action="store_true")
    p.add_argument("names", nargs="*")
    p = sub.add_parser("egress")
    p.add_argument("--vm", required=True)
    p.add_argument("--set", choices=("internet", "off"))
    p.add_argument("--setup", action="store_true", help="the build's own opening for its downloads (a provider whose "
                   "policy the setup opens)")
    p = sub.add_parser("setup-done")
    p.add_argument("--vm", required=True)
    p = sub.add_parser("identity")
    p.add_argument("--vm", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--remove", action="store_true")
    p = sub.add_parser("resolvers")
    p.add_argument("--vm", required=True)
    p.add_argument("--set", nargs="*", default=[])
    p.add_argument("--first-boot", action="store_true")
    p.add_argument("--pinned", action="store_true")
    p = sub.add_parser("missing")
    p.add_argument("--provider", required=True)
    p.add_argument("--feature", required=True)
    p = sub.add_parser("key-lists")
    p.add_argument("--vm", required=True)
    p.add_argument("--dir", required=True)
    for name in ("create", "wake", "sleep", "delete", "status", "state", "rates", "user-data", "plan", "abort",
                 "after-first-boot"):
        p = sub.add_parser(name)
        p.add_argument("--vm", required=True)
        p.add_argument("--json", action="store_true")
        if name in ("create", "abort"):
            p.add_argument("--op", required=name == "abort")
        if name == "abort":
            p.add_argument("--keep", action="store_true")
        if name == "status":
            p.add_argument("--offline", action="store_true", help="the record only: the provider isn't asked")
        if name == "delete":
            p.add_argument("--network-too", action="store_true")
            p.add_argument("--checked-provider", action="store_true",
                           help="a launch with no answer, or a server that isn't found: you've looked at the provider "
                                "(it stays listed by cloud status)")
        if name == "sleep":
            p.add_argument("--force", action="store_true")
            p.add_argument("--asked", action="store_true", help="the CLI asked the guest to power off over SSH")
    p = sub.add_parser("mac-host")
    p.add_argument("action", choices=("pick", "end", "unreserve"))
    p.add_argument("--provider", required=True)
    p.add_argument("--region", default="")
    p.add_argument("--size", default="")
    p.add_argument("--host", default="")
    p.add_argument("--vm-name", default="", help="pick: the VM the host is for (its place there is kept for it until "
                   "its settings are written); end, unreserve: the VM whose create failed (its place let go of)")
    p.add_argument("--allocate-host", action="store_true", help="pick: allocate a dedicated host when none is free "
                   "(the provider bills it its minimum: never implied by --yes)")
    p.add_argument("--yes", action="store_true", help="pick: set a host up without asking (a new one still needs "
                   "--allocate-host)")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("cloud")
    p.add_argument("action", choices=("status", "doctor", "setup", "teardown"))
    p.add_argument("provider")
    p.add_argument("--json", action="store_true")
    for opt, env in manifests.cloud_options():          # a provider's own (its manifest's cloud_options)
        p.add_argument(opt, default=os.environ.get(env, ""))
    p.add_argument("--forget", default=None, help="teardown: an unresolved launch's operation you've dealt with")
    a = ap.parse_args(argv)
    take_credentials()
    # What deletes at a provider whatever computer it was (teardown), or forgets a launch that may have made one, is
    # the user's own call at their own terminal, run this way as through `metacomputer cloud` (a provider with nothing
    # to tear down, its manifest's teardown False: cmd_cloud says so).
    if a.cmd == "cloud" and (a.action == "teardown" or a.forget is not None) and not no_teardown(a.provider):
        import owners
        if not owners.at_user_terminal((0,)):
            print(f"metacomputer: cloud {a.action} {a.provider}{' --forget' if a.forget is not None else ''} deletes "
                  "what metacomputer left at the provider (servers included) or forgets a launch that may have made "
                  "one, so it's yours to run: in your own terminal (not through an agent). Nothing was changed",
                  file=sys.stderr)
            return 3
    # So is letting go of a server that may still be there (vm delete --checked-provider): it says a person has looked.
    if a.cmd == "delete" and a.checked_provider:
        import owners
        if not owners.at_user_terminal((0,)):
            print("metacomputer: delete --checked-provider says you've looked at the provider yourself, and lets go here "
                  "of a server that may still be there, so it's yours to run: in your own terminal (not through an "
                  "agent). Nothing was changed", file=sys.stderr)
            return 3
    # While the user has the computer (a handoff), what changes it waits (lib/handoff_gate.py): exit 4 before any
    # provider is asked anything or any record is written, except at the user's own terminal or under the hold of the
    # command that runs this (bin/metacomputer, scripts/remote-build.sh). Its RUN_DIR is fixed by its name.
    if changes_computer(a):
        if not VM_NAME_RE.fullmatch(a.vm):
            print(f"metacomputer: '{a.vm[:64]}' isn't a computer's name; nothing was done", file=sys.stderr)
            return 2
        import handoff_gate
        handoff_gate.wait_or_hold(os.path.join(LAB, ".run-vms", a.vm, "owners"))
    # A provider whose setup and every create rewrite a network its other computers share too (its adapter says so:
    # SHARED_NETWORK_CHANGES): each of this checkout's computers there waits as well, taken in order.
    shared = shared_network_computers(a)
    if shared:
        import handoff_gate
        handoff_gate.wait_or_hold_all([os.path.join(c["run_dir"], "owners") for c in shared])
    sweep_first(a)
    try:
        if a.cmd == "target":
            return cmd_target(a)
        if a.cmd == "tunnel":
            return cmd_tunnel(a)
        if a.cmd == "probe":
            return cmd_probe(a)
        if a.cmd == "missing":
            return cmd_missing(a)
        if a.cmd == "cloud":
            return cmd_cloud(a)
        if a.cmd == "mac-host":
            return cmd_mac_host(a)
        s = settings_for(a.vm)
        if s.get("PROVIDER") == "mac-host":
            # A VM on a Mac host you control (lib/hostkit): its lifecycle is the host agent's, asked over SSH.
            from hostkit import computer
            return computer.command(sys.modules[__name__], s, a)
        return {"create": cmd_create, "abort": cmd_abort, "wake": cmd_wake, "sleep": cmd_sleep, "delete": cmd_delete,
                "status": cmd_status, "state": cmd_state, "rates": cmd_rates, "user-data": cmd_user_data,
                "plan": cmd_plan, "key-lists": cmd_key_lists, "egress": cmd_egress, "resolvers": cmd_resolvers,
                "identity": cmd_identity, "exec": provider_command, "checkpoint": provider_command,
                "allow": provider_command, "setup-done": cmd_setup_done,
                "after-first-boot": cmd_after_first_boot}[a.cmd](s, a)
    except (Refused, AdapterError) as e:
        print(f"metacomputer: {no_creds(e)}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"metacomputer: {no_creds(e)}", file=sys.stderr)
        return 1
    except Exception as e:      # noqa: BLE001  (the provider's SDK: said in one line, without its request details)
        if type(e).__name__ != "ServiceError":
            raise
        print(no_creds(f"metacomputer: the provider refused: {getattr(e, 'status', '?')} {getattr(e, 'code', '')}: "
                       f"{no_creds(getattr(e, 'message', '') or '')[:300]}"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
