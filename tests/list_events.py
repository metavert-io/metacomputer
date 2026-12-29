"""What changing a network allowlist sends to the event stream when the computer's provider holds the list
(lib/netpolicy.py Elsewhere): `net allow`, `net remove`, `net clear` and `net egress`, through lib/remote.py and the
provider's hooks, on its stand-in, and what `net remove` answers. Each such provider's suite runs the same changes:

    changes(check, remote, hooks, s, widens, policy)

s: the settings of a computer the stand-in has, its record in RUN_DIR; widens: the adapter's own word on whether a change
lets out more; policy: its policy for "internet", "off" or (allow=) a list of names; wildcards: whether its lists take
`*.name`.

And hook(provider, "net_egress off"): the provider's shell step of such a command (its cli.sh), on stand-ins of what the
shared scripts give it; hints(check, provider): the commands that its other steps tell someone to run."""
import contextlib
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

STARTED, CHANGED, LIFTED = "net_allowlist_started", "net_allowlist_changed", "net_allowlist_lifted"
A, B, C = "a.example.com", "b.example.com", "c.example.com"
# The commands in order, from EGRESS=internet with no list, and the event of each (none: the list stays as it was).
STEPS = [("allow", (A, B), (STARTED, "info", {"names": 2})),
         ("allow", (B,), None),
         ("show", (), None),
         ("allow", (C,), (CHANGED, "warn", {"names": 3, "added": 1})),
         ("remove", (A, C), (CHANGED, "info", {"names": 1, "removed": 2})),
         ("remove", (B,), (CHANGED, "info", {"names": 0, "removed": 1})),
         ("allow", (A,), (CHANGED, "warn", {"names": 1, "added": 1})),
         ("clear", (), (LIFTED, "warn", {"why": "cleared"})),
         ("clear", (), None),
         ("off", (), None),
         ("allow", (A,), (STARTED, "warn", {"names": 1})),
         ("clear", (), (LIFTED, "info", {"why": "cleared"})),
         ("internet", (), None),
         ("allow", (A,), (STARTED, "info", {"names": 1})),
         ("internet", (), (LIFTED, "warn", {"why": "cleared"})),
         ("allow", (A,), (STARTED, "info", {"names": 1})),
         ("setup", (), (LIFTED, "warn", {"why": "cleared"}))]
# A list with no name left lets nothing out, as EGRESS=off does: which of the two is in force isn't told by the setting
# ("by hand": EGRESS written in the settings file; "upgraded": the computer comes from a version without the record).
IN_FORCE = [("off", (), None),
            ("allow", (A,), (STARTED, "warn", {"names": 1})),
            ("remove", (A,), (CHANGED, "info", {"names": 0, "removed": 1})),
            ("clear", (), (LIFTED, "info", {"why": "cleared"})),
            ("clear", (), None),
            ("allow", (B,), (STARTED, "warn", {"names": 1})),
            ("remove", (B,), (CHANGED, "info", {"names": 0, "removed": 1})),
            ("internet", (), (LIFTED, "warn", {"why": "cleared"})),
            ("off", (), None),
            ("by hand", ("internet",), None),
            ("internet", (), None),
            ("off", (), None),
            ("by hand", ("internet",), None),
            ("allow", (A,), (STARTED, "warn", {"names": 1})),
            ("by hand", ("off",), None),
            ("remove", (A,), (CHANGED, "info", {"names": 0, "removed": 1})),
            ("clear", (), (LIFTED, "info", {"why": "cleared"})),
            ("by hand", ("internet",), None),
            ("upgraded", (), None),
            ("internet", (), None),
            ("off", (), None),
            ("by hand", ("internet",), None),
            ("upgraded", (), None),
            ("allow", (A, B), (STARTED, "warn", {"names": 2})),
            ("upgraded", (), None),
            ("allow", (C,), (CHANGED, "warn", {"names": 3, "added": 1})),
            ("upgraded", (), None),
            ("show", (), None),
            ("remove", (A, B, C), (CHANGED, "info", {"names": 0, "removed": 3})),
            ("upgraded", (), None),
            ("clear", (), (LIFTED, "warn", {"why": "cleared"}))]
# A change that fails: its command, how it fails, and the events it sends (each with whether it says "at the terminal").
#   refused: before the provider took it; lost: after (its answer didn't come); unread: after, and nothing can be read
#   either; cut off: the command itself ends there; not listed: the provider isn't asked, there's nothing to take off.
#   "at the provider": the list changed there, by no command here.
LOST = [("allow", (A, B), "lost", [(STARTED, "info", {"names": 2}, False)]),
        ("allow", (A, B), None, []),
        ("allow", (C,), "refused", []),
        ("allow", (C,), "lost", [(CHANGED, "warn", {"names": 3, "added": 1}, True)]),
        ("allow", (C,), None, []),
        ("show", (), None, []),
        ("remove", (C,), "lost", [(CHANGED, "info", {"names": 2, "removed": 1}, False)]),
        ("remove", (C,), "not listed", []),
        ("clear", (), "lost", [(LIFTED, "warn", {"why": "cleared"}, True)]),
        ("clear", (), None, []),
        ("allow", (A,), None, [(STARTED, "info", {"names": 1}, False)]),
        ("internet", (), "refused", []),
        ("internet", (), "lost", [(LIFTED, "warn", {"why": "cleared"}, True)]),
        ("internet", (), None, []),
        ("off", (), None, []),
        ("allow", (A,), "lost", [(STARTED, "warn", {"names": 1}, True)]),
        ("clear", (), "lost", [(LIFTED, "info", {"why": "cleared"}, False)]),
        ("clear", (), None, []),
        ("allow", (A,), None, [(STARTED, "warn", {"names": 1}, True)]),
        ("remove", (A,), "lost", [(CHANGED, "info", {"names": 0, "removed": 1}, False)]),
        ("clear", (), "refused", []),
        ("clear", (), None, [(LIFTED, "info", {"why": "cleared"}, False)]),
        ("internet", (), None, [])]
LATER = [("upgraded", (), None, []),
         ("allow", (A,), "unread", []),
         ("show", (), None, [(STARTED, "info", {"names": 1}, False)]),
         ("allow", (B,), "unread", []),
         ("show", (), None, [(CHANGED, "warn", {"names": 2, "added": 1}, False)]),
         ("show", (), None, []),
         ("allow", (B,), None, []),
         ("clear", (), "unread", []),
         ("allow", (A,), None, [(LIFTED, "warn", {"why": "cleared"}, False), (STARTED, "info", {"names": 1}, False)]),
         ("at the provider", (A, C), None, []),
         ("allow", (B,), None, [(CHANGED, "warn", {"names": 2, "added": 1}, False),
                                (CHANGED, "warn", {"names": 3, "added": 1}, True)]),
         ("remove", (B,), "cut off", []),
         ("remove", (B,), "not listed", [(CHANGED, "info", {"names": 2, "removed": 1}, False)]),
         ("internet", (), "unread", []),
         ("internet", (), None, [(LIFTED, "warn", {"why": "cleared"}, False)]),
         ("internet", (), None, [])]
# With EGRESS=off the end of a list looks from outside like its last name taken off: only the command itself knew which.
ENDED = [("off", (), None, []),
         ("allow", (A,), None, [(STARTED, "warn", {"names": 1}, True)]),
         ("clear", (), "unread", []),
         ("show", (), None, [(LIFTED, "info", {"why": "cleared"}, False)]),
         ("show", (), None, []),
         ("allow", (A, B), None, [(STARTED, "warn", {"names": 2}, True)]),
         ("off", (), "cut off", []),
         ("allow", (B,), None, [(LIFTED, "info", {"why": "cleared"}, False), (STARTED, "warn", {"names": 1}, True)]),
         ("clear", (), "refused", []),
         ("remove", (B,), "unread", []),
         ("show", (), None, [(CHANGED, "info", {"names": 0, "removed": 1}, False)]),
         ("clear", (), "refused", []),
         ("allow", (C,), None, [(CHANGED, "warn", {"names": 1, "added": 1}, True)]),
         ("internet", (), None, [(LIFTED, "warn", {"why": "cleared"}, True)])]


def hook(provider, call, shown=None, failed="", egress="off", ssh=1):
    """pv_PROVIDER_CALL for the computer box (EGRESS in its settings), as bin/metacomputer runs it: its exit code and all it
    said. shown: what `remote.py allow --show` (or a `--json`) prints; every change fails, saying `failed`. A question is
    answered no, SSH answers with `ssh` (0: it's up) and the desktop never comes up. Its other computer, box2, is being made."""
    script = '''set -euo pipefail
die() { echo "metacomputer: $*" >&2; exit 1; }
say() { echo "$*"; }; ok() { echo "$*"; }
mc_cmd() { printf 'metacomputer --vm %s' "$VM_NAME"; }
remote_can_ask() { return 0; }
owners_check() { :; }; handoff_hold_unless_override() { :; }; vm_change_lock() { :; }; ckpt_name() { :; }
parse_flags() { REST=("$@"); }; confirm() { die "$1"; }; wait_ssh() { return "$SSH"; }; wait_session() { return 1; }
browser_set() { echo "SET $1=$2"; }
remote_py() { case "$*" in *" --show"|*" --json") printf '%s\\n' "$SHOWN" ;; *) echo "ASKED $*"  >&2; echo "metacomputer: $FAILED" >&2; return 1 ;; esac; }
. "$1"; shift
"$@"'''
    lab = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run(["/bin/bash", "-c", script, "hook", os.path.join(lab, "providers", provider, "cli.sh"),
                        *f"pv_{provider}_{call}".split()], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, VM_NAME="box", PY=sys.executable, EGRESS=egress, SHOWN=json.dumps(shown),
                                FAILED=failed, MC_SETTINGS_LABEL="config/vms/box.env", SSH=str(ssh), name="box2"))
    return r.returncode, r.stdout + r.stderr


def hints(check, provider):
    """Each command that the provider's shell steps tell someone to run names the computer: a bare one may be another's."""
    vm, wrong = "metacomputer --vm box", []
    for call, ssh, want in (("wait_desktop", 1, f"({vm} status)"), ("wait_desktop", 0, f"({vm} logs)"),
                            ("snapshot checkpoint --delete baseline", 1, f"the baseline goes with {vm} baseline (it replaces it)"),
                            ("snapshot checkpoint baseline", 1, f"'baseline' is the baseline's name: {vm} baseline"),
                            ("snapshot baseline", 1, f"its baseline (what {vm} reset goes back to)?")):
        rc, said = hook(provider, call, ssh=ssh)
        wrong += [(call, rc, said)] if rc != 1 or want not in said else []
    check("the commands that its messages give (status, logs, baseline, reset) name the computer", not wrong, wrong)


def removals(check, run, remote, in_force, cmd, wildcards):
    """What `net remove` answers for a name that isn't on the list, for one that a wildcard left on it covers, and for one
    that's taken off. Only the last changes anything."""
    import netpolicy
    import netremove

    def remove(had, *names, exact=False):
        """From the list `had`: (what it's refused with, or "", its events, the list it leaves)"""
        run("clear")
        run("allow", had)
        try:
            return "", run("remove", names, exact=exact)[0], sorted(in_force()["allow"])
        except remote.Refused as e:
            return str(e), [], sorted(in_force()["allow"])
    run("clear")
    try:
        said = run("remove", ("a.org",))
    except remote.Refused as e:
        said = str(e)
    check("net remove with no list in force: refused, with the command that shows what is", said ==
          f"no allowlist is in force to take names off ({cmd} net status)", said)
    two = ("a.org", "example.com")
    said, sent, left = remove(two, "nope.org")
    check("net remove of a name that isn't on the list: refused, saying so, and nothing changes", said ==
          f"nope.org isn't on the list ({cmd} net status). Nothing changed" and not sent and left == list(two), (said, sent, left))
    said, sent, left = remove(two, "a.org", "nope.org", "no.example")
    check("...together with one that is: the same, every name that isn't there named", said ==
          f"nope.org and no.example aren't on the list ({cmd} net status). Nothing changed" and not sent and left == list(two),
          (said, sent, left))
    said, sent, left = remove(two, "A.org.", exact=True)
    check("...one that is: taken off, however it's written", not said and len(sent) == 1 and left == ["example.com"], (said, left))
    if not wildcards:
        return
    def advised(said):
        """Each name that an answer says is still open, and the names of the `net remove` that's to close it."""
        return [(name, names.split()) for name, names in re.findall(r"(\S+) can still be reached: .*? net remove ([^()]+) \(", said)]
    more = ("*.a.org", "*.example.com", "a.org", "example.com", "www.example.com")
    for name, how, close in (("shop.example.com", "", f"that off: {cmd} net remove example.com (example.com with its subdomains)"),
                             ("www.example.com", ", on the list itself too", f"that off too: {cmd} net remove example.com "
                              "www.example.com (example.com and www.example.com with their subdomains)")):
        said, sent, left = remove(more, name)
        check(f"net remove {name} (*.example.com covers it{how}): refused, saying what still lets it out and how to close it",
              said == f"{name} can still be reached: *.example.com is on the list and covers it. To close it, take {close}. "
              "Nothing changed" and not sent and left == list(more), (said, sent, left))
        said, sent, left = remove(more, *advised(said)[0][1])
        check("...and doing that closes it", not said and not netpolicy.covered(name, left), (said, left))
    said, sent, left = remove(more, "example.com", exact=True)
    check("...--exact takes off the name alone, not its subdomains", not said
          and left == ["*.a.org", "*.example.com", "a.org", "www.example.com"], (said, left))
    said, sent, left = remove(more, "example.com")
    check("...and without it a name goes with its subdomains", not said and left == ["*.a.org", "a.org", "www.example.com"],
          (said, left))
    deep = ("*.example.com", "*.shop.example.com")
    said, sent, left = remove(deep, "eu.shop.example.com")
    check("...every wildcard that covers it is named", "*.example.com and *.shop.example.com are on the list and cover it. To "
          f"close it, take them off: {cmd} net remove example.com shop.example.com (" in said, said)
    said, sent, left = remove(deep, "example.com", "shop.example.com")
    check("...and doing that closes it", not said and in_force()["outside"] == "off", (said, left))
    # Every list that these make, and every one or two of the names taken off it
    names, wrong, refused = ("example.com", "shop.example.com", "eu.shop.example.com", "*.shop.example.com"), [], 0
    pool = [p for n in names[:3] for p in (n, "*." + n)]
    for had in ([p for p in pool if bits >> pool.index(p) & 1] for bits in range(1 << len(pool))):
        for asked, exact in itertools.product([*itertools.permutations(names, 1), *itertools.permutations(names, 2)], (False, True)):
            def patterns(n):
                return [n] if exact or n.startswith("*.") else [n, "*." + n]
            for name, close in advised(netremove.left(had, [patterns(n) for n in asked], cmd)[1]):
                left, why = netremove.left(had, [[n, "*." + n] for n in close], cmd)
                refused += 1
                wrong += [(had, asked, exact, name, close, why, left)] if why or any(
                    netpolicy.covered(p, left) for p in patterns(name)) else []
    check("...whatever is on the list, and whatever else is taken off with it", refused > 500 and not wrong,
          (refused, len(wrong), wrong[:3]))


class CutOff(BaseException):
    """The command ends here, as one that's killed or interrupted does."""


def changes(check, remote, hooks, s, widens, policy, wildcards=True):
    import owners
    td = tempfile.mkdtemp(prefix="mcomp-list-")
    own = {"MCOMP_EVENTS_DIR": td, "MCOMP_EVENTS_SPOOL": os.path.join(td, "spool"), "MCOMP_LOG_DIR": td}
    kept, real_term = {k: os.environ.get(k) for k in own}, owners.at_user_terminal
    s, log, real_for = dict(s, EGRESS="off"), os.path.join(td, "events.jsonl"), remote.adapter_for

    def there():
        return real_for(s, remote.read_state(remote.run_dir(s)))

    def in_force():
        return there().egress(s["VM_NAME"])

    def failing(a, how):
        take = a.set_policy

        def no_answer(*_):
            raise remote.AdapterError("no answer")

        def set_policy(name, new):
            if how != "refused":
                take(name, new)
            if how == "unread":
                a.egress = no_answer
            if how == "cut off":
                raise CutOff
            no_answer()
        a.set_policy = set_policy
        return a

    def run(what, names=(), fails=None, exact=True):
        """One command, as lib/remote.py runs it: the events it sent, and what was in force before and after it."""
        n, was, failed = len(sent()), in_force(), None
        if what == "by hand":
            s["EGRESS"] = names[0]
        elif what == "upgraded":
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(remote.run_dir(s), "net-told.json"))
        elif what == "at the provider":
            there().set_policy(s["VM_NAME"], policy(allow=list(names)))
        else:
            opt = type("Args", (), dict(set="off" if what == "off" else "internet", setup=what == "setup", names=list(names),
                                        exact=exact, remove=what == "remove", clear=what == "clear", show=what == "show"))()
            if fails:
                remote.adapter_for = lambda *a: failing(real_for(*a), fails)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    if what in ("internet", "off", "setup"):
                        remote.cmd_egress(s, opt)
                        s["EGRESS"] = opt.set                # (the command writes the setting next)
                    else:
                        st = remote.read_state(remote.run_dir(s))
                        hooks.cmd_allow(remote, s, remote.adapter_for(s, st), st, opt)
            except (CutOff, remote.AdapterError) as e:
                failed = "cut off" if isinstance(e, CutOff) else str(e)
            except remote.Refused as e:
                if fails != "not listed" or "isn't on the list" not in str(e):
                    raise
                failed = fails
            finally:
                remote.adapter_for = real_for
            if failed != (fails and (fails if fails in ("cut off", "not listed") else "no answer")):
                raise AssertionError(f"{what} {names}: {failed or 'no error'}, not the one its provider gave")
        return sent()[n:], was, in_force()

    def sent():
        return [json.loads(x) for x in open(log)] if os.path.exists(log) else []

    def play(steps):
        """These commands' events, and what's wrong with their severities and words (by the adapter's own word)."""
        got, wrong = [], []
        for what, names, _want in steps:
            evs, was, now = run(what, names)
            got.append((what, names, (evs[0]["type"], evs[0]["severity"], evs[0]["data"]) if len(evs) == 1 else evs or None))
            wider = widens(was["outside"], was["allow"],
                           policy(allow=now["allow"]) if now["outside"] == "allowlist" else policy(now["outside"]))
            wrong += [(what, names, e["severity"], e["message"]) for e in evs if (e["severity"] == "warn") != wider
                      or ("at the terminal" in e["message"]) != (wider and what != "setup")]
        return got, wrong

    def play_failing(steps):
        return [(what, names, fails, [(e["type"], e["severity"], e["data"], "at the terminal" in e["message"])
                                      for e in run(what, names, fails)[0]]) for what, names, fails, _want in steps]

    def differ(got, want):
        return [x for x in zip(got, want) if x[0] != x[1]] or got

    os.environ.update(own)
    owners.at_user_terminal = lambda fds=(0,): True
    try:
        run("off")
        run("internet")
        check("no list before or after a change of EGRESS: no event of one", not sent(), sent())
        removals(check, run, remote, in_force, f"metacomputer --vm {s['VM_NAME']}", wildcards)
        run("clear")
        got, wrong = play(STEPS)
        check("each change of its allowlist is one event, as one of a list on this Mac is (names, added, removed, why), and "
              "nothing is sent when the list stays as it was", got == STEPS, differ(got, STEPS))
        check("...a warning exactly when the adapter says the change lets out more, and then it's said to be made at the "
              "terminal, the setup's own aside", sent() and not wrong, wrong)
        got, wrong = play(IN_FORCE)
        check("...whatever EGRESS says: a list with no name left is one until it's cleared, and no list is one that nobody "
              "made", got == IN_FORCE and not wrong, (differ(got, IN_FORCE), wrong))
        got = play_failing(LOST)
        check("...a change the provider took is told, once, when its answer is lost too (the command fails as it did), and "
              "one it didn't take isn't", got == LOST, differ(got, LOST))
        got = play_failing(LATER)
        check("...and one that couldn't be read then, or that was made at the provider, by the next command that reads the "
              "list", got == LATER, differ(got, LATER))
        got = play_failing(ENDED)
        check("...the end of a list as that, also when a list without names lets out as much, and one that failed not at all",
              got == ENDED, differ(got, ENDED))
        check("...a security event of this computer's, from the command itself, and never a name of the list",
              sent() and all(e["family"] == "security" and e["origin"] == "cli" and e["vm"] == s["VM_NAME"] for e in sent())
              and "example.com" not in open(log).read(), sent()[-1:])
        run("allow", (A,))
        n, owners.at_user_terminal = len(sent()), lambda fds=(0,): False
        refused = {}
        for what, names in (("allow", (B,)), ("clear", ()), ("internet", ())):
            try:
                run(what, names)
            except remote.Refused as e:
                refused[what] = str(e)
        check("...and none for a change that's refused", list(refused) == ["allow", "clear", "internet"] and len(sent()) == n, refused)
        check("...the command it names for the user's own terminal is the one that was asked for, --exact and all", not wildcards
              or f": metacomputer --vm {s['VM_NAME']} net allow {B} --exact. Nothing changed" in refused["allow"], refused)
    finally:
        owners.at_user_terminal, remote.adapter_for = real_term, real_for
        for k, v in kept.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        shutil.rmtree(td, ignore_errors=True)
