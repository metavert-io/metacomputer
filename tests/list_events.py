"""What changing a network allowlist sends to the event stream when the computer's provider holds the list
(lib/netpolicy.py emit_elsewhere): `net allow`, `net remove`, `net clear` and `net egress`, through lib/remote.py and the
provider's hooks, on its stand-in. Each such provider's suite runs the same changes:

    changes(check, remote, hooks, s, widens, policy)

s: the settings of a computer the stand-in has, its record in RUN_DIR; widens: the adapter's own word on whether a change
lets out more; policy: its policy for "internet", "off" or (allow=) a list of names."""
import contextlib
import io
import json
import os
import shutil
import tempfile

STARTED, CHANGED, LIFTED = "net_allowlist_started", "net_allowlist_changed", "net_allowlist_lifted"
A, B, C = "a.example.com", "b.example.com", "c.example.com"
# The commands in order, from EGRESS=internet with no list, and the event of each (none: the list stays as it was).
STEPS = [("allow", (A, B), (STARTED, "info", {"names": 2})),
         ("allow", (B,), None),
         ("show", (), None),
         ("allow", (C,), (CHANGED, "warn", {"names": 3, "added": 1})),
         ("remove", (A, C), (CHANGED, "info", {"names": 1, "removed": 2})),
         ("remove", (A,), None),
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


def changes(check, remote, hooks, s, widens, policy):
    import owners
    td = tempfile.mkdtemp(prefix="mcomp-list-")
    own = {"MCOMP_EVENTS_DIR": td, "MCOMP_EVENTS_SPOOL": os.path.join(td, "spool"), "MCOMP_LOG_DIR": td}
    kept, real_term = {k: os.environ.get(k) for k in own}, owners.at_user_terminal
    s, log = dict(s, EGRESS="off"), os.path.join(td, "events.jsonl")

    def in_force():
        return remote.adapter_for(s, remote.read_state(remote.run_dir(s))).egress(s["VM_NAME"])

    def run(what, names=()):
        """One command, as lib/remote.py runs it: the events it sent, and what was in force before and after it."""
        n, was = len(sent()), in_force()
        opt = type("Args", (), dict(set="off" if what == "off" else "internet", setup=what == "setup", names=list(names), exact=True,
                                    remove=what == "remove", clear=what == "clear", show=what == "show"))()
        with contextlib.redirect_stdout(io.StringIO()):
            if what in ("internet", "off", "setup"):
                remote.cmd_egress(s, opt)
                s["EGRESS"] = opt.set                # (the command writes the setting next)
            else:
                st = remote.read_state(remote.run_dir(s))
                hooks.cmd_allow(remote, s, remote.adapter_for(s, st), st, opt)
        return sent()[n:], was, in_force()

    def sent():
        return [json.loads(x) for x in open(log)] if os.path.exists(log) else []

    os.environ.update(own)
    owners.at_user_terminal = lambda fds=(0,): True
    try:
        run("off")
        run("internet")
        check("no list before or after a change of EGRESS: no event of one", not sent(), sent())
        got, wrong = [], []
        for what, names, _want in STEPS:
            evs, was, now = run(what, names)
            got.append((what, names, (evs[0]["type"], evs[0]["severity"], evs[0]["data"]) if len(evs) == 1 else evs or None))
            wider = widens(was["outside"], was["allow"],
                           policy(allow=now["allow"]) if now["outside"] == "allowlist" else policy(now["outside"]))
            wrong += [(what, names, e["severity"], e["message"]) for e in evs if (e["severity"] == "warn") != wider
                      or ("at the terminal" in e["message"]) != (wider and what != "setup")]
        check("each change of its allowlist is one event, as one of a list on this Mac is (names, added, removed, why), and "
              "nothing is sent when the list stays as it was", got == STEPS, [x for x in zip(got, STEPS) if x[0] != x[1]] or got)
        check("...a warning exactly when the adapter says the change lets out more, and then it's said to be made at the "
              "terminal, the setup's own aside", sent() and not wrong, wrong)
        check("...a security event of this computer's, from the command itself, and never a name of the list",
              sent() and all(e["family"] == "security" and e["origin"] == "cli" and e["vm"] == s["VM_NAME"] for e in sent())
              and "example.com" not in open(log).read(), sent()[-1:])
        run("allow", (A,))
        n, owners.at_user_terminal = len(sent()), lambda fds=(0,): False
        refused = []
        for what, names in (("allow", (B,)), ("clear", ()), ("internet", ())):
            try:
                run(what, names)
            except remote.Refused:
                refused.append(what)
        check("...and none for a change that's refused", refused == ["allow", "clear", "internet"] and len(sent()) == n, refused)
    finally:
        owners.at_user_terminal = real_term
        for k, v in kept.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        shutil.rmtree(td, ignore_errors=True)
