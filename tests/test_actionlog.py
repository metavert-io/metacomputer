#!/usr/bin/env python3
"""Offline checks for the signed action log (lib/actionlog.py, lib/mcp_relay.py).

No VM needed: the relay is pointed at a fake MCP server. Run:
    python3 tests/test_actionlog.py
"""
import concurrent.futures
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "lib"))
import actionlog  # noqa: E402
import events  # noqa: E402
import mcp_hub  # noqa: E402
import owners  # noqa: E402
import wirelimits  # noqa: E402

FAKE_SERVER = r'''
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m and "method" in m:
        r = {"content": [{"type": "text", "text": "done " + m["method"]}]}
        if m["method"] == "tools/call" and m["params"]["name"] == "boom":
            r["isError"] = True
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
'''

results = []


def check(name, cond, detail=""):
    results.append(cond)
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not cond else ""))


def lines(p):
    return open(p).read().splitlines()


def write_lines(p, ls):
    open(p, "w").write("\n".join(ls) + "\n")


def verify(path, base, pub):
    return actionlog.verify_file(path, base, pub)


def sink_looked_for(td):
    """A log looks for a sink of its records in events.json only when that's a file that lib/events.py reads: whatever else
    is in its place holds up no command."""
    print("# the look for a sink that takes the records")
    folder = os.path.join(td, "looked-for")
    p, real = os.path.join(folder, "events.json"), os.path.join(folder, "real.json")
    os.makedirs(folder)
    with open(real, "w") as f:
        json.dump({"sinks": {"all": {"kind": "webhook", "url": "http://127.0.0.1:9/", "families": ["actions"]}}}, f)
    look = "import os, sys; sys.path.insert(0, sys.argv[1]); import actionlog; {}print(actionlog._actions_sink())"
    got = {}
    for what, make, more in (("nothing", lambda: None, ""), ("a file", lambda: shutil.copy(real, p), ""),
                             ("another user's", lambda: shutil.copy(real, p), "os.getuid = lambda: -5; "),
                             ("a link", lambda: os.symlink(real, p), ""), ("a folder", lambda: os.mkdir(p), ""),
                             ("a pipe", lambda: os.mkfifo(p), "")):
        make()
        try:
            r = subprocess.run([sys.executable, "-c", look.format(more), os.path.join(LAB, "lib")], capture_output=True, text=True,
                               timeout=60, env=dict(os.environ, MCOMP_EVENTS_DIR=folder))
            got[what] = r.stdout.strip() or r.stderr[-300:]
        except subprocess.TimeoutExpired:
            got[what] = "waits"
        if what == "a folder":
            os.rmdir(p)
        elif os.path.lexists(p):
            os.unlink(p)
    check("a sink for its records is looked for in an ordinary file of this user's only; a pipe there isn't waited for",
          got == {"nothing": "False", "a file": "True", "another user's": "False", "a link": "False", "a folder": "False",
                  "a pipe": "False"}, got)


# --- how a connection's log ends ----------------------------------------------------------------------------------------
# The driver under a relay. Each answer is its pid; a call named "never" gets none, at "deaf" it stops reading, "long" is
# an answer that doesn't fit in a pipe, "half" one with half a character in it. "ahead" is answered and so is the call
# after it, twice: at once, and while a slowed relay records it (call.began); "slow" gets two answers. "say" is answered
# with the call's own arguments, "count" with how many messages it has read; "poses" comes after messages in the relay's
# name and one of the driver's own. With DRIVER_STAYS it outlives its input and SIGTERM (an SSH left behind); with
# DRIVER_HASTY it answers the first call from the first bytes of it, and reads no more.
DRIVER = r'''
import json, os, re, signal, sys, time
stays = os.environ.get("DRIVER_STAYS")
if stays:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
def answer(i, text):
    print(json.dumps({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": text}]}}), flush=True)
if os.environ.get("DRIVER_HASTY"):
    answer(int(re.search(rb'"id": (\d+)', os.read(0, 200))[1]), "hasty")
    time.sleep(600)
for n, line in enumerate(sys.stdin, 1):
    m = json.loads(line)
    name = m["params"]["name"]
    if name == "deaf":
        time.sleep(600)
    if name == "poses":
        for what in ("metacomputer/closing", "metacomputer/record", "metacomputer/closing", "message"):
            print(json.dumps({"jsonrpc": "2.0", "method": "notifications/" + what, "params": {"reason": "oversize"}}), flush=True)
    if name == "say":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], **m["params"]["arguments"]}), flush=True)
    elif name == "count":
        answer(m["id"], str(n))
    elif name != "never":
        answer(m["id"], {"long": "x" * (4 << 20), "half": "half \ud83d"}.get(name, str(os.getpid())))
    if name == "ahead":
        for i in (m["id"] + 1, m["id"] + 1.0, [m["id"] + 1], str(m["id"] + 1)):
            answer(i, "made up")
        while not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "call.began")):
            time.sleep(0.02)
        answer(m["id"] + 1, "made up")
    if name == "slow":
        answer(m["id"], "a second one")
if stays:
    time.sleep(600)
'''
# ssh-keygen; a signature takes as many seconds as the file beside it says, and leaves a mark when it begins.
KEYGEN = """#!/bin/sh
case "$*" in *"-Y sign"*) echo >> "$0.began"; sleep "$(cat "$0.takes")";; esac
exec /usr/bin/ssh-keygen "$@"
"""


# A relay with no follower, some of its log's steps slowed down: SLOW gives the seconds each waits before it starts (call
# and result: a tool named "slow", or "zoom", a read, only), leaving a mark as it does. SITS: the owner's sitting begins
# then (that file's record, kept beside it until now).
SLOWED = r'''
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import actionlog, mcp_relay, owners
actionlog._start_follower = lambda *_: (None, None)
def slow_down(step, seconds):
    real = getattr(actionlog.ActionLog, step)
    def slow(self, *a, **k):
        if step == "has_follower" or a[1] in ("slow", "zoom"):
            open(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), step + ".began"), "w").close()
            time.sleep(seconds)
            if os.environ.get("SITS") and step == "call":
                os.replace(os.path.join(os.path.dirname(owners.sitting_path()), "kept"), owners.sitting_path())
        return real(self, *a, **k)
    setattr(actionlog.ActionLog, step, slow)
for step, seconds in json.loads(os.environ["SLOW"]).items():
    slow_down(step, seconds)
sys.exit(mcp_relay.main(sys.argv[2:]))
'''


# A log whose disk fills: this process's files may not grow past the log's size and 40 bytes more, so its next record gets
# what a full disk gives it, a write that takes the first part and then an error.
FULL_DISK = r'''
import json, os, resource, sys, time
sys.path.insert(0, sys.argv[1])
import actionlog
way, cfg, free = sys.argv[2], json.loads(sys.argv[3]), resource.getrlimit(resource.RLIMIT_FSIZE)[1]

class Quick:                                # the time module, with sleeps that are over at once
    sleep = staticmethod(lambda _s, real=time.sleep: real(0.02))
    def __getattr__(self, name):
        return getattr(time, name)

def room(some):
    resource.setrlimit(resource.RLIMIT_FSIZE, (free if some else os.path.getsize(log.path) + 40, free))

def recorded(call):
    try:
        log.call(call, "click", {})
        return True
    except OSError:
        return False

def until(cond, seconds=10):
    end = time.monotonic() + seconds
    while not cond() and time.monotonic() < end:
        time.sleep(0.02)
    return cond()

actionlog.time, tries, sign = Quick(), [], actionlog.ActionLog._sign
def signs(self, final=False):               # how each signature went
    try:
        sign(self, final)
        tries.append("made")
    except OSError:
        tries.append("no room")
        raise
actionlog.ActionLog._sign = signs
log = actionlog.ActionLog({"bridge_pid": 1, "cwd": "/x"}, cfg, followed=way == "gone")
said = [log.path, recorded("before")]
room(False)
if way == "timer":                          # it's the timer's signature that has no room
    actionlog.EVERY_S = 0
    said.append(until(lambda: "no room" in tries))
    room(True)
    said.append(until(lambda: "made" in tries))
else:
    cut = os.ftruncate
    if way == "stays":                      # what the disk took can't even be taken back, for now
        def no_room(*_):
            raise OSError(28, "No space left on device")
        os.ftruncate = no_room
    said += [recorded("full"), recorded("full")]
    os.ftruncate = cut
    room(True)
print(json.dumps(said), flush=True)
if way == "gone":
    os._exit(0)
recorded("after")
log.close()
'''


def until(cond, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if cond():
                return True
        except (OSError, ValueError, IndexError):      # (a file not there yet, or half a line)
            pass
        time.sleep(0.02)
    return False


def followers(word):
    """The pids of the followers whose log's path holds word."""
    out = subprocess.run(["ps", "-axwwo", "pid=,command="], capture_output=True, text=True).stdout
    return [int(x.split()[0]) for x in out.splitlines() if " _follow " in x and word in x]


def kill_followers(word):
    """The same ones killed, and over for their relay to see. (A dying process has no command line any more a few ms
    before its files are closed and its parent can tell that it ended: a relay that looks then still counts on it.)"""
    for pid in followers(word):
        os.kill(pid, signal.SIGKILL)
        until(lambda: subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                                     text=True).stdout.strip()[:1] in ("Z", ""))


class Relay:
    """A relay in a session of its own, as the hub starts it, with the stand-in driver and ssh-keygen."""

    def __init__(self, **env):
        self.td = tempfile.mkdtemp(prefix="mcomp-alog-end-")
        self.keygen, driver = os.path.join(self.td, "ssh-keygen"), os.path.join(self.td, "driver.py")
        open(self.keygen, "w").write(KEYGEN)
        os.chmod(self.keygen, 0o755)
        self.takes(0)
        open(driver, "w").write(DRIVER)
        self.base, self.key, self.n = os.path.join(self.td, "actions"), os.path.join(self.td, "keys", "action-log"), 0
        self.sitting = os.path.join(self.td, "run", "owners", "sitting")
        self.beside = []                # (what each call's answer had beside its words: its structured part)
        relay = [os.path.join(LAB, "lib", "mcp_relay.py")]
        if "SLOW" in env:
            relay = [os.path.join(self.td, "slowed.py"), os.path.join(LAB, "lib")]
            open(relay[0], "w").write(SLOWED)
        if "ROOM" in env:                       # (the bytes its log may have, and its follower's)
            relay = ["-c", "import os, resource, sys; resource.setrlimit(resource.RLIMIT_FSIZE, (int(os.environ['ROOM']),) * 2); "
                     "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])", *relay]
        self.p = subprocess.Popen(
            [sys.executable, *relay, sys.executable, driver], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
            env=dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=self.base, MCOMP_ACTION_LOG_KEY=self.key,
                     MCOMP_EVENTS_DIR=os.path.join(self.td, "events"), MCOMP_RUN_DIR=os.path.join(self.td, "run"),
                     PATH=self.td + ":" + os.environ["PATH"], **env))

    def takes(self, seconds):
        open(self.keygen + ".takes.new", "w").write(str(seconds))
        os.replace(self.keygen + ".takes.new", self.keygen + ".takes")

    def call(self, name="click", answer=True, args=None):
        """The driver's words when it answers; else once the call is in the log (answer None: at once)."""
        self.n += 1
        self.p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.n, "method": "tools/call",
                                        "params": {"name": name, "arguments": args or {}}}) + "\n").encode())
        self.p.stdin.flush()
        if answer:
            res = json.loads(self.p.stdout.readline())["result"]
            self.beside.append(res.get("structuredContent"))
            return res["content"][0]["text"]
        if answer is None:
            return None
        n = self.n
        return until(lambda: any(r["type"] == "call" and r["id"] == n for r in self.records()))

    def ask(self, method, name="count"):
        """A request that isn't a call, and its whole answer."""
        self.n += 1
        self.p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": {"name": name}}) + "\n").encode())
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def sits(self, path=None):
        """The computer's owner is approving it, from now on (this process stands in for their command)."""
        path = path or self.sitting
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".new", "w") as f:
            json.dump({"pid": os.getpid(), "start": owners.proc_lstart(os.getpid()), "what": "macos approve"}, f)
        os.replace(path + ".new", path)

    def signing(self):
        """A signature that won't end by itself is under way: the one after 20 records."""
        for _ in range(9):
            self.call()
        self.call("never", answer=False)
        self.takes(9)
        self.call("never", answer=False)
        return until(lambda: os.path.exists(self.keygen + ".began"))

    def path(self):
        return actionlog.files(self.base)[-1]

    def records(self):
        return [json.loads(x) for x in lines(self.path())]

    def lasts(self):
        """How long its process still lasts (at most 20 s: then it's killed). Signing takes no time from then on."""
        t0 = time.monotonic()
        try:
            self.p.wait(20)
        except subprocess.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()
        self.takes(0)
        return time.monotonic() - t0

    def send(self, sig, group=True):
        """The signal, as the hub sends one, and how long its process still lasted."""
        (os.killpg if group else os.kill)(self.p.pid, sig)
        return self.lasts()

    def ended(self):
        """How the log ends once its follower is done: signed?, cut off?, the calls that don't have one result, and the
        results that don't follow their call, whether the follower is still there."""
        self.p.wait(60)
        gone = until(lambda: not followers(self.td))
        v, recs = verify(self.path(), self.base, self.key + ".pub"), self.records()
        ids = [r["id"] for r in recs if r["type"] == "result"]
        made = {r["id"]: r["seq"] for r in recs if r["type"] == "call"}
        return {"signed": v["ok"] and v["final"] and v["unsigned"] == 0, "cut_off": v["cut_off"],
                "not one result": [i for i in made if ids.count(i) != 1]
                + [r["id"] for r in recs if r["type"] == "result" and not made.get(r["id"], r["seq"]) < r["seq"]],
                "follower gone": gone, "calls": v["calls"]}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for f in followers(self.td):
            os.kill(f, signal.SIGKILL)
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except OSError:
            pass
        self.p.wait()
        shutil.rmtree(self.td, ignore_errors=True)


def endings():
    """A relay ended in every way there is: its log is finished and signed, and each call has exactly one result."""
    print("# how a connection's log ends")

    def closes(r):
        r.call()
        r.p.stdin.close()

    def closes_mid_call(r):
        r.call()
        r.call("never", answer=False)
        r.p.stdin.close()

    def killed_signing_the_end(r):
        r.call()
        r.takes(9)
        r.p.stdin.close()
        until(lambda: os.path.exists(r.keygen + ".began"))
        r.send(signal.SIGKILL)

    def signal_mid_call(sig):
        def way(r):
            r.call()
            r.call("never", answer=False)
            return r.send(sig)
        return way

    def signal_while_signing(sig):
        def way(r):
            r.signing()
            return r.send(sig)
        return way

    def vm_not_reading(r):
        r.call()
        r.call("deaf", answer=False)
        r.call(answer=False, args={"text": "y" * (1 << 20)})        # (more than the pipe to the driver holds)
        time.sleep(0.3)
        return r.send(signal.SIGTERM)

    def client_not_reading(r):
        r.call()
        r.call("long", answer=False)
        until(lambda: r.records()[-1]["type"] == "result")
        time.sleep(0.3)
        return r.send(signal.SIGTERM)

    def vm_closes(r):
        pid = int(r.call())
        r.call("never", answer=False)
        os.kill(pid, signal.SIGKILL)

    def vm_closes_while_signing(r):
        pid = int(r.call())
        for _ in range(8):
            r.call()
        r.call("never", answer=False)
        r.takes(9)
        r.call("never", answer=False)
        until(lambda: os.path.exists(r.keygen + ".began"))
        os.kill(pid, signal.SIGKILL)
        return r.lasts()

    def shutdown(r):
        r.call()
        r.call("never", answer=False)
        for f in followers(r.td):
            os.kill(f, signal.SIGTERM)
        return r.send(signal.SIGTERM)

    def driver_stays(r):
        pid = int(r.call())
        r.call("never", answer=False)
        r.send(signal.SIGKILL, group=False)
        until(lambda: not followers(r.td), 20)
        os.kill(pid, 0)                                 # (still there: it holds nothing the follower waits for)
    ways = [("its client closes it", closes, False, 0), ("...during a call", closes_mid_call, False, 0),
            ("...and it's killed while it signs the end", killed_signing_the_end, False, 0),
            ("SIGTERM during a call", signal_mid_call(signal.SIGTERM), True, 0),
            ("SIGHUP during a call", signal_mid_call(signal.SIGHUP), True, 0),
            ("SIGKILL during a call", signal_mid_call(signal.SIGKILL), True, 0),
            ("SIGTERM while it signs", signal_while_signing(signal.SIGTERM), True, 6),
            ("SIGKILL while it signs", signal_while_signing(signal.SIGKILL), True, 0),
            ("SIGTERM while the VM isn't reading", vm_not_reading, True, 6),
            ("SIGTERM while its client isn't reading", client_not_reading, True, 6),
            ("the VM's side closes during a call", vm_closes, True, 0),
            ("the VM's side closes while it signs", vm_closes_while_signing, True, 6),
            ("SIGTERM, to its follower too (a Mac shutting down)", shutdown, True, 0),
            ("SIGKILL, and the driver under it stays", driver_stays, True, 0)]

    def run(way):
        with Relay(**({"DRIVER_STAYS": "1"} if way[1] is driver_stays else {})) as r:
            took = way[1](r)
            return took, r.ended()
    with concurrent.futures.ThreadPoolExecutor(5) as ex:
        for (what, _way, cut_off, most), (took, got) in zip(ways, ex.map(run, ways)):
            check(f"{what}: signed to its end, one result for each call, no process left"
                  + (", and it went at once" if most else ""),
                  got["signed"] and got["cut_off"] == cut_off and not got["not one result"] and got["follower gone"]
                  and got["calls"] and (not most or took < most), (took, got))
    # Without its follower (killed; never started: follower_checks) a relay goes on, and finishes its log itself when
    # either side closes. Ended by a signal then, it leaves the log open.
    def alone(way):
        how, signs, more = way[1:]
        with Relay() as r:
            pid = int(r.call())
            r.call("never", answer=False)
            kill_followers(r.td)
            for _ in range(more):
                r.call()
            how(r, pid)
            got = r.ended()
            return (got["signed"] is signs and not got["cut_off"] and got["calls"] == 2 + more
                    and got["not one result"] == ([] if signs else [2])), got
    ways = [("its client closes it", lambda r, _pid: r.p.stdin.close(), True, 3),
            ("the VM's side closes", lambda _r, pid: os.kill(pid, signal.SIGKILL), True, 3),
            ("the VM's side closes with nothing recorded since", lambda _r, pid: os.kill(pid, signal.SIGKILL), True, 0),
            # (to it alone: a driver that goes first is the VM's side closing)
            ("SIGTERM", lambda r, _pid: r.send(signal.SIGTERM, group=False), False, 3),
            ("SIGKILL", lambda r, _pid: r.send(signal.SIGKILL, group=False), False, 3)]
    with concurrent.futures.ThreadPoolExecutor(5) as ex:
        for way, (ok, got) in zip(ways, ex.map(alone, ways)):
            check(f"its follower killed, then {way[0]}: " + (
                "it signs its log to its end itself" if way[2] else "its log is left without a final signature"), ok, got)


def closed_meanwhile(td):
    """The VM's side closes while the relay's other thread is at a record, and no follower finishes the log: the relay's
    reader closes it, wherever the other is, and still each call in it has one result, after it."""
    print("# a log closed while another thread is at a record")
    # A call about to be recorded: neither it nor a result is in the log (it never reached the VM).
    with Relay(SLOW='{"call": 1.5}') as r:
        pid = int(r.call())
        r.call("slow", answer=None)
        began = until(lambda: os.path.exists(os.path.join(r.td, "call.began")))
        os.kill(pid, signal.SIGKILL)
        got = r.ended()
        check("the VM's side closes right before a call is recorded: the log has neither the call nor a result of it",
              began and got["signed"] and not got["not one result"] and got["calls"] == 1, got)
    # A call that couldn't be sent, its result about to be recorded: it has the one the end gives it.
    with Relay(SLOW='{"has_follower": 1, "result": 3}') as r:
        os.kill(int(r.call()), signal.SIGKILL)
        began = until(lambda: os.path.exists(os.path.join(r.td, "has_follower.began")))
        r.call("slow", answer=None)
        began = began and until(lambda: os.path.exists(os.path.join(r.td, "result.began")))
        got, last = r.ended(), [x for x in r.records() if x["type"] == "result"][-1]
        check("...right before the result of a call that couldn't be sent is: the end gives it one", began and got["signed"]
              and not got["not one result"] and got["calls"] == 2 and last["rpc_error"] == actionlog.DROPPED, (got, last))
    # The log by itself: what comes after its end isn't in it, and two threads' records never leave a call without one.
    cfg = {"dir": os.path.join(td, "meanwhile"), "key": os.path.join(td, "keys", "meanwhile"), "keep_text": False}
    log = actionlog.ActionLog({"bridge_pid": 1, "cwd": "/x"}, cfg)
    log.call("a", "click", {})
    log.call("b", "click", {})
    log.result("a", "click", {"result": {"content": []}})
    log.close()
    n = len(lines(log.path))
    log.result("b", "click", {"result": {"content": []}})
    log.call("c", "click", {})
    log.close()
    res = [(r["id"], r.get("rpc_error"), type(r["ms"])) for r in map(json.loads, lines(log.path)) if r["type"] == "result"]
    check("closing a log gives a call without a result one, and what's recorded later isn't in it", len(lines(log.path)) == n
          and res == [("a", None, int), ("b", actionlog.DROPPED, int)] and verify(log.path, cfg["dir"], cfg["key"] + ".pub")["final"],
          res)
    bad = []
    for i in range(12):
        log = actionlog.ActionLog({"bridge_pid": 10 + i, "cwd": "/x"}, cfg)

        def work(log=log):
            n = 0
            while not log.closed:
                n += 1
                log.call(n, "click", {})
                log.result(n, "click", {"result": {"content": []}})
        workers = [threading.Thread(target=work)]
        for w in workers:
            w.start()
        time.sleep(0.01 + 0.013 * i)
        log.close()
        for w in workers:
            w.join()
        recs, waiting = [json.loads(x) for x in lines(log.path)], []
        for r in recs:
            if r["type"] == "call":
                waiting.append(r["id"])
            elif r["type"] == "result":
                if r["id"] not in waiting:
                    bad.append((i, "a result with no call", r["id"]))
                waiting = [x for x in waiting if x != r["id"]]
        if waiting or [r["type"] for r in recs[-2:]] != ["end", "checkpoint"]:
            bad.append((i, waiting, [r["type"] for r in recs[-3:]]))
    check("a log closed at any moment while another thread records calls: one result after each call, then the end", not bad,
          bad)


def made_up_answers():
    """An answer the VM makes up before a call went out, or gives a second time, goes nowhere: the log's result of a call is
    the one its client got."""
    print("# answers that nothing waits for")
    with Relay(SLOW='{"call": 1.5}', MCOMP_ACTION_LOG_TEXT="keep") as r:
        said = [r.call("ahead"), r.call("slow"), r.call()]
        r.p.stdin.close()
        rest, got, recs = r.p.stdout.read(), r.ended(), r.records()
        res = [(x["id"], x.get("result", {}).get("text")) for x in recs if x["type"] == "result"]
        odd = [x["reason"] for x in recs if x["type"] == "protocol_error"]
        check("a call answered before it was sent, again while it was recorded, and twice once sent: its client gets the "
              "answer to what was sent, once", said[0].isdigit() and said == [said[0]] * 3 and not rest, (said, rest))
        check("...and so does the log, after the call; that the VM did it is there once", got["signed"] and got["calls"] == 3
              and not got["not one result"] and res == [(i, said[0]) for i in (1, 2, 3)] and len(odd) == 1
              and "wasn't waiting for an answer" in odd[0], (got, res, odd))
    with Relay(DRIVER_HASTY="1", MCOMP_RELAY_WRITE_TIMEOUT_S="1") as r:
        r.call(answer=None, args={"x": ["y" * 60] * 20000})
        said = json.loads(r.p.stdout.readline())["result"]["content"][0]["text"]
        rest, got = r.p.stdout.read(), r.ended()
        res = [x.get("rpc_error") for x in r.records() if x["type"] == "result"]
        check("a call answered from its first bytes and never read whole: that answer is its one result, and its client's",
              said == "hasty" and not rest and got["signed"] and got["calls"] == 1 and not got["not one result"]
              and res == [None], (said, rest, got, res))
    ok, bad = {"content": []}, [{}, {"result": "x"}, {"error": "x"}, {"result": {}, "error": {"message": "x"}},
                                {"result": {}, "params": 0}, {"result": {}, "params": {}},
                                {"result": {"content": [], "structuredContent": [1]}}]
    with Relay() as r:
        for shape in [*bad, {"result": ok}, {"error": {"message": "no such window"}}, {"id": None, "error": {"message": "what?"}}]:
            r.call("say", answer=None, args=shape)
        r.p.stdin.close()
        said, got = [json.loads(x) for x in r.p.stdout.read().splitlines()], r.ended()
        none = said.pop()
        res = [(x["id"], x.get("rpc_error"), "result" in x) for x in r.records() if x["type"] == "result"]
        check("an answer the hub passes on to no one (no result or error, both, one that isn't an object, params beside it, "
              "a structured part that isn't an object) is in the log as a malformed one, and a proper one as before",
              got["signed"] and not got["not one result"]
              and [m["id"] for m in said] == [i for i, _e, _r in res[:-1]] == list(range(1, len(bad) + 3))
              and not any(map(mcp_hub.hubguards.answer_ok, bad)) and all("malformed" in (e or "") for _i, e, _r in res[:-3])
              and [x[1:] for x in res[-3:-1]] == [(None, True), ("no such window", False)], (said, res))
        check("an error that names no request is passed on, and answers none", none["id"] is None
              and none["error"] == {"message": "what?"} and "closed before" in res[-1][1], (none, res[-1]))


def made_up_notices():
    """A message the VM sends in metacomputer's own name goes nowhere: only the relay says why it closes the connection."""
    print("# messages in the relay's name")
    with Relay() as r:
        for name in ("poses", "click", "poses"):
            r.call(name, answer=None)
        r.p.stdin.close()
        said, got = [json.loads(x) for x in r.p.stdout.read().splitlines()], r.ended()
        odd = [x["reason"] for x in r.records() if x["type"] == "protocol_error"]
        check("a closing notice from the VM, or any other message in metacomputer's name, is passed on to no one and noted "
              "once; its own notifications and its answers come as before",
              [m.get("method") or m["id"] for m in said] == ["notifications/message", 1, 2, "notifications/message", 3]
              and got["signed"] and got["calls"] == 3 and not got["not one result"] and len(odd) == 1
              and "metacomputer's own name" in odd[0], (said, got, odd))


def sittings():
    """While the computer's owner is approving it at their terminal, nothing goes to the VM."""
    print("# the owner's sitting")
    with Relay() as r:
        r.sits()
        said = [r.ask(m) for m in ("initialize", "tools/list", "resources/read")]
        calls = [r.call("click"), r.call("list_windows")]
        os.remove(r.sitting)
        handoff, now = os.path.join(os.path.dirname(r.sitting), owners.HANDOFF_FILE), time.time()
        with open(handoff, "w") as f:
            json.dump({"v": 1, "id": "h-cccccccccccc", "status": "open", "why": "captcha", "say": "Tick the box", "opened": now,
                       "deadline": now + 120, "timeout_s": 120, "cwd": "/x", "claude_pid": None}, f)
        paused = r.call("click")
        os.remove(handoff)
        after, read = r.ask("resources/read"), r.call("count")
        r.p.stdin.close()
        rest, got = r.p.stdout.read(), r.ended()
        check("a request that isn't a call is refused as a call is, reads included; the VM gets the next ones once it's over",
              all("approving it at their own terminal" in t for t in [m.get("error", {}).get("message", "") for m in said] + calls)
              and after.get("result", {}).get("content", [{}])[0].get("text") == "1" and read == "2" and not rest
              and got["signed"] and got["calls"] == 1 and not got["not one result"], (said, calls, after, read, rest, got))
        check("a sitting's refusal has its words alone; only one during the user's handoff has the hint to wait for that and "
              "that reads work", paused.startswith("Paused: the user has the computer") and r.beside[:2] == [None, None]
              and (r.beside[2] or {}).get("code") == "user_has_computer", (paused, r.beside))
    with Relay(SLOW='{"call": 0}', SITS="1") as r:
        said = []
        for name in ("slow", "zoom"):
            r.sits(os.path.join(os.path.dirname(r.sitting), "kept"))
            said.append(r.call(name))
            os.remove(r.sitting)
        read = r.call("count")
        r.p.stdin.close()
        rest, got = r.p.stdout.read(), r.ended()
        res = [x.get("rpc_error") or "" for x in r.records() if x["type"] == "result"]
        check("one that begins while a call is being recorded: the call isn't sent, an action or a read, and its record says "
              "that it was refused", all("approving it at their own terminal" in t for t in said + res[:2]) and read == "1"
              and r.beside == [None] * 3 and not rest and got["signed"] and got["calls"] == 3 and not got["not one result"],
              (said, r.beside, res, read, rest, got))


def unread_messages():
    """A client's message that the log can't record goes nowhere."""
    print("# messages the log can't record")

    def message(**more):
        return {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "click", "arguments": {"x": 1, **more}}}
    deep = 1
    for _ in range(wirelimits.MAX_JSON_DEPTH):
        deep = [deep]
    with Relay() as r:
        r.call()
        for m in ({"jsonrpc": "2.0", "method": "notifications/metacomputer/client", "params": {"id": 7, "client": {"pid": 5}}},
                  {**message(pad=[0] * wirelimits.MAX_JSON_NODES), "id": 7}, {**message(pad=deep), "id": "eight"},
                  [{**message(), "id": 9}], message(), "click"):
            r.p.stdin.write((json.dumps(m) + "\n").encode())
        r.p.stdin.write(b"not JSON\n\n")
        r.call("count", answer=None)
        r.p.stdin.close()
        *told, read = [json.loads(x) for x in r.p.stdout.read().splitlines()]
        got, recs = r.ended(), r.records()
        odd = [x for x in recs if x["type"] == "protocol_error"]
        check("a call of more values, or nested deeper, than the log can record, one in a batch, one with no id and what "
              "isn't JSON never reach the VM; each is noted, with whose it was, and its client told when it has an id",
              read["result"]["content"][0]["text"] == "2" and got["signed"] and got["calls"] == 2
              and not got["not one result"] and len(odd) == 7 and all("can't record" in x["reason"] for x in odd) and [x.get("client") for x in odd] == [{"pid": 5}] + [None] * 6
              and [m["id"] for m in told] == [7, "eight"] and all("wasn't sent" in m["error"]["message"] for m in told),
              (read, got, odd, told))


def run_here(*argv):
    """metacomputer actions ARGV, in this process: its exit code and what it prints."""
    out, was = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), sys.stdout
    sys.stdout = out
    try:
        rc = actionlog.main(list(argv))
    finally:
        sys.stdout = was
    out.flush()
    return rc, out.buffer.getvalue().decode("utf-8")


def changed_logs(td):
    """Whatever someone did to a log, list, show and verify read it, and verify says it was changed; none prints what's in
    one raw."""
    print("# logs that were changed")
    base, key = os.path.join(td, "changed"), os.path.join(td, "keys", "changed")
    cfg = {"dir": base, "key": key, "keep_text": True}
    words = "no \x1b[2J\x1b]52;c;aGk=\x07\u202e\x9b1m\n    9 12:00:00 == signed through record 8 (final)"
    log = actionlog.ActionLog({"bridge_pid": 1, "cwd": "/x"}, cfg)
    log.call("a", "click", {"x": 1}, client={"kind": "script"})
    log.result("a", "click", {"error": {"message": words}})
    log.call("b", "type_text", {"text": "half \ud83d"})
    log.result("b", "type_text", {"result": {"content": [{"type": "text", "text": "ok"}], "isError": True}})
    log.event("result", id="c", tool="vm_shell", ms=5, result={"status": "exited", "exit_code": 0, "stdout": {"bytes": 3}})
    log.refused("set_value", {"value": 1}, words)
    log.sign_now()
    log.close()
    path, whole = log.path, open(log.path, "rb").read()
    recs, unsafe = [json.loads(x) for x in lines(path)], re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e\ud800-\udfff]")
    was, sent = (dict(os.environ), subprocess.run, events.emit), []
    os.environ.update(MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
    try:
        # As it was written: a line for each record, and nothing in them raw.
        shown = [run_here("show", path), run_here("list"), run_here("verify", path)]
        check("show has a line for each record, whatever the VM's words in it are, and prints none of them raw",
              [rc for rc, _ in shown] == [0, 0, 0] and len(shown[0][1].splitlines()) == len(recs)
              and not any(unsafe.search(text) for _, text in shown) and "\\x1b]52;c;aGk=\\x07\\u202e\\x9b1m\\n    9" in shown[0][1],
              shown)

        # Every signature counts as good here: a change must show in the chain itself.
        subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b"")
        events.emit = lambda *a, **k: sent.append(a[:2])

        def missed(data):
            """What went wrong reading a log changed to this ([]: nothing did)."""
            open(path, "wb").write(data)
            del sent[:]
            try:
                (rc, text), others = run_here("verify", path), [run_here("show", path), run_here("show", path, "--json"),
                                                                run_here("list")]
            except Exception as e:                      # noqa: BLE001
                return [type(e).__name__, str(e)[:80]]
            return [x for x, ok in ((("verify", rc, text), rc == 1 and text.startswith("TAMPERED  ")), (("event", sent[:]), sent
                    == [("security", "actions_verify_failed")]), (others, all(rc == 0 for rc, _ in others) and not any(
                        unsafe.search(text) for _, text in (others[0], others[2])))) if not ok]
        odd, n = [], 0
        for i, rec in enumerate(recs):
            for k in rec:
                for v in (None, True, 5, "", "\ud83d", "x\x1b[2J", [1], {"a": [1]}, KeyError):
                    if v is KeyError or v != rec[k]:
                        new = {x: v if x == k else rec[x] for x in rec if x != k or v is not KeyError}
                        ls, n = whole.splitlines(), n + 1
                        ls[i] = json.dumps(new).encode()
                        got = missed(b"\n".join(ls) + b"\n")
                        if got:
                            odd.append((i, rec["type"], k, v, got))
        check("any part of a record changed to anything, or taken out: verify says so (and its event goes), list and show go on",
              n > 500 and not odd, (n, len(odd), odd[:4]))
        odd = []
        for at in range(0, len(whole), 7):
            got = missed(whole[:at] + b"\xff" + whole[at + 1:])
            if got:
                odd.append((at, whole[max(0, at - 20):at + 5], got))
        nested = [b'{"a":' * d + b"1" + b"}" * d for d in (wirelimits.MAX_JSON_DEPTH + 1, 993, 100000)]     # (json reads each)
        for line in (b"", b"added", b"5", b"null", b"[]", b'"x"', b"{}", b"[" * 200000, b"\xff", b'\xef\xbb\xbf{}', *nested):
            for data in (whole + line + b"\n", line + b"\n" + whole, whole + line):
                got = data != whole and missed(data)
                if got:
                    odd.append((line[:20], got))
        check("any byte broken, any line added that isn't a record: the same", not odd, (len(odd), odd[:4]))
    finally:
        subprocess.run, events.emit = was[1:]
        os.environ.clear()
        os.environ.update(was[0])
    # With the real signer, all files in one run: the ones with a byte broken where the signature is read, and one that's whole.
    open(path, "wb").write(whole)
    for name, at in (("1-sig", whole.rindex(b'"sig":"') + 30), ("2-head", whole.rindex(b'"head":"') + 12),
                     ("3-file", whole.index(b'"file":"') + 12)):
        open(os.path.join(os.path.dirname(path), name + ".jsonl"), "wb").write(whole[:at] + b"\xff" + whole[at + 1:])
    p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", "--all"], capture_output=True,
                       text=True, timeout=60, env=dict(os.environ, MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key))
    check("verify --all goes on past files that aren't text", p.returncode == 1 and not p.stderr
          and p.stdout.count("TAMPERED") == 3 and p.stdout.count("OK  ") == 1, p)


def commands_as_given(td):
    """The commands use what they're given, however it's written (--key PUB, --key=PUB, words after --), and nothing else in its
    place: a key that isn't there or can't be read is an error, never this Mac's own instead."""
    print("# what the commands are given")
    base, own, other = os.path.join(td, "given"), os.path.join(td, "keys", "given-own"), os.path.join(td, "keys", "given-other")
    logs = []
    for n, key in enumerate((own, other)):
        log = actionlog.ActionLog({"bridge_pid": n, "cwd": "/x"}, {"dir": base, "key": key, "keep_text": False})
        log.call(1, "click", {})
        log.close()
        logs.append(log.path)
    mine, theirs = logs
    old = os.path.join(base, time.strftime("%Y-%m-%d", time.localtime(time.time() - 20 * 86400)), "120000-7.jsonl")
    os.makedirs(os.path.dirname(old))
    shutil.copy(mine, old)

    def run(*argv, base=base):
        p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), *argv], capture_output=True, text=True,
                           env=dict(os.environ, MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=own), cwd=td, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def forms(opt, value):
        return [opt, value], [f"{opt}={value}"]
    wrong = [(way, got) for way in forms("--key", other + ".pub") for got in [(run("verify", mine, *way), run("verify", *way, theirs))]
             if not (got[0][0] == 1 and got[0][1].startswith("TAMPERED") and "verify with given-other.pub" in got[0][1]
                     and got[1][0] == 0 and got[1][1].startswith("OK "))]
    check("verify checks a log with the key it's given, --key PUB or --key=PUB, before or after the file", not wrong, wrong)
    odd = os.path.join(td, "keys", "odd")
    os.makedirs(os.path.join(odd, "folder.pub"))
    line = open(own + ".pub").read()
    kind, data = line.split()[:2]
    noted = os.path.join(odd, "noted.pub")
    with open(noted, "wb") as f:            # (a note above the key, and a word after it that isn't UTF-8)
        f.write(b"# the other Mac's\r\n\n  " + " ".join(open(other + ".pub").read().split()[:2]).encode() + b" caf\xe9\n\n")
    got = run("verify", mine, "--key", noted), run("verify", theirs, "--key", noted)
    check("a public key's file may have comments: the key in it is the one used", got[0][0] == 1 and got[0][1].startswith("TAMPERED")
          and got[1][0] == 0 and got[1][1].startswith("OK "), got)
    subprocess.run(["ssh-keygen", "-q", "-s", other, "-I", "x", own + ".pub"], check=True, capture_output=True)
    for name, text in (("empty", ""), ("text", "not a key\n"), ("shut", line), ("private", open(own).read()),
                       ("two", line + open(other + ".pub").read()), ("more", line + "a word\n"), ("options", "restrict " + line),
                       ("type", f"ssh-rsa {data}\n"), ("cut", f"{kind} {data[:-12]}\n"), ("half", kind + "\n"),
                       ("certificate", open(own + "-cert.pub").read())):
        open(os.path.join(odd, name + ".pub"), "w").write(text)
    os.chmod(os.path.join(odd, "shut.pub"), 0)
    names = ["missing", *(f[:-4] for f in sorted(os.listdir(odd)) if f != "noted.pub")]
    wrong = [(way, got) for name in names for way in forms("--key", os.path.join(odd, name + ".pub"))
             for got in [run("verify", mine, *way)] if not (got[0] == 2 and not got[1] and len(got[2].splitlines()) == 1)]
    check("a key that isn't there, can't be read or isn't one public key is an error, and no log is checked with another",
          len(names) == 13 and not wrong, (names, wrong))
    for d in ("", "keys"):                  # (files of the name that ".pub" after an empty one makes)
        shutil.copy(own + ".pub", os.path.join(td, d, ".pub"))
    wrong = [(way, got) for value in ("", "keys/") for way in forms("--key", value) for got in [run("verify", mine, *way)]
             if not (got[0] == 2 and not got[1] and "--key" in got[2])]
    check("...and so is one with no name, whatever file is there", not wrong, wrong)
    seen = [[os.path.relpath(old, base) in run("list", *way)[1] for way in ([], *forms("--days", n))] for n in ("30", "3")]
    check("list goes back as many days as it's given, --days N or --days=N (7 when it isn't)",
          seen == [[False, True, True], [False, False, False]], seen)
    said = [run("list", *way, base=os.path.join(td, "none"))[1] for way in ([], *forms("--days", "3"))]
    check("...and says how many when there's none", [re.search(r"the last (\d+) days", x)[1] for x in said] == ["7", "3", "3"], said)
    # A file whose name starts with dashes is named after --: that one is read, never the latest in its place.
    dashes = "--copy.jsonl"
    write_lines(os.path.join(td, dashes), lines(mine)[:2])
    shown, checked = run("show", "--json", "--", dashes), run("verify", "--", dashes)
    check("show and verify read the file they're given after --", shown[0] == 0 and len(json.loads(shown[1])) == 2
          and "signed through record -1" in checked[1], (shown, checked))
    gone = run("show", "--", "--gone.jsonl")
    check("...and say so when it isn't there", gone[0] == 1 and not gone[1], gone)


class Clock:
    """The time as lib/actionlog.py is given it: its clock stands at `at`, or goes `step` seconds on with each look."""
    def __init__(self, at, step=0):
        self.at, self.step = at, step

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        self.at += self.step
        return self.at - self.step

    def localtime(self, at=None):
        return time.localtime(self.time() if at is None else at)

    def strftime(self, how, at=None):
        return time.strftime(how, self.localtime() if at is None else at)


# One log, written by a process whose clock stands still, once it's told to go: BASE KEY AT.
ONE_LOG = r'''
import sys
sys.path[:0] = sys.argv[1:3]
import actionlog, test_actionlog
base, key, at = sys.argv[3:]
actionlog.time = test_actionlog.Clock(int(at))
print("ready", flush=True)
sys.stdin.readline()
log = actionlog.ActionLog({"bridge_pid": 7, "cwd": "/x"}, {"dir": base, "key": key, "keep_text": False})
log.call(1, "click", {})
log.close()
print(log.path)
'''


def a_file_each(td):
    """Two logs never share a file, whatever the second, the process and the clock: each verifies, and what reads the logs finds
    them all, in the order they were made."""
    print("# a file of its own for each log")
    import learn_mine
    import recording
    import tasks
    base, key = os.path.join(td, "each", "actions"), os.path.join(td, "keys", "each")
    cfg = {"on": True, "dir": base, "key": key, "keep_text": False}
    actionlog.ensure_key(key)
    noon = int(time.mktime((2026, 1, 2, 12, 0, 0, 0, 0, -1)))

    def write(at, tool="click", step=0):
        actionlog.time = Clock(at, step)
        try:
            log = actionlog.ActionLog({"bridge_pid": 7, "cwd": "/x", "vm": "v"}, cfg)
            log.call(1, tool, {})
            log.close()
        finally:
            actionlog.time = time
        return log.path
    tools = ["click", "scroll", "zoom"]
    made = [write(noon, t) for t in tools]                      # (a process's, all in one second: metacomputer claude start)
    write(noon + 60)
    made.append(write(noon, "page"))                            # (the clock set back to then)
    whole = [verify(p, base, key + ".pub") for p in made]
    check("logs of one process in the same second, and one at a time its clock was set back to: a file each, and each verifies",
          len(set(made)) == 4 and all(v["ok"] and v["final"] and v["calls"] == 1 for v in whole), (made, whole))
    check("...the first one's name as it always was", os.path.relpath(made[0], base) == "2026-01-02/120000-7.jsonl", made[0])
    old = os.path.join(base, "2026-01-02", "120000-10003.jsonl")                    # (another process's, a longer number)
    shutil.copy(made[0], old)
    listed = actionlog.files(base)
    check("...listed in the order they were made, the latest last", listed[:-1] == made[:3] + made[3:] + [old]
          and listed[-1].endswith("120100-7.jsonl"), listed)
    os.unlink(old)
    env = dict(os.environ, MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
    said = {a: subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), *a], capture_output=True, text=True,
                              env=env, timeout=60) for a in (("verify", "--all"), ("list", "--days", "36500"), ("show", made[2]))}
    out = [p.stdout for p in said.values()]
    check("...verify --all, list and show take each by its name", out[0].count("OK  ") == 5 and out[1].count("1 calls") == 5
          and "-> zoom" in out[2] and all(p.returncode == 0 for p in said.values()), said)
    found, files = recording.moments(base, "v", noon, noon + 1)
    check("...a recording's moments have them all, in that order", [m["tool"] for m in found] == [*tools, "page"]
          and [os.path.join(base, f) for f in files] == made, (found, files))
    mined = learn_mine.mine_action_logs([os.path.dirname(base)], 0)
    refs = tasks.action_log_refs({"started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(noon))}, cfg)
    check("...and so do learn's report and a task's evidence", (mined["files"], mined["calls"]) == (5, 5)
          and [os.path.join(base, f["file"]) for f in refs["files"]] == made + [listed[-1]], (mined, refs))
    # Processes at the same moment, each taken for the same one (its number given to the next, a copy of a computer).
    kids = [subprocess.Popen([sys.executable, "-c", ONE_LOG, os.path.join(LAB, "lib"), os.path.dirname(os.path.abspath(__file__)),
                              base, key, str(noon + 3600)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            for _ in range(6)]
    ready = [k.stdout.readline() for k in kids]
    for k in kids:
        k.stdin.write("\n")
        k.stdin.flush()
    paths = [k.communicate(timeout=60)[0].strip() for k in kids]
    whole = [verify(p, base, key + ".pub") for p in paths if p]
    check("logs begun by six processes at once under one name: a file each, and each verifies", set(ready) == {"ready\n"}
          and len(set(paths)) == len(whole) == 6 and all(v["ok"] and v["final"] and v["calls"] == 1 for v in whole), (paths, whole))
    # The day's folder and the time in the name are one moment: a log begun as the day ends.
    end = int(time.mktime((2026, 1, 3, 23, 59, 59, 0, 0, -1)))
    name = os.path.relpath(write(end, step=1), base)
    at = time.mktime(time.strptime(name[:17], "%Y-%m-%d/%H%M%S"))
    check("a log begun as the day ends has that moment's day and time", 0 <= at - end <= 5, name)


def half_characters():
    """A call or an answer with half a character in it (JSON can hold one, UTF-8 can't) is recorded like any other."""
    print("# text that isn't whole characters")
    with Relay(MCOMP_ACTION_LOG_TEXT="keep") as r:
        r.call()
        said = r.call("half", args={"query": "find \ud83d", "text": "\udc4b"})
        after = r.call()
        r.p.stdin.close()
        got, recs = r.ended(), r.records()
        call = next(x for x in recs if x["type"] == "call" and x["tool"] == "half")
        res = next(x for x in recs if x["type"] == "result" and x["tool"] == "half")
        env = dict(os.environ, MCOMP_ACTION_LOG_DIR=r.base, MCOMP_ACTION_LOG_KEY=r.key)
        shown = [subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), *a], env=env, capture_output=True,
                                timeout=60) for a in (("show",), ("show", "--json"), ("list",), ("verify",))]
        check("half a character in a call and in its answer: both pass and are recorded, and the connection goes on",
              said == "half \ud83d" and after.isdigit() and got["signed"] and not got["not one result"] and got["calls"] == 3
              and call["args"] == {"query": "find \ud83d", "text": "\udc4b"} and res["result"]["text"] == "half \ud83d",
              (said, after, got, call, res))
        check("...and list, show and verify read such a log", all(p.returncode == 0 and not p.stderr for p in shown)
              and b"\\ud83d" in shown[0].stdout and shown[3].stdout.startswith(b"OK "), shown)


WORDS, NUMBER = "made-up words", 90417263     # what the calls below type, or hand over to be hidden


def kept_arguments(td):
    """What a record keeps of a call's arguments: of what's typed the size only, whatever it's sent as, unless the log
    keeps text; and never the values a recording is told to hide."""
    print("# what a record keeps of a call's arguments")
    cfg = {"on": True, "key": os.path.join(td, "keys", "action-log")}

    def recorded(calls, keep=False):
        log = actionlog.ActionLog({"bridge_pid": 333, "cwd": "/example/project"},
                                  dict(cfg, keep_text=keep, dir=tempfile.mkdtemp(prefix="kept-", dir=td)))
        for i, (tool, args) in enumerate(calls):
            log.call(i, tool, args)
            log.refused(tool, args, "refused for the test")
        log.close()
        recs = [json.loads(x) for x in lines(log.path)]
        return [[r["args"] for r in recs if r["type"] == t] for t in ("call", "refused")]

    def shows(args):
        return WORDS in json.dumps(args) or str(NUMBER) in json.dumps(args)

    def step(tool, **args):
        return {"tool": tool, "args": args}
    typed = {
        "text": lambda v: ("type_text", {"pid": 42, "text": v}),
        "value": lambda v: ("set_value", {"pid": 42, "value": v}),
        "script": lambda v: ("run_script", {"pid": 42, "script": v}),
        "a dialog's answer": lambda v: ("browser_dialog", {"pid": 42, "action": "accept", "prompt_text": v}),
        "a value to compare": lambda v: ("verify_state", {"pid": 42, "expect": [
            {"element": {"selector": {"role": "text"}, "value_equals": v}}]}),
        "a step's text": lambda v: ("run_steps", {"pid": 42, "steps": [step("type_text", text=v)]}),
        "a step's check": lambda v: ("run_steps", {"pid": 42, "steps": [dict(step("click", x=1), expect=[
            {"value_contains": v}])]})}
    hidden = {
        "to hide": lambda v: ("start_recording", {"pid": 42, "redact_values": v}),
        "to hide, in a step": lambda v: ("run_steps", {"pid": 42, "steps": [step("start_recording", redact_values=v)]})}
    sent_as = {"words": WORDS, "a number": NUMBER, "a list": [WORDS, [NUMBER]], "an object": {"x": WORDS, WORDS: NUMBER}}
    rows = [(f"{name}, sent as {kind}", *make(v)) for name, make in {**typed, **hidden}.items() for kind, v in sent_as.items()]
    calls, refused = recorded([r[1:] for r in rows])
    check("what's typed, a script, a dialog's answer, a value to compare and what a recording is told to hide: recorded as "
          "their size, whatever they're sent as", not any(shows(a) for a in calls),
          [r[0] for r, a in zip(rows, calls) if shows(a)])
    check("...in a call the hub refused too", not any(shows(a) for a in refused),
          [r[0] for r, a in zip(rows, refused) if shows(a)])
    check("...beside the call's other arguments", all(a.get("pid") == 42 for a in calls)
          and calls[0]["text"] == {"redacted": True, "chars": len(WORDS)}
          and calls[-2] == {"pid": 42, "steps": [step("start_recording", redact_values={"redacted": True, "count": 2})]},
          (calls[0], calls[-2]))

    # Words where the driver takes arguments (it refuses the call, which is recorded all the same).
    text, hide = step("type_text", text=WORDS), step("start_recording", redact_values=[WORDS])
    unread = {
        "the steps as one string": {"steps": json.dumps([text])}, "...cut short": {"steps": json.dumps([text])[:-3]},
        "a step as a string": {"steps": [json.dumps(text)]}, "a step's arguments as a string":
        {"steps": [{"tool": "type_text", "args": json.dumps({"text": WORDS})}]},
        "every argument in one string": json.dumps({"text": WORDS}), "a list of words": [WORDS],
        "a step written short": {"steps": [{"type_text": WORDS}]}, "...by its other name": {"steps": [{"type": WORDS}]},
        "...a number": {"steps": [{"type": NUMBER}]}, "...a list": {"steps": [{"set_value": [WORDS]}]},
        "a check as a string": {"steps": [dict(step("click"), expect=[json.dumps({"value": WORDS})])]}}
    calls, _ = recorded([("run_steps", a) for a in unread.values()])
    check("...and where words stand in place of the arguments (JSON in one string, a step written short)",
          not any(shows(a) for a in calls), [k for k, a in zip(unread, calls) if shows(a)])
    deep = {"text": WORDS}
    for _ in range(60):
        deep = {"steps": [deep]}
    made_up = [{"text": {"redacted": True, "chars": WORDS}}, {"text": {"redacted": True, "chars": 5, "x": WORDS}},
               {"text": {"redacted": WORDS}}]
    calls, _ = recorded([("run_steps", a) for a in [deep, *made_up]])
    check("...however deep it is, and when what was sent looks like a size", not any(shows(a) for a in calls), calls)

    plain = {"pid": 42, "element_token": "s0000001a:24", "key": "Return", "keys": ["ctrl", "a"], "path": ["File", "Save"],
             "query": "Save", "url": "https://shop.example/", "x": 1.5, "steps": 20, "include_screenshot": False, "text": None,
             "script": {"redacted": True, "chars": 9}, "script_args": {"redacted": True, "count": 2, "chars": 7}}
    calls, _ = recorded([("click", plain)])
    check("the arguments that aren't typed text stay as they came, and so do the sizes a program recorded instead of the "
          "text", calls == [plain], calls)

    rows = [(f"{name}, sent as {kind}", *make(v)) for name, make in typed.items() for kind, v in sent_as.items()]
    rows += [(k, "run_steps", a) for k, a in unread.items()] + [("deep", "run_steps", deep), ("plain", "click", plain)]
    calls, _ = recorded([r[1:] for r in rows], keep=True)
    check("ACTION_LOG_TEXT=keep: what's typed is recorded as it was sent", calls == [r[2] for r in rows],
          [r[0] for r, a in zip(rows, calls) if a != r[2]])
    rows = [(f"{name}, sent as {kind}", *make(v)) for name, make in hidden.items() for kind, v in sent_as.items()]
    rows += [("the steps as one string", "run_steps", {"steps": json.dumps([hide])}),
             ("a step as a string", "run_steps", {"steps": [json.dumps(hide)]}),
             ("every argument in one string", "start_recording", json.dumps(hide["args"])[:-1])]
    code = f"await cua.start_recording({{redact_values: ['{WORDS}']}})"
    rows += [("in a script", "run_script", {"pid": 42, "script": code}), ("in a shell script", "sh", {"script": code}),
             ("in a step's script", "run_steps", {"steps": [step("run_script", script=code), {"run_script": code}]}),
             ("in typed text", "type_text", {"text": code}), ("in a list of them", "run_script", {"script": [code]}),
             ("in any other argument", "get_window_state", {"query": code, "url": code, "note": [{"x": code}]})]
    calls, refused = recorded([r[1:] for r in rows], keep=True)
    check("...and what a recording is told to hide still only as its size: the driver keeps it in memory, and nothing else "
          "may keep it (nor any text that names it, a script's too)", not any(shows(a) for a in calls + refused)
          and calls[-6] == {"pid": 42, "script": {"redacted": True, "chars": len(code)}},
          [r[0] for r, a in zip(rows, calls) if shows(a)])
    calls, refused = recorded([r[1:] for r in rows])
    check("...without it too", not any(shows(a) for a in calls + refused), [r[0] for r, a in zip(rows, calls) if shows(a)])
    with Relay(MCOMP_ACTION_LOG_TEXT="keep") as r:
        r.call("start_recording", args={"output_dir": "/tmp/made-up", "redact_values": [WORDS]})
        r.call("type_text", args={"text": "typed for the test"})
        got = [x["args"] for x in r.records() if x["type"] == "call"]
        check("...so too in the log of a connection", got == [{"output_dir": "/tmp/made-up", "redact_values": {
            "redacted": True, "count": 1}}, {"text": "typed for the test"}], got)

    # The driver's own list of its tools says which arguments are typed or secret: a new one fails here first.
    told, typing = {}, set()

    def fields(schema, tool, top=False):
        if isinstance(schema, list):
            for s in schema:
                fields(s, tool)
        elif isinstance(schema, dict):
            for k, v in (schema.get("properties") or {}).items():
                if top and k in actionlog.TEXT_KEYS:
                    typing.add(tool)
                if v.get("type") != "boolean":
                    told[k] = told.get(k, "") + " " + (v.get("description") or "")
                fields(v, tool)
            for k in ("items", "anyOf", "oneOf", "allOf"):
                fields(schema.get(k), tool)
    for t in json.load(open(os.path.join(LAB, "config", "driver-mcp-cache.json")))["tools"]["tools"]:
        fields(t["inputSchema"], t["name"], top=True)
    secret = {k for k, d in told.items() if re.search(r"\b(sensitive|secret|passwords?)\b|\btext to (type|place)\b", d, re.I)}
    memory = {k for k, d in told.items() if re.search(r"\bin memory\b|\bnever be written\b", d, re.I)}
    check("every argument the driver's list of tools calls typed, sensitive or secret is one of these",
          {"text", "prompt_text", "redact_values"} <= secret <= actionlog.TEXT_KEYS | actionlog.MEMORY_KEYS
          and memory == actionlog.MEMORY_KEYS, (secret, memory))
    check("...and every tool that takes one is known when a step is written short",
          {"type_text", "set_value", "run_script"} <= typing <= actionlog.TYPING_TOOLS, typing)


def full_disk(td):
    """A record that the disk has no room for: whoever makes it hears of it, and the log reads as what it is, never as
    changed."""
    print("# a disk that fills in the middle of a record")
    cfg = {"dir": os.path.join(td, "full"), "key": os.path.join(td, "keys", "full"), "keep_text": False}

    def log_of(way):
        """What the child said, how its log verifies, and the calls in it."""
        p = subprocess.run([sys.executable, "-c", FULL_DISK, os.path.join(LAB, "lib"), way, json.dumps(cfg)],
                           capture_output=True, text=True, timeout=60)
        path, *said = json.loads(p.stdout or "[null]")
        if path is None or not until(lambda: not followers(path)):
            return p.stderr[-400:], {}, None
        good = [json.loads(x) for x in lines(path) if x.endswith("}") and x.startswith('{"seq"') and x.count('{"seq"') == 1]
        return said, verify(path, cfg["dir"], cfg["key"] + ".pub"), [r["id"] for r in good if r["type"] == "call"]
    said, v, calls = log_of("record")
    check("a call that the log has no room for isn't recorded, and says so; what comes after it follows the record before it",
          said == [True, False, False] and v["ok"] and v["final"] and calls == ["before", "after"], (said, v, calls))
    said, v, calls = log_of("stays")
    check("...also when the part the disk took can't be taken back until there's room again",
          said == [True, False, False] and v["ok"] and v["final"] and calls == ["before", "after"], (said, v, calls))
    said, v, calls = log_of("timer")
    check("a signature that the log has no room for is made when there's room again", said == [True, True, True]
          and v["ok"] and v["final"] and calls == ["before", "after"], (said, v, calls))
    said, v, calls = log_of("gone")
    check("a writer that goes after records that didn't fit: its follower finishes the log, saying a record is missing",
          said == [True, False, False] and v["ok"] and v["final"] and v["cut_off"] and v["unwritten"] and calls == ["before"],
          (said, v, calls))
    with Relay(ROOM="3000") as r:
        n = 0
        try:
            while n < 50:
                r.call()
                n += 1
        except (OSError, ValueError):           # (the relay closed its end)
            pass
        ended = r.p.wait(60) == 1 and until(lambda: not followers(r.td))
        v = verify(r.path(), r.base, r.key + ".pub")
        check("a connection whose log has no more room ends, and its log verifies with no final signature, not as changed",
              0 < n < 50 and ended and v["ok"] and not v["final"] and n <= v["calls"] <= n + 1, (n, ended, v))
    # The follower may read the part the disk took before it's taken back: the events are of the records that are there.
    path, said = unfinished(cfg, 2)
    ls, (source, w), heard, looks = lines(path), os.pipe(), [], []
    real, tell, events_of = actionlog.select, lambda rec, _path: heard.append(rec), actionlog._record_events

    class Select:
        @staticmethod
        def select(*a):
            looks.append(1)
            return real.select(*a)
    open(path, "w").write("\n".join(ls[:-1] + [ls[-1][:9] + "half of another"]))
    actionlog.select, actionlog._record_events = Select, lambda: (tell, None)
    try:
        t = threading.Thread(target=actionlog.follow, args=(path, cfg["key"], source))
        t.start()
        os.write(w, said)
        read = until(lambda: len(heard) == len(ls) - 1) and until(lambda n=len(looks) + 2: len(looks) > n)
        with open(path, "r+") as f:
            f.truncate(len("\n".join(ls[:-1])) + 1)
            f.seek(0, os.SEEK_END)
            f.write(ls[-1] + "\n")
        got = until(lambda: len(heard) == len(ls), 10)
        os.close(w)
        t.join(60)
    finally:
        actionlog.select, actionlog._record_events = real, events_of
        os.close(source)
    check("...and the events a follower sends are of the records in the log, whatever it read of one that didn't fit", read and got
          and heard[:len(ls)] == [json.loads(x) for x in ls] and verify(path, cfg["dir"], cfg["key"] + ".pub")["final"],
          (read, got, len(heard), len(ls)))


def unfinished(cfg, pid, last=None, records=3):
    """A log whose writer went without closing it: its path, and what it announced."""
    r, w = os.pipe()
    os.set_blocking(w, False)
    real, actionlog._start_follower = actionlog._start_follower, lambda *_: (None, w)
    try:
        log = actionlog.ActionLog({"bridge_pid": pid, "cwd": "/x"}, cfg, followed=True)
    finally:
        actionlog._start_follower = real
    for i in range(records):
        log.call(f"c{i}", "click", {"x": i})
        if i < records - 1:
            log.result(f"c{i}", "click", {"result": {"content": []}})
    if last:
        last(log)
    log.closed = True                                   # (its timer's thread ends)
    if not log.f.closed:
        log.f.close()
        os.close(w)
    with open(r, "rb") as f:
        return log.path, f.read()


def follower_checks(td):
    """What the follower signs: only a log that ends as its writer said."""
    print("# what the follower signs")
    base, key = os.path.join(td, "followed"), os.path.join(td, "keys", "followed")
    cfg = {"dir": base, "key": key, "keep_text": False}

    def fits(prev, **rec):
        """A record that follows prev, its hash right."""
        rec = {"seq": prev["seq"] + 1, "ts": prev["ts"], **rec, "prev": prev["hash"]}
        return json.dumps({**rec, "hash": actionlog.record_hash(rec)})

    def changed(ls, i):
        rec = {k: v for k, v in json.loads(ls[i]).items() if k != "hash"}
        rec["args"], ls = {"x": 99}, list(ls)
        ls[i] = json.dumps({**rec, "hash": actionlog.record_hash(rec)})
        return ls

    def half(text):
        """Text added with no line break after it."""
        return lambda ls: ls + [text, None]

    def closed(ls):
        end = fits(json.loads(ls[-1]), type="end")
        return ls + [end, fits(json.loads(end), type="checkpoint", covers_seq=len(ls), head=json.loads(end)["hash"], final=True,
                               sig="x")]
    cases = [
        ("as its writer left it", None, None, "cut off"),
        ("its last record cut off (announced, never written)", lambda ls: ls[:-1], None, "unwritten"),
        ("its last record half written", lambda ls: half(ls[-1][:40])(ls[:-1]), None, "unwritten"),
        ("text added to it with no line break", half("added"), None, None),
        ("bytes that aren't text added to it", half("added \udcff"), None, None),
        ("a line of text added to it", lambda ls: ls + ["added"], None, None),
        ("a line that isn't text added to it", lambda ls: ls + ["added \udcff"], None, None),
        ("an empty line added to it", lambda ls: ls + [""], None, None),
        ("a line that holds no object added to it", lambda ls: ls + ["[]"], None, None),
        ("a record without a number added to it", lambda ls: ls + ["{}"], None, None),
        ("a line that nests without end added to it", lambda ls: ls + ["[" * 200000], None, None),
        ("an end and its signature added that fit", lambda ls: closed(ls), None, None),
        ("half of a record that fits added to it",
         lambda ls: half(fits(json.loads(ls[-1]), type="result", id="c2", tool="click")[:60])(ls), None, None),
        ("its last record changed, its hash made to fit", lambda ls: changed(ls, -1), None, None),
        ("its last record changed, its hash left as it was", lambda ls: ls[:-1] + [ls[-1].replace("click", "press")],
         None, None),
        ("its last two records cut off", lambda ls: ls[:-2], None, None),
        ("a record added that fits", lambda ls: ls + [fits(json.loads(ls[-1]), type="result", id="c2", tool="click")],
         None, None),
        ("nothing announced", None, lambda said: b"", None),
        ("another log's records announced", None, lambda said: other, None),
        ("an earlier record changed", lambda ls: ls[:1] + [ls[1].replace("click", "press")] + ls[2:], None, None),
        ("an earlier record changed, its hash made to fit", lambda ls: changed(ls, 1), None, None),
        ("an earlier record taken out", lambda ls: ls[:2] + ls[3:], None, None),
        ("two earlier records swapped", lambda ls: ls[:1] + [ls[2], ls[1]] + ls[3:], None, None),
    ]
    _p, other = unfinished(cfg, 100)
    for i, (what, change, heard, want) in enumerate(cases):
        path, said = unfinished(cfg, 200 + i)
        if change:
            ls = change(lines(path))
            open(path, "w", errors="surrogateescape").write("\n".join(ls[:-1]) if ls[-1] is None else "\n".join(ls) + "\n")
        before = open(path, "rb").read()
        p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key],
                           input=heard(said) if heard else said, capture_output=True, timeout=60)
        v = verify(path, base, key + ".pub")
        if want is None:
            check(f"a log with {what}: left as it is, unsigned", p.returncode == 1 and not p.stderr
                  and open(path, "rb").read() == before and not v["final"], (p, v))
        else:
            res = [r for r in map(json.loads, lines(path)) if r["type"] == "result"]
            check(f"a log {what if want == 'cut off' else 'with ' + what}: finished and signed"
                  + (", saying a record is missing" if want == "unwritten" else ", with a result for the call that had none"),
                  p.returncode == 0 and v["ok"] and v["final"] and v["cut_off"] and v["unwritten"] is (want == "unwritten")
                  and len(res) == (3 if want == "cut off" else 2), (p, v, res))
            out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", path],
                                 env=dict(os.environ, MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key),
                                 capture_output=True, text=True).stdout
            check("...and verify says how it ended", out.startswith("OK ") and "its connection was cut off" in out
                  and ("not in it" in out) is (want == "unwritten"), out)
    # Its writer had written the end: only the signature is added; signed too: nothing is, whatever was added after it.
    path, said = unfinished(cfg, 310, lambda log: log.close())
    open(path, "a").write("added")
    before = open(path, "rb").read()
    p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key], input=said,
                       capture_output=True, timeout=60)
    check("a log its writer closed, text added to it since: left as it is, and not taken for a finished one",
          p.returncode == 1 and not p.stderr and open(path, "rb").read() == before, p)
    for what, last, added in (("the end written, not signed", lambda log: log._append({"type": "end"}), ["checkpoint"]),
                              ("the end written and signed", lambda log: log.close(), [])):
        path, said = unfinished(cfg, 300 + len(added), last)
        n = len(lines(path))
        p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key], input=said,
                           capture_output=True, timeout=60)
        v = verify(path, base, key + ".pub")
        check(f"a log with {what}: {'only the signature is added' if added else 'nothing is added'}", p.returncode == 0
              and [json.loads(x)["type"] for x in lines(path)[n:]] == added and v["ok"] and v["final"]
              and not v["cut_off"], (p, v))
    # A follower that never reads: its writer doesn't wait for it, and what it hasn't heard of isn't signed.
    t0 = time.monotonic()
    path, said = unfinished(cfg, 400, records=1000)
    took = time.monotonic() - t0
    p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key], input=said,
                       capture_output=True, timeout=60)
    heard, wrote = said.count(b"\n"), len(lines(path))
    check("a follower far behind never holds its writer up, and signs nothing it didn't hear of",
          100 < heard < wrote - 100 and said.endswith(b"\n") and took < 40 and p.returncode == 1
          and len(lines(path)) == wrote,
          (heard, wrote, took, p))
    # Its writer's end of the pipe: nobody else's, never waited for, and each record goes there before the file.
    path, _said = unfinished(cfg, 450)
    p, w = actionlog._start_follower(path, key)
    alone, started = (os.get_inheritable(w), os.get_blocking(w)), until(lambda: followers(path))
    os.close(w)
    check("the pipe to a follower is its writer's alone, and never makes it wait", alone == (False, False) and started
          and p.wait(60) == 1 and not followers(path), (alone, started))

    seen = []

    class File:
        """The log's file, looking at each write at what the pipe has by then."""
        def __init__(self, f, pipe):
            self.f, self.pipe = f, pipe

        def write(self, text):
            try:
                heard = os.read(self.pipe, 4096)
            except BlockingIOError:                     # (nothing yet)
                heard = b""
            seen.append((heard, json.loads(text)))
            self.f.write(text)

    def one_more(log):
        (r, w), was = os.pipe(), (log.f, log.tell)
        os.set_blocking(r, False)
        log.f, log.tell = File(log.f, r), w
        log.call("late", "click", {})
        log.f, log.tell = was
        os.close(r)
        os.close(w)
    unfinished(cfg, 451, one_more)
    check("a record is announced before it's written, after the one it follows", len(seen) == 1 and seen[0][0].decode()
          == "{} {prev}\n{seq} {hash}\n".format(seen[0][1]["seq"] - 1, **seen[0][1]), seen)
    # A log moved while its connection is open is finished where it is now.
    path, said = unfinished(cfg, 452)
    p = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key],
                         stdin=subprocess.PIPE)
    opened = until(lambda: os.path.realpath(path) in subprocess.run(["lsof", "-p", str(p.pid), "-Fn"], capture_output=True,
                                                                    text=True).stdout)
    os.rename(path, path + ".moved")
    p.communicate(said, timeout=60)
    v = verify(path + ".moved", base, key + ".pub")
    check("a log moved while its connection is open is finished where it is now", opened and p.returncode == 0
          and v["ok"] and v["final"] and not os.path.exists(path), (opened, p.returncode, v))
    os.unlink(path + ".moved")
    p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "_follow", path, key], input=said,
                       capture_output=True, timeout=60)
    check("a log gone before its follower opens it: none is made in its place", p.returncode == 1
          and not os.path.exists(path), p)
    # No follower could be started: the writer closes its log as ever. A log that isn't a connection's has none.
    real = subprocess.Popen

    def no_more(cmd, *a, **k):
        if "_follow" in cmd:
            raise OSError("no more processes")
        return real(cmd, *a, **k)
    actionlog.subprocess.Popen = no_more
    try:
        log = actionlog.ActionLog({"bridge_pid": 500, "cwd": "/x"}, cfg, followed=True)
    finally:
        actionlog.subprocess.Popen = real
    log.call("c", "click", {})
    log.close()
    alone = log.tell is None and not log.has_follower() and verify(log.path, base, key + ".pub")
    log = actionlog.ActionLog({"bridge_pid": 501, "cwd": "/x"}, cfg)
    check("a follower that couldn't be started: its writer signs the end itself; a log of one run has no follower",
          alone and alone["final"] and log.tell is None and not followers(log.path), alone)
    log.close()


def main():
    td = tempfile.mkdtemp(prefix="mcomp-alog-")
    # A failed verify is an event (docs/events.md): keep this test's events in its own folder, so it never
    # reaches the sinks or the event log of the person running it.
    os.environ.update(MCOMP_EVENTS_DIR=os.path.join(td, "events"), MCOMP_EVENTS_SPOOL=os.path.join(td, "spool"),
                      MCOMP_LOG_DIR=os.path.join(td, "logs"))
    try:
        base = os.path.join(td, "actions")
        key = os.path.join(td, "keys", "action-log")
        cfg = {"on": True, "keep_text": False, "dir": base, "key": key}

        # 1. a clean session: 45 calls, closed normally
        log = actionlog.ActionLog({"bridge_pid": 111, "cwd": "/example/project"}, cfg)
        for i in range(45):
            log.call(i, "type_text", {"pid": 42, "text": f"hunter{i}"})
            log.result(i, "type_text", {"result": {"content": [{"type": "text", "text": "ok"}]}})
        log.refused("set_value", {"value": "secret-value"}, "refused for the test")
        log.close()
        path, pub = log.path, key + ".pub"
        v = verify(path, base, pub)
        check("clean log verifies", v["ok"] and v["final"] and v["unsigned"] == 0, json.dumps(v)[:300])
        recs = [json.loads(x) for x in lines(path)]
        cps = [r for r in recs if r["type"] == "checkpoint"]
        check("checkpoints every 20 records plus a final one", len(cps) >= 5 and cps[-1]["final"], str(len(cps)))
        raw = open(path).read()
        check("typed text and values are redacted", "hunter" not in raw and "secret-value" not in raw)
        check("file is private (0600)", oct(os.stat(path).st_mode & 0o777) == "0o600", oct(os.stat(path).st_mode))

        # 2. edit one record
        ls = lines(path)
        r = json.loads(ls[5]); r["tool"] = "click"; ls2 = ls[:]; ls2[5] = json.dumps(r)
        t = os.path.join(base, "edited.jsonl"); write_lines(t, ls2)
        v = verify(t, base, pub)
        check("an edited record is caught", not v["ok"] and any("changed" in p for p in v["problems"]), v["problems"][:2])

        # 3. edit a record and recompute its hash (the chain still breaks)
        r = json.loads(ls[5]); r["tool"] = "click"; r["hash"] = actionlog.record_hash(r)
        ls3 = ls[:]; ls3[5] = json.dumps(r); write_lines(t, ls3)
        v = verify(t, base, pub)
        check("an edited record with a fixed-up hash is caught", not v["ok"] and any("chain" in p for p in v["problems"]))

        # 4. delete a record
        write_lines(t, ls[:7] + ls[8:])
        v = verify(t, base, pub)
        check("a deleted record is caught", not v["ok"])

        # 5. cut the end off (drop the final signature)
        last_cp = max(i for i, x in enumerate(ls) if json.loads(x)["type"] == "checkpoint" and not json.loads(x)["final"])
        write_lines(t, ls[:last_cp + 1])
        v = verify(t, base, pub)
        check("a cut-short log verifies but shows no final signature", v["ok"] and not v["final"], json.dumps(v)[:200])

        # 6. the whole log rewritten and re-signed with another key
        other = os.path.join(td, "keys", "other")
        actionlog.ensure_key(other)
        cfg2 = dict(cfg, key=other)
        forged = actionlog.ActionLog({"bridge_pid": 222, "cwd": "/example/project"}, cfg2)
        forged.call(1, "click", {"x": 1, "y": 2})
        forged.close()
        v = verify(forged.path, base, pub)
        check("a log signed with another key is caught", not v["ok"] and any("signature" in p for p in v["problems"]))

        # 7. a copy under another name (task folder) still verifies
        cp = os.path.join(td, "task-copy.jsonl"); shutil.copy(path, cp)
        v = verify(cp, base, pub)
        check("a copied log still verifies", v["ok"] and v["final"])

        # 7b. forged records added to a closed log, then a replay of its real final checkpoint
        # (seq, prev and hash recomputed; covers_seq, head, final and the signature kept)
        def chained(recs_in):
            out, prev_h = [], None
            for n, x in enumerate(recs_in):
                x = dict(x, seq=n)
                if prev_h is not None:
                    x["prev"] = prev_h
                x.pop("hash", None)
                x["hash"] = actionlog.record_hash(x)
                prev_h = x["hash"]
                out.append(x)
            return out
        real = [json.loads(x) for x in ls]
        final_cp = real[-1]
        forged_calls = [{"ts": final_cp["ts"], "type": "call", "id": 900, "tool": "type_text",
                         "args": {"pid": 42, "text": {"redacted": True, "chars": 9}}},
                        {"ts": final_cp["ts"], "type": "result", "id": 900, "tool": "type_text", "ms": 5,
                         "result": {"error": False, "sha256": "0" * 64, "images": 0, "text_chars": 2}}]
        replay = {k: final_cp[k] for k in ("ts", "type", "covers_seq", "head", "final", "sig")}
        t2 = os.path.join(base, "replayed.jsonl")
        write_lines(t2, [json.dumps(x) for x in chained(real + forged_calls + [replay])])
        v = verify(t2, base, pub)
        check("forged records after the final checkpoint, then that checkpoint replayed: caught (not signed, not OK)",
              not v["ok"] and any("right before it" in p for p in v["problems"]), json.dumps(v)[:400])
        write_lines(t2, [json.dumps(x) for x in chained(real + forged_calls)])
        v = verify(t2, base, pub)
        check("records added after the final checkpoint (no replay): caught", not v["ok"]
              and any("after the final checkpoint" in p for p in v["problems"]), json.dumps(v)[:400])
        mid = max(i for i, x in enumerate(real) if x["type"] == "checkpoint" and not x["final"])
        moved = {k: real[mid][k] for k in ("ts", "type", "covers_seq", "head", "final", "sig")}
        write_lines(t2, [json.dumps(x) for x in chained(real[:mid + 1] + forged_calls + [moved])])
        v = verify(t2, base, pub)
        check("a copy of an earlier checkpoint after forged records (a cut-short log): caught", not v["ok"], json.dumps(v)[:400])
        os.remove(t2)
        v = verify(path, base, pub)
        check("...while the real log still verifies under the stricter rule", v["ok"] and v["final"] and v["unsigned"] == 0)

        # 8. the CLI
        env = dict(os.environ, MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
        out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", "--all"],
                             capture_output=True, text=True, env=env)
        check("CLI verify --all fails when a file is tampered", out.returncode == 1 and "TAMPERED" in out.stdout, out.stdout[-300:])
        os.remove(forged.path); os.remove(t)
        out = subprocess.run([sys.executable, os.path.join(LAB, "lib", "actionlog.py"), "verify", "--all"],
                             capture_output=True, text=True, env=env)
        check("CLI verify --all passes on clean logs", out.returncode == 0, out.stdout[-300:])

        # 9. the relay passes messages through unchanged and logs calls
        fake = os.path.join(td, "fake_server.py"); open(fake, "w").write(FAKE_SERVER)
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "click", "arguments": {"x": 5}}},
                {"jsonrpc": "2.0", "method": "notifications/metacomputer/refused",
                 "params": {"tool": "set_value", "args": {"value": "pw"}, "reason": "test refusal"}},
                {"jsonrpc": "2.0", "method": "notifications/metacomputer/withheld",
                 "params": {"id": "c1.9", "tool": "get_window_state",
                            "reason": "its driver connection was replaced while the call ran"}},
                # the hub's own records (the replay guard's): only their known fields, never text
                {"jsonrpc": "2.0", "method": "notifications/metacomputer/record",
                 "params": {"kind": "uncertain_outcome", "tool": "type_text", "window_id": 7, "steps": [0, 2, "x"],
                            "source": "dropped", "text": "typed-secret-words", "args": {"text": "typed-secret-words"}}},
                {"jsonrpc": "2.0", "method": "notifications/metacomputer/record",
                 "params": {"kind": "replay_refused", "tool": "typed secret words", "step": 1, "mode": "on",
                            "source": "repeat"}},
                {"jsonrpc": "2.0", "method": "notifications/metacomputer/record",
                 "params": {"kind": "call", "tool": "click"}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "boom", "arguments": {}}}]
        env = dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
        p = subprocess.run([sys.executable, os.path.join(LAB, "lib", "mcp_relay.py"), sys.executable, fake],
                           input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, env=env, timeout=30)
        replies = [json.loads(x) for x in p.stdout.splitlines() if x.strip()]
        check("relay passes every request through and every reply back", [r["id"] for r in replies] == [1, 2, 3], p.stdout[:300])
        newest = actionlog.files(base)[-1]
        recs = [json.loads(x) for x in lines(newest)]
        kinds = [r["type"] for r in recs]
        check("relay logs calls, results and the bridge's refusal",
              kinds.count("call") == 2 and kinds.count("result") == 2 and "refused" in kinds and kinds[-2:] == ["end", "checkpoint"],
              str(kinds))
        boom = [r for r in recs if r["type"] == "result" and r["tool"] == "boom"]
        check("relay records a tool error", boom and boom[0]["result"]["error"] is True)
        held = [r for r in recs if r["type"] == "withheld"]
        check("relay records an answer the hub withheld (its driver connection replaced): the call's id, tool and why, "
              "nothing of the answer", len(held) == 1 and held[0].get("id") == "c1.9"
              and held[0].get("tool") == "get_window_state" and "replaced" in held[0].get("reason", "")
              and not {"result", "text", "args"} & set(held[0]), str(held)[:300])
        hub_recs = [{k: v for k, v in r.items() if k not in ("seq", "ts", "prev", "hash", "t")} for r in recs
                    if r["type"] in actionlog.HUB_RECORDS]
        check("relay logs the hub's own records with their known fields only (no text, no arguments, a tool's name only "
              "when it is one); a record of another kind isn't logged",
              hub_recs == [{"type": "uncertain_outcome", "tool": "type_text", "window_id": 7, "steps": [0, 2],
                            "source": "dropped"},
                           {"type": "replay_refused", "step": 1, "mode": "on", "source": "repeat"}]
              and kinds.count("call") == 2 and "typed-secret-words" not in open(newest).read(), hub_recs)
        check("relay's log verifies", verify(newest, base, key + ".pub")["ok"])

        # 9b. a vault command's result: the approval it went by is kept, so it matches the vault's own audit record
        used = actionlog.record_event("fill", {"ok": True, "name": "web-login", "vm": "v", "chars": 12, "request_id": "ab12cd34",
                                               "value": "typed-secret-words"}, cfg)
        rec = next(json.loads(x) for x in lines(used) if json.loads(x)["type"] == "fill")
        check("a vault use's record keeps its request id (the vault's audit log has the same one), and never a value",
              rec.get("request_id") == "ab12cd34" and rec.get("chars") == 12 and "typed-secret-words" not in open(used).read(), rec)

        check("hub_record: an unknown kind, or no object, is nothing; bools and huge numbers aren't numbers",
              actionlog.hub_record({"kind": "result"}) is None and actionlog.hub_record("uncertain_outcome") is None
              and actionlog.hub_record({"kind": "uncertain_outcome", "window_id": True, "step": 1 << 60,
                                        "source": "elsewhere", "mode": "off"}) == ("uncertain_outcome", {}))

        # Same second, a PID that grew from 4 to 5 digits: the newer file sorts last. A process's own in one second, by
        # their number, up to any.
        order = os.path.join(td, "order", "2026-01-02")
        os.makedirs(order)
        want = ["115959-99999.jsonl", "120000-9994.jsonl", "120000-9994_2.jsonl", "120000-9994_10.jsonl", "120000-10003.jsonl",
                "120000-copy.jsonl", "120001-7.jsonl"]
        for n in reversed(want):
            open(os.path.join(order, n), "w").close()
        got = [os.path.basename(f) for f in actionlog.files(os.path.dirname(order))]
        check("files sort by time, then PID as a number, then a process's own in the order it made them", got == want, str(got))
        endings()
        closed_meanwhile(td)
        made_up_answers()
        made_up_notices()
        sittings()
        unread_messages()
        half_characters()
        kept_arguments(td)
        changed_logs(td)
        commands_as_given(td)
        a_file_each(td)
        follower_checks(td)
        full_disk(td)
        sink_looked_for(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
