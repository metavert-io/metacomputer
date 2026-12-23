#!/usr/bin/env python3
"""Offline checks for the signed action log (lib/actionlog.py, lib/mcp_relay.py).

No VM needed: the relay is pointed at a fake MCP server. Run:
    python3 tests/test_actionlog.py
"""
import json
import os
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

# A VM that answers its first request and then never reads again (its input fills up). With a file named, it writes
# its pid there and closes its input at a SIGUSR1 (its side of the input gone, its output still open).
STALL_SERVER = r"""
import json, os, signal, sys, time
if sys.argv[1:]:
    open(sys.argv[1], "w").write(str(os.getpid()))
    signal.signal(signal.SIGUSR1, lambda *_: os.close(0))
m = json.loads(sys.stdin.readline())
print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}), flush=True)
time.sleep(600)
"""

# A VM that writes down the id of every message it receives (to the file its first argument names), and answers. It
# ignores SIGTERM, so a call its relay passed on just before ending it is still written down (only the kill ends it).
IDS_SERVER = r"""
import json, signal, sys
signal.signal(signal.SIGTERM, signal.SIG_IGN)
for line in sys.stdin:
    m = json.loads(line)
    with open(sys.argv[1], "a") as f:
        f.write(json.dumps(m.get("id")) + "\n")
    if "id" in m and "method" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}),
              flush=True)
"""

# A VM that takes every message and answers none until its input ends, then answers each call it was sent (a drain
# after the hub is done with the connection); with "never" as its first argument it answers none at all.
LATE_SERVER = r"""
import json, sys
ids = [json.loads(line).get("id") for line in sys.stdin if line.strip()]
if sys.argv[1:2] != ["never"]:
    for i in ids:
        if i is not None:
            print(json.dumps({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "late"}]}}),
                  flush=True)
"""

# The relay with a stand-in for its select module: on the Nth wait to write to the VM, a TERM to itself, then (once
# its handler has run: the wake pipe) an answer that the VM's input is writable, as if the signal had landed right
# after select returned. It writes down the VM input's inode before and after the handler ran.
RACE_WRAPPER = r"""
import json, os, select as real, signal, sys
sys.path.insert(0, sys.argv[1])
import mcp_relay
out, at = sys.argv[2], int(sys.argv[3])
state = {"n": 0}


class FakeSelect:
    def __getattr__(self, name):
        return getattr(real, name)

    def select(self, r, w, x, *t):
        if w and w[0] != 1 and len(r) == 1:              # (to_vm's: the wake pipe and the VM's input)
            state["n"] += 1
            if state["n"] == at:
                before = os.fstat(w[0]).st_ino
                os.kill(os.getpid(), signal.SIGTERM)
                real.select([r[0]], [], [], 5.0)          # (its handler has run: it wrote to the wake pipe)
                after = os.fstat(w[0]).st_ino
                open(out, "w").write(json.dumps({"before": before, "after": after}))
                return [], [w[0]], []
        return real.select(r, w, x, *t)


mcp_relay.select = FakeSelect()
sys.exit(mcp_relay.main(sys.argv[4:]))
"""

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
        check("relay's log verifies", verify(newest, base, key + ".pub")["ok"])

        # 10. a TERM to the relay's process group while it finishes (its input closed, signing slowly) doesn't
        # re-enter finish() or cut the signature: it exits signed, without a deadlock
        wrapdir = os.path.join(td, "slow-signer")
        os.makedirs(wrapdir)
        mark = os.path.join(td, "signing")
        real = shutil.which("ssh-keygen")
        open(os.path.join(wrapdir, "ssh-keygen"), "w").write(
            '#!/bin/sh\ntouch "%s"\nsleep 2\nexec "%s" "$@"\n' % (mark, real))
        os.chmod(os.path.join(wrapdir, "ssh-keygen"), 0o755)
        env = dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key,
                   PATH=wrapdir + os.pathsep + os.environ.get("PATH", ""))
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "mcp_relay.py"), sys.executable, fake],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, start_new_session=True)
        p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "click", "arguments": {"x": 5}}}) + "\n").encode())
        p.stdin.flush()
        p.stdout.readline()
        p.stdin.close()                                  # (the hub is done with it: the relay finishes)
        end = time.time() + 15
        while time.time() < end and not os.path.exists(mark):
            time.sleep(0.05)
        signing = os.path.exists(mark)
        time.sleep(0.3)                                  # (the relay waiting on its signer, holding its log's lock)
        os.killpg(p.pid, signal.SIGTERM)                 # (a TERM while it signs)
        try:
            p.wait(timeout=15)
            exited = True
        except subprocess.TimeoutExpired:
            exited = False
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        new = [f for f in actionlog.files(base) if f not in before]
        last = json.loads(lines(new[-1])[-1]) if new else {}
        check("a TERM to the relay's process group while it finishes and signs doesn't re-enter its finishing or cut "
              "its signature: it exits, its log signed final", signing and exited and last.get("type") == "checkpoint"
              and last.get("final") is True and verify(new[-1], base, key + ".pub")["ok"],
              (signing, exited, last.get("type"), last.get("final")))

        # 11. a TERM while the relay's main thread signs every EVERY_N records (holding the log's lock): the handler
        # only notes it; the relay finishes the signature, ends the connection and finishes, signed final
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "mcp_relay.py"), sys.executable, fake],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, start_new_session=True)
        p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "click", "arguments": {"x": 5}}}) + "\n").encode())
        p.stdin.flush()
        p.stdout.readline()                              # (started: its handlers in place, its log open)
        if os.path.exists(mark):
            os.remove(mark)
        for i in range(actionlog.EVERY_N + 5):           # (records the main thread writes itself: the hub's refusals)
            p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/metacomputer/refused",
                                       "params": {"tool": "click", "args": {}, "reason": "test %d" % i}}) + "\n").encode())
        p.stdin.flush()
        end = time.time() + 15
        while time.time() < end and not os.path.exists(mark):
            time.sleep(0.05)
        signing = os.path.exists(mark)
        time.sleep(0.3)                                  # (the main thread waiting on its signer, holding the lock)
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=20)
            exited = True
        except subprocess.TimeoutExpired:
            exited = False
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        new = [f for f in actionlog.files(base) if f not in before]
        recs = [json.loads(x) for x in lines(new[-1])] if new else []
        last = recs[-1] if recs else {}
        check("a TERM while the relay's main thread signs (every %d records) doesn't deadlock it: the signature "
              "completes, and the relay ends its connection and exits with its log signed final" % actionlog.EVERY_N,
              signing and exited and sum(1 for r in recs if r.get("type") == "checkpoint") >= 2
              and last.get("type") == "checkpoint" and last.get("final") is True
              and verify(new[-1], base, key + ".pub")["ok"], (signing, exited, last.get("type"), last.get("final")))

        def call_line(i, tool, args):
            return (json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                "params": {"name": tool, "arguments": args}}) + "\n").encode()

        def ended(p, wait):
            try:
                return p.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                return None
            finally:
                try:
                    os.killpg(p.pid, signal.SIGKILL)         # (whatever of its group is left: its driver)
                except OSError:
                    pass

        # 12. a TERM while the relay writes an acting call to a VM that stopped reading: the write gives up at once
        # (it watches the wake pipe, not only the VM), the call is recorded as not sent, and the relay exits signed
        stall = os.path.join(td, "stall_server.py")
        open(stall, "w").write(STALL_SERVER)
        env12 = dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key,
                     MCOMP_RELAY_WRITE_TIMEOUT_S="20")
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "mcp_relay.py"), sys.executable, stall],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env12, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()                              # (started: its handlers in place)
        p.stdin.write(call_line(2, "type_text", {"text": "y" * (1 << 20)}))
        p.stdin.flush()
        time.sleep(1.0)                                  # (the relay in its write: the VM's input full)
        t0 = time.time()
        os.kill(p.pid, signal.SIGTERM)                   # (the relay only: its VM stays, still not reading)
        rc = ended(p, 30)
        took = round(time.time() - t0, 2)
        new = [f for f in actionlog.files(base) if f not in before]
        recs = [json.loads(x) for x in lines(new[-1])] if new else []
        last = recs[-1] if recs else {}
        res2 = [r for r in recs if r.get("type") == "result" and r.get("id") == 2]
        check("a TERM while the relay writes a call to a VM that stopped reading: the write gives up at once (not at "
              "its write timeout), the call is recorded as not sent, and the relay exits with its log signed final",
              rc == 128 + signal.SIGTERM and took < 5 and len(res2) == 1
              and "wasn't sent" in res2[0].get("rpc_error", "") and last.get("type") == "checkpoint"
              and last.get("final") is True and verify(new[-1], base, key + ".pub")["ok"],
              (rc, took, res2, last.get("type"), last.get("final")))

        # 13. a TERM while the relay records an acting call (its record is the EVERY_N-th, so it signs, slowly): after
        # the signal the call isn't passed on; it's recorded as not sent, and the log ends signed final
        got = os.path.join(td, "ids-got")
        idsrv = os.path.join(td, "ids_server.py")
        open(idsrv, "w").write(IDS_SERVER)
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, os.path.join(LAB, "lib", "mcp_relay.py"), sys.executable, idsrv, got],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()                              # (started; unsigned now: the call and its result)
        if os.path.exists(mark):
            os.remove(mark)
        for i in range(actionlog.EVERY_N - 3):           # (so the next call's record is the EVERY_N-th unsigned)
            p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/metacomputer/refused",
                                       "params": {"tool": "click", "args": {}, "reason": "test %d" % i}}) + "\n").encode())
        p.stdin.write(call_line(99, "click", {"x": 7}))
        p.stdin.flush()
        end = time.time() + 15
        while time.time() < end and not os.path.exists(mark):
            time.sleep(0.05)
        signing = os.path.exists(mark)
        time.sleep(0.3)                                  # (the relay signing that call's record)
        os.kill(p.pid, signal.SIGTERM)                   # (the relay only: its VM would take the call if it were sent)
        rc = ended(p, 20)
        ids = open(got).read().split() if os.path.exists(got) else []
        new = [f for f in actionlog.files(base) if f not in before]
        recs = [json.loads(x) for x in lines(new[-1])] if new else []
        last = recs[-1] if recs else {}
        calls99 = [r for r in recs if r.get("type") == "call" and r.get("id") == 99]
        res99 = [r for r in recs if r.get("type") == "result" and r.get("id") == 99]
        check("a TERM while the relay records an acting call (signing, every %d records): the call isn't passed on "
              "after the signal; it's recorded as not sent, and the log ends signed final" % actionlog.EVERY_N,
              signing and rc == 128 + signal.SIGTERM and "1" in ids and "99" not in ids and len(calls99) == 1
              and len(res99) == 1 and "wasn't sent" in res99[0].get("rpc_error", "")
              and last.get("type") == "checkpoint" and last.get("final") is True
              and verify(new[-1], base, key + ".pub")["ok"], (signing, rc, ids[-3:], res99, last.get("type")))

        # 14. once the relay is told to stop (the log's finishing flag), no periodic signature, only the last: its stop
        # budget counts one signature under way and the last one (lib/budgets.py)
        lg = actionlog.ActionLog({"bridge_pid": 424242}, cfg)
        lg.finishing = True
        for i in range(actionlog.EVERY_N * 2):
            lg.event("note", n=i)
        lg.close()
        recs = [json.loads(x) for x in lines(lg.path)]
        cps = [r for r in recs if r["type"] == "checkpoint"]
        check("once the relay is told to stop, its log makes no periodic signature (every %d records), only the final "
              "one" % actionlog.EVERY_N, len(cps) == 1 and cps[0]["final"] is True and recs[-1] == cps[0]
              and verify(lg.path, base, key + ".pub")["ok"], [r["type"] for r in recs][-4:])

        def relay_log(before):
            new = [f for f in actionlog.files(base) if f not in before]
            return new[-1] if new else None, [json.loads(x) for x in lines(new[-1])] if new else []

        def signed_once(path, recs):
            """Ends with its one final checkpoint, one end record, and verifies."""
            return (bool(recs) and recs[-1].get("type") == "checkpoint" and recs[-1].get("final") is True
                    and sum(1 for r in recs if r.get("type") == "checkpoint" and r.get("final")) == 1
                    and sum(1 for r in recs if r.get("type") == "end") == 1 and verify(path, base, key + ".pub")["ok"])
        relay = os.path.join(LAB, "lib", "mcp_relay.py")

        # 15. recheck 27 G1: a stop that lands just as select says the VM's input is writable: the call isn't written;
        # and once the handler has run, the relay's end of the VM's input is a pipe no one reads
        race = os.path.join(td, "race_wrapper.py")
        open(race, "w").write(RACE_WRAPPER)
        seen = os.path.join(td, "race-seen.json")
        got = os.path.join(td, "ids-got-15")
        before = set(actionlog.files(base))
        env15 = dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
        p = subprocess.Popen([sys.executable, race, os.path.join(LAB, "lib"), seen, "2", sys.executable, idsrv, got],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env15, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()
        p.stdin.write(call_line(99, "click", {"x": 7}))
        p.stdin.flush()
        rc = ended(p, 20)
        ids = open(got).read().split() if os.path.exists(got) else []
        path, recs = relay_log(before)
        res99 = [r for r in recs if r.get("type") == "result" and r.get("id") == 99]
        sw = json.load(open(seen)) if os.path.exists(seen) else {}
        check("recheck 27 G1: a TERM that lands just as select says the VM's input is writable: the call isn't written "
              "(the read list and the stop are checked before any write), it's recorded as not sent, signed final once",
              rc == 128 + signal.SIGTERM and "1" in ids and "99" not in ids and len(res99) == 1
              and "wasn't sent" in res99[0].get("rpc_error", "") and signed_once(path, recs),
              (rc, ids, res99, recs[-1:] if recs else None))
        check("recheck 27 G1: once its handler has run, the relay's end of the VM's input is another file (a pipe no "
              "one reads), so a write that starts after it can't reach the VM",
              sw.get("before") is not None and sw.get("after") is not None and sw["before"] != sw["after"], sw)

        # 16. recheck 27 G1: the VM's side closes while the relay writes to it (as ssh ends first when the hub sends
        # SIGTERM to the group: its input then reads as writable, and a write fails): recorded as not sent, never as
        # a VM that stopped taking messages
        vmpid = os.path.join(td, "stall-16.pid")
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, relay, sys.executable, stall, vmpid], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=env12, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()
        p.stdin.write(call_line(2, "type_text", {"text": "y" * (1 << 20)}))
        p.stdin.flush()
        time.sleep(1.0)                                  # (the relay in its write: the VM's input full)
        t0 = time.time()
        os.kill(int(open(vmpid).read()), signal.SIGUSR1)  # (the VM's input closes; its output stays open)
        rc = ended(p, 30)
        took = round(time.time() - t0, 2)
        path, recs = relay_log(before)
        res2 = [r for r in recs if r.get("type") == "result" and r.get("id") == 2]
        check("recheck 27 G1: the VM's side closing while the relay writes to it (as ssh does first on the hub's SIGTERM "
              "to the group): the call is recorded as not sent, not as a VM that stopped taking messages; the relay "
              "exits at once, signed final once", rc == 0 and took < 5 and len(res2) == 1
              and "wasn't sent" in res2[0].get("rpc_error", "") and "didn't take" not in res2[0].get("rpc_error", "")
              and signed_once(path, recs), (rc, took, res2, recs[-1:] if recs else None))

        # 17. recheck 27 G2: SIGTERM to the whole group while the main thread records a call (its record the EVERY_N-th:
        # it signs, slowly): the VM dies at once and its reader sees the end, but only the main thread finishes
        fake = os.path.join(td, "fake_server.py")
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, relay, sys.executable, fake], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=env, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()
        if os.path.exists(mark):
            os.remove(mark)
        for i in range(actionlog.EVERY_N - 3):
            p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/metacomputer/refused",
                                       "params": {"tool": "click", "args": {}, "reason": "test %d" % i}}) + "\n").encode())
        p.stdin.write(call_line(99, "click", {"x": 7}))
        p.stdin.flush()
        end = time.time() + 15
        while time.time() < end and not os.path.exists(mark):
            time.sleep(0.05)
        signing = os.path.exists(mark)
        time.sleep(0.3)
        os.killpg(p.pid, signal.SIGTERM)                 # (the relay and its VM, which dies on TERM)
        rc = ended(p, 20)
        path, recs = relay_log(before)
        res99 = [r for r in recs if r.get("type") == "result" and r.get("id") == 99]
        check("recheck 27 G2: SIGTERM to the whole group while the main thread signs a call's record: the reader sees "
              "the VM go but doesn't finish; the main thread does, once: exit 143, the call recorded once as not sent, "
              "signed final once", signing and rc == 128 + signal.SIGTERM and len(res99) == 1
              and "wasn't sent" in res99[0].get("rpc_error", "") and signed_once(path, recs),
              (signing, rc, res99, [r.get("type") for r in recs][-4:]))

        # 18. recheck 27 G3: the hub is done with the connection (its input ends, no signal): no periodic signature
        # from then on, neither while the VM answers what it still had nor while the relay records what it never will
        late = os.path.join(td, "late_server.py")
        open(late, "w").write(LATE_SERVER)
        envq = dict(os.environ, MCOMP_ACTION_LOG="on", MCOMP_ACTION_LOG_DIR=base, MCOMP_ACTION_LOG_KEY=key)
        out18 = {}
        for case, extra in (("answers after its input ends", []), ("never answers", ["never"])):
            before = set(actionlog.files(base))
            calls_in = b"".join(call_line(i, "click", {"x": i}) for i in range(1, 26))
            r = subprocess.run([sys.executable, relay, sys.executable, late] + extra, input=calls_in,
                               capture_output=True, env=envq, timeout=60)
            path, recs = relay_log(before)
            last_call = max((i for i, x in enumerate(recs) if x.get("type") == "call"), default=-1)
            after = [x for x in recs[last_call + 1:] if x.get("type") == "checkpoint"]
            out18[case] = (r.returncode, len(after), signed_once(path, recs),
                           sum(1 for x in recs if x.get("type") == "result"))
        check("recheck 27 G3: once the relay's input ends, its log makes no periodic signature, only the last: while "
              "the VM answers what it still had, and while the relay records the calls it never answered",
              all(v[0] == 0 and v[1] == 1 and v[2] and v[3] == 25 for v in out18.values()), out18)

        # 19. the sweep: the main thread waiting on the client (a refusal it can't write: the client doesn't read)
        # gives up at a TERM, and the relay finishes signed
        run19 = os.path.join(td, "run19")
        os.makedirs(os.path.join(run19, "owners"))
        import owners as owners_mod
        open(os.path.join(run19, "owners", "sitting"), "w").write(json.dumps(
            {"pid": os.getpid(), "start": owners_mod.proc_lstart(os.getpid()), "what": "test"}))
        env19 = dict(env15, MCOMP_RUN_DIR=run19, MCOMP_RELAY_WRITE_TIMEOUT_S="25")
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, relay, sys.executable, fake], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=env19, start_new_session=True)

        def feed():
            try:
                for i in range(3000):
                    p.stdin.write(call_line(1000 + i, "get_window_state", {"pid": 1}))
                p.stdin.flush()
            except (OSError, ValueError):
                pass
        threading.Thread(target=feed, daemon=True).start()
        size, still = -1, 0
        end = time.time() + 20
        while time.time() < end and still < 6:           # (the log stops growing: the relay waits on the client)
            time.sleep(0.25)
            f_ = [f for f in actionlog.files(base) if f not in before]
            n = os.path.getsize(f_[-1]) if f_ else -1
            still, size = (still + 1, n) if n == size and n > 0 else (0, n)
        t0 = time.time()
        os.kill(p.pid, signal.SIGTERM)
        rc = ended(p, 15)
        took = round(time.time() - t0, 2)
        path, recs = relay_log(before)
        check("the sweep: a TERM while the relay's main thread waits to write to a client that doesn't read (a "
              "refusal): it gives up at once, and the relay exits 143 signed final once",
              still >= 6 and rc == 128 + signal.SIGTERM and took < 5 and signed_once(path, recs),
              (still, rc, took, recs[-1:] if recs else None))

        # 20. recheck 28 G2: a write to the VM that fails (its input closed) when the call's not-sent result would be
        # the EVERY_N-th unsigned record: every way into teardown tells the log first, so no periodic signature
        vmpid = os.path.join(td, "stall-20.pid")
        before = set(actionlog.files(base))
        p = subprocess.Popen([sys.executable, relay, sys.executable, stall, vmpid], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=env12, start_new_session=True)
        p.stdin.write(call_line(1, "click", {"x": 5}))
        p.stdin.flush()
        p.stdout.readline()                              # (unsigned now: the call and its result)
        for i in range(actionlog.EVERY_N - 4):           # (the big call's record the EVERY_N-1-th, its result the Nth)
            p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/metacomputer/refused",
                                       "params": {"tool": "click", "args": {}, "reason": "test %d" % i}}) + "\n").encode())
        p.stdin.write(call_line(2, "type_text", {"text": "y" * (1 << 20)}))
        p.stdin.flush()
        time.sleep(1.0)                                  # (the relay in its write: the VM's input full)
        os.kill(int(open(vmpid).read()), signal.SIGUSR1)  # (the VM's input closes: the write fails)
        rc = ended(p, 30)
        path, recs = relay_log(before)
        i2 = max((i for i, x in enumerate(recs) if x.get("type") == "call" and x.get("id") == 2), default=None)
        unsigned_at = None
        if i2 is not None:
            last_cp = max((i for i, x in enumerate(recs[:i2]) if x.get("type") == "checkpoint"), default=-1)
            unsigned_at = sum(1 for x in recs[last_cp + 1:i2 + 1] if x.get("type") != "start")
        after = [x for x in recs[(i2 or 0) + 1:] if x.get("type") == "checkpoint"]
        res2 = [x for x in recs if x.get("type") == "result" and x.get("id") == 2]
        check("recheck 28 G2: a write to the VM that fails, with the call's not-sent result the EVERY_N-th unsigned "
              "record: no periodic signature, only the last (the log is told first on every way into teardown)",
              unsigned_at == actionlog.EVERY_N - 1 and len(after) == 1 and after[0].get("final") is True
              and len(res2) == 1 and "wasn't sent" in res2[0].get("rpc_error", "") and rc == 0
              and signed_once(path, recs), (unsigned_at, len(after), res2, rc))

        # Same second, a PID that grew from 4 to 5 digits: the newer file sorts last.
        order = os.path.join(td, "order", "2026-01-02")
        os.makedirs(order)
        for n in ("120000-9994.jsonl", "120000-10003.jsonl", "115959-99999.jsonl", "120001-7.jsonl"):
            open(os.path.join(order, n), "w").close()
        got = [os.path.basename(f) for f in actionlog.files(os.path.dirname(order))]
        check("files sort by time, then PID as a number",
              got == ["115959-99999.jsonl", "120000-9994.jsonl", "120000-10003.jsonl", "120001-7.jsonl"], str(got))
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
